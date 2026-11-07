// SPDX-License-Identifier: (GPL-2.0-only OR Apache-2.0)
/*
 * HyperII v3.0 Native Exchange (HNX) Kernel-Bypass Ingress Filter (eBPF/XDP)
 *
 * Implements hardware line-rate (10G/40G/100G) packet parsing and zero-copy
 * steering directly inside the NIC driver ring buffer before Linux network
 * stack / sk_buff allocation.
 *
 * Conforms to IETF draft-hyperii-core-protocol-03 and ADR-005.
 */

#ifndef __KERNEL__
#define __KERNEL__
#endif

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define HYPERII_DEFAULT_UDP_PORT 8080
#define HNX_SHORT_HEADER_SIZE    16
#define HNX_FLAG_SHORT_MASK      0x40

/*
 * BPF Map: Registered AF_XDP User-Space Sockets (XSKMAP)
 * Maps NIC receive queue ID -> AF_XDP socket ring.
 */
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} xsks_map SEC(".maps");

/*
 * BPF Map: Active Connection DCIDs (64-Bit Destination Connection ID)
 * Allows hardware-level line-rate filtering of unknown DCIDs during DDoS/SYN-floods.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1048576);
    __type(key, __u64);
    __type(value, __u32); // Queue ID target
} active_dcids SEC(".maps");

/*
 * Per-CPU Performance and Security Statistics
 */
struct xdp_stats_record {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 dropped_malformed;
    __u64 dropped_unknown_dcid;
    __u64 redirected_xsk;
    __u64 passed_legacy;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_stats_record);
} xdp_stats SEC(".maps");

/*
 * HyperII 16-Byte Short Header (ADR-005) Wire Layout
 */
struct hnx_short_header_wire {
    __u8  flags;           // Byte 0: Bit 6 MUST be 1
    __u8  path_id;         // Byte 1: Multipath Path_ID (0..3)
    __u16 key_epoch_lo;    // Bytes 2..3: 16-bit key epoch (Little Endian)
    __u64 dcid;            // Bytes 4..11: 64-bit Destination Connection ID (Little Endian)
    __u32 truncated_pn;    // Bytes 12..15: 32-bit Truncated Packet Number (Little Endian)
} __attribute__((packed));

SEC("xdp")
int xdp_hyperii_ingress(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    __u32 stats_key = 0;
    struct xdp_stats_record *stats = bpf_map_lookup_elem(&xdp_stats, &stats_key);

    if (stats) {
        stats->rx_packets++;
        stats->rx_bytes += (data_end - data);
    }

    // 1. Verify Ethernet Header Bounds
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        if (stats) stats->dropped_malformed++;
        return XDP_DROP;
    }

    void *l3_data = (void *)(eth + 1);
    __u16 h_proto = bpf_ntohs(eth->h_proto);
    void *l4_data = NULL;

    // 2. Parse IPv4 or IPv6
    if (h_proto == ETH_P_IP) {
        struct iphdr *ip = l3_data;
        if ((void *)(ip + 1) > data_end) {
            if (stats) stats->dropped_malformed++;
            return XDP_DROP;
        }
        if (ip->protocol != IPPROTO_UDP) {
            if (stats) stats->passed_legacy++;
            return XDP_PASS;
        }
        l4_data = l3_data + (ip->ihl * 4);
    } else if (h_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = l3_data;
        if ((void *)(ip6 + 1) > data_end) {
            if (stats) stats->dropped_malformed++;
            return XDP_DROP;
        }
        if (ip6->nexthdr != IPPROTO_UDP) {
            if (stats) stats->passed_legacy++;
            return XDP_PASS;
        }
        l4_data = (void *)(ip6 + 1);
    } else {
        if (stats) stats->passed_legacy++;
        return XDP_PASS;
    }

    // 3. Verify UDP Header Bounds
    struct udphdr *udp = l4_data;
    if ((void *)(udp + 1) > data_end) {
        if (stats) stats->dropped_malformed++;
        return XDP_DROP;
    }

    // Filter on HyperII UDP Port
    if (bpf_ntohs(udp->dest) != HYPERII_DEFAULT_UDP_PORT) {
        if (stats) stats->passed_legacy++;
        return XDP_PASS;
    }

    // 4. Verify HyperII 16-Byte Short Header Bounds
    struct hnx_short_header_wire *hnx = (void *)(udp + 1);
    if ((void *)(hnx + 1) > data_end) {
        // Less than 16 bytes payload for HyperII packet -> drop malformed
        if (stats) stats->dropped_malformed++;
        return XDP_DROP;
    }

    // 5. Verify Fixed Header Invariants (Bit 6 = 1 for Short Header)
    if (!(hnx->flags & HNX_FLAG_SHORT_MASK)) {
        if (stats) stats->dropped_malformed++;
        return XDP_DROP;
    }

    // 6. Fast Line-Rate DCID Lookup (Anti-DDoS / Connection Steering)
    __u64 target_dcid = hnx->dcid;
    __u32 *target_queue = bpf_map_lookup_elem(&active_dcids, &target_dcid);
    if (!target_queue) {
        // Unregistered DCID: Drop directly in NIC to shield userspace from spoofing
        if (stats) stats->dropped_unknown_dcid++;
        return XDP_DROP;
    }

    // 7. Zero-Copy Redirect to Registered AF_XDP Socket Ring
    if (stats) stats->redirected_xsk++;
    return bpf_redirect_map(&xsks_map, *target_queue, 0);
}

char _license[] SEC("license") = "Dual BSD/GPL";
