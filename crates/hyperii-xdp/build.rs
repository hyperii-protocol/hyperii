//! Build script for hyperii-xdp
//!
//! Enforces zero-clang-tax cross-platform compilation. Uses the embedded
//! deterministic pre-compiled eBPF ELF binary (`hnx_xdp_filter.o`) by default.
//! Optionally recompiles when `HYPERII_REBUILD_EBPF=1` is set and clang is available.

fn main() {
    println!("cargo:rerun-if-env-changed=HYPERII_REBUILD_EBPF");
    println!("cargo:rerun-if-changed=bpf/hnx_xdp_kern.c");
    println!("cargo:rerun-if-changed=bpf/hnx_xdp_filter.o");

    let rebuild_flag = std::env::var("HYPERII_REBUILD_EBPF").unwrap_or_default();
    if rebuild_flag == "1" || rebuild_flag.eq_ignore_ascii_case("true") {
        println!("cargo:warning=HYPERII_REBUILD_EBPF is enabled: checking clang availability...");
        let clang_check = std::process::Command::new("clang")
            .arg("--version")
            .output();
        match clang_check {
            Ok(output) if output.status.success() => {
                println!("cargo:warning=Found clang: recompiling hnx_xdp_kern.c to eBPF ELF...");
                let status = std::process::Command::new("clang")
                    .args([
                        "-O2",
                        "-target",
                        "bpf",
                        "-c",
                        "bpf/hnx_xdp_kern.c",
                        "-o",
                        "bpf/hnx_xdp_filter.o",
                    ])
                    .status();
                if let Ok(s) = status {
                    if s.success() {
                        println!("cargo:warning=Successfully rebuilt bpf/hnx_xdp_filter.o");
                        return;
                    }
                }
                println!("cargo:warning=clang compilation failed; falling back to deterministic pre-compiled ELF.");
            }
            _ => {
                println!("cargo:warning=clang not detected; retaining deterministic pre-compiled ELF binary.");
            }
        }
    }
}
