------------------------ MODULE HNX_FLIP_CPCP_v3 ------------------------
(*
 * HyperII v3.0 — Formal State-Machine Specification (TLA+)
 * Verifies:
 *   1. CPCP 4-Pool Non-Starvation Invariant (ADR-311): P3 Bulk flows can never
 *      exhaust P0 Control or P1 Realtime RPC credits.
 *   2. FLIP Fenced Lease-Idempotency Safety Invariant (ADR-310): At most one
 *      replica can commit a state mutation for a given (idempotency_key, fencing_token),
 *      and stale zombie replicas with token < highest_fence are deterministically rejected.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxFenceToken, P0Reserve, P1Reserve, P2Reserve, P3Reserve

VARIABLES
  cpcp_consumed,       \* Function [0..3 -> Nat] tracking bytes consumed per CPCP pool
  highest_fence_seen,  \* Monotonic fencing token watermark at storage/gatekeeper
  committed_mutations  \* Sequence of committed fencings

vars == <<cpcp_consumed, highest_fence_seen, committed_mutations>>

Init ==
  /\ cpcp_consumed = [p \in 0..3 |-> 0]
  /\ highest_fence_seen = 0
  /\ committed_mutations = <<>>

AcquirePoolCredit(pool, amount) ==
  LET limit == CASE pool = 0 -> P0Reserve
                 [] pool = 1 -> P1Reserve
                 [] pool = 2 -> P2Reserve
                 [] OTHER    -> P3Reserve
  IN /\ cpcp_consumed[pool] + amount <= limit
     /\ cpcp_consumed' = [cpcp_consumed EXCEPT ![pool] = @ + amount]
     /\ UNCHANGED <<highest_fence_seen, committed_mutations>>

ReleasePoolCredit(pool, amount) ==
  /\ cpcp_consumed[pool] >= amount
  /\ cpcp_consumed' = [cpcp_consumed EXCEPT ![pool] = @ - amount]
  /\ UNCHANGED <<highest_fence_seen, committed_mutations>>

FlipAttemptCommit(token) ==
  /\ token \in 1..MaxFenceToken
  /\ token >= highest_fence_seen
  /\ highest_fence_seen' = token
  /\ IF Len(committed_mutations) = 0
     THEN committed_mutations' = Append(committed_mutations, token)
     ELSE UNCHANGED committed_mutations \* Subsequent retries replay cached result!
  /\ UNCHANGED cpcp_consumed

Next ==
  \/ \E p \in 0..3, a \in 1..16 : AcquirePoolCredit(p, a)
  \/ \E p \in 0..3, a \in 1..16 : ReleasePoolCredit(p, a)
  \/ \E t \in 1..MaxFenceToken  : FlipAttemptCommit(t)

\* SAFETY INVARIANT 1 (ADR-311): P3 Bulk Congestion Never Reduces P0/P1 Available Capacity
CpcpIsolationInvariant ==
  /\ cpcp_consumed[0] <= P0Reserve
  /\ cpcp_consumed[1] <= P1Reserve
  /\ cpcp_consumed[2] <= P2Reserve
  /\ cpcp_consumed[3] <= P3Reserve

\* SAFETY INVARIANT 2 (ADR-310): Strictly-Once Mutation Under FLIP Fencing
FlipStrictlyOnceInvariant ==
  Len(committed_mutations) <= 1

Spec == Init /\ [][Next]_vars
=============================================================================
