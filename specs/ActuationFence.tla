--------------------------- MODULE ActuationFence ---------------------------
(***************************************************************************)
(* NineLives actuation contract: frozen lease holders, target-side atomic  *)
(* epoch fencing, and workload-chosen idempotency keys on reissue after    *)
(* `unknown` (docs/decisions/0013-actuation-contract.md,                   *)
(* docs/decisions/0039-actuation-and-signed-responses.md, #260, #261).     *)
(*                                                                         *)
(* One logical intent (identified by one workload-chosen idempotency key)  *)
(* may be attempted up to MaxAttempts times if an earlier attempt is       *)
(* answered `unknown` after failover.                                      *)
(*                                                                         *)
(* A holder's executor claims the response stream `wl.<id>.resp`, raises   *)
(* every bound target's fence to its epoch, answers `unknown` for any      *)
(* attempt started under an older epoch without a terminal answer, and     *)
(* only then starts and performs unstarted attempts. Every append to       *)
(* `resp` is epoch-fenced (`publish_if` at the expected tail): once a      *)
(* higher epoch writes to `resp`, a stale holder's append fails and stops  *)
(* that holder.                                                            *)
(*                                                                         *)
(* The target lives outside Felix. In one atomic step it checks the        *)
(* caller's epoch against `tfence` (refusing lower epochs and raising on   *)
(* higher ones) and deduplicates on the workload-chosen idempotency key.   *)
(*                                                                         *)
(* Knobs (each toggled in companion .cfg files to verify counterexamples): *)
(*   FenceAtClaim  new holder raises target fence before `unknown`/perform *)
(*   PassToken     calls carry the holder's epoch and the target checks it *)
(*   DedupeKey     target deduplicates reissues carrying the same key      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Nodes,
    MaxEpoch,      \* maximum lease epochs granted across the run
    MaxAttempts,   \* maximum attempts for the logical intent (1 + reissues)
    FenceAtClaim,
    PassToken,
    DedupeKey

ASSUME
    /\ MaxEpoch \in Nat /\ MaxEpoch >= 1
    /\ MaxAttempts \in Nat /\ MaxAttempts >= 1
    /\ FenceAtClaim \in BOOLEAN
    /\ PassToken \in BOOLEAN
    /\ DedupeKey \in BOOLEAN

VARIABLES
    epoch,      \* last lease epoch granted (0..MaxEpoch)
    mine,       \* mine[n]: epoch node n holds, or 0 for none
    pc,         \* pc[n]: executor control state for node n
    att,        \* att[n]: attempt id node n is currently performing, or 0
    outcome,    \* outcome[n]: target reply awaiting stream append
    resp,       \* response stream: sequence of [kind, e, a]
    attempts,   \* highest attempt id issued by the workload (1..MaxAttempts)
    tfence,     \* target's stored highest epoch for this fence domain
    tdedup,     \* TRUE once the target has applied this idempotency key
    acts,       \* sequence of [e, a] for every side effect executed on target
    stale,      \* count of target executions at an epoch below tfence
    late        \* count of target executions for an already-answered attempt

vars == <<epoch, mine, pc, att, outcome, resp, attempts, tfence, tdedup, acts, stale, late>>

Kinds == {"claim", "start", "ok", "unknown", "fenced"}
Answers == {"ok", "unknown", "fenced"}
Outcomes == {"none", "ok", "fenced"}
Phases == {"none", "claiming", "fencing", "lost", "serving", "acting",
           "answering", "stopped"}

\* Predicates over the response stream `resp`.
HasKind(a, kind) ==
    \E i \in 1..Len(resp) : resp[i].a = a /\ resp[i].kind = kind

Started(a) == HasKind(a, "start")

Answered(a) ==
    \E i \in 1..Len(resp) : resp[i].a = a /\ resp[i].kind \in Answers

InterruptedAttempts ==
    {a \in 1..attempts : Started(a) /\ ~Answered(a)}

PendingAttempts ==
    {a \in 1..attempts : ~Started(a) /\ ~Answered(a)}

Min(S) == CHOOSE x \in S : \A y \in S : x <= y

\* The response stream contains no record from an epoch strictly after mine[n],
\* so node n's epoch-fenced `publish_if` succeeds.
Lands(n) == \A i \in 1..Len(resp) : resp[i].e <= mine[n]

\* Epoch-fenced append to `resp`; on fence loss, node n stops.
Write(n, kind, a, next) ==
    IF Lands(n)
    THEN /\ resp' = Append(resp, [kind |-> kind, e |-> mine[n], a |-> a])
         /\ pc' = [pc EXCEPT ![n] = next]
    ELSE /\ UNCHANGED resp
         /\ pc' = [pc EXCEPT ![n] = "stopped"]

Init ==
    /\ epoch = 0
    /\ mine = [n \in Nodes |-> 0]
    /\ pc = [n \in Nodes |-> "none"]
    /\ att = [n \in Nodes |-> 0]
    /\ outcome = [n \in Nodes |-> "none"]
    /\ resp = <<>>
    /\ attempts = 1
    /\ tfence = 0
    /\ tdedup = FALSE
    /\ acts = <<>>
    /\ stale = 0
    /\ late = 0

\* Node n acquires the lease at the next monotonically increasing epoch.
\* Any prior holder is now stale and may still be paused mid-flight.
Begin(n) ==
    /\ epoch < MaxEpoch
    /\ pc[n] = "none"
    /\ epoch' = epoch + 1
    /\ mine' = [mine EXCEPT ![n] = epoch + 1]
    /\ pc' = [pc EXCEPT ![n] = "claiming"]
    /\ UNCHANGED <<att, outcome, resp, attempts, tfence, tdedup, acts, stale, late>>

\* Node n appends its claim record to `wl.<id>.resp`.
Claim(n) ==
    /\ pc[n] = "claiming"
    /\ Write(n, "claim", 0, IF FenceAtClaim THEN "fencing" ELSE "lost")
    /\ UNCHANGED <<epoch, mine, att, outcome, attempts, tfence, tdedup, acts, stale, late>>

\* Atomic compare-and-raise on the target before answering `unknown` or acting.
Fence(n) ==
    /\ pc[n] = "fencing"
    /\ IF tfence > mine[n]
       THEN /\ pc' = [pc EXCEPT ![n] = "stopped"]
            /\ UNCHANGED tfence
       ELSE /\ tfence' = mine[n]
            /\ pc' = [pc EXCEPT ![n] = "lost"]
    /\ UNCHANGED <<epoch, mine, att, outcome, resp, attempts, tdedup, acts, stale, late>>

\* Answer every started-but-unanswered attempt with `unknown` before serving.
Lost(n) ==
    /\ pc[n] = "lost"
    /\ IF InterruptedAttempts # {}
       THEN LET a == Min(InterruptedAttempts)
            IN Write(n, "unknown", a, "lost")
       ELSE /\ pc' = [pc EXCEPT ![n] = "serving"]
            /\ UNCHANGED resp
    /\ UNCHANGED <<epoch, mine, att, outcome, attempts, tfence, tdedup, acts, stale, late>>

\* After an attempt is answered `unknown`, the workload may reissue the same
\* logical intent under a new attempt id with the same idempotency key.
Reissue ==
    /\ attempts < MaxAttempts
    /\ HasKind(attempts, "unknown")
    /\ attempts' = attempts + 1
    /\ UNCHANGED <<epoch, mine, pc, att, outcome, resp, tfence, tdedup, acts, stale, late>>

\* Append `start` for the next pending attempt before calling the target.
\* A holder that pauses after Start and before Act is a frozen holder.
Start(n) ==
    /\ pc[n] = "serving"
    /\ PendingAttempts # {}
    /\ LET a == Min(PendingAttempts)
       IN /\ Write(n, "start", a, "acting")
          /\ att' = [att EXCEPT ![n] = IF Lands(n) THEN a ELSE 0]
    /\ UNCHANGED <<epoch, mine, outcome, attempts, tfence, tdedup, acts, stale, late>>

\* The holder calls `perform` on the external target.
Act(n) ==
    /\ pc[n] = "acting"
    /\ LET a == att[n]
       IN IF PassToken /\ mine[n] < tfence
          THEN /\ outcome' = [outcome EXCEPT ![n] = "fenced"]
               /\ pc' = [pc EXCEPT ![n] = "answering"]
               /\ UNCHANGED <<tfence, tdedup, acts, stale, late>>
          ELSE /\ tfence' = IF PassToken /\ mine[n] > tfence THEN mine[n] ELSE tfence
               /\ IF DedupeKey /\ tdedup
                  THEN /\ outcome' = [outcome EXCEPT ![n] = "ok"]
                       /\ pc' = [pc EXCEPT ![n] = "answering"]
                       /\ UNCHANGED <<tdedup, acts, stale, late>>
                  ELSE /\ tdedup' = TRUE
                       /\ acts' = Append(acts, [e |-> mine[n], a |-> a])
                       /\ stale' = IF mine[n] < tfence THEN stale + 1 ELSE stale
                       /\ late' = IF Answered(a) THEN late + 1 ELSE late
                       /\ outcome' = [outcome EXCEPT ![n] = "ok"]
                       /\ pc' = [pc EXCEPT ![n] = "answering"]
    /\ UNCHANGED <<epoch, mine, att, resp, attempts>>

\* Append the target's outcome to `wl.<id>.resp`.
Respond(n) ==
    /\ pc[n] = "answering"
    /\ Write(n, outcome[n], att[n], "serving")
    /\ att' = [att EXCEPT ![n] = 0]
    /\ outcome' = [outcome EXCEPT ![n] = "none"]
    /\ UNCHANGED <<epoch, mine, attempts, tfence, tdedup, acts, stale, late>>

Next ==
    \/ Reissue
    \/ \E n \in Nodes :
        \/ Begin(n)
        \/ Claim(n)
        \/ Fence(n)
        \/ Lost(n)
        \/ Start(n)
        \/ Act(n)
        \/ Respond(n)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ epoch \in 0..MaxEpoch
    /\ mine \in [Nodes -> 0..MaxEpoch]
    /\ pc \in [Nodes -> Phases]
    /\ att \in [Nodes -> 0..MaxAttempts]
    /\ outcome \in [Nodes -> Outcomes]
    /\ \A i \in 1..Len(resp) :
        /\ resp[i].kind \in Kinds
        /\ resp[i].e \in 1..MaxEpoch
        /\ resp[i].a \in 0..MaxAttempts
    /\ attempts \in 1..MaxAttempts
    /\ tfence \in 0..MaxEpoch
    /\ tdedup \in BOOLEAN
    /\ \A i \in 1..Len(acts) :
        /\ acts[i].e \in 1..MaxEpoch
        /\ acts[i].a \in 1..MaxAttempts
    /\ stale \in Nat
    /\ late \in Nat

\* The target executes the logical intent (idempotency key) at most once,
\* even across frozen holders and workload reissues after `unknown`.
AtMostOncePerKey == Len(acts) <= 1

\* Once an attempt has an answer on the stream (`unknown` included), the target
\* never executes that attempt afterward.
NoActAfterAnswer == late = 0

\* The target never executes an action carrying an epoch below its fence.
NoStaleAct == stale = 0

\* Every attempt receives at most one terminal answer on `resp`.
AnsweredOncePerAttempt ==
    \A a \in 1..MaxAttempts :
        Cardinality({i \in 1..Len(resp) : resp[i].a = a /\ resp[i].kind \in Answers}) <= 1

\* An `ok` response implies the target executed the logical intent.
OkMeansExecuted ==
    (\E a \in 1..MaxAttempts : HasKind(a, "ok")) => Len(acts) >= 1

Symmetry == Permutations(Nodes)
=============================================================================
