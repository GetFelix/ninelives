# nl-approvals

Deterministic human-in-the-loop approvals engine for NineLives (`docs/components/models-and-people.md`, #552 Pieces 1 & 2).

Enforces invariants P1–P4:
- **P1**: Each question is closed once, by one person, by expiry (`until`/`then`), or by withdrawal from its original asker.
- **P2**: Only an authorized person may answer — never a program/workload, and not the subject named in `for` unless policy explicitly allows self-approval.
- **P3**: The person's answer carries the canonical `sha256:...` digest of the exact question they saw.
- **P4**: Full state snapshot/restore round-trip so open questions survive restarts across every machine in the cluster.
