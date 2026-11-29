# Formal Verification Coverage (Lean 4)

Lean 4 is used to check selected abstract properties of the protocol model. These theorems do not, by themselves, prove that the Rust implementation refines the model or that transport, cryptography, storage, and recovery satisfy the model's assumptions.

This document distinguishes a machine-checked theorem from its implementation correspondence. A green `lake build` confirms that the Lean project builds; it is not an end-to-end proof of the deployed consensus engine. Status below reflects the documented repository state and must be updated alongside code and test changes.

## Source-pinned correspondence matrix

Reviewed implementation: [3dc8eaf](https://github.com/aixaria0/Sovereign-Lattice/tree/3dc8eaf292ba8708b86f310006a8c692f71cef5e).
The default Lake target builds GodelLobBFT. The following is a manual
source correspondence audit, not a refinement proof.

| Lean theorem | Rust correspondence candidate | Unproved boundary |
| --- | --- | --- |
| quorum_intersection_size | new_with_wal_path: topology and quorum_size | Valid fixed membership; mathematical sets versus runtime signer maps |
| honest_quorum_intersection | handle_message authentication; certificate verify | At most f Byzantine identities, authenticated distinct signers, key setup |
| honest_prepare_unique | handle_message PrePrepare/Prepare, conflicting proposal refusal | Local receiver checks do not prove honest signer behavior across all histories |
| honest_commit_implies_prepare | handle_message Commit, matching verified PreparedCertificate; recovery path | A receiver's prepared certificate is not itself a proof of every honest committer's abstract prepared state |
| actual_no_equivocation_across_views | ViewChange, highest_view_change_slot, select_highest_prepared_certificate, NewViewCertificate::verify | Preservation of sequence-level locks and canonical signed source-view evidence (#6) |
| Multi_View_Safety | Same-view checks, view change and WAL reconstruction together | Complete refinement across transitions, restart and pruning not established |

The Lean model's HonestState includes rule_commit_implies_prepare,
rule_lock_enforcement and rule_lock_consistency as fields. The latter two
require one sequence-level locked digest consistent with all prepared
views. The cross-view theorem uses these fields and h_network_valid;
it does not derive them from a concrete view-change transition system.
These are explicit model premises, not necessarily Lean global axioms.
The same-view arm of Multi_View_Safety uses honest prepare uniqueness.
No separate PBFT_Safety or cross_view_inheritance theorem is claimed for
this revision.

The runtime keys prepared and committed certificates by (view, seq);
this does not establish the sequence-level lock premise. Existing tests
cover conflicting preprepare, orphan prepare, view-change certificate
selection, authenticated WAL replay, rollback on append failure and
recovery. These are bounded regression witnesses, not universal proofs.
Issue [#6](https://github.com/aixaria0/Sovereign-Lattice/issues/6) remains
open for the canonical view-change specification. Liveness and WAL
recovery safety are not proved by these six theorems.

## Axiom audit

CI builds the default library and then runs
AxiomAudit.lean with Lean's own #print axioms command for the six named
theorems. check_axioms.py rejects missing, duplicated or unexpected
reports and dependencies outside the allowlist propext, Classical.choice,
Quot.sound. This is a foundational-axiom allowlist, not a claim that the
theorems use zero axioms. The precise observed dependencies will be in
the hosted job log. The parser self-test uses synthetic fixtures.
QuorumIntersection.lean is not a default Lake target and is not included
in this audit. No local Lean execution was available during this update.

## A Note on "Provably Infallible"

We aim for absolute transparency. Sovereign Lattice formally verifies **PBFT safety properties under standard Byzantine assumptions**. The proofs currently focus on abstract state properties, not transition preservation in Rust.
Components interacting with the OS layer (TCP Tokio transport, Disk I/O for WAL, and BLS cryptography primitives) are assumed to be secure and behave as specified by their respective crates.


## Assurance boundary and next evidence required

- **Model correctness:** The Lean theorems establish only the propositions and assumptions encoded in the Lean sources.
- **Implementation correspondence:** No complete refinement proof currently connects all Rust state transitions, message validation, and WAL replay to the Lean model.
- **Cryptographic assumptions:** The model does not prove the correctness of the BLS12-381 crate, key generation/storage, signature encoding, or operational key lifecycle.
- **Persistence assumptions:** WAL sync calls and replay tests do not prove filesystem/device behavior under power loss, torn writes, deletion, reordering, rollback, or storage-controller failure.
- **Liveness:** Safety properties do not imply progress. Timeout behavior, partial synchrony assumptions, scheduler fairness, and network recovery need a separate model and test program.

Required evidence before a production claim: canonical protocol specification; signed view-change evidence including prepared-certificate source view; Rust-to-model refinement or an equivalent trace-conformance argument; adversarial stateful tests; crash-injection tests on target filesystems; independent protocol/cryptography review; and reproducible load, latency, and recovery benchmarks.
