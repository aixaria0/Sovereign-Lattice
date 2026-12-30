# Formal Verification Coverage (Lean 4)

The formal layer specifies a finite, abstract PBFT-style model. The checked propositions depend on the hypotheses and definitions in [GodelLobBFT.lean](formal_verification/GodelLobBFT.lean). They are not a proof that the Rust implementation refines this model.

The repository's [Lake configuration](formal_verification/lakefile.lean) names `GodelLobBFT` as its default target. To reproduce the formal build, use the [pinned Lean toolchain](formal_verification/lean-toolchain), the checked-in dependency manifest, and `lake build` from `formal_verification/`. The separate `QuorumIntersection.lean` file is not a default-target build claim.

## Verification matrix

| Property | Formal declaration or boundary | Rust implementation evidence (not formal refinement) |
| --- | --- | --- |
| Quorum intersection | `quorum_intersection_size` establishes intersection size at least `f+1` for `N = 3f+1` and quorums of size at least `2f+1`. | Distinct signer maps and configured quorum-size checks in the certificate verifier. |
| Honest intersection | `honest_quorum_intersection` adds the assumption that at most `f` members are Byzantine, yielding a non-Byzantine witness. | Cryptographic certificate checks and configured membership; deployment assumptions still matter. |
| Honest preparation uniqueness | `honest_prepare_unique` uses the honest state's single preparation value for a view/sequence. `honest_commit_implies_prepare` uses the corresponding state rule. | Prepare and commit handling in [pbft.rs](rust_engine/src/pbft.rs). |
| Cross-view non-equivocation | `actual_no_equivocation_across_views` derives agreement of a committed and a prepared digest under honest-state consistency and network-validity assumptions. | `NewViewCertificate` validation and selected prepared-certificate handling. Their refinement to the model is not proved. |
| Commit safety | `Multi_View_Safety` proves equality of two committed digests at the same sequence in ordered views, given the modeled network, quorum, Byzantine bound and honest-state rules. | Runtime certificate and equivocation checks are exercised separately; universal multi-view behavior is not established by this abstract theorem. |
| Protocol liveness | No liveness theorem in the default target. | Timeout/view-change code exists; eventual progress needs separate evidence. |
| WAL/crash safety | No WAL or crash-consistency theorem in the default target. | [WAL code](rust_engine/src/wal.rs) and Rust recovery tests are separate implementation evidence. |

## Assumptions and limits

The abstract `HonestState` includes rules requiring commits to imply preparation, preparations to enforce a per-sequence lock, and locks to be consistent with prepared digests. Cross-view safety assumes valid states for non-Byzantine nodes. Those premises must not be confused with a mechanized proof of the network router, certificate selection, BLS primitives, or persistent recovery.

Exact formal and Rust run status is available in the [workflow history](https://github.com/aixaria0/Sovereign-Lattice/actions?query=branch%3Amain). A passing formal build establishes the propositions in the target under their stated definitions and assumptions; it does not establish liveness, arbitrary-input safety, production readiness, or hardware/OS security.
