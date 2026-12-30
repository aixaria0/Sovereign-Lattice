# 💠 Sovereign Lattice

[![Rust CI](https://github.com/aixaria0/Sovereign-Lattice/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/aixaria0/Sovereign-Lattice/actions/workflows/rust.yml)
[![Lean 4 CI](https://github.com/aixaria0/Sovereign-Lattice/actions/workflows/lean-verification.yml/badge.svg?branch=main)](https://github.com/aixaria0/Sovereign-Lattice/actions/workflows/lean-verification.yml)
[![Cluster smoke CI](https://github.com/aixaria0/Sovereign-Lattice/actions/workflows/smoke_test.yml/badge.svg?branch=main)](https://github.com/aixaria0/Sovereign-Lattice/actions/workflows/smoke_test.yml)

**[Consensus Observatory](https://aixaria0.github.io/Sovereign-Lattice/)** — interactive PBFT, quorum, view-change, and safety visualization.

**Sovereign Lattice** is a research-oriented, PBFT-style consensus engine implemented in Rust. It combines BLS12-381 signature verification and threshold certificates, an asynchronous transport, write-ahead logging, and selected consensus safety properties modeled in Lean 4.

The formal model and the Rust implementation have distinct evidence surfaces. The browser observatory visualizes protocol concepts; it is not a live consensus network or a performance benchmark.

## Research console labs

Three labs sit next to the consensus engine. They are structural models, not hardware claims and not an unrestricted runtime.

* **Field** — coupled chaotic pair. Entropy and connectivity are diagnostics, not a wormhole.
* **Codes** — surface, color, and qLDPC families, bond-dimension compression, 15-to-1 distillation scaling, BLS12-381 hash-to-curve steps.
* **Fabric** — request gate, Tab S9+ command-node profile, selection trace, STRIDE, nonce-binding demo.

Source: [`labs/`](labs/).

## 🏗 Core Architecture

* **Formal model:** quorum arithmetic and commit non-equivocation are proved under explicit finite-network and honest-state assumptions in [GodelLobBFT.lean](formal_verification/GodelLobBFT.lean). These results do not prove a refinement from the Rust engine to the model.
* **Cryptographic engine:** BLS12-381 verification and threshold certificates are implemented using the `bls12_381` crate.
* **Asynchronous transport:** Tokio TCP transport checks framed packet lengths (8 KiB maximum) and bounds admitted concurrent connections (128).
* **Parsing:** the PBFT message decoder checks a 101-byte minimum, phase tags and compressed signature encoding. View-change payloads have a separate decoder. These checks are not a proof of panic freedom or denial-of-service resistance.
* **Recovery:** the write-ahead log synchronizes appended records, rejects torn trailing records during replay, and is exercised by Rust recovery tests. Full crash-consistency guarantees are not formally established.

## ⚙️ Protocol Flow (PBFT-style)
1. **Pre-Prepare:** the leader distributes a proposal.
2. **Prepare:** distinct signed votes can form a verified `PreparedCertificate`.
3. **Commit:** a matching verified prepared certificate is required; sufficient commit votes form a separate verified `CommitCertificate`.
4. **View change:** the runtime checks view-change votes, a `NewViewCertificate`, and the selected prepared certificate. The formal model assumes honest lock consistency; it does not derive this invariant from runtime certificate handling.

## 🚀 Getting Started

### Prerequisites
* A current stable Rust/Cargo toolchain (the crate uses edition 2021 and a version-4 lockfile; a minimum supported Rust version is not established).
* Lean 4 via elan is required only for the formal verification plane; use the [pinned toolchain](formal_verification/lean-toolchain).

### Build & test
Use a fresh checkout for local experiments:

```bash
git clone https://github.com/aixaria0/Sovereign-Lattice.git
cd Sovereign-Lattice/rust_engine

cargo build --locked --release --bin sovereign_lattice --bin injector
cargo test --locked
```

### Run the local cluster smoke exercise

The repository includes a four-node loopback exercise. In a disposable checkout, with ports 8000–8003 available, run:

```bash
bash scripts/smoke_test.sh
```

It builds both binaries, launches nodes on loopback with threshold 3, attempts to inject a proposal, and collects logs. Its success banner checks process startup, not a separately asserted commit quorum: inspect the logs and Rust integration tests for the actual consensus observations. The default node configuration expects all three other nodes' DKG shares; running a lone default node will not complete the bootstrap. The two binaries are explicit, so use `--bin sovereign_lattice` when launching a node as part of a configured test cluster.

### Check the formal model

From the repository root:

```bash
cd formal_verification
lake build
```

The pinned Lake default target is `GodelLobBFT`. See [formal coverage](PROOF_COVERAGE.md), [protocol specification](SPEC.md), [threat model](THREAT_MODEL.md), and the [main-branch workflow history](https://github.com/aixaria0/Sovereign-Lattice/actions?query=branch%3Amain) for the relevant scope and exact-run evidence.

## 🛡️ Security & Formal Verification

Lean checks the stated abstract propositions, while Rust tests exercise concrete protocol, cryptographic and recovery behavior. Neither establishes that every possible network input is harmless. Liveness, unbounded resource safety, transport and cryptographic assumptions, full crash safety, implementation refinement, and a production deployment are outside the demonstrated guarantees.

Aixaria, Aria Fani

📜 License

Apache-2.0 license

## Assurance fabric role

Sovereign-Lattice is an **optional independent evidence-root attestor** in the v1 assurance fabric. The repair attestation module domain-separates and binds the propagation-envelope digest, Sentinel observation digest, repair problem identity, and native-replay eligibility. This attestation is not a replacement for Casper consensus and does not independently prove target-protocol safety or finality.
