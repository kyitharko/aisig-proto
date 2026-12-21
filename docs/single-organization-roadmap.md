# AISIG single-organization research status and next experiments

**Status: public technical roadmap; not a release promise or implementation
report.** Read the [architecture overview](architecture-overview.md), the
[security case study](agent-security-case-study.md), and the
[limitations](limitations.md) before adapting this design. This roadmap
addresses one organization's proposed authority path and provider-controlled
gateway.

## Evidence already in the repository

| Line | Implemented and exercised | Boundary that remains |
| --- | --- | --- |
| Main RQ4 signed grant and scope | 94 chain and 15 lookup cases match reviewed synthetic labels. | Identity and asset binding in this line start from trusted fixtures; chain depth is fixed. |
| RQ5 / RQ6 / RQ7 | 34 session, 28 synthetic mediation and 34 freshness cases match reviewed synthetic labels **separately**. | No real tool effect; RQ7 freshness is not wired into the default chain/session/mediation runs. |
| Separate RQ1–RQ3 AssetAuthority | 25 reviewed cases match for two complete fixed human paths and signed declared asset snapshots. | No legal or live asset-control proof; no arbitrary-depth path discovery or composition with RQ5/RQ6/RQ7. |
| RQ8 | 16 privacy observations, 6 modeled delay scenarios and 17 onboarding observations match reviewed labels; local benchmark and fixture byte sizes are measured. | Real network privacy, end-to-end latency and operational costs were not measured. |
| Model-driven illustration | [Manual-02](../results/model_demo/manual_replication_20261022/README.md): 13/13 fixed controls, 30/30 model runs (4 Allow, 13 Deny, 8 Indeterminate, 5 no mediation). | The only effect is an in-memory append. The model's absence of a tool call is not a provider Deny. |

All figures above refer to recorded synthetic fixture outcomes, not
independent validation of the design's full security properties.

## Proposed sequence

| Stage | Research question and proposed deliverable | What would count as evidence |
| --- | --- | --- |
| 1. Human authority | Given an assumed pinned organization root, can a variable-depth signed human delegation path bind per-operation rights, included/excluded asset scope, validity and metadata without amplification? The root should normally delegate rather than perform routine asset actions. | Canonical, versioned signed type and test vectors; preregistered positive and mutation cases for sibling assets, narrower read/write rights, forged refs, expiry and revocation. Labels and runner results must remain distinct. |
| 2. Logical agent | Can a human-authorized logical-agent identity carry a bounded maximum-rights policy and separate issuance authority without requiring human approval for every launch? | Cases where an agent tries to exceed effective human rights, change audience/asset, or self-declare an unapproved identity; no widening of either action or issuance rights. |
| 3. Runtime instance | Can a provider-trusted launcher and issuer register a short-lived per-launch public key and sign only assignments contained in the current logical-agent policy? | Rejected self-registration and unregistered keys; valid launch, proof-of-possession, replay, expiry and policy-epoch changes. Signing, issuance rate and live population measured separately. The initial trusted launcher does not attest the running program. |
| 4. Mandatory gateway | Can every proposed action be authenticated, verified against current effective rights and status, and dispatched only through a controlled adapter? | An authorized action and excluded, forged, stale, revoked and timeout cases against the **same** adapter. Fault-injection and isolation tests must cover agent-host bypass, response loss, retry and signed response semantics. |

Stages 1–4 describe a **proposed integrated experiment**, not four
features already present in the Rust repo. The [gateway threat-model
draft](single-organization-threat-model.md) records assumptions,
attacker paths and candidate test cases. A design review must settle
wire format, token/session binding, signed response states and
status/clock policy before claiming their implementation.

## Security, availability and performance checks

- Record attack cases **and** legitimate task controls before running
  an implementation. Report observed unauthorized effects and
  incorrectly blocked authorized actions with separate denominators.
- Measure signature/issuer throughput, gateway request throughput,
  latency percentiles, cache-hit conditions, and
  revocation-to-block time. Label a local arithmetic scenario as
  **modeled**, not a measured deployment RTT.
- Use established local TLS/CA and DNS tools in an isolated lab; no
  assertion of production-grade CA/DNS follows from the lab setup.
  Define who holds credentials and how the runtime is denied direct
  network access to controlled assets.
- Treat a potentially dispatched action with a lost response as an
  unknown outcome until resolved; no blind replay. A 401 recovery
  path, deadline, retry policy and signed gateway responses require
  review and dedicated tests.
- Keep evidence reproducible: expected outcomes before runner,
  captured versions/digests, no real targets, sanitation gate and
  explicit assumptions/negative results.

**Deferred questions:** exclusive transfer (distinct ordered state
and residual-rights semantics), production-grade key custody and
root rotation, real asset-control proofs, compromised provider
administrator, cryptographic program attestation, arbitrary
distributed load, and an NDN-style naming design with name privacy.
Passing a bounded single-organization experiment would not resolve
these by implication.
