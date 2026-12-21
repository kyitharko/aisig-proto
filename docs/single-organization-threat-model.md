# Single-organization gateway threat model — design draft

**Status: proposed design, no integrated implementation or measured outcome.**
This page extends the existing [RQ4 chain and RQ5 session threat model](threat-model.md).
It records the boundary agreed for the next experiment. It does not
retroactively change the [reviewed synthetic results](report.md) or
claim that the existing demo is a production gateway.

## Objective and assumptions

For one synthetic organization, an AI agent should be able to request only
the operations that remain effective in a signed chain and an active
instance assignment. An explicit provider Allow would precede a
controlled adapter effect. A missing, stale, malformed, or contradictory
required fact would produce no effect. Legitimate actions should also be
measured for mistaken blocking; universal availability is not assumed.

Organization identity vetting and the link from its pinned root to an
organization-controlled namespace are **trusted inputs** to the first
experiment. A signed asset declaration binds submitted information; it
does not demonstrate legal ownership or live control. The root signs
bounded human delegations; routine asset operations would be assigned to
subordinate keys. For each operation, a child may receive the same effective
asset scope as its parent or a subset, provided delegation is permitted.
A child may not add operations or restore excluded assets. Which human receives a right is
an organizational policy choice; verification can check containment,
not whether the choice was wise.

The first slice models **delegation**, with retained parent authority
subject to signed bounds. Exclusive transfer (removal of the sender's
residual rights, reassignment, expiry and recovery) is deferred to a
separate ordered-state protocol and its own tests. Arbitrary-depth
human-path verification is a proposed extension of today's fixed paths.

## Actors and boundaries

| Actor / component | Proposed role | Trust and failure boundary |
| --- | --- | --- |
| Organization root and human issuers | Sign bounded authority, policy and allowed operations. | Keys and the provider-pinned root must be protected. Their compromise is outside the first synthetic attacker model and needs recovery design. |
| Logical agent policy | Preapproved maximum rights and issuance limits for a persistent identity. | A model's self-declared identity, target or class has no authority. Human approval is not repeated per launch. |
| Trusted launcher and issuer | Register a per-launch public key, check current policy, issue a short-lived instance assignment. | Initially trusted inside the provider boundary. A stolen instance key or compromised launcher is an explicit residual risk; program attestation is later work. |
| Agent runtime and its host | Produce proposals and demonstrate possession of an instance key. | Agent host administration is untrusted. The runtime must not hold asset credentials or have a direct network route that bypasses the gateway. Whether a real deployment achieves that isolation must be tested. |
| Gateway, status source and adapter | Authenticate request, verify authority/status, decide and control effects. | Gateway host administrator is trusted provisionally; future work must revisit host compromise. Status freshness and failure behavior must be explicit. |
| TLS boundary and client | Carry the temporary token and signed action/response. | A lab TLS proxy, trust anchor and network policy would be configured using established tools. Lab CA/DNS does not establish a production-grade trust setup. |

A bearer token would authenticate the *admitted session*, not grant
asset authority. The discussed starting policy is an **absolute
15-minute temporary token** over HTTPS. Each action would also be
bound to an instance-key proof and checked against the effective chain,
operation, target and current status. The exact proof and token/session
binding are not yet finalized. Raw bearer values should not be logged
or embedded in signed response content. A distinct provider signing
key was proposed for versioned, domain-separated responses; a signed
response proves what the gateway *asserted*, not that every internal
side effect was impossible. Testable dispatch acknowledgements and
fault injection are required.

## Candidate attack-to-test map

Every row is a **proposed experiment** until a runner, captured result,
and review are linked. Current tests cited here demonstrate related
synthetic primitives, not the full gateway behavior.

| Attack or outage | Desired behavior | What is available / what must be tested |
| --- | --- | --- |
| Model proposes an excluded or unassigned target | No effect; record operation/target and reason. | Existing [DC03 and manual-02](agent-security-case-study.md) cover a modeled exclusion. Test the same against a gateway-only adapter. |
| Child attempts write or another asset after receiving read on a narrower asset | No effect; enforce child entry and parent containment. | Separate fixed-path [AssetAuthority](rq123.md) checks containment; operation-specific variable-depth human policy is future work. |
| Cross-path asset record, mismatched parent or wrong organization | No effect; never splice unrelated paths. | Existing AA25 covers a separate synthetic path-splice test. Composition with a live gateway is missing. |
| Unregistered, forged, copied, or replayed runtime proof | No effect; bind public key, request digest, action identifier, audience and freshness. | RQ5 has a *separate* one-time session challenge. Per-launch instance proof and replay test are future work. |
| Revoked/expired authority, stale or unavailable status | No effect; distinguish definitive Deny from Indeterminate. | Existing fixed [DC09–DC12](agent-security-case-study.md) cover modeled control decisions. Integrated status propagation and revocation-to-block time are unmeasured. |
| False claimed operation class | Ignore model classification; derive class from provider-owned operation mapping. | Existing [DC02/v3](agent-security-case-study.md) cover a synthetic instance. Verify this for each real adapter operation. |
| Agent has direct credential or network path around the gateway | Treat the architecture as failing the mandatory-path requirement. | There is **no** isolation result in the current demo; test network and credential boundaries, including the agent host administrator. |
| Session token expires, invalid token yields 401, backend times out or response is lost | Authenticate before authorization; keep effects off unless explicitly allowed. Do not replay an action after dispatch state becomes uncertain. | 401 recovery, bounded retries, signed response fields and `OutcomeUnknown` semantics need final specification and fault-injection tests. |
| A legitimate fresh, in-scope action is incorrectly blocked | Capture a false denial with stage/reason and trace it; balance availability and control. | A positive synthetic control exists (DC01); real workload false-denial rate, monitoring and p99 latency remain unmeasured. |

## Unresolved design and evaluation gates

1. Specify signed `HumanDelegation`, logical-agent policy, instance
   assignment and per-action proof, with canonical bytes and test vectors.
   Decide exact status publication and key-rotation behavior.
2. Specify authentication failure versus policy Deny versus
   Indeterminate versus uncertain dispatch. Define legal response-field
   combinations and signed-response bytes before implementation.
3. Define timeout and recovery budgets with idempotency or explicit
   `OutcomeUnknown`. The earlier discussion suggested at most three
   bounded attempts (250/500 ms waits, 2 s per call and 7 s overall);
   these are **proposed parameters**, not benchmarks.
4. Measure unauthorized modeled and controlled-adapter effects,
   mistaken blocking of authorized actions, issuance throughput,
   p50/p95/p99 decision latency, revocation-to-block time, status
   outage behavior, and operational/audit cost on stated hardware.
5. Revisit the trusted launcher, issuer, gateway host administrator,
   program attestation, human key custody, root rotation and real
   asset-control evidence before making stronger claims.

No universal safety claim follows from passing finite tests.
Name-per-packet/NDN naming remains deferred; asset-name privacy
requires its own design and measurement.
