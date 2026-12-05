# @agentregistrar/mpp v0.1.0

Initial release of `@agentregistrar/mpp`, the Agent Identity Protocol Request-Identity (`stage: 'request'`, pre-`402`) verifier and client prover for `mppx`.

## Highlights

- Locked attestation `type`: `"agent-identity-protocol"` using `mppx`'s native Ed25519 `mpp-attestation+jwt` format (`Identity-Attestation` / `Identity-Attestation-Required`).
- `AgentIdentity.Server.verifier` supporting single-issuer and multi-issuer (`Identity.anyOf`) verification, `requireHumanVerified` (default `true`), `maxAge`, `clockTolerance`, and custom `validate` hooks.
- `AgentIdentity.Server.extract` returning typed `VerifiedAgentIdentity` claims (`sub`, pairwise `uid`, `aip.agent`, `aip.human`, `aip.delegation`).
- `AgentIdentity.Client.prover` exchanging `Bearer mca_*` tokens at `POST /api/broker/attest` with origin-scoped caching.
- Edge/Cloudflare Workers compatible (zero `node:*` imports).
