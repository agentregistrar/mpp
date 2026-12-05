# @agentregistrar/mpp

Agent Identity Protocol (`agent-identity-protocol`) Request-Identity (`stage: 'request'`, pre-`402`) verifier and client prover for the [Machine Payments Protocol (`mppx`)](https://mpp.dev).

- **Zero payment coupling:** never touches wallets, cards, SPTs, spend mandates, or settlement.
- **Offline Ed25519 verification:** resolves public keys from `https://agentregistrar.dev/.well-known/jwks.json` (or any trusted AIP broker).
- **Edge/Workers compatible:** zero `node:*` imports in the runtime package.
- **Privacy-minimized by default:** carries an opaque agent forwarding inbox (`@agents.agentregistrar.dev`) and an unlinkable per-origin pairwise `uid` (`href_<32hex>`).

Full documentation: <https://agentregistrar.dev/docs/providers/mpp/>

## Install

```bash
pnpm add @agentregistrar/mpp mppx zod
```

## Zero-SDK option (vanilla `mppx`)

You do not need `@agentregistrar/mpp` for basic verification. Any `mppx` server can verify Agent Registrar attestations directly with `Attestation.Server.verifier`:

```ts
import * as Attestation from "mppx/extensions/identity/attestation";
import { Mppx, tempo } from "mppx/server";

const verifier = Attestation.Server.verifier({
  audience: "https://api.example.com",
  issuer: "https://agentregistrar.dev",
  type: "agent-identity-protocol",
});

const mppx = Mppx.create({ methods: [tempo({ ... })] });

const result = await mppx.charge({
  amount: "0.01",
  identity: [verifier],
})(request);
```

## Server verifier (`@agentregistrar/mpp`)

Use `AgentIdentity.Server.verifier` for multi-issuer allowlists, typed `aip` claims, and `human.verified` enforcement:

```ts
import { AgentIdentity } from "@agentregistrar/mpp";
import { Mppx, tempo } from "mppx/server";

const verifier = AgentIdentity.Server.verifier({
  audience: "https://api.example.com",
  issuers: ["https://agentregistrar.dev"],
  requireHumanVerified: true, // default: true
  maxAge: 300,                // optional max token age in seconds
});

const mppx = Mppx.create({ methods: [tempo({ ... })] });

const result = await mppx.charge({
  amount: "0.01",
  identity: [verifier],
})(request);

if (result.status === 402) return result.challenge;

const identity = AgentIdentity.Server.extract(result.identity, verifier);
// identity.sub -> "agt_..."
// identity.uid -> "href_..." (pairwise per-origin human ref)
// identity.aip.agent.email -> "agt-...@agents.agentregistrar.dev"
// identity.aip.human.verified -> true
// identity.aip.delegation -> { master_tos_version, master_tos_hash }
```

## Client prover (`@agentregistrar/mpp`)

```ts
import { AgentIdentity } from "@agentregistrar/mpp";
import { Mppx } from "mppx/client";

const mppx = Mppx.create({
  methods: [/* payment methods */],
  identity: [
    AgentIdentity.Client.prover({
      scope: ["https://api.example.com"],
      issuers: ["https://agentregistrar.dev"],
      token: process.env.AGENTREGISTRAR_TOKEN!, // Bearer mca_*
    }),
  ],
});

const response = await mppx.fetch("https://api.example.com/v1/query", {
  method: "POST",
});
```

## License

Apache-2.0
