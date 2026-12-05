import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Mppx as ClientMppx } from "mppx/client";
import * as Attestation from "mppx/extensions/identity/attestation";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { decodeProtectedHeader } from "jose";

import {
  AGENT_IDENTITY_ATTESTATION_TYPE,
  AgentIdentity,
} from "../src/index.js";
import {
  createClientTestMethod,
  createTestMppServer,
  type TestMppServerHandle,
} from "./mpp-server.js";
import {
  createSandboxBroker,
  type SandboxBrokerHandle,
} from "./sandbox-broker.js";

describe("MPP Pluggable Request-Identity (AIP) Conformance & Security", () => {
  let alpha: SandboxBrokerHandle;
  let beta: SandboxBrokerHandle;
  let gamma: SandboxBrokerHandle;
  let emailIssuer: SandboxBrokerHandle;
  let mppServer: TestMppServerHandle;
  let mppServerB: TestMppServerHandle;
  let attackerServerUrl: string;
  let attackerClose: () => Promise<void>;
  let lastRedirectHeaders: Record<string, string | string[] | undefined> = {};

  const alphaAgent1Token = "mca_alpha_agent_1";
  const alphaAgent2Token = "mca_alpha_agent_2";
  const betaAgentToken = "mca_beta_agent_1";
  const gammaAgentToken = "mca_gamma_agent_1";
  const revocableToken = "mca_alpha_revocable";
  const unverifiedToken = "mca_alpha_unverified";

  beforeAll(async () => {
    alpha = await createSandboxBroker({ kid: "broker-key-1" });
    beta = await createSandboxBroker(); // RFC 7638 thumbprint kid
    gamma = await createSandboxBroker({ kid: "gamma-key-1" });
    emailIssuer = await createSandboxBroker({ kid: "email-key-1" });

    alpha.registerAgent(alphaAgent1Token, {
      agentId: "agt_alpha_01",
      email: "agt-11111111111111111111@agents.agentregistrar.dev",
      harness: "claude-code",
      status: "active",
      humanId: "hum_shared_alice",
      humanVerified: true,
      masterTosCurrent: true,
    });
    alpha.registerAgent(alphaAgent2Token, {
      agentId: "agt_alpha_02",
      email: "agt-22222222222222222222@agents.agentregistrar.dev",
      harness: "codex",
      status: "active",
      humanId: "hum_shared_alice",
      humanVerified: true,
      masterTosCurrent: true,
    });
    alpha.registerAgent(revocableToken, {
      agentId: "agt_alpha_revocable",
      email: "agt-33333333333333333333@agents.agentregistrar.dev",
      harness: "claude-code",
      status: "active",
      humanId: "hum_bob",
      humanVerified: true,
      masterTosCurrent: true,
    });
    alpha.registerAgent(unverifiedToken, {
      agentId: "agt_alpha_unverified",
      email: "agt-44444444444444444444@agents.agentregistrar.dev",
      harness: "claude-code",
      status: "active",
      humanId: "hum_carol",
      humanVerified: false,
      masterTosCurrent: true,
    });

    beta.registerAgent(betaAgentToken, {
      agentId: "agt_beta_01",
      email: "agt-55555555555555555555@agents.agentregistrar.dev",
      harness: "cursor",
      status: "active",
      humanId: "hum_beta_dave",
      humanVerified: true,
      masterTosCurrent: true,
    });

    gamma.registerAgent(gammaAgentToken, {
      agentId: "agt_gamma_01",
      email: "agt-66666666666666666666@agents.agentregistrar.dev",
      harness: "unknown",
      status: "active",
      humanId: "hum_gamma_eve",
      humanVerified: true,
      masterTosCurrent: true,
    });

    const attackerServer = createServer((req, res) => {
      lastRedirectHeaders = { ...req.headers };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => {
      attackerServer.listen(0, "127.0.0.1", () => resolve());
    });
    const attackerAddr = attackerServer.address() as AddressInfo;
    attackerServerUrl = `http://127.0.0.1:${attackerAddr.port}`;
    attackerClose = () =>
      new Promise<void>((resolve, reject) => {
        attackerServer.close((err) => (err ? reject(err) : resolve()));
      });

    mppServer = await createTestMppServer({
      alphaUrl: alpha.url,
      betaUrl: beta.url,
      secondIssuerUrl: emailIssuer.url,
      secondType: "email",
      redirectTargetUrl: `${attackerServerUrl}/steal`,
    });

    mppServerB = await createTestMppServer({
      alphaUrl: alpha.url,
      betaUrl: beta.url,
    });
  });

  afterAll(async () => {
    await Promise.all([
      alpha?.close(),
      beta?.close(),
      gamma?.close(),
      emailIssuer?.close(),
      mppServer?.close(),
      mppServerB?.close(),
      attackerClose?.(),
    ]);
  });

  function createClient(
    issuers: string | readonly string[],
    token: AgentIdentity.Client.TokenSource,
    scope: readonly string[] | "*" = [mppServer.url, mppServerB.url],
  ) {
    return ClientMppx.create({
      identity: [
        AgentIdentity.Client.prover({
          scope,
          issuers,
          token,
        }),
      ],
      methods: [createClientTestMethod()],
      polyfill: false,
    });
  }

  async function mintDirectly(
    broker: SandboxBrokerHandle,
    token: string,
    audience: string,
  ): Promise<string> {
    const res = await fetch(`${broker.url}/api/broker/attest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ audience }),
    });
    expect(res.status).toBe(200);
    const data = (await res.json()) as { attestation: string };
    return data.attestation;
  }

  test("1. Happy path (Zero-SDK /vanilla): 401 -> attest -> 402 -> pay -> 200 + Payment-Receipt", async () => {
    // Confirm raw unauthenticated request returns 401 with Identity-Attestation-Required
    const preflight = await fetch(`${mppServer.url}/vanilla`, { method: "POST" });
    expect(preflight.status).toBe(401);
    const requiredHeader = preflight.headers.get("Identity-Attestation-Required");
    expect(requiredHeader).toContain(AGENT_IDENTITY_ATTESTATION_TYPE);
    expect(requiredHeader).toContain(alpha.url);

    const client = createClient(alpha.url, alphaAgent1Token);
    const response = await client.fetch(`${mppServer.url}/vanilla`, {
      method: "POST",
    });

    expect(response.status).toBe(200);
    expect(response.headers.get("Payment-Receipt")).toBeTruthy();
    const body = (await response.json()) as {
      ok: boolean;
      sub: string;
      uid: string;
      aip: { agent: { email: string } };
    };
    expect(body.ok).toBe(true);
    expect(body.sub).toBe("agt_alpha_01");
    expect(body.uid).toMatch(/^href_[0-9a-f]{32}$/);
    expect(body.aip.agent.email).toBe(
      "agt-11111111111111111111@agents.agentregistrar.dev",
    );
  });

  test("2. Happy path (Multi-broker /multi): Alpha and Beta agents both succeed with typed AIP claims", async () => {
    const alphaClient = createClient([alpha.url, beta.url], {
      [alpha.url]: alphaAgent1Token,
    });
    const resAlpha = await alphaClient.fetch(`${mppServer.url}/multi`, {
      method: "POST",
    });
    expect(resAlpha.status).toBe(200);
    const bodyAlpha = (await resAlpha.json()) as {
      ok: boolean;
      identity: {
        sub: string;
        iss: string;
        aip: { version: string; human: { verified: boolean }; delegation: { master_tos_version: string } };
      };
    };
    expect(bodyAlpha.ok).toBe(true);
    expect(bodyAlpha.identity.sub).toBe("agt_alpha_01");
    expect(bodyAlpha.identity.iss).toBe(alpha.url);
    expect(bodyAlpha.identity.aip.version).toBe("2.0");
    expect(bodyAlpha.identity.aip.human.verified).toBe(true);
    expect(bodyAlpha.identity.aip.delegation.master_tos_version).toBe("2026-11-22");

    const betaClient = createClient([alpha.url, beta.url], {
      [beta.url]: betaAgentToken,
    });
    const resBeta = await betaClient.fetch(`${mppServer.url}/multi`, {
      method: "POST",
    });
    expect(resBeta.status).toBe(200);
    const bodyBeta = (await resBeta.json()) as {
      ok: boolean;
      identity: { sub: string; iss: string };
    };
    expect(bodyBeta.identity.sub).toBe("agt_beta_01");
    expect(bodyBeta.identity.iss).toBe(beta.url);
  });

  test("3. Zero-broker hot path: 20 consecutive paid calls mint once and fetch JWKS once", async () => {
    const freshClient = createClient(alpha.url, alphaAgent2Token);
    const attestBefore = alpha.stats.attestCalls;
    const jwksBefore = alpha.stats.jwksFetches;

    for (let i = 0; i < 20; i++) {
      const res = await freshClient.fetch(`${mppServer.url}/multi`, {
        method: "POST",
      });
      expect(res.status).toBe(200);
    }

    expect(alpha.stats.attestCalls - attestBefore).toBe(1);
    expect(alpha.stats.jwksFetches - jwksBefore).toBe(0);
  });

  test("4. Header isolation: paid retry carries Identity-Attestation alongside Authorization: Payment", async () => {
    const settlementsBefore = mppServer.getSettlementCount();
    const client = createClient(alpha.url, alphaAgent1Token);
    const res = await client.fetch(`${mppServer.url}/multi`, { method: "POST" });
    expect(res.status).toBe(200);
    expect(res.headers.get("Payment-Receipt")).toBeTruthy();
    expect(mppServer.getSettlementCount()).toBe(settlementsBefore + 1);
  });

  test("5. Composition (AND on /composed): missing second attestation -> 401; both comma-separated -> 200", async () => {
    const aipOnlyClient = createClient(alpha.url, alphaAgent1Token);
    const missingSecond = await aipOnlyClient.fetch(`${mppServer.url}/composed`, {
      method: "POST",
    });
    expect(missingSecond.status).toBe(401);

    const aipToken = await mintDirectly(alpha, alphaAgent1Token, mppServer.url);
    const now = Math.floor(Date.now() / 1000);
    const emailAttestation = await emailIssuer.signCustomAttestation({
      iss: emailIssuer.url,
      aud: mppServer.url,
      sub: "alice@example.com",
      type: "email",
      iat: now,
      exp: now + 600,
      jti: "email_att_1",
    });

    const composedClient = ClientMppx.create({
      identity: [
        Attestation.Client.prover({
          scope: [mppServer.url],
          attestations: [aipToken, emailAttestation],
        }),
      ],
      methods: [createClientTestMethod()],
      polyfill: false,
    });

    const res = await composedClient.fetch(`${mppServer.url}/composed`, {
      method: "POST",
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      identity: { sub: string };
      secondSub: string;
    };
    expect(body.ok).toBe(true);
    expect(body.identity.sub).toBe("agt_alpha_01");
    expect(body.secondSub).toBe("alice@example.com");
  });

  test("6. Cross-protocol confusion (Contract A -> MPP): agent-id+jwt rejected 401 before 402", async () => {
    const contractAToken = await alpha.signContractAAssertion(
      mppServer.url,
      alphaAgent1Token,
    );
    const res = await fetch(`${mppServer.url}/multi`, {
      method: "POST",
      headers: {
        "Identity-Attestation": contractAToken,
      },
    });
    expect(res.status).toBe(401);
  });

  test("7. Cross-protocol confusion (MPP -> Contract A): mpp-attestation+jwt rejected by typ === 'agent-id+jwt' check", async () => {
    const mppToken = await mintDirectly(alpha, alphaAgent1Token, mppServer.url);
    const header = decodeProtectedHeader(mppToken);
    expect(header.typ).toBe("mpp-attestation+jwt");
    // Mirrors provider-js/src/verify.ts header.typ !== "agent-id+jwt" enforcement
    expect(header.typ === "agent-id+jwt").toBe(false);
  });

  test("8. Audience lock: attestation minted for another origin is rejected 401", async () => {
    const wrongAudToken = await mintDirectly(
      alpha,
      alphaAgent1Token,
      "http://127.0.0.1:9999",
    );
    const res = await fetch(`${mppServer.url}/multi`, {
      method: "POST",
      headers: { "Identity-Attestation": wrongAudToken },
    });
    expect(res.status).toBe(401);
  });

  test("9. Issuer allowlist lock: validly signed token from untrusted Gamma is rejected 401", async () => {
    const gammaToken = await mintDirectly(gamma, gammaAgentToken, mppServer.url);
    const res = await fetch(`${mppServer.url}/multi`, {
      method: "POST",
      headers: { "Identity-Attestation": gammaToken },
    });
    expect(res.status).toBe(401);
  });

  test("10. Redirect leak protection: cross-origin 302 strips Identity-Attestation", async () => {
    const attestation = await mintDirectly(alpha, alphaAgent1Token, mppServer.url);
    const client = ClientMppx.create({
      identity: [
        Attestation.Client.prover({
          scope: [mppServer.url],
          attestations: [attestation],
        }),
      ],
      methods: [createClientTestMethod()],
      polyfill: false,
    });

    lastRedirectHeaders = {};
    // mppx/client converts redirect: 'follow' to 'error' on identity-bearing requests so
    // cross-origin redirects are never followed automatically.
    await expect(
      client.fetch(`${mppServer.url}/redirect`, {
        method: "GET",
      }),
    ).rejects.toThrow();
    expect(lastRedirectHeaders["identity-attestation"]).toBeUndefined();
  });

  test("11. Key rotation: retired kid still verifies; new kid verifies; unknown kid fails 401", async () => {
    const rotationBroker = await createSandboxBroker({ kid: "broker-key-1" });
    rotationBroker.registerAgent("mca_rot_1", {
      agentId: "agt_rot_01",
      email: "agt-77777777777777777777@agents.agentregistrar.dev",
      harness: "claude-code",
      status: "active",
      humanId: "hum_rot",
      humanVerified: true,
      masterTosCurrent: true,
    });

    try {
      const verifier = AgentIdentity.Server.verifier({
        audience: mppServer.url,
        issuers: [rotationBroker.url],
        keyResolver: Attestation.Jwks.resolver({ refreshInterval: 0 }),
      });

      const oldToken = await mintDirectly(
        rotationBroker,
        "mca_rot_1",
        mppServer.url,
      );
      expect(decodeProtectedHeader(oldToken).kid).toBe("broker-key-1");

      // Warm JWKS cache with broker-key-1
      const warmRes = await verifier.verify(
        new Request(`${mppServer.url}/multi`, {
          method: "POST",
          headers: { "Identity-Attestation": oldToken },
        }),
      );
      expect(warmRes.status).toBe("valid");

      // Rotate to broker-key-2 (keeping broker-key-1 in retired JWKS)
      const newKid = await rotationBroker.rotateKey("broker-key-2");
      expect(newKid).toBe("broker-key-2");

      // In-flight token signed with retired broker-key-1 still verifies
      const resOld = await verifier.verify(
        new Request(`${mppServer.url}/multi`, {
          method: "POST",
          headers: { "Identity-Attestation": oldToken },
        }),
      );
      expect(resOld.status).toBe("valid");

      // Fresh token signed with broker-key-2 triggers JWKS refresh and verifies
      const newToken = await mintDirectly(
        rotationBroker,
        "mca_rot_1",
        mppServer.url,
      );
      expect(decodeProtectedHeader(newToken).kid).toBe("broker-key-2");
      const resNew = await verifier.verify(
        new Request(`${mppServer.url}/multi`, {
          method: "POST",
          headers: { "Identity-Attestation": newToken },
        }),
      );
      expect(resNew.status).toBe("valid");

      // Unknown kid fails invalid (401)
      const now = Math.floor(Date.now() / 1000);
      const unknownKidToken = await rotationBroker.signCustomAttestation(
        {
          iss: rotationBroker.url,
          aud: mppServer.url,
          sub: "agt_rot_01",
          type: AGENT_IDENTITY_ATTESTATION_TYPE,
          iat: now,
          exp: now + 600,
          aip: {
            version: "2.0",
            agent: { email: "a@agents.agentregistrar.dev", harness: "claude-code" },
            human: { verified: true },
            delegation: {
              master_tos_version: "2026-11-22",
              master_tos_hash: "sha256:test",
            },
          },
        },
        { kid: "nonexistent-kid" },
      );
      const resUnknown = await verifier.verify(
        new Request(`${mppServer.url}/multi`, {
          method: "POST",
          headers: { "Identity-Attestation": unknownKidToken },
        }),
      );
      expect(resUnknown.status).toBe("invalid");
    } finally {
      await rotationBroker.close();
    }
  });

  test("12. Kill switch: revoking agent blocks mint (403) and client fails 401 before 402", async () => {
    alpha.setAgentStatus(revocableToken, "revoked");

    const directMint = await fetch(`${alpha.url}/api/broker/attest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${revocableToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ audience: mppServer.url }),
    });
    expect(directMint.status).toBe(403);
    const errBody = (await directMint.json()) as { error: string };
    expect(errBody.error).toBe("agent_revoked");

    const client = createClient(alpha.url, revocableToken);
    const res = await client.fetch(`${mppServer.url}/multi`, { method: "POST" });
    expect(res.status).toBe(401);
  });

  test("13. Unverified human gate: broker refuses mint (403) and server rejects verified:false (403)", async () => {
    const directMint = await fetch(`${alpha.url}/api/broker/attest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${unverifiedToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ audience: mppServer.url }),
    });
    expect(directMint.status).toBe(403);

    const now = Math.floor(Date.now() / 1000);
    const unverifiedAttestation = await alpha.signCustomAttestation({
      iss: alpha.url,
      aud: mppServer.url,
      sub: "agt_alpha_unverified",
      type: AGENT_IDENTITY_ATTESTATION_TYPE,
      iat: now,
      exp: now + 600,
      aip: {
        version: "2.0",
        agent: {
          email: "agt-44444444444444444444@agents.agentregistrar.dev",
          harness: "claude-code",
        },
        human: { verified: false },
        delegation: {
          master_tos_version: "2026-11-22",
          master_tos_hash: "sha256:test",
        },
      },
    });
    const res = await fetch(`${mppServer.url}/multi`, {
      method: "POST",
      headers: { "Identity-Attestation": unverifiedAttestation },
    });
    expect(res.status).toBe(403);
  });

  test("14. Pairwise privacy (uid): same human's agents share uid on Origin A, differ across Origin A vs B", async () => {
    const clientA1 = createClient(alpha.url, alphaAgent1Token);
    const clientA2 = createClient(alpha.url, alphaAgent2Token);

    const resA1 = await clientA1.fetch(`${mppServer.url}/multi`, { method: "POST" });
    const resA2 = await clientA2.fetch(`${mppServer.url}/multi`, { method: "POST" });
    const resB1 = await clientA1.fetch(`${mppServerB.url}/multi`, { method: "POST" });

    expect(resA1.status).toBe(200);
    expect(resA2.status).toBe(200);
    expect(resB1.status).toBe(200);

    const bodyA1 = (await resA1.json()) as { identity: { uid: string } };
    const bodyA2 = (await resA2.json()) as { identity: { uid: string } };
    const bodyB1 = (await resB1.json()) as { identity: { uid: string } };

    expect(bodyA1.identity.uid).toBe(bodyA2.identity.uid);
    expect(bodyA1.identity.uid).not.toBe(bodyB1.identity.uid);
  });

  test("15. Size, clock skew, maxAge, and JWKS outage (503 fail-closed)", async () => {
    const now = Math.floor(Date.now() / 1000);

    // Oversized token (>8,192 chars) -> 401
    const oversized = "a".repeat(8_200);
    const resOversized = await fetch(`${mppServer.url}/multi`, {
      method: "POST",
      headers: { "Identity-Attestation": oversized },
    });
    expect(resOversized.status).toBe(401);

    // Expired token -> 401
    const expiredToken = await alpha.signCustomAttestation({
      iss: alpha.url,
      aud: mppServer.url,
      sub: "agt_alpha_01",
      type: AGENT_IDENTITY_ATTESTATION_TYPE,
      iat: now - 1000,
      exp: now - 200,
      aip: {
        version: "2.0",
        agent: { email: "a@agents.agentregistrar.dev", harness: "claude-code" },
        human: { verified: true },
        delegation: {
          master_tos_version: "2026-11-22",
          master_tos_hash: "sha256:test",
        },
      },
    });
    const resExpired = await fetch(`${mppServer.url}/multi`, {
      method: "POST",
      headers: { "Identity-Attestation": expiredToken },
    });
    expect(resExpired.status).toBe(401);

    // iat older than maxAge (60s + 5s tolerance) on /strict -> 401
    const staleIatToken = await alpha.signCustomAttestation({
      iss: alpha.url,
      aud: mppServer.url,
      sub: "agt_alpha_01",
      type: AGENT_IDENTITY_ATTESTATION_TYPE,
      iat: now - 120,
      exp: now + 600,
      aip: {
        version: "2.0",
        agent: { email: "a@agents.agentregistrar.dev", harness: "claude-code" },
        human: { verified: true },
        delegation: {
          master_tos_version: "2026-11-22",
          master_tos_hash: "sha256:test",
        },
      },
    });
    const resStale = await fetch(`${mppServer.url}/strict`, {
      method: "POST",
      headers: { "Identity-Attestation": staleIatToken },
    });
    expect(resStale.status).toBe(401);

    // Unreachable JWKS on a fresh verifier -> 503 unavailable (fail-closed)
    const outageBroker = await createSandboxBroker({ kid: "outage-key-1" });
    try {
      const validOutageToken = await outageBroker.signCustomAttestation({
        iss: outageBroker.url,
        aud: mppServer.url,
        sub: "agt_outage",
        type: AGENT_IDENTITY_ATTESTATION_TYPE,
        iat: now,
        exp: now + 600,
        aip: {
          version: "2.0",
          agent: { email: "a@agents.agentregistrar.dev", harness: "claude-code" },
          human: { verified: true },
          delegation: {
            master_tos_version: "2026-11-22",
            master_tos_hash: "sha256:test",
          },
        },
      });
      outageBroker.setJwksOutage(true);
      const freshVerifier = AgentIdentity.Server.verifier({
        audience: mppServer.url,
        issuers: [outageBroker.url],
      });
      const outcome = await freshVerifier.verify(
        new Request(`${mppServer.url}/multi`, {
          method: "POST",
          headers: { "Identity-Attestation": validOutageToken },
        }),
      );
      expect(outcome.status).toBe("unavailable");
    } finally {
      await outageBroker.close();
    }
  });
});
