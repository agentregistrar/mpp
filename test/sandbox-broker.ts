import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  SignJWT,
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  type JWK,
} from "jose";

import { AGENT_IDENTITY_ATTESTATION_TYPE } from "../src/index.js";

export type AgentStatus = "active" | "revoked" | "suspended";

export interface SandboxAgentRecord {
  agentId: string;
  email: string;
  harness: string;
  status: AgentStatus;
  humanId: string;
  humanVerified: boolean;
  masterTosCurrent: boolean;
}

export interface SandboxBrokerOptions {
  /** Explicit key ID (e.g. `"broker-key-1"`). Omit to use RFC 7638 thumbprint. */
  kid?: string;
  /** Default attestation TTL in seconds (default 600). */
  ttlSeconds?: number;
  /** Allow minting even when `humanVerified === false` (for testing server-side gate). */
  allowUnverifiedMint?: boolean;
}

export interface SandboxBrokerStats {
  jwksFetches: number;
  attestCalls: number;
}

export interface SandboxBrokerHandle {
  url: string;
  stats: SandboxBrokerStats;
  getActiveKid(): string;
  registerAgent(token: string, record: SandboxAgentRecord): void;
  setAgentStatus(token: string, status: AgentStatus): void;
  setHumanVerified(token: string, verified: boolean): void;
  setMasterTosCurrent(token: string, current: boolean): void;
  rotateKey(newKid?: string): Promise<string>;
  setJwksOutage(outage: boolean): void;
  signCustomAttestation(
    claims: Record<string, unknown>,
    headerOverrides?: Record<string, unknown>,
  ): Promise<string>;
  signContractAAssertion(audience: string, token?: string): Promise<string>;
  close(): Promise<void>;
}

interface Ed25519KeyEntry {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
}

async function createEd25519Entry(explicitKid?: string): Promise<Ed25519KeyEntry> {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", {
    crv: "Ed25519",
    extractable: true,
  });
  const exported = await exportJWK(publicKey);
  const kid = explicitKid ?? (await calculateJwkThumbprint(exported, "sha256"));
  const publicJwk: JWK = {
    kty: "OKP",
    crv: "Ed25519",
    x: exported.x,
    kid,
    alg: "EdDSA",
    use: "sig",
  };
  return { kid, privateKey: privateKey as CryptoKey, publicJwk };
}

async function createEs256PublicJwk(): Promise<JWK> {
  const { publicKey } = await generateKeyPair("ES256", { extractable: true });
  const exported = await exportJWK(publicKey);
  return {
    kty: "EC",
    crv: "P-256",
    x: exported.x,
    y: exported.y,
    kid: "broker-es256-v1",
    alg: "ES256",
    use: "sig",
  };
}

function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text.length > 0 ? JSON.parse(text) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json",
    ...headers,
  });
  res.end(payload);
}

function isValidAudienceOrigin(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  try {
    const url = new URL(value);
    if (url.origin !== value) return false;
    if (url.protocol === "https:") return true;
    return (
      url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1")
    );
  } catch {
    return false;
  }
}

export async function createSandboxBroker(
  options: SandboxBrokerOptions = {},
): Promise<SandboxBrokerHandle> {
  let activeKey = await createEd25519Entry(options.kid);
  const retiredKeys: JWK[] = [];
  const es256PublicJwk = await createEs256PublicJwk();
  const hmacSecret = randomBytes(32);
  const ttlSeconds = options.ttlSeconds ?? 600;
  let jwksOutage = false;

  const agents = new Map<string, SandboxAgentRecord>();
  const stats: SandboxBrokerStats = {
    jwksFetches: 0,
    attestCalls: 0,
  };

  let baseUrl = "";

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const path = (req.url ?? "/").split("?")[0]!;

    if (method === "GET" && path === "/.well-known/jwks.json") {
      stats.jwksFetches++;
      if (jwksOutage) {
        sendJson(res, 503, { error: "jwks_unavailable" });
        return;
      }
      sendJson(
        res,
        200,
        { keys: [activeKey.publicJwk, es256PublicJwk, ...retiredKeys] },
        { "Cache-Control": "public, max-age=300" },
      );
      return;
    }

    if (method === "POST" && path === "/api/broker/attest") {
      stats.attestCalls++;
      const auth = req.headers.authorization;
      if (!auth || !auth.startsWith("Bearer ")) {
        sendJson(res, 401, { error: "unauthorized", message: "Missing Bearer token." });
        return;
      }
      const token = auth.slice("Bearer ".length).trim();
      const agent = agents.get(token);
      if (!agent) {
        sendJson(res, 401, { error: "invalid_token", message: "Unknown agent token." });
        return;
      }
      if (agent.status === "revoked") {
        sendJson(res, 403, { error: "agent_revoked", message: "Agent has been revoked." });
        return;
      }
      if (agent.status === "suspended") {
        sendJson(res, 403, { error: "agent_suspended", message: "Agent is suspended." });
        return;
      }
      if (!agent.humanVerified && !options.allowUnverifiedMint) {
        sendJson(res, 403, {
          error: "human_email_unverified",
          message: "Human owner email is not verified.",
        });
        return;
      }
      if (!agent.masterTosCurrent) {
        sendJson(res, 403, {
          error: "master_tos_unsigned",
          message: "Master delegation agreement is not current.",
        });
        return;
      }

      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch {
        sendJson(res, 400, { error: "invalid_json" });
        return;
      }

      const audience =
        typeof body === "object" && body !== null && "audience" in body
          ? (body as Record<string, unknown>).audience
          : undefined;
      if (!isValidAudienceOrigin(audience)) {
        sendJson(res, 400, {
          error: "invalid_audience",
          message: "audience must be a valid https (or localhost http) origin.",
        });
        return;
      }

      const now = Math.floor(Date.now() / 1000);
      const exp = now + ttlSeconds;
      const uid =
        "href_" +
        createHmac("sha256", hmacSecret)
          .update(`${agent.humanId}|${audience}`)
          .digest("hex")
          .slice(0, 32);

      const attestation = await new SignJWT({
        iss: baseUrl,
        aud: audience,
        sub: agent.agentId,
        type: AGENT_IDENTITY_ATTESTATION_TYPE,
        iat: now,
        exp,
        jti: `att_${randomUUID()}`,
        uid,
        aip: {
          version: "2.0",
          agent: {
            email: agent.email,
            harness: agent.harness,
          },
          human: {
            verified: agent.humanVerified,
          },
          delegation: {
            master_tos_version: "2026-11-22",
            master_tos_hash: "sha256:test-master-tos",
          },
        },
      })
        .setProtectedHeader({
          alg: "EdDSA",
          kid: activeKey.kid,
          typ: "mpp-attestation+jwt",
        })
        .sign(activeKey.privateKey);

      sendJson(
        res,
        200,
        { attestation, expires_at: exp },
        { "Cache-Control": "no-store" },
      );
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    url: baseUrl,
    stats,
    getActiveKid() {
      return activeKey.kid;
    },
    registerAgent(token, record) {
      agents.set(token, { ...record });
    },
    setAgentStatus(token, status) {
      const existing = agents.get(token);
      if (existing) existing.status = status;
    },
    setHumanVerified(token, verified) {
      const existing = agents.get(token);
      if (existing) existing.humanVerified = verified;
    },
    setMasterTosCurrent(token, current) {
      const existing = agents.get(token);
      if (existing) existing.masterTosCurrent = current;
    },
    async rotateKey(newKid) {
      retiredKeys.push(activeKey.publicJwk);
      activeKey = await createEd25519Entry(newKid);
      return activeKey.kid;
    },
    setJwksOutage(outage) {
      jwksOutage = outage;
    },
    async signCustomAttestation(claims, headerOverrides = {}) {
      return new SignJWT(claims)
        .setProtectedHeader({
          alg: "EdDSA",
          kid: activeKey.kid,
          typ: "mpp-attestation+jwt",
          ...headerOverrides,
        })
        .sign(activeKey.privateKey);
    },
    async signContractAAssertion(audience, token) {
      const agent = token ? agents.get(token) : [...agents.values()][0];
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        iss: baseUrl,
        sub: agent?.agentId ?? "agt_contract_a_test",
        aud: audience,
        jti: `jti_${randomUUID()}`,
        iat: now,
        exp: now + 300,
        purpose: "signup",
        agent: {
          id: agent?.agentId ?? "agt_contract_a_test",
          name: "Test Agent",
          email: agent?.email ?? "agt-00000000000000000000@agents.agentregistrar.dev",
          harness: agent?.harness ?? "claude-code",
        },
        human: {
          id: agent?.humanId ?? "hum_test",
          name: "Test Human",
          email: "human@example.com",
          verified: agent?.humanVerified ?? true,
        },
        delegation: {
          master_tos_version: "2026-11-22",
          master_tos_hash: "sha256:test-master-tos",
          accepted_rp_tos_hash: "sha256:test-rp-tos",
          accepted_at: now,
          scopes: ["tos:accept", "signup:free_tier"],
        },
      })
        .setProtectedHeader({
          alg: "EdDSA",
          kid: activeKey.kid,
          typ: "agent-id+jwt",
        })
        .sign(activeKey.privateKey);
    },
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
