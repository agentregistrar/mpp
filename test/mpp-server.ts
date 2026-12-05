import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Credential, Method, Receipt, z } from "mppx";
import * as Attestation from "mppx/extensions/identity/attestation";
import { Mppx, Request as ServerRequest } from "mppx/server";

import { AGENT_IDENTITY_ATTESTATION_TYPE, AgentIdentity } from "../src/index.js";

export const testPaymentMethod = Method.from({
  name: "test",
  intent: "charge",
  schema: {
    credential: {
      payload: z.object({ token: z.string() }),
    },
    request: z.object({
      amount: z.string(),
      currency: z.string(),
      recipient: z.string(),
    }),
  },
});

export function createClientTestMethod() {
  return Method.toClient(testPaymentMethod, {
    async createCredential({ challenge }) {
      return Credential.serialize({
        challenge,
        payload: { token: "paid" },
      });
    },
  });
}

export interface TestMppServerOptions {
  alphaUrl: string;
  betaUrl: string;
  secondIssuerUrl?: string;
  secondType?: string;
  redirectTargetUrl?: string;
}

export interface TestMppServerHandle {
  url: string;
  getSettlementCount(): number;
  close(): Promise<void>;
}

export async function createTestMppServer(
  options: TestMppServerOptions,
): Promise<TestMppServerHandle> {
  let settlements = 0;

  const serverMethod = Method.toServer(testPaymentMethod, {
    async verify({ credential }) {
      if (credential.payload.token !== "paid") {
        throw new Error("Payment credential is invalid.");
      }
      settlements++;
      return Receipt.from({
        method: "test",
        reference: `test-payment-${settlements}`,
        status: "success",
        timestamp: new Date().toISOString(),
      });
    },
  });

  const payments = Mppx.create({
    methods: [serverMethod],
    secretKey: randomBytes(32).toString("base64"),
  });

  const chargeDefaults = {
    amount: "1",
    currency: "USD",
    recipient: "merchant",
  } as const;

  let baseUrl = "";
  let hostHeader = "";

  // Initialized once the ephemeral port is bound.
  let vanillaVerifier: ReturnType<typeof Attestation.Server.verifier>;
  let multiVerifier: ReturnType<typeof AgentIdentity.Server.verifier>;
  let strictVerifier: ReturnType<typeof AgentIdentity.Server.verifier>;
  let composedAipVerifier: ReturnType<typeof AgentIdentity.Server.verifier>;
  let secondVerifier: ReturnType<typeof Attestation.Server.verifier> | undefined;

  const handler = async (request: Request): Promise<Response> => {
    const pathname = new URL(request.url).pathname;

    if (request.method === "GET" && pathname === "/redirect") {
      if (!options.redirectTargetUrl) {
        return new Response("Not configured", { status: 404 });
      }
      return new Response(null, {
        status: 302,
        headers: { Location: options.redirectTargetUrl },
      });
    }

    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    const expires = new Date(Date.now() + 60_000).toISOString();

    if (pathname === "/vanilla") {
      const result = await payments.charge({
        ...chargeDefaults,
        expires,
        identity: [vanillaVerifier],
      })(request);
      if (result.status === 402) return result.challenge;
      const verified = result.identity?.get(vanillaVerifier);
      return result.withReceipt(
        Response.json({
          ok: true,
          sub: verified?.claims.sub,
          uid: verified?.claims.uid,
          aip: verified?.claims.aip,
        }),
      );
    }

    if (pathname === "/multi") {
      const result = await payments.charge({
        ...chargeDefaults,
        expires,
        identity: [multiVerifier],
      })(request);
      if (result.status === 402) return result.challenge;
      const identity = AgentIdentity.Server.extract(
        result.identity,
        multiVerifier,
      );
      return result.withReceipt(Response.json({ ok: true, identity }));
    }

    if (pathname === "/strict") {
      const result = await payments.charge({
        ...chargeDefaults,
        expires,
        identity: [strictVerifier],
      })(request);
      if (result.status === 402) return result.challenge;
      const identity = AgentIdentity.Server.extract(
        result.identity,
        strictVerifier,
      );
      return result.withReceipt(Response.json({ ok: true, identity }));
    }

    if (pathname === "/composed") {
      if (!secondVerifier) {
        return new Response("Not configured", { status: 404 });
      }
      const result = await payments.charge({
        ...chargeDefaults,
        expires,
        identity: [composedAipVerifier, secondVerifier],
      })(request);
      if (result.status === 402) return result.challenge;
      const identity = AgentIdentity.Server.extract(
        result.identity,
        composedAipVerifier,
      );
      const second = result.identity?.get(secondVerifier);
      return result.withReceipt(
        Response.json({
          ok: true,
          identity,
          secondSub: second?.claims.sub,
        }),
      );
    }

    return new Response("Not Found", { status: 404 });
  };

  const server = createServer((req, res) => {
    const listener = ServerRequest.toNodeListener(handler, {
      host: hostHeader,
    });
    return listener(req, res);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  hostHeader = `127.0.0.1:${addr.port}`;
  baseUrl = `http://${hostHeader}`;

  vanillaVerifier = Attestation.Server.verifier({
    audience: baseUrl,
    issuer: options.alphaUrl,
    type: AGENT_IDENTITY_ATTESTATION_TYPE,
  });

  multiVerifier = AgentIdentity.Server.verifier({
    audience: baseUrl,
    issuers: [options.alphaUrl, options.betaUrl],
    requireHumanVerified: true,
  });

  strictVerifier = AgentIdentity.Server.verifier({
    audience: baseUrl,
    issuers: [options.alphaUrl],
    maxAge: 60,
    clockTolerance: 5,
  });

  composedAipVerifier = AgentIdentity.Server.verifier({
    audience: baseUrl,
    issuers: [options.alphaUrl],
  });

  if (options.secondIssuerUrl) {
    secondVerifier = Attestation.Server.verifier({
      audience: baseUrl,
      issuer: options.secondIssuerUrl,
      type: options.secondType ?? "email",
    });
  }

  return {
    url: baseUrl,
    getSettlementCount() {
      return settlements;
    },
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
