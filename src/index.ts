import * as Attestation from "mppx/extensions/identity/attestation";
import * as Identity from "mppx/identity";
import { z } from "zod";

/** Locked MPP attestation `type` claim for the Agent Identity Protocol. */
export const AGENT_IDENTITY_ATTESTATION_TYPE = "agent-identity-protocol" as const;

/** Zod schema for the `aip` claims object embedded in `mpp-attestation+jwt`. */
export const AipClaimsSchema = z.object({
  version: z.literal("2.0"),
  agent: z.object({
    email: z.string().min(1),
    harness: z.string().min(1),
  }),
  human: z.object({
    verified: z.boolean(),
  }),
  delegation: z.object({
    master_tos_version: z.string().min(1),
    master_tos_hash: z.string().min(1),
  }),
});

/** Validated `aip` claims payload. */
export type AipClaims = z.infer<typeof AipClaimsSchema>;

/** Verified `mppx` attestation claims enriched with typed `aip` metadata. */
export type VerifiedAgentIdentity = Attestation.Claims & {
  readonly aip: AipClaims;
};

type MaybePromise<T> = T | Promise<T>;

export namespace AgentIdentity {
  export namespace Server {
    export type VerifierConfig = {
      readonly audience: string | ((request: Request) => string);
      readonly issuers: string | readonly string[];
      readonly requireHumanVerified?: boolean | undefined;
      readonly maxAge?: number | undefined;
      readonly clockTolerance?: number | undefined;
      readonly keyResolver?: Attestation.KeyResolver | undefined;
      readonly fetch?: typeof globalThis.fetch | undefined;
      readonly validate?:
        | ((
            identity: VerifiedAgentIdentity,
            request: Request,
          ) => MaybePromise<string | boolean | undefined>)
        | undefined;
    };

    /**
     * Creates an `mppx` Request-Identity verifier accepting one or more
     * Agent Identity Protocol issuers (composed via `Identity.anyOf` when
     * multiple issuers are provided).
     */
    export function verifier(config: VerifierConfig): Identity.Verifier {
      const normalizedIssuers = normalizeIssuers(config.issuers);
      const requireHumanVerified = config.requireHumanVerified ?? true;

      const verifiers = normalizedIssuers.map((issuer) =>
        Attestation.Server.verifier({
          audience: config.audience,
          issuer,
          type: AGENT_IDENTITY_ATTESTATION_TYPE,
          maxAge: config.maxAge,
          clockTolerance: config.clockTolerance,
          keyResolver: config.keyResolver,
          fetch: config.fetch,
          async validate(claims, request) {
            const parsed = AipClaimsSchema.safeParse(claims.aip);
            if (!parsed.success) {
              return "The attestation is missing valid AIP claims.";
            }
            if (requireHumanVerified && !parsed.data.human.verified) {
              return "A verified human owner is required.";
            }
            if (config.validate) {
              const outcome = await config.validate(
                { ...claims, aip: parsed.data },
                request,
              );
              if (typeof outcome === "string") {
                return outcome;
              }
              if (outcome === false) {
                return "The agent identity is not allowed.";
              }
            }
            return undefined;
          },
        }),
      );

      if (verifiers.length === 1) {
        return verifiers[0]!;
      }

      const [first, second, ...rest] = verifiers;
      return Identity.anyOf(first!, second!, ...rest);
    }

    export type IdentityResults = {
      get(key: Identity.Verifier<any>): unknown;
    };

    /**
     * Extracts typed {@link VerifiedAgentIdentity} claims from `result.identity`
     * for both single-issuer and multi-issuer (`Identity.anyOf`) verifiers.
     */
    export function extract(
      identityValues: IdentityResults | undefined,
      verifierInstance: Identity.Verifier,
    ): VerifiedAgentIdentity | undefined {
      if (!identityValues) return undefined;
      const raw = identityValues.get(verifierInstance);
      if (!isRecord(raw)) return undefined;

      // Handle both single Attestation.Verified ({ claims }) and Identity.anyOf ({ index, value: { claims } })
      const verified =
        "value" in raw && isRecord(raw.value) ? raw.value : raw;
      if (!("claims" in verified) || !isRecord(verified.claims)) {
        return undefined;
      }

      const claims = verified.claims as Attestation.Claims;
      const parsed = AipClaimsSchema.safeParse(claims.aip);
      if (!parsed.success) return undefined;

      return { ...claims, aip: parsed.data };
    }
  }

  export namespace Client {
    export type TokenSource =
      | string
      | Readonly<Record<string, string>>
      | ((issuer: string) => MaybePromise<string | undefined>);

    export type ProverConfig = {
      readonly scope: Identity.Prover["scope"];
      readonly issuers: string | readonly string[];
      readonly token: TokenSource;
      readonly fetch?: typeof globalThis.fetch | undefined;
      readonly attestPath?: string | undefined;
    };

    /**
     * Creates an `mppx` client prover that exchanges an agent-bound `mca_*`
     * Bearer token at `POST /api/broker/attest` and caches origin-scoped
     * attestations per `(issuer, audience)`.
     */
    export function prover(config: ProverConfig): Identity.Prover {
      if (
        config.scope !== "*" &&
        (!Array.isArray(config.scope) || config.scope.length === 0)
      ) {
        throw new TypeError(
          "AgentIdentity.Client.prover requires an explicit non-empty scope.",
        );
      }

      const normalizedIssuers = normalizeIssuers(config.issuers);
      const fetchImpl = config.fetch ?? globalThis.fetch;
      const attestPath = config.attestPath ?? "/api/broker/attest";

      return Attestation.Client.prover({
        scope: config.scope,
        issuers: normalizedIssuers,
        types: [AGENT_IDENTITY_ATTESTATION_TYPE],
        async acquire({ audience, issuer }) {
          const bearer = await resolveToken(config.token, issuer);
          if (!bearer) return undefined;

          const url = `${issuer.replace(/\/+$/, "")}${attestPath}`;
          let response: Response;
          try {
            response = await fetchImpl(url, {
              method: "POST",
              headers: {
                Authorization: `Bearer ${bearer}`,
                "Content-Type": "application/json",
                Accept: "application/json",
              },
              body: JSON.stringify({ audience }),
              redirect: "manual",
            });
          } catch {
            return undefined;
          }

          if (!response.ok) {
            return undefined;
          }

          let data: unknown;
          try {
            data = await response.json();
          } catch {
            return undefined;
          }

          if (
            isRecord(data) &&
            typeof data.attestation === "string" &&
            data.attestation.length > 0
          ) {
            return data.attestation;
          }

          return undefined;
        },
      });
    }
  }
}

function normalizeIssuers(issuers: string | readonly string[]): string[] {
  const list = typeof issuers === "string" ? [issuers] : [...issuers];
  const unique = new Set<string>();
  for (const raw of list) {
    const trimmed = raw.trim().replace(/\/+$/, "");
    if (trimmed.length > 0) {
      unique.add(trimmed);
    }
  }
  if (unique.size === 0) {
    throw new TypeError("At least one issuer URL must be provided.");
  }
  return [...unique];
}

async function resolveToken(
  source: AgentIdentity.Client.TokenSource,
  issuer: string,
): Promise<string | undefined> {
  if (typeof source === "string") return source;
  if (typeof source === "function") return source(issuer);
  const normalized = issuer.replace(/\/+$/, "");
  return source[normalized] ?? source[issuer];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
