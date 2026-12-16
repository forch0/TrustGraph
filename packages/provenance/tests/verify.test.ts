import { generateKeyPairSync } from "node:crypto";
import { sign as cryptoSign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { pae } from "../src/dsse.js";
import type { RawAttestation, TrustPolicy } from "../src/types.js";
import { verifyAttestation } from "../src/verify.js";

const SLSA_V1_STATEMENT = {
  _type: "https://in-toto.io/Statement/v1",
  subject: [{ name: "demo-shop-1.0.0.tgz", digest: { sha256: "ab12".repeat(16) } }],
  predicateType: "https://slsa.dev/provenance/v1",
  predicate: {
    buildDefinition: {
      buildType: "https://github.com/npm/cli/gha/v1",
      externalParameters: { source: "https://github.com/acme/demo-shop" },
    },
    runDetails: {
      builder: { id: "https://github.com/actions/runner" },
      metadata: { startedOn: "2026-12-01T10:00:00Z", finishedOn: "2026-12-01T10:04:00Z" },
    },
  },
};

const SLSA_V02_STATEMENT = {
  _type: "https://in-toto.io/Statement/v0.1",
  subject: [{ name: "demo.tgz", digest: { sha256: "cd34".repeat(16) } }],
  predicateType: "https://slsa.dev/provenance/v0.2",
  predicate: {
    buildType: "https://github.com/slsa-framework/slsa-github-generator/generic@v1",
    builder: {
      id: "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder@v1.9",
    },
    invocation: {
      configSource: {
        uri: "git+https://github.com/acme/demo-shop@refs/tags/v1.0.0",
        digest: { sha256: "ef56".repeat(16) },
      },
    },
  },
};

function attestation(content: string): RawAttestation {
  return { filePath: "attestation.json", content, sha256: "x".repeat(64) };
}

/** Build a real DSSE envelope signed with an ephemeral EC P-256 key. */
function makeDsse(payloadJson: string, privateKeyPem: string, keyid?: string): string {
  const payloadType = "application/vnd.in-toto+json";
  const payload = Buffer.from(payloadJson, "utf8");
  const sig = cryptoSign("sha256", pae(payloadType, payloadJson), privateKeyPem);
  return JSON.stringify({
    payloadType,
    payload: payload.toString("base64"),
    signatures: [{ ...(keyid !== undefined ? { keyid } : {}), sig: sig.toString("base64") }],
  });
}

const KEYPAIR = generateKeyPairSync("ec", {
  namedCurve: "P-256",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});
const OTHER_KEY = generateKeyPairSync("ec", {
  namedCurve: "P-256",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const stmtJson = JSON.stringify(SLSA_V1_STATEMENT);

describe("verifyAttestation", () => {
  it("missing attestation → status missing", async () => {
    const r = await verifyAttestation(undefined, { policy: { requiredDepth: "structure" } });
    expect(r.status).toBe("missing");
    expect(r.depth).toBeUndefined();
  });

  it("bare statement verifies at structure depth", async () => {
    const r = await verifyAttestation(attestation(stmtJson), {
      policy: { requiredDepth: "structure" },
    });
    expect(r.status).toBe("verified");
    expect(r.depth).toBe("structure");
    expect(r.claims?.builderId).toBe("https://github.com/actions/runner");
    expect(r.claims?.sourceRepo).toContain("acme/demo-shop");
    expect(r.subjectDigest).toBe("ab12".repeat(16));
  });

  it("extracts SLSA v0.2 claims", async () => {
    const r = await verifyAttestation(attestation(JSON.stringify(SLSA_V02_STATEMENT)), {
      policy: { requiredDepth: "structure" },
    });
    expect(r.status).toBe("verified");
    expect(r.claims?.builderId).toContain("slsa-github-generator");
    expect(r.claims?.sourceDigest).toBe("ef56".repeat(16));
  });

  it("malformed JSON → unverifiable", async () => {
    const r = await verifyAttestation(attestation("{oops"), {});
    expect(r.status).toBe("unverifiable");
    expect(r.depth).toBeUndefined();
    expect(r.diagnostics.some((d) => d.code === "TG-PROV-001")).toBe(true);
  });

  it("wrong predicateType → unverifiable", async () => {
    const bad = { ...SLSA_V1_STATEMENT, predicateType: "https://example.com/other" };
    const r = await verifyAttestation(attestation(JSON.stringify(bad)), {});
    expect(r.status).toBe("unverifiable");
    expect(r.diagnostics.some((d) => d.code === "TG-PROV-003")).toBe(true);
  });

  it("real DSSE signature verifies at signature depth", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey);
    const r = await verifyAttestation(attestation(env), {
      policy: { requiredDepth: "signature", signers: [{ publicKeyPem: KEYPAIR.publicKey }] },
    });
    expect(r.status).toBe("verified");
    expect(r.depth).toBe("signature");
  });

  it("wrong key → invalid (hard failure, not absent)", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey);
    const r = await verifyAttestation(attestation(env), {
      policy: { requiredDepth: "signature", signers: [{ publicKeyPem: OTHER_KEY.publicKey }] },
    });
    expect(r.status).toBe("invalid");
    expect(r.depth).toBe("structure"); // structure passed; signature did not
    expect(r.diagnostics.some((d) => d.code === "TG-PROV-008")).toBe(true);
  });

  it("signature required but no keys/plugin → unverifiable", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey);
    const r = await verifyAttestation(attestation(env), {
      policy: { requiredDepth: "signature" },
    });
    expect(r.status).toBe("unverifiable");
    expect(r.diagnostics.some((d) => d.code === "TG-PROV-007")).toBe(true);
  });

  it("signed + matching claims → trusted-identity", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey, "ci-key");
    const r = await verifyAttestation(attestation(env), {
      policy: {
        id: "release-policy",
        requiredDepth: "trusted-identity",
        signers: [{ publicKeyPem: KEYPAIR.publicKey, keyId: "ci-key" }],
        builderIds: ["github.com/actions"],
        sourceRepo: "github.com/acme/demo-shop",
      },
    });
    expect(r.status).toBe("verified");
    expect(r.depth).toBe("trusted-identity");
    expect(r.trustPolicyId).toBe("release-policy");
  });

  it("valid signature but wrong repo claim → untrusted", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey);
    const r = await verifyAttestation(attestation(env), {
      policy: {
        requiredDepth: "trusted-identity",
        signers: [{ publicKeyPem: KEYPAIR.publicKey }],
        sourceRepo: "github.com/evil/corp",
      },
    });
    expect(r.status).toBe("untrusted");
    expect(r.depth).toBe("signature");
    expect(r.diagnostics.some((d) => d.code === "TG-PROV-009")).toBe(true);
  });

  it("valid signature but unmatched keyId → untrusted", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey, "some-other-key");
    const r = await verifyAttestation(attestation(env), {
      policy: {
        requiredDepth: "trusted-identity",
        signers: [{ publicKeyPem: KEYPAIR.publicKey, keyId: "expected-key" }],
      },
    });
    expect(r.status).toBe("untrusted");
  });

  it("plugin seam handles signature verification when configured", async () => {
    const env = makeDsse(stmtJson, KEYPAIR.privateKey);
    const r = await verifyAttestation(attestation(env), {
      policy: { requiredDepth: "signature" },
      plugins: [
        {
          id: "mock-sigstore",
          verifySignature: async () => ({
            ok: true,
            identity: { issuer: "https://token.actions.githubusercontent.com" },
          }),
        },
      ],
    });
    expect(r.status).toBe("verified");
    expect(r.depth).toBe("signature");
  });
});
