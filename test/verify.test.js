import assert from "node:assert/strict";
import { constants, generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { verifyArtifact } from "../src/verify.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fixture = (...parts) => path.join(root, "fixtures", ...parts);
const policy = JSON.parse(await readFile(fixture("policy.json"), "utf8"));

async function evidence(...parts) {
  return JSON.parse(await readFile(fixture(...parts), "utf8"));
}

test("accepts a pinned OCI image with trusted Cosign and SLSA evidence", async () => {
  const result = await verifyArtifact({
    layout: fixture("valid", "oci"),
    evidence: await evidence("valid", "evidence.json"),
    policy,
  });
  assert.equal(result.ok, true, JSON.stringify(result.checks));
});

test("rejects a tampered OCI blob before evaluating evidence", async () => {
  const result = await verifyArtifact({
    layout: fixture("tampered", "oci"),
    evidence: await evidence("valid", "evidence.json"),
    policy,
  });
  assert.equal(result.ok, false);
  assert.match(result.checks[0].message, /size does not match|digest does not match/);
  assert.equal(result.checks[1].ok, false);
  assert.equal(result.checks[2].ok, false);
});

test("rejects signatures and attestations from untrusted key IDs", async () => {
  const result = await verifyArtifact({
    layout: fixture("valid", "oci"),
    evidence: await evidence("untrusted", "evidence.json"),
    policy,
  });
  assert.equal(result.ok, false);
  assert.equal(result.checks[0].ok, true);
  assert.equal(result.checks[1].ok, false);
  assert.equal(result.checks[2].ok, false);
});

test("rejects a validly signed provenance claim that violates source policy", async () => {
  const result = await verifyArtifact({
    layout: fixture("valid", "oci"),
    evidence: await evidence("wrong-source", "evidence.json"),
    policy,
  });
  assert.equal(result.ok, false);
  assert.equal(result.checks[1].ok, true);
  assert.equal(result.checks[2].ok, false);
});

test("verifies RSA-PSS and ECDSA policy keys", async () => {
  const valid = await evidence("valid", "evidence.json");
  const payload = Buffer.from(valid.image_signatures[0].payload, "base64");
  const attestationPayload = Buffer.from(valid.attestations[0].payload, "base64");
  const pae = Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(valid.attestations[0].payloadType)} ${valid.attestations[0].payloadType} ${attestationPayload.length} `),
    attestationPayload,
  ]);
  const cases = [
    {
      algorithm: "rsa-pss-sha256",
      pair: generateKeyPairSync("rsa", { modulusLength: 2048 }),
      signBytes: (privateKey, data) => sign("sha256", data, {
        key: privateKey,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32,
      }),
    },
    {
      algorithm: "ecdsa-sha256",
      pair: generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
      signBytes: (privateKey, data) => sign("sha256", data, privateKey),
    },
  ];

  for (const { algorithm, pair, signBytes } of cases) {
    const keyPolicy = structuredClone(policy);
    keyPolicy.trusted_keys["test-image"] = {
      algorithm,
      public_key: pair.publicKey.export({ type: "spki", format: "pem" }),
      roles: ["image-signing"],
    };
    keyPolicy.trusted_keys["test-attestation"] = {
      algorithm,
      public_key: pair.publicKey.export({ type: "spki", format: "pem" }),
      roles: ["attestation-signing"],
    };
    const bundle = structuredClone(valid);
    bundle.image_signatures = [{
      keyid: "test-image",
      payload: payload.toString("base64"),
      signature: signBytes(pair.privateKey, payload).toString("base64"),
    }];
    bundle.attestations[0].signatures = [{
      keyid: "test-attestation",
      sig: signBytes(pair.privateKey, pae).toString("base64"),
    }];

    const result = await verifyArtifact({ layout: fixture("valid", "oci"), evidence: bundle, policy: keyPolicy });
    assert.equal(result.ok, true, `${algorithm}: ${JSON.stringify(result.checks)}`);
  }
});

test("rejects a changed Cosign payload despite its otherwise valid signature record", async () => {
  const bundle = await evidence("valid", "evidence.json");
  bundle.image_signatures[0].payload = Buffer.from(
    Buffer.from(bundle.image_signatures[0].payload, "base64").toString("utf8").replace(policy.expected_digest, `sha256:${"0".repeat(64)}`),
  ).toString("base64");
  const result = await verifyArtifact({ layout: fixture("valid", "oci"), evidence: bundle, policy });
  assert.equal(result.ok, false);
  assert.equal(result.checks[1].ok, false);
});

test("CLI returns success for valid evidence and rejection for untrusted evidence", () => {
  const run = (evidencePath) => spawnSync(process.execPath, [
    "bin/verify.js",
    "--layout", "fixtures/valid/oci",
    "--evidence", evidencePath,
    "--policy", "fixtures/policy.json",
  ], { cwd: root, encoding: "utf8" });
  const valid = run("fixtures/valid/evidence.json");
  assert.equal(valid.status, 0, valid.stdout + valid.stderr);
  assert.match(valid.stdout, /PASS SLSA provenance/);
  const untrusted = run("fixtures/untrusted/evidence.json");
  assert.equal(untrusted.status, 1, untrusted.stdout + untrusted.stderr);
  assert.match(untrusted.stdout, /FAIL image signature/);
});
