import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const privatePrefix = Buffer.from("302e020100300506032b657004220420", "hex");
const keySeed = Buffer.from("f2b1d3c4a5968778695a4b3c2d1e0f102132435465768798a9bacbdcedfe0f10", "hex");
const outsiderSeed = Buffer.from("102030405060708090a0b0c0d0e0f001112233445566778899aabbccddeeff00", "hex");
const makePrivateKey = (seed) => createPrivateKey({
  key: Buffer.concat([privatePrefix, seed]),
  format: "der",
  type: "pkcs8",
});
const trustedPrivate = makePrivateKey(keySeed);
const outsiderPrivate = makePrivateKey(outsiderSeed);
const publicPem = createPublicKey(trustedPrivate).export({ type: "spki", format: "pem" });

const jsonBytes = (value) => Buffer.from(JSON.stringify(value));
const digest = (bytes) => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
const descriptor = (mediaType, bytes) => ({ mediaType, digest: digest(bytes), size: bytes.length });
const writeJson = async (filename, value) => {
  await mkdir(path.dirname(filename), { recursive: true });
  await writeFile(filename, `${JSON.stringify(value, null, 2)}\n`);
};
const writeBlob = async (layout, bytes) => {
  const hex = digest(bytes).slice("sha256:".length);
  const filename = path.join(layout, "blobs", "sha256", hex);
  await mkdir(path.dirname(filename), { recursive: true });
  await writeFile(filename, bytes);
};
const b64 = (bytes) => bytes.toString("base64");
const signImage = (key, keyid, payload) => ({
  keyid,
  payload: b64(payload),
  signature: b64(sign(null, payload, key)),
});
const pae = (payloadType, payload) => Buffer.concat([
  Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `, "ascii"),
  payload,
]);
const signAttestation = (key, keyid, payload) => ({
  payloadType: "application/vnd.in-toto+json",
  payload: b64(payload),
  signatures: [{ keyid, sig: b64(sign(null, pae("application/vnd.in-toto+json", payload), key)) }],
});

async function createLayout(target, configBytes, manifestBytes) {
  await mkdir(path.join(target, "blobs", "sha256"), { recursive: true });
  await writeJson(path.join(target, "oci-layout"), { imageLayoutVersion: "1.0.0" });
  await writeBlob(target, configBytes);
  await writeBlob(target, manifestBytes);
  await writeJson(path.join(target, "index.json"), {
    schemaVersion: 2,
    manifests: [descriptor("application/vnd.oci.image.manifest.v1+json", manifestBytes)],
  });
}

const validLayout = path.join(root, "fixtures", "valid", "oci");
const config = jsonBytes({
  architecture: "amd64",
  os: "linux",
  rootfs: { type: "layers", diff_ids: [] },
  config: {},
});
const manifest = jsonBytes({
  schemaVersion: 2,
  mediaType: "application/vnd.oci.image.manifest.v1+json",
  config: descriptor("application/vnd.oci.image.config.v1+json", config),
  layers: [],
});
const imageDigest = digest(manifest);
const imageReference = "registry.example.test/portfolio/demo:1.0.0";
const policy = {
  expected_image: imageReference,
  expected_digest: imageDigest,
  subject_name: imageReference,
  predicate_type: "https://slsa.dev/provenance/v1",
  build_type: "https://example.test/buildtypes/reproducible-container/v1",
  source_uri: "https://github.com/example/demo",
  builder_id: "https://ci.example.test/builders/production",
  trusted_keys: {
    "fixture-image-signer": {
      algorithm: "ed25519",
      public_key: publicPem,
      roles: ["image-signing"],
    },
    "fixture-provenance-signer": {
      algorithm: "ed25519",
      public_key: publicPem,
      roles: ["attestation-signing"],
    },
  },
};

await createLayout(validLayout, config, manifest);
const signaturePayload = jsonBytes({
  critical: {
    identity: { "docker-reference": imageReference },
    image: { "docker-manifest-digest": imageDigest },
    type: "cosign container image signature",
  },
});
const statementForSource = (sourceUri) => jsonBytes({
  _type: "https://in-toto.io/Statement/v1",
  subject: [{ name: imageReference, digest: { sha256: imageDigest.slice("sha256:".length) } }],
  predicateType: "https://slsa.dev/provenance/v1",
  predicate: {
    buildDefinition: {
      buildType: "https://example.test/buildtypes/reproducible-container/v1",
      externalParameters: { source: { uri: sourceUri } },
      resolvedDependencies: [],
    },
    runDetails: { builder: { id: "https://ci.example.test/builders/production" } },
  },
});
const trustedImageSignature = signImage(trustedPrivate, "fixture-image-signer", signaturePayload);
const trustedAttestation = signAttestation(trustedPrivate, "fixture-provenance-signer", statementForSource(policy.source_uri));
const validEvidence = { image_signatures: [trustedImageSignature], attestations: [trustedAttestation] };

await writeJson(path.join(root, "fixtures", "policy.json"), policy);
await writeJson(path.join(root, "fixtures", "valid", "evidence.json"), validEvidence);

const tamperedLayout = path.join(root, "fixtures", "tampered", "oci");
await createLayout(tamperedLayout, config, manifest);
const configBlob = path.join(tamperedLayout, "blobs", "sha256", digest(config).slice("sha256:".length));
await writeFile(configBlob, Buffer.concat([config, Buffer.from("tampered")]));

const outsiderEvidence = {
  image_signatures: [signImage(outsiderPrivate, "outsider", signaturePayload)],
  attestations: [signAttestation(outsiderPrivate, "outsider", statementForSource(policy.source_uri))],
};
await writeJson(path.join(root, "fixtures", "untrusted", "evidence.json"), outsiderEvidence);

const wrongSourceEvidence = {
  image_signatures: [trustedImageSignature],
  attestations: [signAttestation(trustedPrivate, "fixture-provenance-signer", statementForSource("https://github.com/attacker/demo"))],
};
await writeJson(path.join(root, "fixtures", "wrong-source", "evidence.json"), wrongSourceEvidence);
