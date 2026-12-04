import { createHash, createPublicKey, verify as cryptoVerify, constants } from "node:crypto";
import { createReadStream } from "node:fs";
import { lstat, readFile } from "node:fs/promises";
import path from "node:path";

const OCI_LAYOUT_VERSION = "1.0.0";
const OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json";
const COSIGN_SIGNATURE_TYPE = "cosign container image signature";
const IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json";
const MAX_INDEX_BYTES = 1024 * 1024;
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;

function requireString(value, label) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value;
}

function check(ok, name, message) {
  return { ok, name, message };
}

function parseJson(bytes, label) {
  try {
    return JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    throw new Error(`${label} is not valid JSON: ${error.message}`);
  }
}

function decodeBase64(value, label) {
  if (typeof value !== "string" || value.length === 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error(`${label} must be valid, non-empty base64`);
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) throw new Error(`${label} must use canonical base64 encoding`);
  return decoded;
}

function validatePolicy(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) throw new Error("Policy must be a JSON object");
  requireString(policy.expected_image, "policy.expected_image");
  requireString(policy.expected_digest, "policy.expected_digest");
  requireString(policy.subject_name, "policy.subject_name");
  requireString(policy.predicate_type, "policy.predicate_type");
  requireString(policy.build_type, "policy.build_type");
  requireString(policy.source_uri, "policy.source_uri");
  requireString(policy.builder_id, "policy.builder_id");
  if (!/^sha256:[a-f0-9]{64}$/.test(policy.expected_digest)) {
    throw new Error("policy.expected_digest must be a lowercase sha256 digest");
  }
  if (!policy.trusted_keys || typeof policy.trusted_keys !== "object" || Array.isArray(policy.trusted_keys)) {
    throw new Error("policy.trusted_keys must be an object");
  }
  let hasImageKey = false;
  let hasAttestationKey = false;
  for (const [keyId, key] of Object.entries(policy.trusted_keys)) {
    requireString(keyId, "trusted key ID");
    if (!key || typeof key !== "object" || Array.isArray(key)) throw new Error(`policy key '${keyId}' must be an object`);
    requireString(key.public_key, `policy key '${keyId}'.public_key`);
    if (!["ed25519", "ecdsa-sha256", "rsa-pss-sha256"].includes(key.algorithm)) {
      throw new Error(`policy key '${keyId}' has unsupported algorithm '${key.algorithm}'`);
    }
    if (!Array.isArray(key.roles) || key.roles.length === 0 || key.roles.some((role) => !["image-signing", "attestation-signing"].includes(role))) {
      throw new Error(`policy key '${keyId}' must have one or more valid roles`);
    }
    if (key.roles.includes("image-signing")) hasImageKey = true;
    if (key.roles.includes("attestation-signing")) hasAttestationKey = true;
    const publicKey = createPublicKey(key.public_key);
    const expectedType = {
      ed25519: "ed25519",
      "ecdsa-sha256": "ec",
      "rsa-pss-sha256": "rsa",
    }[key.algorithm];
    if (publicKey.asymmetricKeyType !== expectedType) {
      throw new Error(`policy key '${keyId}' algorithm does not match public key type`);
    }
  }
  if (!hasImageKey || !hasAttestationKey) {
    throw new Error("Policy must trust at least one key for each required role");
  }
}

function verifyBytes(key, data, signature) {
  const publicKey = createPublicKey(key.public_key);
  if (key.algorithm === "ed25519") return cryptoVerify(null, data, publicKey, signature);
  if (key.algorithm === "ecdsa-sha256") return cryptoVerify("sha256", data, publicKey, signature);
  if (key.algorithm === "rsa-pss-sha256") {
    return cryptoVerify("sha256", data, {
      key: publicKey,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32,
    }, signature);
  }
  return false;
}

function trustedKey(policy, keyId, role) {
  const key = policy.trusted_keys[keyId];
  return key && key.roles.includes(role) ? key : undefined;
}

function validateSimpleSigningPayload(rawPayload, policy) {
  const payload = parseJson(rawPayload, "Cosign simple-signing payload");
  const critical = payload?.critical;
  if (critical?.type !== COSIGN_SIGNATURE_TYPE) return "signed payload is not Cosign simple-signing";
  if (critical?.identity?.["docker-reference"] !== policy.expected_image) return "signed image reference does not match policy";
  if (critical?.image?.["docker-manifest-digest"] !== policy.expected_digest) return "signed manifest digest does not match policy";
  return undefined;
}

function hasTrustedImageSignature(evidence, policy) {
  if (!Array.isArray(evidence?.image_signatures)) return "evidence.image_signatures must be an array";
  for (const record of evidence.image_signatures) {
    try {
      const key = trustedKey(policy, record?.keyid, "image-signing");
      if (!key) continue;
      const payload = decodeBase64(record.payload, "image signature payload");
      const signature = decodeBase64(record.signature, "image signature");
      if (validateSimpleSigningPayload(payload, policy)) continue;
      if (verifyBytes(key, payload, signature)) return undefined;
    } catch {
      // Other records may be valid; only accept one that verifies completely.
    }
  }
  return "no trusted signature verifies the expected Cosign simple-signing payload";
}

function dssePae(payloadType, payload) {
  const typeBytes = Buffer.from(payloadType, "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, "ascii"),
    typeBytes,
    Buffer.from(` ${payload.length} `, "ascii"),
    payload,
  ]);
}

function hasTrustedProvenance(evidence, policy) {
  if (!Array.isArray(evidence?.attestations)) return "evidence.attestations must be an array";
  for (const envelope of evidence.attestations) {
    try {
      if (envelope?.payloadType !== IN_TOTO_PAYLOAD_TYPE || !Array.isArray(envelope.signatures)) continue;
      const payload = decodeBase64(envelope.payload, "attestation payload");
      const pae = dssePae(envelope.payloadType, payload);
      const signedByTrustedKey = envelope.signatures.some((signature) => {
        const key = trustedKey(policy, signature?.keyid, "attestation-signing");
        if (!key) return false;
        try {
          return verifyBytes(key, pae, decodeBase64(signature.sig, "attestation signature"));
        } catch {
          return false;
        }
      });
      if (!signedByTrustedKey) continue;

      const statement = parseJson(payload, "in-toto statement");
      if (statement?._type !== "https://in-toto.io/Statement/v1") continue;
      if (statement?.predicateType !== policy.predicate_type || !Array.isArray(statement.subject)) continue;
      const subjectMatches = statement.subject.some((subject) =>
        subject?.name === policy.subject_name &&
        subject?.digest?.sha256 === policy.expected_digest.slice("sha256:".length));
      if (!subjectMatches) continue;

      const predicate = statement.predicate;
      const buildDefinition = predicate?.buildDefinition;
      if (buildDefinition?.buildType !== policy.build_type) continue;
      if (buildDefinition?.externalParameters?.source?.uri !== policy.source_uri) continue;
      if (predicate?.runDetails?.builder?.id !== policy.builder_id) continue;
      return undefined;
    } catch {
      // Other envelopes may be valid; only accept a complete trusted match.
    }
  }
  return "no trusted DSSE attestation matches the expected subject and SLSA policy";
}

async function readRegularFile(file, maxBytes, label) {
  const info = await lstat(file);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error(`${label} must be a regular file`);
  if (info.size > maxBytes) throw new Error(`${label} exceeds the ${maxBytes}-byte limit`);
  return readFile(file);
}

function validateDescriptor(descriptor, label) {
  if (!descriptor || typeof descriptor !== "object" || Array.isArray(descriptor)) {
    throw new Error(`${label} must be an OCI descriptor`);
  }
  if (typeof descriptor.mediaType !== "string" || descriptor.mediaType.length === 0) {
    throw new Error(`${label}.mediaType is required`);
  }
  if (!/^sha256:[a-f0-9]{64}$/.test(descriptor.digest ?? "")) {
    throw new Error(`${label}.digest must be a lowercase sha256 digest`);
  }
  if (!Number.isSafeInteger(descriptor.size) || descriptor.size < 0) {
    throw new Error(`${label}.size must be a non-negative safe integer`);
  }
}

async function hashBlob(root, descriptor, label) {
  validateDescriptor(descriptor, label);
  const blobRoot = path.join(root, "blobs");
  const algorithmRoot = path.join(blobRoot, "sha256");
  for (const directory of [blobRoot, algorithmRoot]) {
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error(`OCI ${directory} must be a real directory`);
  }
  const filename = path.join(algorithmRoot, descriptor.digest.slice("sha256:".length));
  const info = await lstat(filename);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error(`${label} blob must be a regular file`);
  if (info.size !== descriptor.size) throw new Error(`${label} blob size does not match descriptor`);
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(filename)) hash.update(chunk);
  if (`sha256:${hash.digest("hex")}` !== descriptor.digest) throw new Error(`${label} blob digest does not match descriptor`);
  return filename;
}

async function verifyOciLayout(layout, expectedDigest) {
  const rootInfo = await lstat(layout);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) throw new Error("OCI layout path must be a real directory");

  const layoutBytes = await readRegularFile(path.join(layout, "oci-layout"), 4096, "oci-layout");
  const layoutMetadata = parseJson(layoutBytes, "oci-layout");
  if (layoutMetadata.imageLayoutVersion !== OCI_LAYOUT_VERSION) {
    throw new Error(`Unsupported OCI image layout version '${layoutMetadata.imageLayoutVersion}'`);
  }

  const indexBytes = await readRegularFile(path.join(layout, "index.json"), MAX_INDEX_BYTES, "OCI index.json");
  const index = parseJson(indexBytes, "OCI index.json");
  if (index.schemaVersion !== 2 || !Array.isArray(index.manifests)) throw new Error("OCI index.json has an invalid schema");
  const selected = index.manifests.filter((descriptor) => descriptor?.digest === expectedDigest);
  if (selected.length !== 1) throw new Error("Policy digest must identify exactly one image in the OCI index");
  const descriptor = selected[0];
  if (descriptor.mediaType !== OCI_MANIFEST_MEDIA_TYPE) throw new Error("Policy digest is not an OCI image manifest");

  const manifestFile = await hashBlob(layout, descriptor, "OCI manifest");
  if (descriptor.size > MAX_MANIFEST_BYTES) throw new Error("OCI manifest exceeds the size limit");
  const manifestBytes = await readRegularFile(manifestFile, MAX_MANIFEST_BYTES, "OCI manifest");
  const manifest = parseJson(manifestBytes, "OCI image manifest");
  if (manifest.schemaVersion !== 2 || manifest.mediaType !== OCI_MANIFEST_MEDIA_TYPE) {
    throw new Error("OCI image manifest has an invalid schema or media type");
  }
  await hashBlob(layout, manifest.config, "OCI config");
  if (!Array.isArray(manifest.layers)) throw new Error("OCI image manifest layers must be an array");
  for (const [index, layer] of manifest.layers.entries()) await hashBlob(layout, layer, `OCI layer ${index}`);
}

export async function verifyArtifact({ layout, evidence, policy }) {
  validatePolicy(policy);
  const checks = [];
  try {
    await verifyOciLayout(layout, policy.expected_digest);
    checks.push(check(true, "OCI layout", `manifest ${policy.expected_digest} and referenced blobs match their digests and sizes`));
  } catch (error) {
    checks.push(check(false, "OCI layout", error.message));
    checks.push(check(false, "image signature", "not evaluated because the OCI image failed integrity checks"));
    checks.push(check(false, "SLSA provenance", "not evaluated because the OCI image failed integrity checks"));
    return { ok: false, checks };
  }

  const signatureError = hasTrustedImageSignature(evidence, policy);
  checks.push(check(!signatureError, "image signature", signatureError ?? "trusted Cosign simple-signing signature matches the pinned image reference and digest"));
  const attestationError = hasTrustedProvenance(evidence, policy);
  checks.push(check(!attestationError, "SLSA provenance", attestationError ?? "trusted DSSE in-toto statement matches the pinned subject, source, build type, and builder"));
  return { ok: checks.every((item) => item.ok), checks };
}
