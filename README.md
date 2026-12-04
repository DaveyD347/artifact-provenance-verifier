# artifact-provenance-verifier

An offline, fail-closed verifier for an OCI image in a local OCI image layout, its Cosign simple-signing image signature, and its in-toto/SLSA provenance attestation. It uses only Node.js built-ins; verification never pulls an image, contacts a registry, publishes artifacts, or needs credentials.

## Requirements

- Node.js 20 or later

## Verify an image

```sh
node bin/verify.js \
  --layout fixtures/valid/oci \
  --evidence fixtures/valid/evidence.json \
  --policy fixtures/policy.json
```

The fixture policy pins the image reference, manifest digest, expected source and builder, and trusted public keys. A successful run exits `0`; rejected evidence exits `1`; invalid inputs or local I/O errors exit `2`. Each result explains which check passed or failed.

To see fail-closed behavior, use the same command with `--layout fixtures/tampered/oci` or `--evidence fixtures/untrusted/evidence.json`. Both are deliberately rejected.

## Inputs and verification

- `--layout` is an OCI image layout: `oci-layout`, `index.json`, and content-addressed `blobs/sha256/*`. The policy's exact `expected_digest` must identify one OCI image manifest in the index. The manifest, config, and layers are checked against their declared SHA-256 digests and sizes. Nested image indexes and non-OCI image manifests are not accepted.
- `--evidence` is a local JSON export. `image_signatures` contain the original base64-encoded Cosign simple-signing payload and signature plus the policy key ID used to verify it. The signed payload must identify the policy's image reference and manifest digest. `attestations` are DSSE envelopes: the in-toto statement payload is verified using DSSE pre-authentication encoding (PAE), not by verifying the decoded JSON alone.
- `--policy` is the trust boundary. It names accepted public keys and their permitted roles, and pins the expected image reference/digest, in-toto subject, SLSA predicate type/build type, source URI, and builder ID. At least one trusted image signature and one trusted, policy-matching provenance attestation are required.

This tool intentionally verifies a local evidence bundle, not registry discovery or certificate/keyless identity. It does not infer trust from artifact-supplied keys, tags, or claims. Bring the OCI layout and exported evidence into the verifier through a separately trusted process. Supported policy key algorithms are `ed25519`, `ecdsa-sha256`, and `rsa-pss-sha256`; each key's algorithm must match its public key type. The verifier performs no network access.

`fixtures/` contains reproducible, non-production artifacts created by `node scripts/generate-fixtures.js`. The script's embedded Ed25519 keys are deterministic test-only keys and must never be used for real artifacts.

## Development

```sh
npm test
npm run verify:fixtures
npm run fixtures:regenerate
```

The test suite only reads checked-in local fixtures; it performs no image pulls or network calls.
