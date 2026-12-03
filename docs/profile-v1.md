# HashBox reference profile v1

Experimental, implemented in Sanctio `corim` and service `profile`.
CoRIM profile: `tag:github.com,2026:jandigitrust:hashbox-reference:1`.
Measurement profile: `azure-snp-vtpm-ima/1`.

## Envelope and applicability

Tagged COSE_Sign1 (18), EdDSA/Ed25519, empty external AAD and unprotected headers.
Protected labels are algorithm (1), content type (3), key ID (4) and signer
metadata (8). Key ID is the ASCII lowercase SHA-256 of the raw publisher key.
Metadata contains only signer name, equal to the authorized publisher.
Publisher keys are pinned independently; `x5chain` is outside this subset.

Tagged unsigned CoRIM (501) contains ID (0), tags (1), profile URI (3) and
validity (4), with not-before/not-after and a maximum 30-day lifetime. ID starts
with `namespace/`, has <=256 ASCII bytes, slash-separated `[A-Za-z0-9_.-]+`
segments, excluding empty, `.` and `..`. IDs are immutable. Publisher, namespace
and environment are 1–128 characters, start with an ASCII letter/digit and use
`[A-Za-z0-9_.-]` thereafter.

One encoded CoMID (506) contains tag identity (1), equal to the CoRIM ID, and
triples (4). One reference triple (0) contains an environment class: vendor (1)
= namespace; model (2) = environment. Four measurements have ordered integer
keys 0–3; extra configurations/claims are rejected rather than combined.

| Key | Standard CoMID value | Profile meaning |
| --- | --- | --- |
| 0 | One SHA-256 digest (IANA algorithm 1) | PCR10 reference digest, **not** TPM quote aggregate |
| 1 | Raw value, tagged bytes (560) | UTF-8 JSON: `ima_measurements`, `pcr10_sha256` |
| 2 | Raw value, tagged bytes (560) | Platform JSON: `product`, `ark_sha256`, `minimum_tcb`, `launch_measurement` |
| 3 | Raw value, tagged bytes (560) | Signed provenance JSON |

PCR10 in keys 0/1 must agree. IMA order is significant; every record belongs to
PCR10. Exact JSON bytes are retained. Platform policies support Milan/Genoa,
32-byte AMD root hash, four byte-sized TCB components and 48-byte SNP launch
measurement. Applicability data never grants a new root to a consumer.

Each triple describes one configuration. Further configurations/platforms use
separate CoRIMs. Environment and deployment labels are publisher assertions;
the verifier still establishes that evidence satisfies the actual measurements.
These measurement keys define this project's profile; they do not imply
support for the profile in an unmodified upstream Veraison installation.

## Provenance and approval

Required provenance fields (duplicate/unknown JSON keys rejected):

```json
{
  "schema": "sanctio.provenance/v1",
  "publisher": "YOUR_PUBLISHER",
  "namespace": "hashbox",
  "environment": "azure-genoa",
  "acquisition": "controlled-reference-run",
  "measurement_profile": "azure-snp-vtpm-ima/1",
  "source_sha256": "<64 lowercase hex>",
  "build_sha256": "<64 lowercase hex>",
  "deployment_profile": "<nonempty name, <=200 bytes>",
  "coverage": ["boot_aggregate", "kernel_modules"],
  "review_status": "approved",
  "approved_at": 1796169600
}
```

For controlled runs, source digest hashes the exact private HashBox bundle;
build digest is the bundle's declared source-archive digest. Sanctio
reauthenticates evidence with independent platform pins and reproduces its
reference before signing. Source/VHD/OCI provenance is not automatically a
hardware binding. Raw reports, nonces, certificates, IPs and VM IDs are omitted.

For build-derived values, acquisition is `build-manifest`, source digest hashes
the exact input manifest and build digest is its declared identity. Additional
nonempty `measurement_model` (<=200 bytes) is required. The adapter supplies
ordered expected IMA records/PCR10. Sanctio does not calculate launch/PCR values
from VHD or validate the model; approval remains the publisher's responsibility.
A model name alone does not prove a prediction correct.

Approval time is a Unix timestamp, <=60 seconds in the future. `approve` records
an explicit publisher decision. A valid report/self-match never creates approval.
The signature binds exact material, applicability, provenance and lifetime.
API authentication, signing authority, approval and activation remain separate.

## Retrieval and verifier handoff

Provisioning stores original signed bytes and inactive triples atomically.
Upstream ELM selects the immutable CoRIM ID for activation/deactivation. Current
publisher policy and expiry are rechecked at activation/retrieval. Audit commits
with each state change.

CoSERV selects this profile and one CoRIM ID. RIM results contain the original
signed artifact in a CMW record keyed by ID, with expiry about 30 seconds ahead.
Inactive/expired/deactivated/no-longer-authorized material is absent. Environment
discovery and derived measurement responses are not implemented. Sanctio checks
selection echo, result expiry, media type, signature, artifact validity, profile
and locally pinned publisher/environment. TLS authenticates the lifecycle
response; CoSERV envelopes are unsigned. Saved artifacts cannot prove current
activation and caches can delay deactivation for up to the response lifetime.

`sanctio material` additionally requires independent local platform policy to
equal signed applicability, then exports exact reference JSON, provenance and
digest receipt. It produces reference material, not an attestation result.

## Consumer APIs

Go `profile.VerifySigned(data, authority)` validates the signed artifact against
an independently configured `profile.Authority`: publisher name, Ed25519 public
key, namespaces and environments. It returns the decoded CoRIM and material
containing exact reference/platform bytes, provenance and expiry. Lower-level
`profile.Validate` checks profile structure and semantics without verifying a
publisher signature.

Rust `corim::verify(bytes, trust, expected_id)` checks the signature, profile,
validity, exact identity and publisher/environment scope. `sanctio material`
additionally compares signed platform applicability with the supplied local
platform policy before writing reference files.

These operations validate reference material. They do not appraise fresh
hardware evidence or authenticate a live application's TLS connection.
