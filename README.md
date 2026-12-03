# Tabula

Tabula is an experimental reference registry composing **Veraison Provisioning API**, **corim-store**
with SQLite, and **CoSERV**. Sanctio is the Rust CLI for authentication,
approval/signing, publication, activation and retrieval.

The initial [profile](docs/profile-v1.md) represents Azure SNP/vTPM/IMA references.
Submission requires a signed, approved CoRIM and inserts it **inactive**.
Authorized activation makes it available through public CoSERV reads. The
original signed bytes are preserved. Identity and digest are immutable;
identical re-submission is idempotent, different bytes under that ID conflict.
Use a new ID for a replacement or renewed publication.

To try the complete Sanctio publication and CoSERV retrieval flow without an
external identity provider, follow [Run Tabula locally](docs/local.md). It uses
the regular service binary, private SQLite state and a loopback-only test issuer.

## Build, install and check

Requirements: Linux, Python 3.10+, Git, Go 1.26.11+, network access for pinned
dependencies. From this directory:

```sh
python3 prepare.py
go mod download
go build -trimpath -o "$HOME/.local/bin/tabula" ./cmd/tabula
python3 check.py
```

`prepare.py` verifies the upstream services revision and refuses local changes.
A checkout is needed because upstream performance-fixture filenames cannot be
packaged by the Go module proxy. Versions are in `go.mod`, `go.sum` and
[UPSTREAM.md](UPSTREAM.md). No runtime subprocess or sibling checkout is needed.
Set `GO`, `GOPATH`, `GOCACHE` and `TMPDIR` on constrained machines.

For full integration, install both binaries, then generate a fresh test fixture
from the Sanctio directory:

```sh
cargo run --locked --example corim_fixture -- /private/fresh-reference-fixture
```

From this directory, using absolute paths:

```sh
SANCTIO_BIN="$HOME/.local/bin/sanctio" \
TABULA_BIN="$HOME/.local/bin/tabula" \
SANCTIO_FIXTURE=/private/fresh-reference-fixture python3 check.py
```

The fixture contains a test signing key; keep its directory private and use a
new path each run. Integration tests use temporary state, a local IdP and CA,
and the installed service outside its checkout. They exercise both OAuth2 flows,
Rust/Go signatures, build approval, exact-byte retrieval and lifecycle denials.
Unit tests reopen SQLite to check persistence. These tests require no Azure VM.

## Configure and run

Register an external OAuth2/OIDC client for device authorization and/or
`client_credentials` with `client_secret_post`. The provider must issue signed
JWT access tokens with `sub`, `exp`, the configured issuer and audience. Opaque
tokens are unsupported. Obtain its **public JWKS** through a trusted operator
channel and save it locally. Each JWK needs a unique nonempty `kid` and explicit
`alg`. Accepted algorithms are EdDSA, RS256/384/512, PS256/384/512 and ES256/384/512.
HMAC and private keys are rejected. Replace every placeholder below:

```json
{
  "listen": "127.0.0.1:18082",
  "database": "/private/tabula/store.db",
  "issuer": "https://identity.example/tenant",
  "audience": "tabula",
  "jwks": "/private/tabula/idp-public-jwks.json",
  "principals": [{
    "subject": "EXACT_ACCESS_TOKEN_SUBJECT",
    "namespaces": ["hashbox"],
    "publishers": ["YOUR_PUBLISHER"],
    "actions": ["submit", "activate", "deactivate", "read"]
  }],
  "publishers": [{
    "name": "YOUR_PUBLISHER",
    "public_key": "STANDARD_BASE64_32_BYTE_ED25519_PUBLIC_KEY",
    "namespaces": ["hashbox"],
    "environments": ["azure-genoa"]
  }]
}
```

The publisher key comes from `sanctio keygen`, separately from the IdP JWT key.
A caller must be allowed for the action, namespace and publisher. Publisher keys
are independently scoped to namespaces and environments. There are no wildcard
grants. Grant only `submit` when an identity must not activate. `read` means
authenticated receipt access; active artifact retrieval is public.

```sh
chmod 700 /private/tabula
chmod 600 /private/tabula/config.json
tabula --config /private/tabula/config.json
```

Plain HTTP is permitted only on a literal loopback IP. For remote access add
`tls_certificate` and `tls_key` as absolute PEM paths and use HTTPS (TLS 1.3+).
Startup JSON reports the actual address, including an ephemeral port for `:0`.
SIGINT/SIGTERM initiates graceful shutdown.

Keep the database, lock and SQLite sidecars private; back up consistently while
stopped. A second process using the same database is rejected. There is no
multi-instance/PostgreSQL mode. SQLite retains original material, receipts,
activation state and transactional audit rows (subject, action, digest, time).
Request-body logging is disabled; startup errors go to stderr.

Policy/JWKS rotation requires a restart. Multiple keys may authorize the same
publisher. Removing a key excludes its artifacts from subsequent reads after
restart; activation rechecks policy and expiry too. Automatic JWKS refresh,
token refresh, certificate-based publisher identity and online revocation are
not implemented.

## API and recovery

| Interface | Purpose |
| --- | --- |
| `/.well-known/veraison/provisioning` | Upstream provisioning discovery |
| `POST /endorsement-provisioning/v1/submit` | Authenticated signed CoRIM submission |
| `POST /endorsement-provisioning/v1/activate` / `deactivate` | Authenticated upstream ELM lifecycle query |
| `/.well-known/coserv-configuration` | Upstream CoSERV discovery |
| `GET /endorsement-distribution/v1/coserv/{base64url-query}` | Public exact-ID/profile selection |
| `GET /identity` | Authenticated identity/grants (local extension) |
| `GET /publications/{signed-artifact-sha256}` | Authenticated receipt (local extension) |

Submit media type: `application/rim+cose; profile="tag:github.com,2026:jandigitrust:hashbox-reference:1"`.
An upstream submit response can have HTTP 200 with failed session status;
Sanctio checks both. Artifacts are limited to 8 MiB.

After a lost response, use `sanctio receipt DIGEST --session FILE`. Replaying
the **same signed bytes** is idempotent; signing again changes the artifact.
Lifecycle operations set state and can be reconciled using the same receipt.
Deactivation stops new retrievals, subject to the 30-second CoSERV cache window.
A saved artifact remains cryptographically valid until its own expiry; consumers
requiring current activation must retrieve through CoSERV.

Follow the [Sanctio workflow](https://github.com/teraveri/sanctio/blob/main/docs/service-workflow.md) for publication
and material export. The Go `profile.VerifySigned` API accepts local publisher
authority and exposes validated reference, platform, provenance and validity.
It does not appraise live hardware evidence. See the
[profile reference](docs/profile-v1.md#consumer-apis) for consumer APIs.

For the native Confido Veraison engine, Sanctio can export a verified publication
with `material --confido`. The consumer independently selects `/3` or the explicit
`/4` platform policy and appraises a new challenge; see the
[native handoff](https://github.com/teraveri/sanctio/blob/main/docs/native-confido.md).
Tabula preserves the publisher-signed source and does not select the consumer's
firmware/TCB policy or sign an attestation result. Neither HashBox nor the guest
Attestor needs a CoSERV endpoint.

The [Azure qualification record](https://github.com/jandigitrust/hashbox/blob/5c88573a557fb92a2b35d68a7b1f69890cb1f269/docs/qualification-2026-12-03.md) covers authenticated inactive submission,
explicit activation, exact-byte CoSERV retrieval and independent native Confido
appraisal. Raw evidence and private keys were kept outside the registry.
