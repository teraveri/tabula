# Run Tabula locally with Sanctio

This development walkthrough runs the regular Tabula binary with SQLite and a
separate test OAuth issuer. Both listen on literal loopback IPs. No hosted
service, account, container runtime or Azure VM is required. It uses synthetic
reference values and does not perform hardware attestation.

Requirements: Linux, the [Tabula build prerequisites](../README.md#build-install-and-check)
and an installed [Sanctio](https://github.com/teraveri/sanctio#build-and-check). From the
Tabula source directory, build the service and local launcher:

```sh
python3 prepare.py
go mod download
mkdir -p "$HOME/.local/bin"
go build -trimpath -o "$HOME/.local/bin/tabula" ./cmd/tabula
go build -trimpath -o "$HOME/.local/bin/tabula-local" ./dev/local
```

## Start the local services

Select a **new** state directory outside the source checkout. Its parent must
exist. Keep the same absolute path and ports on subsequent starts:

```sh
export TABULA_LOCAL_STATE="$HOME/.local/state/tabula-local"
mkdir -p "$HOME/.local/state"
"$HOME/.local/bin/tabula-local" --state "$TABULA_LOCAL_STATE" \
  --tabula "$HOME/.local/bin/tabula" --sanctio "$HOME/.local/bin/sanctio"
```

The launcher creates the state directory as 0700 and files as 0600. It generates
a random OAuth client secret, an issuer signing key and a separate Sanctio
publisher key. It also creates the service configuration, consumer trust file
and synthetic `build.json`/`platform.json`. Nothing is signed or published by
starting the services. Successful Tabula startup prints:

```json
{"listen":"127.0.0.1:18082","tls":false}
```

The registry is `http://127.0.0.1:18082`; the development issuer is
`http://127.0.0.1:18083`. The launcher stays in the foreground. Ctrl-C or SIGTERM
stops both processes. SQLite, keys, configuration and submitted publications
remain in the state directory. Starting with the same arguments reuses them.
`--listen` and `--issuer-listen` select other fixed loopback ports on first setup;
use the corresponding origins in the commands below too.

If setup is interrupted before `config.json` is written, inspect the incomplete
directory and use a new path. The launcher does not overwrite existing files.
Only one launcher can own a state directory.

## Authenticate and publish

In a second terminal set the same state path, then log in:

```sh
export TABULA_LOCAL_STATE="$HOME/.local/state/tabula-local"
export PATH="$HOME/.local/bin:$PATH"
sanctio login --registry http://127.0.0.1:18082 \
  --issuer http://127.0.0.1:18083 --client-id sanctio-local \
  --audience tabula-local --client-secret-file "$TABULA_LOCAL_STATE/client-secret" \
  --session "$TABULA_LOCAL_STATE/session.json"
sanctio whoami --session "$TABULA_LOCAL_STATE/session.json"
```

The identity is `local-developer`, authorized only for namespace `demo` and
publisher `LOCAL-DEMO`. Tokens expire after 15 minutes. Before logging in again,
run `sanctio logout --session "$TABULA_LOCAL_STATE/session.json"`.

Review the generated synthetic inputs. Explicitly approve this demonstration
publication, sign it and submit it:

```sh
sanctio approve "$TABULA_LOCAL_STATE/build.json" --build-manifest \
  --platform "$TABULA_LOCAL_STATE/platform.json" \
  --id demo/local-v1 --namespace demo --environment local-genoa \
  --deployment-profile synthetic-local-demo --publisher LOCAL-DEMO \
  --signing-key "$TABULA_LOCAL_STATE/publisher.pk8" \
  --output "$TABULA_LOCAL_STATE/reference.cose"
sanctio publish "$TABULA_LOCAL_STATE/reference.cose" \
  --session "$TABULA_LOCAL_STATE/session.json"
```

Submission returns `active:false`. CoSERV cannot return the artifact yet.
Activation is a separate operation:

```sh
sanctio activate demo/local-v1 --session "$TABULA_LOCAL_STATE/session.json"
sanctio fetch --registry http://127.0.0.1:18082 --id demo/local-v1 \
  --trust "$TABULA_LOCAL_STATE/trust.json" \
  --output "$TABULA_LOCAL_STATE/fetched.cose"
cmp "$TABULA_LOCAL_STATE/reference.cose" "$TABULA_LOCAL_STATE/fetched.cose"
sanctio material "$TABULA_LOCAL_STATE/fetched.cose" --id demo/local-v1 \
  --trust "$TABULA_LOCAL_STATE/trust.json" \
  --platform "$TABULA_LOCAL_STATE/platform.json" \
  --output "$TABULA_LOCAL_STATE/material"
```

`cmp` exits successfully without output. `material` exports verified reference
and provenance files plus a digest receipt. The demo uses locally generated
consumer pins; actual consumers must obtain trusted publisher and platform
policy independently. The generated zero-valued platform and measurement data
are not real reference values.

To withdraw the publication:

```sh
sanctio deactivate demo/local-v1 --session "$TABULA_LOCAL_STATE/session.json"
sanctio logout --session "$TABULA_LOCAL_STATE/session.json"
```

New direct fetches fail after deactivation; an already cached CoSERV response
may remain valid for 30 seconds. Existing local files remain. To repeat approval
and retrieval, select a new publication ID and output paths; Sanctio does not
overwrite outputs, and a submitted ID is immutable. Re-submitting the original
signed bytes is idempotent.

## Use your own identity and references

`tabula-local` and its issuer are development tools. They support only
`client_credentials` with a local shared secret, without user login, enrollment,
MFA or token revocation. No development mode or authentication bypass is added
to the Tabula service. Do not expose these listeners through a public tunnel.

For a separately operated registry, run `tabula --config FILE` with your own
OAuth provider, publisher keys and authorization policy as described in
[Configure and run](../README.md#configure-and-run). Remote listeners require
TLS. Use the [Sanctio workflow](https://github.com/teraveri/sanctio/blob/main/docs/service-workflow.md) for actual
HashBox observations or build-adapter input; keep raw evidence and private keys
outside the registry database.
