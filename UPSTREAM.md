# Upstream components

| Component | Pin | Role | License |
| --- | --- | --- | --- |
| veraison/services | `9648cd9649df6283ad7eba3fbde11960620d2aac` (`v0.0.261200`) | Actual Provisioning/CoSERV handlers, lifecycle codec | Apache-2.0 |
| veraison/corim-store | `v0.3.1-0.20261109135458-23df8892dee2` | Original artifacts, triples, SQLite, CoSERV assembly | Apache-2.0 |
| veraison/corim | `v1.1.3-0.20261106115031-2c27d6fe6669` | Independent Go format implementation | Apache-2.0 |
| veraison/corim-rs (Sanctio) | `4aae40c5d61c9eeb5a1dd5bd9d9e915deb1de015` + local Bytes decoder fix | Typed Rust encoding, COSE construction, signing interfaces | MIT |

Sources: [services](https://github.com/veraison/services),
[corim-store](https://github.com/veraison/corim-store),
[corim](https://github.com/veraison/corim),
[corim-rs](https://github.com/veraison/corim-rs).
Lockfiles record transitive selections. Preserve upstream license notices when
distributing dependencies. This service's source is Apache-2.0.

These are pinned development snapshots. Compatibility covers the tested
[profile subset](docs/profile-v1.md), not every CoRIM draft field. Go describes
draft-11 with selected draft-12 additions. Rust/Go authoring JSON differs; shared
CBOR/COSE and profile semantics define interoperability.

Sanctio vendors the MIT Rust crate with one documented
[large-bytes decoder patch](https://github.com/teraveri/sanctio/blob/main/vendor/corim-rs/PATCHES.md). Its wire/signature
format is unchanged. This fixes real ordered IMA references exceeding 4 KiB.

The module graph overrides upstream quic-go 0.59.0 with 0.59.1, which fixes
[GO-2026-5676](https://pkg.go.dev/vuln/GO-2026-5676). This server uses net/http;
it does not start an HTTP/3 listener.
