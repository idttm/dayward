# Versioning

Dayward has three kinds of version. They move independently.

| Version | Example | Meaning |
|---|---|---|
| Protocol version | `0.2` | The `protocol_version` string inside every message header |
| Release | `v0.7.1` | A tag of this repository: specification, vectors and every implementation together |
| Package version | `0.7.1` | The same number as the release, in each package manifest |

**Protocol version.** It was `0.1` from the first release through 0.6.0 and is `0.2` from 0.7.0
(hybrid post-quantum pairing and composite signatures, [SECURITY §15.7](../Spec/SECURITY.md)). A 0.2
receiver refuses a `0.1` message with the existing version error. The three connect legs carry no
version field and nothing negotiates a version ([SECURITY §17](../Spec/SECURITY.md#17-versioning)); a 0.6
connect leg is refused as `legacy_protocol` because its JWS header is one of the exact 0.6 literals
(the 0.7 headers say `DW-MLDSA65-Ed25519-v1`, or `EdDSA` under the new `rdv-connect-req-v2+jws` type
for leg 1). The frozen 0.1
vectors are kept in `Spec/v0.6/` as an archive; every port implements wire 0.2.
[`proposals/0001-connect-version.md`](proposals/0001-connect-version.md) is a draft for changing that;
it is not implemented.

**Releases before 1.0.** A minor release (`0.5` → `0.6`) may break an API or change behaviour both peers
must share. [`CHANGELOG.md`](../CHANGELOG.md) marks these as **Breaking**. A patch release does neither.
SwiftPM's plain `from: "0.7.1"` accepts every release below 1.0; use `.upToNextMinor(from: "0.7.1")`.

**Vectors and schemas.** Within one protocol version, cases that exist keep their inputs and expected
results, and schema files gain only optional fields. Sets and cases may be added;
[`Spec/vector_manifest.json`](../Spec/vector_manifest.json) pins the counts and the digest for a
release. A new protocol version adds its own vector sets and schema files and leaves the existing ones
as they are.

**Go tags.** The Go module lives in a subdirectory, so each release has a second tag on the same commit:
`ports/go/v0.7.1`. Consumers still write `go get …/ports/go@v0.7.1`.

## Release checklist

1. Set the version in `Sources/DaywardKit/DaywardKit.swift`, `ports/python`, `ports/typescript`,
   `ports/rust` (`Cargo.toml` and `Cargo.lock`) and `ports/kotlin`.
2. Update `CHANGELOG.md` (no placeholder left), the status line and every install line in the READMEs,
   and the examples in this file; `python3 tools/check_release_docs.py` must pass (CI runs it on every push).
3. Get a green `Protocol validation` run on the exact commit.
4. Tag `vX.Y.Z` and `ports/go/vX.Y.Z` on that commit.
