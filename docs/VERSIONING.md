# Versioning

Dayward has three kinds of version. They move independently.

| Version | Example | Meaning |
|---|---|---|
| Protocol version | `0.1` | The `protocol_version` string inside every message header |
| Release | `v0.6.0` | A tag of this repository: specification, vectors and every implementation together |
| Package version | `0.6.0` | The same number as the release, in each package manifest |

**Protocol version.** It has been `0.1` since the first release. The three connect legs carry no
version field and nothing negotiates a version ([SECURITY §17](../Spec/SECURITY.md#17-versioning)).
[`proposals/0001-connect-version.md`](proposals/0001-connect-version.md) is a draft for changing that;
it is not implemented.

**Releases before 1.0.** A minor release (`0.5` → `0.6`) may break an API or change behaviour both peers
must share. [`CHANGELOG.md`](../CHANGELOG.md) marks these as **Breaking**. A patch release does neither.
SwiftPM's plain `from: "0.6.0"` accepts every release below 1.0; use `.upToNextMinor(from: "0.6.0")`.

**Vectors and schemas.** Within one protocol version, cases that exist keep their inputs and expected
results, and schema files gain only optional fields. Sets and cases may be added;
[`Spec/vector_manifest.json`](../Spec/vector_manifest.json) pins the counts and the digest for a
release. A new protocol version adds its own vector sets and schema files and leaves the existing ones
as they are.

**Go tags.** The Go module lives in a subdirectory, so each release has a second tag on the same commit:
`ports/go/v0.6.0`. Consumers still write `go get …/ports/go@v0.6.0`.

## Release checklist

1. Set the version in `Sources/DaywardKit/DaywardKit.swift`, `ports/python`, `ports/typescript`,
   `ports/rust` (`Cargo.toml` and `Cargo.lock`) and `ports/kotlin`.
2. Update `CHANGELOG.md` (no placeholder left) and the install lines in the READMEs.
3. Get a green `Protocol validation` run on the exact commit.
4. Tag `vX.Y.Z` and `ports/go/vX.Y.Z` on that commit.
