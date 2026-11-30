# Contributing

Thank you for looking. The most useful contributions, in order:

1. **A specification defect.** If an implementation reproduces every vector and still disagrees with
   the text, the text is wrong. If two careful readers can implement one sentence in two ways, the
   text is wrong.
2. **A new vector** that some implementation fails.
3. **A bug in an implementation**, with the exact input.
4. Documentation that was hard to follow.

Report vulnerabilities privately: see [`SECURITY.md`](SECURITY.md).

## How decisions are made

`Spec/` defines the protocol. The vectors rank above the prose, and the prose ranks above the code
([PROTOCOL.md](Spec/PROTOCOL.md)). Open an issue before a change to the wire format, a vector or a
normative rule. Such a change must reach the specification, the vectors, the Swift reference and all
five ports together.

## Rules that keep the project honest

- **A port is written from `Spec/`, not from `Sources/` or another port.** If you had to read the Swift
  code to resolve something, that is a finding about the specification. Please report it.
- **Never regenerate vectors to make a test pass.** Existing cases do not change within a protocol
  version. A deliberate addition is re-pinned with `python3 tools/interop/pin_vectors.py`, and the pull request says why.
- **No silent skips.** Gates fail on a missing, empty, partial, duplicate or unknown set.
- **Errors and logs never carry a secret**: no key, shared secret, capability or full mailbox id.
- **Say what you ran.** State which suites ran and which did not. CI runs everything else.
- **Wire labels are frozen.** Names such as `rdv-kc-v1` and `rdv1p:` come from the project's earlier
  name and are signed, hashed or matched on the wire, so they stay.

## Build and test

| Part | Command |
|---|---|
| Swift | `swift test` |
| Python | `cd ports/python && pip install -e '.[test]' && python -m pytest -q` |
| TypeScript | `cd ports/typescript && npm ci && npm test && npm run typecheck` |
| Go | `cd ports/go && DAYWARD_REQUIRE_FULL=1 go test -count=1 ./... && go vet ./...` |
| Kotlin | `cd ports/kotlin && gradle installDist && java -cp 'build/install/dayward-kotlin/lib/*' dayward.conformance.MainKt ../../Spec/vectors` |
| Rust | `cd ports/rust && cargo test --all-features && cargo clippy --all-features --all-targets -- -D warnings` |
| Vector manifest | `python3 tools/interop/pin_vectors.py --check` |

Exact tool versions are in
[`.github/workflows/protocol-validation.yml`](.github/workflows/protocol-validation.yml).
[`docs/CONFORMANCE.md`](docs/CONFORMANCE.md) explains the gates and the interoperability matrix.

## The Swift package

It uses Foundation and the CryptoKit API: the system CryptoKit on Apple platforms, swift-crypto on
Linux. It contains no UI, persistence or networking code; `MailboxTransport` is a protocol. Test on
both platforms, because passing on one crypto backend does not certify the other. swift-crypto is held
at 4.3.x to keep the Swift 6.0 floor.

## Releases

See [`docs/VERSIONING.md`](docs/VERSIONING.md).

## Licence of contributions

Contributions are accepted under [Apache-2.0](LICENSE), with no separate agreement.
