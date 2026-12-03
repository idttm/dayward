# Conformance and release gates

Every implementation runs the same JSON files in [`Spec/vectors/`](../Spec/vectors). Not a translated
suite: the literal files. [SECURITY §16](../Spec/SECURITY.md#16-conformance) says what an
implementation must do to claim conformance; this page says how this repository checks it.

## The corpus

Wire 0.2 (Dayward 0.7): **343 cases in fifteen sets**, pinned by
[`Spec/vector_manifest.json`](../Spec/vector_manifest.json). All six implementations pass all 343, and
CI blocks on each of them. The Swift reference package has **815 tests** (the vector sets among them);
CI pins that number on the iOS simulator run. The frozen wire-0.1 corpus of Dayward 0.6 stays in
[`Spec/v0.6/`](../Spec/v0.6) as an archive; no gate runs it.

## Run the gates

Run each block from the repository root; the parentheses keep a `cd` inside its block. Use a Python
virtual environment. Each block runs the port's own unit tests and then its conformance gate, as CI does.

```bash
swift test
```

```bash
python -m pip install -e 'ports/python[test]'
python -m pytest -q ports/python/tests
python -m dayward.conformance --profile full --json
```

```bash
(cd ports/typescript && npm ci && npm test)   # unit tests, then the conformance runner
```

```bash
(cd ports/go && DAYWARD_REQUIRE_FULL=1 go test -count=1 ./...)   # includes ./conformance
```

```bash
cargo test --locked --manifest-path ports/rust/Cargo.toml --all-features --all-targets
cargo run --locked --manifest-path ports/rust/Cargo.toml --bin dayward-conformance -- Spec/vectors
```

```bash
(cd ports/kotlin && gradle --no-daemon test installDist)
java -cp 'ports/kotlin/build/install/dayward-kotlin/lib/*' dayward.conformance.MainKt Spec/vectors
```

`-count=1` stops Go from reusing a cached result. Without `DAYWARD_REQUIRE_FULL=1`, a focused Go test
run is a unit test and not a conformance claim. Python also has a `core` profile; it never claims full
conformance. Toolchains CI uses: Swift 6.2.1, Python 3.12, Node 22.18, Go 1.27.x, JDK 17 with Gradle
9.9.3, Rust 1.99.1.

## What a gate must do

- Run every case in every set and print each one by name.
- Fail on a missing, empty, partial, duplicate or unknown set, and on a missing manifest.
- Compare the per-set counts and the digest with
  [`Spec/vector_manifest.json`](../Spec/vector_manifest.json).
- Report the totals and the digest. Go, TypeScript, Kotlin and Rust print one `DAYWARD_RECEIPT` line of
  JSON. Python prints the same receipt as a JSON document with `--json`. Swift reports through the test
  result.

The digest is SHA-256 over the sorted vector files. Each UTF-8 file name and each file's content is
preceded by its length as an unsigned 64-bit big-endian integer.

`tools/interop/gate_regressions.py` proves the gates can fail: it feeds each port broken inventories,
and every one must be rejected while the unmodified control passes.

## Interoperability matrix

CI also pairs the six runtimes directly on wire 0.2. Every ordered pair runs, each runtime with itself
included: 36 role assignments (the fifteen pairs in both pairing roles, plus six self-pairs). Each pair
walks one-scan pairing — the QR with its ML-DSA-65 commitment, the deposit with the scanner's ML-DSA-65
and X-Wing keys, the lock receipt, the confirm with its X-Wing ciphertext and PairSecret-keyed claim tag,
the decline — and then exchanges an active pair's PairSecret-keyed, composite-signed envelope both ways.
Each runtime produces and verifies the other's canonical bytes, tags, composite signatures and
envelopes, and must refuse altered ones: a flipped bit in a tag or a signature, a wrong hash or
PairSecret, a substituted or low-order key (X25519 or ML-DSA-65), a wrong mailbox, recipient or signer,
a 0.6 invite, duplicate JSON keys. QR hashes, mailboxes, deposit binding hashes, tags, signatures and
envelopes all come from the ports' own code; the PairSecret is an input the coordinator derives with
the Python port (each port's own derivation is pinned by `pair_secret.json`). The adapters share one
set of request field names, listed in `tools/interop/matrix.py`.

To run it locally, build the six adapters from the repository root:

```bash
python -m pip install -e 'ports/python[test]'
(cd ports/typescript && npm ci)
swift build --product DaywardInterop
(cd ports/go && go build -o ../../.build/go-interop ./conformance/interop)
(cd ports/kotlin && gradle installDist)
cargo build --locked --release --bins --manifest-path ports/rust/Cargo.toml
```

`tools/interop/ci_matrix.py` then runs the whole matrix and the gate regressions with those builds. To
run the matrix alone, give `tools/interop/matrix.py` a JSON file that maps each language to the argument
list of its adapter. Paths are relative to the repository root; the Swift binary is in
`swift build --show-bin-path`:

```json
{
  "swift": [".build/debug/DaywardInterop"],
  "python": ["python", "tools/interop/python_adapter.py"],
  "typescript": ["node", "ports/typescript/test/interop-adapter.ts"],
  "go": [".build/go-interop"],
  "kotlin": ["java", "-cp", "ports/kotlin/build/install/dayward-kotlin/lib/*", "dayward.interop.MainKt"],
  "rust": ["ports/rust/target/release/dayward-interop"]
}
```

```bash
python tools/interop/matrix.py --commands commands.json --output result.json
```

The adapters are test tools; never give them production keys.

## What passing does not mean

A receipt says `application_readiness: not_assessed`, and that is literal. The vectors and the matrix do
not exercise storage, human approval, crash recovery, a deployed relay or a user interface. For one-scan
pairing in particular, the application must lock one claimant durably *before* it emits a lock receipt,
verify that receipt *before* it shows a check code, and store the human's approval separately.

Passing is not a security audit.
