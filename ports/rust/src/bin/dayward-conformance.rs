//! Rust conformance gate: `dayward-conformance [VECTORS_DIR]`.
//!
//! The vectors directory is the first argument, else `$DAYWARD_VECTORS`, else this
//! repository's `Spec/vectors`. The manifest is `$DAYWARD_VECTOR_MANIFEST`, else
//! `vector_manifest.json` beside the vectors directory. This gate has only the full
//! profile: `DAYWARD_REQUIRE_FULL=1` is accepted and nothing ever relaxes it. It exits
//! 0 only on full conformance and always prints one `DAYWARD_RECEIPT {...}` line.
use dayward::conformance;
use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut vectors = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vectors" => vectors = args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!("usage: dayward-conformance [--vectors] [VECTORS_DIR]");
                return;
            }
            _ if vectors.is_none() => vectors = Some(PathBuf::from(arg)),
            _ => {
                eprintln!("unexpected argument");
                std::process::exit(2);
            }
        }
    }
    let vectors = vectors
        .or_else(|| std::env::var_os("DAYWARD_VECTORS").map(PathBuf::from))
        .unwrap_or_else(|| {
            PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Spec/vectors"))
        });
    let manifest = conformance::manifest_path(
        &vectors,
        std::env::var_os("DAYWARD_VECTOR_MANIFEST").map(PathBuf::from),
    );
    let report = conformance::run(&vectors, &manifest);
    for set in &report.sets {
        println!(
            "{:<18} {:>3} cases: {} passed, {} failed, {} unrun",
            set.set, set.total, set.passed, set.failed, set.unrun
        );
    }
    for failure in &report.failures {
        println!("FAIL {failure}");
    }
    for error in &report.errors {
        println!("COVERAGE FAILURE: {error}");
    }
    if report.manifest_pinned {
        println!(
            "vector manifest: {} sets and the vectors digest match the pins",
            report.sets.len()
        );
    }
    let (total, passed, failed, unrun) = report.totals();
    println!("TOTAL {passed}/{total} passed, {failed} failed, {unrun} unrun");
    println!("DAYWARD_RECEIPT {}", report.receipt());
    if !report.full_conformance() {
        std::process::exit(1);
    }
}
