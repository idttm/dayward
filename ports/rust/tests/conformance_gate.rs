//! The real gate binary, run the way CI and `tools/interop/gate_regressions.py` run it:
//! it must accept every case of the committed corpus and reject every broken inventory.
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn spec() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Spec")
}
fn gate(vectors: &Path, manifest: &Path) -> (bool, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_dayward-conformance"))
        .arg(vectors)
        .env("DAYWARD_REQUIRE_FULL", "1")
        .env("DAYWARD_VECTOR_MANIFEST", manifest)
        .env_remove("DAYWARD_VECTORS")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let receipts: Vec<Value> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("DAYWARD_RECEIPT "))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(receipts.len(), 1, "exactly one receipt line");
    (out.status.success(), receipts[0].clone(), stdout)
}
fn copy_vectors(mode: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join(format!("dayward-rust-gate-{}-{mode}", std::process::id()))
        .join("vectors");
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    for entry in std::fs::read_dir(spec().join("vectors")).unwrap() {
        let path = entry.unwrap().path();
        std::fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
    }
    dir
}

#[test]
fn committed_corpus_is_full_conformance_at_the_pinned_digest() {
    let manifest_path = spec().join("vector_manifest.json");
    let (ok, receipt, stdout) = gate(&spec().join("vectors"), &manifest_path);
    assert!(ok, "{stdout}");
    let manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let pinned: u64 = manifest["sets"]
        .as_object()
        .unwrap()
        .values()
        .map(|n| n.as_u64().unwrap())
        .sum();
    assert_eq!(receipt["schema"], "dayward-conformance-gate/v1");
    assert_eq!(receipt["language"], "rust");
    assert_eq!(receipt["profile"], "full");
    assert_eq!(receipt["full_conformance"], true);
    assert_eq!(receipt["application_readiness"], "not_assessed");
    assert_eq!(receipt["vectors_sha256"], manifest["vectors_sha256"]);
    assert_eq!(receipt["totals"]["total"], pinned);
    assert_eq!(receipt["totals"]["passed"], pinned);
    assert_eq!(receipt["totals"]["failed"], 0);
    assert_eq!(receipt["totals"]["unrun"], 0);
    assert_eq!(receipt["sets"].as_array().unwrap().len(), 15);
    assert!(stdout.contains("vector manifest: 15 sets"));
    println!("{stdout}");
}

#[test]
fn dayward_vectors_override_selects_the_corpus() {
    // No path argument: the directory comes from DAYWARD_VECTORS.
    let run = |vectors: &Path| {
        let out = Command::new(env!("CARGO_BIN_EXE_dayward-conformance"))
            .env("DAYWARD_REQUIRE_FULL", "1")
            .env("DAYWARD_VECTORS", vectors)
            .env(
                "DAYWARD_VECTOR_MANIFEST",
                spec().join("vector_manifest.json"),
            )
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap())
    };
    let copy = copy_vectors("override");
    let (ok, stdout) = run(&copy);
    assert!(ok, "{stdout}");
    assert!(stdout.contains("TOTAL 342/342"), "{stdout}");
    let _ = std::fs::remove_dir_all(copy.parent().unwrap());
    // The frozen Dayward 0.6 corpus is not wire 0.2: it must not pass as full conformance.
    let (ok, stdout) = run(&spec().join("v0.6/vectors"));
    assert!(!ok, "{stdout}");
}

#[test]
fn every_broken_inventory_is_rejected() {
    let pinned = spec().join("vector_manifest.json");
    for mode in [
        "missing_set",
        "empty_set",
        "partial_set",
        "duplicate_case",
        "duplicate_set",
        "unknown_set",
        "missing_manifest",
        "failing_case",
    ] {
        let vectors = copy_vectors(mode);
        let path = vectors.join("one_scan.json");
        let mut document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut manifest = pinned.clone();
        match mode {
            "missing_set" => std::fs::remove_file(&path).unwrap(),
            "empty_set" => document["cases"] = Value::Array(vec![]),
            "partial_set" => document["cases"].as_array_mut().unwrap().truncate(6),
            "duplicate_case" => {
                let first = document["cases"][0].clone();
                document["cases"].as_array_mut().unwrap().push(first);
            }
            "duplicate_set" => std::fs::copy(&path, vectors.join("duplicate.json"))
                .map(|_| ())
                .unwrap(),
            "unknown_set" => std::fs::write(
                vectors.join("future.json"),
                r#"{"vector_set":"future","cases":[{"name":"required"}]}"#,
            )
            .unwrap(),
            "missing_manifest" => manifest = vectors.join("absent_manifest.json"),
            // A wrong expected output: the manifest check alone would also catch the
            // edited file, so this asserts the case itself fails too.
            "failing_case" => document["cases"][0]["mailbox_id_hex"] = "0".repeat(64).into(),
            _ => unreachable!(),
        }
        if matches!(
            mode,
            "empty_set" | "partial_set" | "duplicate_case" | "failing_case"
        ) {
            std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        }
        let (ok, receipt, stdout) = gate(&vectors, &manifest);
        assert!(!ok, "{mode} accepted:\n{stdout}");
        assert_eq!(receipt["full_conformance"], false, "{mode}");
        if mode == "failing_case" {
            assert!(receipt["totals"]["failed"].as_u64().unwrap() >= 1, "{mode}");
        }
        let _ = std::fs::remove_dir_all(vectors.parent().unwrap());
    }
}
