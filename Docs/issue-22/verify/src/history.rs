//! Check the history catalogue independently of the newer case-record format.
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Component, Path, PathBuf},
};

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn source_paths(root: &Path, dir: &Path, paths: &mut HashSet<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if root == dir && !(name.starts_with("case-") || name.starts_with("issue22")) {
            continue;
        }
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            source_paths(root, &path, paths);
        } else {
            assert!(kind.is_file() && paths.insert(path.strip_prefix(root).unwrap().to_owned()));
        }
    }
}

pub fn verify(included: &HashSet<&str>) {
    let source = std::env::var_os("ISSUE22_ORIGINALS").map(PathBuf::from);
    let mut originals = HashSet::new();
    if let Some(root) = &source {
        source_paths(root, root, &mut originals);
    }
    let private = Regex::new(concat!(
        r"(?i)(?:\b\d{1,3}(?:\.\d{1,3}){3}\b|/(?:Users|home|private|root|tmp|var|opt)/|",
        r"(?:mysql|amqps?|redis|ssh|postgres(?:ql)?)://|-----BEGIN [^\n]*PRIVATE KEY|",
        r"\b(?:gh[pousr]_|github_pat_)\w+|\beyJ[\w-]+\.[\w-]+\.[\w-]+|",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}\b|[a-z0-9+/]{110,})"
    ))
    .unwrap();
    let mut seen = HashSet::new();
    let index = super::load("history/index.json");
    let batches = index.as_array().unwrap();
    assert_eq!(batches.len(), 14);
    for batch in batches {
        let filename = batch["file"].as_str().unwrap();
        assert!(!filename.contains('/') && filename.ends_with(".jsonl"));
        let file = format!("history/{filename}");
        assert!(included.contains(file.as_str()));
        let data = fs::read_to_string(&file).unwrap();
        let mut counts = BTreeMap::<String, usize>::new();
        for line in data.lines() {
            let row: Value = serde_json::from_str(line).expect(&file);
            let name = row["path"].as_str().unwrap();
            let path = Path::new(name);
            assert!(path.components().all(|p| matches!(p, Component::Normal(_))));
            assert!(
                seen.insert(path.to_owned()) && !private.is_match(name),
                "{file}"
            );
            let n = row["bytes"].as_u64().unwrap();
            let hash = row["source_sha256"].as_str().unwrap();
            assert_eq!(hex::decode(hash).unwrap().len(), 32);
            if let Some(root) = &source {
                assert!(originals.remove(path), "{name}");
                let src = fs::read(root.join(path)).unwrap();
                assert_eq!(n, src.len() as u64);
                assert_eq!(hash, digest(&src), "{name}");
            }
            let mode = row["mode"].as_str().unwrap();
            *counts.entry(mode.to_owned()).or_default() += 1;
            assert_eq!(n == 0, mode == "empty");
            match mode {
                "empty" | "digest-only" => {
                    assert!(row.get("content").is_none() && row.get("content_sha256").is_none());
                    if n == 0 {
                        assert_eq!(hash, digest(&[]));
                    }
                }
                "verbatim" | "sanitized" => {
                    let text = row["content"].as_str().unwrap();
                    assert!(!private.is_match(text), "review redaction of {name}");
                    let content_hash = digest(text.as_bytes());
                    assert_eq!(content_hash, row["content_sha256"], "{name}");
                    assert_eq!(hash == content_hash, mode == "verbatim", "{name}");
                    if mode == "verbatim" {
                        assert_eq!(n, text.len() as u64);
                    }
                    if name.ends_with(".json") {
                        serde_json::from_str::<Value>(text).expect(name);
                    } else if name.ends_with(".jsonl") {
                        for event in text.lines().filter(|l| !l.trim().is_empty()) {
                            serde_json::from_str::<Value>(event).expect(name);
                        }
                    }
                }
                _ => panic!("unexpected mode for {name}"),
            }
        }
        assert_eq!(batch["count"], data.lines().count());
        assert_eq!(batch["modes"], serde_json::to_value(counts).unwrap());
    }
    assert_eq!(seen.len(), 1659);
    assert!(originals.is_empty(), "missing source entries");
    println!(
        "{} historical entries verified. Source directory compared: {}",
        seen.len(),
        source.is_some()
    );
}

/// Keep the original case records intact. Their source hashes describe the
/// original run, while some of the bundled observations are pseudonymized.
pub fn first_run(schema: &Value) {
    const ROOT: &str = "aad331909208";
    let index = super::load(&format!("{ROOT}/index.json"));
    let manifest = super::load(&format!("{ROOT}/run.json"));
    let entries = index["entries"].as_array().unwrap();
    let files = index["files"].as_object().unwrap();
    let mut names = HashSet::new();
    let mut references = HashSet::new();
    assert_eq!(entries.len(), 7);
    for entry in entries {
        let name = entry["path"].as_str().unwrap();
        assert!(names.insert(name));
        let path = format!("{ROOT}/{name}");
        super::check(&path, &entry["sha256"]);
        let row = super::load(&path);
        assert_eq!(row["schema_version"], "aaif-aad-case-record/0.3.1");
        jsonschema::validate(schema, &row).expect(&path);
        let ev = &row["evidence"];
        for item in std::iter::once(ev).chain(ev["sources"].as_array().unwrap()) {
            let hash = item.get("record_sha256").unwrap_or(&item["sha256"]);
            if let Some(uri) = item["uri"].as_str() {
                references.insert(uri.to_owned());
                assert_eq!(hash, &files[uri]["source_sha256"], "{uri}");
            } else {
                let expected = match item["claim"].as_str().unwrap() {
                    "Local source subset" => &manifest["sha256"]["engine.tar.gz"],
                    "Run manifest with individual evidence hashes" => {
                        &files["run.json"]["source_sha256"]
                    }
                    claim => panic!("unexpected source: {claim}"),
                };
                assert_eq!(hash, expected);
            }
        }
    }
    assert_eq!(references.len(), 14);
    assert_eq!(files.len(), references.len());
    for (uri, item) in files {
        let path = item["path"].as_str().unwrap();
        assert!(references.contains(uri));
        assert_eq!(uri == path, item["source_sha256"] == item["content_sha256"]);
        if uri != "run.json" {
            assert_eq!(manifest["sha256"][uri], item["source_sha256"], "{uri}");
        }
        super::check(&format!("{ROOT}/{path}"), &item["content_sha256"]);
    }
    println!(
        "7 early records and 14 published files verified. Original private artifacts excluded."
    );
}

pub fn clock_runs() {
    let mut attempts = HashSet::new();
    for (run, groups) in [
        (
            "chrony-aad221549",
            &["cycleA", "offB", "cycleC", "offD"][..],
        ),
        ("chrony-gate-aad221618", &["cycle", "offB"][..]),
    ] {
        for group in groups {
            let file = format!("clock/{run}/{group}.txt");
            let raw = fs::read_to_string(&file).unwrap();
            let lines: Vec<_> = raw.lines().collect();
            let count = if group.starts_with("cycle") { 7 } else { 10 };
            assert_eq!(lines.len(), count * 3);
            for case in lines.as_chunks::<3>().0 {
                let fields: Vec<_> = case[1].split_whitespace().collect();
                let [id, name, "true", "0", elapsed] = fields[..] else {
                    panic!("{file}")
                };
                assert!(attempts.insert(id.to_owned()));
                assert!(elapsed.strip_suffix("ms").unwrap().parse::<u64>().is_ok());
                let at = |line: &str, event: &str| {
                    line.strip_prefix(&format!("{event} {id} {name} "))
                        .unwrap()
                        .parse::<u64>()
                        .unwrap()
                };
                assert!(at(case[2], "END") >= at(case[0], "BEGIN"));
            }
        }
    }
    assert_eq!(attempts.len(), 51);
    println!("51 historical clock-regression executions checked, including repeats.");
}
