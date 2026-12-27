//! Read only the public evidence subset. Run from the issue-22 directory.
mod history;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fs, path::Path, process::Command};

fn load(path: &str) -> Value {
    serde_json::from_slice(&fs::read(path).expect(path)).expect(path)
}

fn check(file: &str, digest: &Value) {
    let actual = hex::encode(Sha256::digest(fs::read(file).expect(file)));
    assert_eq!(digest, &actual, "{file}");
}

fn records(root: &str, entries: &Value, count: usize, schema: &Value, private: &[&str]) {
    let rows = entries.as_array().unwrap();
    assert_eq!(rows.len(), count);
    let mut paths = HashSet::new();
    let mut excluded = HashSet::new();
    for entry in rows {
        let file = format!("{root}/{}", entry["path"].as_str().unwrap());
        assert!(paths.insert(file.clone()));
        check(&file, &entry["sha256"]);
        let row = load(&file);
        assert_eq!(row["schema_version"], "aaif-aad-case-record/0.3.1");
        jsonschema::validate(schema, &row).expect(&file);
        let ev = &row["evidence"];
        for item in std::iter::once(ev).chain(ev["sources"].as_array().unwrap()) {
            let uri = item["uri"].as_str().unwrap();
            let digest = if item.get("record_sha256").is_some() {
                &item["record_sha256"]
            } else {
                &item["sha256"]
            };
            if private.contains(&uri) {
                assert_eq!(ev["scope"], "private_record");
                excluded.insert(uri.to_owned());
                continue;
            }
            check(&format!("{root}/{uri}"), digest);
        }
    }
    assert_eq!(excluded.len(), private.len());
    println!("{root} {count} records verified. Original non-bundled paths {private:?}");
}

fn timestamps() {
    let root = "aad221501";
    let ts = load("aad221501/timestamps.json");
    let blind = load("aad221501/blinded.json");
    check("aad221501/tsa/cacert.pem", &ts["root_sha256"]);
    check("aad221501/tsa/tsa.crt", &ts["tsa_cert_sha256"]);
    let mut names = HashSet::new();
    for (index, n) in [(&ts, 9), (&blind, 2)] {
        let proofs = index["proofs"].as_array().unwrap();
        assert_eq!(proofs.len(), n);
        for proof in proofs {
            for (key, digest) in [
                ("snapshot", "sha256"),
                ("query", "query_sha256"),
                ("response", "response_sha256"),
            ] {
                check(
                    &format!("{root}/{}", proof[key].as_str().unwrap()),
                    &proof[digest],
                );
            }
            let snapshot = proof["snapshot"].as_str().unwrap();
            assert!(names.insert(snapshot));
            for (flag, path) in [
                ("-queryfile", proof["query"].as_str().unwrap()),
                ("-data", snapshot),
            ] {
                let result = Command::new("openssl")
                    .current_dir(root)
                    .args([
                        "ts",
                        "-verify",
                        "-in",
                        proof["response"].as_str().unwrap(),
                        "-CAfile",
                        "tsa/cacert.pem",
                        "-untrusted",
                        "tsa/tsa.crt",
                        flag,
                        path,
                    ])
                    .output()
                    .expect("OpenSSL with RFC 3161 support");
                assert!(
                    result.status.success(),
                    "{snapshot} {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
        }
    }
    println!(
        "{} RFC 3161 receipts verified against the included trust anchor",
        names.len()
    );
}

fn main() {
    // The package checksum list covers every shipped excerpt. Source manifests
    // retain their original paths and may also describe unpublished artifacts.
    let inventory = fs::read_to_string("SHA256SUMS").unwrap();
    let mut included = HashSet::new();
    for line in inventory.lines() {
        let (hash, file) = line.split_once("  ").unwrap();
        assert!(included.insert(file));
        check(file, &Value::from(hash));
    }
    println!("{} packaged files verified", included.len());
    history::verify(&included);
    let schema = load("aad221501/case-record.schema.json");
    history::first_run(&schema);
    history::clock_runs();
    let index = load("aad221501/index.json");
    check("aad221501/manifest.json", &index["manifest_sha256"]);
    records(
        "aad221501",
        &index["records"],
        6,
        &schema,
        &["engine.tar.gz", "raw/roles.log"],
    );
    let old = load("aad221142/current/index.json");
    records(
        "aad221142",
        &old["entries"],
        16,
        &schema,
        &[
            "engine.tar.gz",
            "local-final.patch",
            "logs/mandates4.log",
            "raw/aad221142_a_1.log",
            "raw/aad221142_finish_3.log",
        ],
    );
    let manifest = load("aad221501/manifest.json");
    let hashes = &manifest["sha256"];
    for (source, target) in [
        (
            "history/issue22-sdk-1142/index.json",
            "aad221142/current/index.json",
        ),
        (
            "history/issue22-sdk-1142/manifest.json",
            "aad221142/current/manifest.json",
        ),
        (
            "history/issue22-aad221419/evidence.sha256",
            "aad221419/evidence.sha256",
        ),
    ] {
        check(target, &hashes[source]);
    }
    for (root, map) in [
        ("aad221501", hashes),
        (
            "aad221142",
            &load("aad221142/current/manifest.json")["files"],
        ),
    ] {
        for (file, hash) in map.as_object().unwrap() {
            let path = format!("{root}/{file}");
            if Path::new(&path).is_file() {
                check(&path, hash);
            }
        }
    }
    let mut names = HashSet::new();
    let mut outages = 0;
    for row in manifest["tests"].as_array().unwrap() {
        let name = row["name"].as_str().unwrap();
        assert!(names.insert(name));
        let file = row["raw"].as_str().unwrap();
        let log = fs::read_to_string(format!("aad221501/{file}")).unwrap();
        let run = row["run"].as_str().unwrap();
        let summary = row["summary"].as_str().unwrap();
        assert!(summary.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;"));
        assert!(log.contains(&format!("{run}:test {name} ...")));
        assert!(log.contains(&format!("{run}:{summary}")));
        if row["authorization_and_witness_paused"].as_bool().unwrap() {
            let prefix = format!("{run}:ISOLATED_DATABASE_SWITCH confirmed_up=");
            let transitions: Vec<_> = log
                .lines()
                .filter_map(|line| line.strip_prefix(&prefix))
                .collect();
            assert_eq!(transitions, ["false", "true"], "{run}");
            outages += 1;
        }
    }
    assert_eq!(names.len(), 33);
    assert_eq!(outages, 11);
    let previous = fs::read_to_string("aad221419/evidence.sha256").unwrap();
    for file in [
        "acceptance.log",
        "controls.log",
        "faults.log",
        "grants.log",
        "nodes.log",
        "sources.sha256",
    ] {
        let hash = previous
            .lines()
            .find_map(|s| s.strip_suffix(&format!("  {file}")))
            .unwrap();
        check(&format!("aad221419/{file}"), &Value::from(hash));
    }
    println!("33 distinct named results verified. Earlier run retained separately.");
    timestamps();
}
