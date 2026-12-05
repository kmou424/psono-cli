use std::{fs, io::Write, process::Stdio, sync::Barrier, thread, time::Duration};

use serde_json::{Value, json};

#[path = "cache/fixture.rs"]
mod fixture;

use fixture::*;

#[test]
fn warm_reads_make_no_http_requests_and_do_not_store_a_session() {
    let mock = Mock::start();
    let list = mock.json(&["list", "--json"]);
    assert_eq!(list.as_array().unwrap().len(), 4);
    assert_eq!(list[2]["metadata"]["passkey_rp_id"], "example.org");
    assert!(list[2]["metadata"].get("passkey_private_key").is_none());
    assert!(list[2].get("key").is_none());
    mock.expect(&[LOGIN, STORES, TREE, SHARE, PASSKEY]);
    assert!(success(mock.run(&["get", "Alpha"])) == b"example-alpha\n");
    mock.expect(&[LOGIN, ALPHA]);
    assert!(success(mock.run(&["get", "Environment", "-f", "env:MOCK_MODE"])) == b"example-mode\n");
    mock.expect(&[LOGIN, ENVIRONMENT]);
    let live_tree = mock.json(&[
        "--no-cache",
        "tree",
        "--folder",
        "/Te",
        "--depth",
        "0",
        "--json",
    ]);
    mock.expect(&INDEX);
    let tree = mock.json(&["tree", "--folder", "/Te", "--depth", "0", "--json"]);
    assert_eq!(live_tree, tree);
    assert_eq!(tree[0]["name"], "Team");
    assert_eq!(tree[0]["share"], true);
    assert_eq!(tree[0]["item_count"], 3);
    assert_eq!(tree[0]["children"], json!([]));
    assert_eq!(tree[1]["name"], "Test");
    assert_eq!(mock.json(&["list", "--json"]), list);
    let search = mock.json(&["search", "TEAM", "--json"]);
    assert_eq!(search.as_array().unwrap().len(), 3);
    assert_eq!(search[1]["path"], "Team/Applications");
    assert!(search[1].get("metadata").is_none());
    assert!(success(mock.run(&["bearer", "alpha"])) == b"Bearer example-alpha\n");
    let totp = success(mock.run(&["totp", "Alpha"]));
    assert!(totp.len() == 7 && totp[..6].iter().all(u8::is_ascii_digit));
    #[cfg(unix)]
    success(mock.run(&[
        "--offline",
        "run",
        "--env-secret",
        "Environment",
        "--map",
        "MOCK_USER=Alpha:username",
        "--",
        "sh",
        "-c",
        "test \"$MOCK_MODE\" = example-mode && test \"$MOCK_USER\" = example-user",
    ]));
    mock.expect(&[]);

    let snapshot = mock.snapshot();
    let keys: Vec<_> = snapshot
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "api_key_id",
            "entries",
            "secrets",
            "server_url",
            "synced_at",
            "tree",
            "version"
        ]
    );
    assert_eq!(snapshot["server_url"], mock.url);
    assert_eq!(snapshot["api_key_id"], ID);
    assert!(
        snapshot["entries"][0]["key"]
            .as_str()
            .is_some_and(|key| key.len() == 64)
    );
    let bytes = fs::read_to_string(mock.path(ID)).unwrap();
    for sensitive in [
        TOKEN,
        "example-alpha",
        "example-mode",
        "example-user",
        &mock.url,
    ] {
        assert!(!bytes.contains(sensitive));
    }
    assert_eq!(mock.dir().read_dir().unwrap().count(), 2);
}

#[test]
fn index_and_individual_secrets_expire_independently() {
    let mock = Mock::start();
    mock.json(&["sync", "--full", "--json"]);
    mock.expect(&[
        LOGIN,
        STORES,
        TREE,
        SHARE,
        ALPHA,
        BETA,
        PASSKEY,
        ENVIRONMENT,
    ]);
    mock.update_snapshot(|snapshot| snapshot["secrets"]["alpha"]["cached_at"] = json!(OLD));
    mock.change(|state| {
        state.secrets.get_mut("alpha").unwrap()["website_password_password"] = json!("updated")
    });
    let index_time = mock.snapshot()["synced_at"].clone();
    assert!(success(mock.run(&["--offline", "get", "Alpha"])) == b"example-alpha\n");
    mock.expect(&[]);
    assert!(success(mock.run(&["get", "Alpha"])) == b"updated\n");
    mock.expect(&[LOGIN, ALPHA]);
    assert_eq!(mock.snapshot()["synced_at"], index_time);
    assert_ne!(mock.snapshot()["secrets"]["alpha"]["cached_at"], OLD);
    let hot_at = mock.snapshot()["secrets"]["beta"]["cached_at"].clone();

    mock.update_snapshot(|snapshot| snapshot["synced_at"] = json!(OLD));
    assert_eq!(mock.json(&["cache", "status", "--json"])["fresh"], false);
    assert!(success(mock.run(&["--offline", "get", "Beta"])) == b"example-beta\n");
    mock.json(&["--offline", "tree", "--json"]);
    mock.expect(&[]);
    assert!(success(mock.run(&["get", "Beta"])) == b"example-beta\n");
    mock.expect(&INDEX);
    let refreshed = mock.snapshot();
    assert_ne!(refreshed["synced_at"], OLD);
    assert_eq!(refreshed["secrets"]["beta"]["cached_at"], hot_at);
}

#[test]
fn a_cached_target_miss_refreshes_once_and_a_live_target_miss_does_not_repeat() {
    let mock = Mock::start();
    mock.json(&["search", "example.org", "--json"]);
    mock.expect(&INDEX);
    mock.change(|state| {
        state.root["items"].as_array_mut().unwrap().push(item(
            "Gamma",
            "gamma",
            "website_password",
        ));
        state.secrets.insert(
            "gamma".into(),
            json!({"website_password_password":"example-gamma"}),
        );
    });
    failure(
        mock.run(&["--offline", "get", "Gamma"]),
        "entry not found in offline cache",
    );
    mock.expect(&[]);
    assert!(success(mock.run(&["get", "Gamma"])) == b"example-gamma\n");
    mock.expect(&[LOGIN, STORES, TREE, SHARE, "GET /server/secret/gamma/"]);
    failure(mock.run(&["get", "Missing"]), "entry not found");
    mock.expect(&INDEX);
    success(mock.run(&["cache", "clear"]));
    failure(mock.run(&["get", "Missing"]), "entry not found");
    mock.expect(&INDEX);
}

#[cfg(unix)]
#[test]
fn run_reuses_one_login_on_secret_misses_and_index_refresh() {
    let mock = Mock::start();
    mock.json(&["search", "example.org", "--json"]);
    mock.expect(&INDEX);
    mock.change(|state| {
        let shared = state.share["folders"][0]["items"].as_array_mut().unwrap();
        shared[1]["name"] = json!("Previous Environment");
        shared.push(item("Environment", "new-env", "environment_variables"));
        state.secrets.insert(
            "new-env".into(),
            json!({"environment_variables_variables":[{"key":"MOCK_MODE","value":"new-mode"}]}),
        );
        state.root["items"].as_array_mut().unwrap().push(item(
            "Gamma",
            "gamma",
            "website_password",
        ));
        state.secrets.insert(
            "gamma".into(),
            json!({"website_password_password":"example-gamma"}),
        );
    });
    success(mock.run(&[
        "run",
        "--env-secret",
        "Environment",
        "--map",
        "FIRST=Gamma",
        "--map",
        "SECOND=Gamma",
        "--",
        "sh",
        "-c",
        "test \"$MOCK_MODE\" = new-mode && test \"$FIRST\" = example-gamma && test \"$SECOND\" = \"$FIRST\"",
    ]));
    mock.expect(&[
        LOGIN,
        STORES,
        TREE,
        SHARE,
        "GET /server/secret/new-env/",
        "GET /server/secret/gamma/",
    ]);
    failure(
        mock.run(&[
            "run",
            "--map",
            "FIRST=Alpha",
            "--map",
            "SECOND=Missing",
            "--",
            "sh",
            "-c",
            "exit 7",
        ]),
        "entry not found",
    );
    mock.expect(&INDEX);
}

#[test]
fn no_cache_bypasses_storage_and_offline_cannot_contact_the_server() {
    let mock = Mock::start();
    failure(
        mock.run(&["--offline", "list"]),
        "offline cache does not exist",
    );
    assert!(!mock.dir().exists());
    for args in [
        &["--offline", "--no-cache", "get", "Alpha"][..],
        &["--offline", "--cache-ttl", "0s", "get", "Alpha"],
        &["--offline", "sync"],
        &["--offline", "export", "--format", "psono-json"],
        &["--offline", "folder", "create", "New"],
        &["--offline", "share", "list"],
        &["--offline", "api-key", "list"],
        &["--offline", "cache", "clear", "--all"],
        &["--offline", "server", "info", "--server-url", &mock.url],
    ] {
        failure(mock.run(args), "--offline");
    }
    for value in ["-1", "-5m", "1w", "18446744073709551615d"] {
        let result = mock.run(&["--cache-ttl", value, "search", "x"]);
        assert_eq!(result.status.code(), Some(2));
        failure(result, "cache-ttl");
    }
    mock.expect(&[]);

    for args in [
        &["--no-cache", "search", "x", "--json"][..],
        &["--cache-ttl", "0", "search", "x", "--json"],
        &["--cache-ttl", "0s", "search", "x", "--json"],
    ] {
        mock.json(args);
        mock.expect(&INDEX);
    }
    assert!(!mock.dir().exists());
    mock.json(&["search", "x", "--json"]);
    mock.expect(&INDEX);
    failure(
        mock.run(&["--offline", "get", "Alpha"]),
        "secret is not available in offline cache",
    );
    let before = fs::read(mock.path(ID)).unwrap();
    for flag in ["1", "true"] {
        json_output(
            mock.command(Some(ID))
                .env("PSONO_NO_CACHE", flag)
                .args(["search", "x", "--json"])
                .output()
                .unwrap(),
        );
        mock.expect(&INDEX);
        failure(
            mock.command(Some(ID))
                .env("PSONO_NO_CACHE", flag)
                .args(["--offline", "search", "x"])
                .output()
                .unwrap(),
            "--offline",
        );
    }
    mock.expect(&[]);
    assert!(fs::read(mock.path(ID)).unwrap() == before);
}

#[test]
fn sync_refreshes_hot_secrets_prunes_deleted_ids_and_fetches_all_when_requested() {
    let mock = Mock::start();
    let first = mock.json(&["sync", "--json"]);
    assert_eq!(first["entries"], 4);
    assert_eq!(first["secrets_cached"], 0);
    assert_eq!(first["full"], false);
    assert!(first["synced_at"].is_string() && first["elapsed_ms"].is_u64());
    mock.expect(&INDEX);
    assert!(success(mock.run(&["get", "Alpha"])) == b"example-alpha\n");
    assert!(success(mock.run(&["get", "Beta"])) == b"example-beta\n");
    mock.expect(&[LOGIN, ALPHA, LOGIN, BETA]);
    mock.change(|state| {
        state.root["items"][0]["deleted"] = json!(true);
        state.secrets.get_mut("beta").unwrap()["website_password_password"] = json!("new-beta");
    });
    let hot = mock.json(&["sync", "--json"]);
    assert_eq!(hot["entries"], 3);
    assert_eq!(hot["secrets_cached"], 1);
    assert_eq!(hot["full"], false);
    mock.expect(&[LOGIN, STORES, TREE, SHARE, BETA]);
    assert!(mock.snapshot()["secrets"].get("alpha").is_none());
    failure(
        mock.run(&["--offline", "get", "Alpha"]),
        "entry not found in offline cache",
    );
    assert!(success(mock.run(&["--offline", "get", "Beta"])) == b"new-beta\n");
    mock.expect(&[]);
    let full = mock.json(&["sync", "--full", "--json"]);
    assert_eq!(full["entries"], 3);
    assert_eq!(full["secrets_cached"], 3);
    assert_eq!(full["full"], true);
    mock.expect(&[LOGIN, STORES, TREE, SHARE, BETA, PASSKEY, ENVIRONMENT]);
    assert_eq!(
        mock.json(&["--offline", "list", "--json"])
            .as_array()
            .unwrap()
            .len(),
        3
    );
    mock.expect(&[]);
}

#[test]
fn kind_change_prunes_hot_data_until_the_new_kind_is_fetched() {
    let mock = Mock::start();
    success(mock.run(&["get", "Alpha"]));
    success(mock.run(&["get", "Beta"]));
    mock.expect(&[LOGIN, STORES, TREE, SHARE, ALPHA, LOGIN, BETA]);
    mock.change(|state| {
        state.root["items"][0]["type"] = json!("passkey");
        state.secrets.insert(
            "alpha".into(),
            json!({"passkey_rp_id":"new.example.org","passkey_private_key":"fixture-only"}),
        );
    });
    let summary = mock.json(&["sync", "--json"]);
    assert_eq!(summary["entries"], 4);
    assert_eq!(summary["secrets_cached"], 1);
    mock.expect(&[LOGIN, STORES, TREE, SHARE, BETA]);
    let snapshot = mock.snapshot();
    assert!(snapshot["secrets"].get("alpha").is_none());
    assert_eq!(snapshot["secrets"]["beta"]["kind"], "website_password");
    failure(
        mock.run(&["--offline", "get", "Alpha", "-f", "json"]),
        "secret is not available in offline cache",
    );
    assert_eq!(
        mock.json(&["get", "Alpha", "-f", "json"]),
        json!({"passkey_rp_id":"new.example.org"})
    );
    mock.expect(&[LOGIN, ALPHA]);
    assert_eq!(mock.snapshot()["secrets"]["alpha"]["kind"], "passkey");
}

#[test]
fn cache_hits_require_matching_kind_and_filter_passkey_payloads() {
    let mock = Mock::start();
    mock.json(&["sync", "--full", "--json"]);
    mock.expect(&[
        LOGIN,
        STORES,
        TREE,
        SHARE,
        ALPHA,
        BETA,
        PASSKEY,
        ENVIRONMENT,
    ]);
    mock.update_snapshot(|snapshot| {
        snapshot["secrets"]["alpha"]["kind"] = json!("note");
        snapshot["secrets"]["passkey"]["data"]["passkey_private_key"] = json!("fixture-only");
    });
    failure(
        mock.run(&["--offline", "get", "Alpha"]),
        "secret is not available in offline cache",
    );
    assert_eq!(
        mock.json(&["--offline", "get", "Passkey", "-f", "json"]),
        json!({"passkey_rp_id":"example.org"})
    );
    let list = mock.json(&["--offline", "list", "--json"]);
    assert_eq!(list[2]["metadata"], json!({"passkey_rp_id":"example.org"}));
    mock.expect(&[]);
    assert!(success(mock.run(&["get", "Alpha"])) == b"example-alpha\n");
    mock.expect(&[LOGIN, ALPHA]);
    assert_eq!(
        mock.snapshot()["secrets"]["alpha"]["kind"],
        "website_password"
    );
}

#[test]
fn corrupt_version_mismatched_and_tampered_files_recover_only_online() {
    let mock = Mock::start();
    mock.json(&["search", "x", "--json"]);
    mock.expect(&INDEX);
    let path = mock.path(ID);
    for failure_mode in ["malformed", "version", "tampered"] {
        let raw = fs::read(&path).unwrap();
        let mut envelope: Value = serde_json::from_slice(&raw).unwrap();
        let bytes = match failure_mode {
            "malformed" => b"this is not JSON".to_vec(),
            "version" => {
                envelope["version"] = json!(99);
                serde_json::to_vec(&envelope).unwrap()
            }
            "tampered" => {
                let mut ciphertext = envelope["text"].as_str().unwrap().to_owned();
                let bad = if ciphertext.starts_with('0') {
                    "1"
                } else {
                    "0"
                };
                ciphertext.replace_range(..1, bad);
                envelope["text"] = json!(ciphertext);
                serde_json::to_vec(&envelope).unwrap()
            }
            _ => unreachable!(),
        };
        fs::write(&path, &bytes).unwrap();
        failure(mock.run(&["--offline", "list"]), "cannot use offline cache");
        mock.expect(&[]);
        assert!(fs::read(&path).unwrap() == bytes);
        mock.json(&["search", "x", "--json"]);
        mock.expect(&INDEX);
        assert!(fs::read(&path).unwrap() != bytes);
        assert_eq!(mock.json(&["cache", "status", "--json"])["fresh"], true);
        mock.expect(&[]);
    }
}

#[test]
fn tree_miss_repairs_an_index_without_tree_and_keeps_hot_secrets() {
    let mock = Mock::start();
    success(mock.run(&["get", "Alpha"]));
    mock.expect(&[LOGIN, STORES, TREE, SHARE, ALPHA]);
    mock.update_snapshot(|snapshot| snapshot["tree"] = Value::Null);
    failure(
        mock.run(&["--offline", "tree"]),
        "directory tree is not available in offline cache",
    );
    assert!(success(mock.run(&["--offline", "get", "Alpha"])) == b"example-alpha\n");
    mock.expect(&[]);
    assert_eq!(
        mock.json(&["tree", "--folder", "Team/Ap", "--json"])[0]["name"],
        "Applications"
    );
    mock.expect(&INDEX);
    assert!(success(mock.run(&["get", "Alpha"])) == b"example-alpha\n");
    mock.expect(&[]);
}

#[test]
fn cache_status_and_clear_are_local_and_namespaced() {
    let mock = Mock::start();
    let path = mock.path(ID);
    let status = mock.json(&["cache", "status", "--json"]);
    assert_eq!(
        status,
        json!({
            "exists":false, "path":path, "size_bytes":0, "synced_at":null,
            "entries":0, "secrets_cached":0, "ttl_seconds":86400, "fresh":false
        })
    );
    assert!(!mock.dir().exists());
    let from_stdin = json!({
        "server_url":mock.url,"api_key_id":ID,
        "api_key_secret_key":hex::encode(API_KEY),"api_key_private_key":hex::encode(SIGNING)
    })
    .to_string();
    let mut child = mock
        .command(None)
        .args(["--credentials-stdin", "get", "Alpha"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(from_stdin.as_bytes())
        .unwrap();
    assert!(success(child.wait_with_output().unwrap()) == b"example-alpha\n");
    mock.expect(&[LOGIN, STORES, TREE, SHARE, ALPHA]);
    let output = mock
        .command(Some(ID))
        .env("PSONO_CACHE_TTL", "10m")
        .args(["cache", "status", "--json"])
        .output()
        .unwrap();
    let status = json_output(output);
    assert_eq!(
        status,
        json!({
            "exists":true, "path":path, "size_bytes":path.metadata().unwrap().len(),
            "synced_at":mock.snapshot()["synced_at"], "entries":4, "secrets_cached":1,
            "ttl_seconds":600, "fresh":true
        })
    );
    let second_path = mock.path("second-key");
    let result = mock
        .command(None)
        .args([
            "--server-url",
            &mock.url,
            "--api-key-id",
            "second-key",
            "--api-key-private-key",
            &hex::encode(SIGNING),
            "--api-key-secret-key",
            &hex::encode(API_KEY),
            "sync",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(json_output(result)["secrets_cached"], 0);
    mock.expect(&INDEX);
    success(mock.run(&["cache", "clear"]));
    assert!(!path.exists());
    assert!(second_path.exists());
    assert!(path.with_extension("lock").exists());
    assert_eq!(mock.json(&["cache", "status", "--json"])["exists"], false);
    let unrelated = [
        "unrelated.txt".to_owned(),
        "foreign.cache".to_owned(),
        "f".repeat(31) + ".cache",
        "g".repeat(32) + ".cache",
        "c".repeat(33) + ".cache",
        "D".repeat(32) + ".cache",
        "e".repeat(32) + ".LOCK",
    ];
    for name in &unrelated {
        fs::write(mock.dir().join(name), b"untouched").unwrap();
    }
    let directory = mock.dir().join("a".repeat(32) + ".cache");
    fs::create_dir(&directory).unwrap();
    success(
        mock.command(None)
            .args(["cache", "clear", "--all"])
            .output()
            .unwrap(),
    );
    assert!(!second_path.exists());
    for name in unrelated {
        assert!(fs::read(mock.dir().join(name)).unwrap() == b"untouched");
    }
    assert!(directory.is_dir());
    assert!(!directory.with_extension("lock").exists());
    mock.expect(&[]);
}

#[cfg(unix)]
#[test]
fn clear_all_waits_for_a_first_publication_under_an_existing_lock() {
    use std::{os::unix::fs::DirBuilderExt, time::Instant};

    let mock = Mock::start();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(mock.dir())
        .unwrap();
    let path = mock.path(ID);
    let lock = tempfile::NamedTempFile::new_in(mock.dir())
        .unwrap()
        .persist_noclobber(path.with_extension("lock"))
        .unwrap();
    lock.lock().unwrap();
    assert!(!path.exists());
    let mut child = mock
        .command(None)
        .args(["cache", "clear", "--all"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_millis(100);
    while Instant::now() < until {
        assert!(
            child.try_wait().unwrap().is_none(),
            "clear returned before cache publication"
        );
        thread::sleep(Duration::from_millis(5));
    }
    tempfile::NamedTempFile::new_in(mock.dir())
        .unwrap()
        .persist(&path)
        .unwrap();
    drop(lock);
    assert_eq!(
        success(child.wait_with_output().unwrap()),
        b"Removed 1 cache file(s).\n"
    );
    assert!(!path.exists());
    assert!(path.with_extension("lock").is_file());
    mock.expect(&[]);
}

#[test]
fn live_writes_invalidate_even_when_disabled_but_live_queries_do_not() {
    let mock = Mock::start();
    mock.json(&["search", "x", "--json"]);
    mock.expect(&INDEX);
    let before = fs::read(mock.path(ID)).unwrap();
    mock.json(&["export", "--format", "psono-json"]);
    mock.expect(&[
        LOGIN,
        STORES,
        TREE,
        SHARE,
        ALPHA,
        BETA,
        PASSKEY,
        ENVIRONMENT,
    ]);
    mock.json(&["share", "list", "--json"]);
    mock.json(&["api-key", "list", "--json"]);
    mock.expect(&[LOGIN, "GET /server/share/", LOGIN, "GET /server/api-key/"]);
    assert!(fs::read(mock.path(ID)).unwrap() == before);
    success(mock.run(&["--no-cache", "folder", "create", "New"]));
    mock.expect(&[LOGIN, STORES, TREE, SHARE, TREE, "POST /server/datastore/"]);
    assert!(!mock.path(ID).exists());
    failure(
        mock.run(&["--offline", "tree"]),
        "offline cache does not exist",
    );
    assert_eq!(
        mock.json(&["tree", "--folder", "New", "--json"])[0]["name"],
        "New"
    );
    mock.expect(&INDEX);
}

#[test]
fn cache_invalidation_failure_distinguishes_successful_and_failed_mutations() {
    let mock = Mock::start();
    mock.json(&["search", "x", "--json"]);
    mock.expect(&INDEX);
    let path = mock.path(ID);
    let lock = path.with_extension("lock");
    fs::rename(&lock, path.with_extension("old-lock")).unwrap();
    fs::create_dir(&lock).unwrap();

    let result = mock.run(&["--no-cache", "folder", "create", "New"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&result.stderr).contains("Warning:"));
    failure(
        result,
        "vault mutation succeeded, but could not invalidate API key cache",
    );
    mock.expect(&[LOGIN, STORES, TREE, SHARE, TREE, "POST /server/datastore/"]);
    assert!(path.is_file());

    let result = mock.run(&["folder", "rename", "Missing", "New"]);
    assert_eq!(result.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("Warning: could not invalidate API key cache"));
    assert!(!stderr.contains("vault mutation succeeded"));
    failure(result, "Error: folder not found");
    mock.expect(&INDEX);
}

#[test]
fn five_parallel_invocations_share_one_cold_and_one_expired_refresh() {
    let mock = Mock::start();
    mock.change(|state| state.delay = Duration::from_millis(150));
    let parallel = || {
        let barrier = Barrier::new(5);
        thread::scope(|scope| {
            for _ in 0..5 {
                let mut command = mock.command(Some(ID));
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    assert!(
                        success(command.args(["get", "Alpha"]).output().unwrap())
                            == b"example-alpha\n"
                    );
                });
            }
        });
    };
    parallel();
    mock.expect(&[LOGIN, STORES, TREE, SHARE, ALPHA]);
    mock.update_snapshot(|snapshot| {
        snapshot["synced_at"] = json!(OLD);
        snapshot["secrets"]["alpha"]["cached_at"] = json!(OLD);
    });
    parallel();
    mock.expect(&[LOGIN, STORES, TREE, SHARE, ALPHA]);
}
