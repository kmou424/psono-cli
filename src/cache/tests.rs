use serde_json::json;
use time::macros::datetime;

use super::*;
use crate::config;

fn config(url: &str, id: &str, secret: u8, private: u8) -> Config {
    Config {
        server_url: config::server_url(url).unwrap(),
        api_key_id: id.to_owned(),
        api_key_secret_key: Zeroizing::new(hex::encode([secret; 32])),
        api_key_private_key: Zeroizing::new(hex::encode([private; 32])),
        no_proxy: true,
    }
}

#[test]
fn ttl_accepts_seconds_and_units_and_rejects_invalid_or_overflowing_values() {
    for (input, seconds) in [
        ("0", 0),
        ("0s", 0),
        ("300", 300),
        ("30s", 30),
        ("10m", 600),
        ("24h", 86_400),
        ("7d", 604_800),
        ("18446744073709551615", u64::MAX),
    ] {
        assert_eq!(duration(input).unwrap().as_secs(), seconds);
    }
    for invalid in ["", "-1", "+1", "4.5h", "1ms", "1w", "s", " 2", "2 ", "2é"] {
        assert!(duration(invalid).unwrap_err().contains("non-negative"));
    }
    for overflow in ["18446744073709551616", "18446744073709551615d"] {
        assert!(duration(overflow).unwrap_err().contains("too large"));
    }
}

#[test]
fn freshness_is_strict_at_the_ttl_boundary() {
    let at = datetime!(2026-12-06 00:00 UTC);
    let second = time::Duration::SECOND;
    let ttl = Duration::from_secs(300);
    assert!(fresh(at, at + 299 * second, ttl));
    assert!(!fresh(at, at + 300 * second, ttl));
    assert!(fresh(at, at - second, ttl));
    assert!(!fresh(at, at, Duration::ZERO));
}

#[test]
fn freshness_accepts_only_small_future_clock_skew() {
    let now = datetime!(2026-12-06 00:00 UTC);
    let ttl = Duration::from_secs(1);
    assert!(fresh(now + time::Duration::seconds(60), now, ttl));
    assert!(!fresh(
        now + time::Duration::seconds(60) + time::Duration::NANOSECOND,
        now,
        ttl
    ));
    assert!(!fresh(now + time::Duration::SECOND, now, Duration::ZERO));
}

#[test]
fn bounded_read_accepts_the_limit_and_reads_only_one_extra_byte_on_overflow() {
    assert_eq!(read_bounded(&b"1234"[..], 4).unwrap(), b"1234");
    let mut input = io::Cursor::new(b"123456789");
    let error = read_bounded(&mut input, 4).unwrap_err();
    assert!(error.is::<CacheTooLarge>());
    assert_eq!(error.to_string(), "cache file exceeds maximum size");
    assert_eq!(input.position(), 5);
    let read_error = read_bounded(io::empty().chain(FailingRead), 4).unwrap_err();
    assert!(!read_error.is::<CacheTooLarge>());
    assert_eq!(read_error.to_string(), "could not read cache file");

    struct FailingRead;
    impl Read for FailingRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("fixture read failed"))
        }
    }
}

#[test]
fn cache_namespace_and_key_bind_to_canonical_server_and_credentials() {
    let original = config("https://EXAMPLE.org/server///", "test-id", 1, 2);
    let equivalent = config("https://example.org:443/server", "test-id", 1, 2);
    let other_server = config("https://example.org/other", "test-id", 1, 2);
    let other_id = config("https://example.org/server", "other-id", 1, 2);
    let other_secret = config("https://example.org/server", "test-id", 3, 2);
    let other_private = config("https://example.org/server", "test-id", 1, 3);
    let key = derive_key(&original).unwrap();
    let id = cache_id(&original);
    assert_eq!(id.len(), 32);
    assert_eq!(cache_id(&equivalent), id);
    assert!(derive_key(&equivalent).unwrap() == key);
    for other in [other_server, other_id] {
        assert_ne!(cache_id(&other), id);
        assert!(derive_key(&other).unwrap() != key);
    }
    for other in [other_private, other_secret] {
        assert_eq!(cache_id(&other), id);
        assert!(derive_key(&other).unwrap() != key);
    }
}

#[test]
fn encrypted_snapshot_round_trips_without_exposing_its_contents() {
    let config = config("https://example.org/server", "test-id", 1, 2);
    let key = derive_key(&config).unwrap();
    let mut root =
        json!({"name":"leaf","path":"fixture","share":false,"item_count":1,"children":[]});
    for _ in 0..128 {
        root = json!({"name":"root","path":"","share":false,"item_count":1,"children":[root]});
    }
    let tree = serde_json::from_value(json!([root])).unwrap();
    let mut snapshot = Snapshot::new(
        &config,
        vec![Entry {
            name: "fixture name".to_owned(),
            secret_id: "test-secret".to_owned(),
            kind: "website_password".to_owned(),
            path: "test folder".to_owned(),
            urlfilter: "test-filter.example.org".to_owned(),
            key: Zeroizing::new(hex::encode([4; 32])),
            metadata: Data::new(),
        }],
        tree,
        None,
    );
    snapshot.secrets.insert(
        "test-secret".into(),
        CachedSecret {
            cached_at: snapshot.synced_at + time::Duration::SECOND,
            kind: "website_password".to_owned(),
            data: Data::from_iter([(
                "website_password_password".into(),
                json!("fixture-password"),
            )]),
        },
    );
    let bytes = encode(&snapshot, &key).unwrap();
    let outer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(outer.as_object().unwrap().len(), 3);
    assert_eq!(outer["version"], 1);
    assert_eq!(outer["nonce"].as_str().unwrap().len(), 48);
    assert!(
        !String::from_utf8(bytes.clone())
            .unwrap()
            .contains("fixture-password")
    );
    let decoded = decode(&bytes, &config, &key).unwrap();
    assert_eq!(decoded.synced_at, snapshot.synced_at);
    let entries = decoded.entries();
    assert_eq!(entries[0].name, "fixture name");
    assert_eq!(entries[0].secret_id, "test-secret");
    assert_eq!(entries[0].kind, "website_password");
    assert_eq!(entries[0].path, "test folder");
    assert_eq!(entries[0].urlfilter, "test-filter.example.org");
    assert!(entries[0].key.as_str() == hex::encode([4; 32]));
    assert!(decoded.tree.is_some());
    assert_eq!(
        decoded.secrets["test-secret"].cached_at,
        snapshot.secrets["test-secret"].cached_at
    );
    assert_eq!(decoded.secrets["test-secret"].kind, "website_password");
    assert!(decoded.secrets["test-secret"].data["website_password_password"] == "fixture-password");
}

#[test]
fn rejects_tampered_ciphertext_unknown_versions_and_mismatched_identity() {
    let config = config("https://example.org/server", "test-id", 1, 2);
    let key = derive_key(&config).unwrap();
    let mut snapshot = Snapshot::new(&config, Vec::new(), Vec::new(), None);
    let bytes = encode(&snapshot, &key).unwrap();
    let mut envelope: Envelope = serde_json::from_slice(&bytes).unwrap();
    let replacement = if envelope.encrypted.text.starts_with('0') {
        "1"
    } else {
        "0"
    };
    envelope.encrypted.text.replace_range(..1, replacement);
    assert!(decode(&serde_json::to_vec(&envelope).unwrap(), &config, &key).is_err());
    assert!(decode(&bytes, &config, &Key::new([0; 32])).is_err());
    envelope.version = 2;
    assert!(
        decode(&serde_json::to_vec(&envelope).unwrap(), &config, &key)
            .err()
            .unwrap()
            .to_string()
            .contains("file version")
    );
    snapshot.version = 2;
    assert!(
        decode(&encode(&snapshot, &key).unwrap(), &config, &key)
            .err()
            .unwrap()
            .to_string()
            .contains("data version")
    );
    snapshot.version = VERSION;
    snapshot.server_url.push_str("/other");
    assert!(decode(&encode(&snapshot, &key).unwrap(), &config, &key).is_err());
    snapshot.server_url = config.server_url.to_string();
    snapshot.api_key_id.push_str("-other");
    assert!(decode(&encode(&snapshot, &key).unwrap(), &config, &key).is_err());
}

#[cfg(unix)]
#[test]
fn checks_private_modes_and_rejects_unsafe_directory_lock_and_cache_paths() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let config = config("https://example.org/server", "test-id", 1, 2);
    let key = derive_key(&config).unwrap();
    let path = temp.path().join("cache");
    let store = Store::in_dir(&path, &config);
    let lock_path = store.path.with_extension("lock");
    let snapshot = Snapshot::new(&config, Vec::new(), Vec::new(), None);
    {
        let lock = store.lock(true).unwrap().unwrap();
        lock.save(&snapshot, &key).unwrap();
    }
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o700);
    assert_eq!(mode(&lock_path), 0o600);
    assert_eq!(mode(store.path()), 0o600);
    let directory_link = temp.path().join("linked-cache");
    symlink(&path, &directory_link).unwrap();
    assert!(Store::in_dir(&directory_link, &config).lock(true).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(store.lock(true).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(store.lock(true).is_err());
    fs::remove_file(&lock_path).unwrap();
    symlink(store.path(), &lock_path).unwrap();
    assert!(store.lock(true).is_err());
    fs::remove_file(&lock_path).unwrap();
    let lock = store.lock(true).unwrap().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o660)).unwrap();
    assert!(lock.load(&config, &key, true).is_err());
    assert!(lock.save(&snapshot, &key).is_err());
    fs::remove_file(store.path()).unwrap();
    symlink(&lock_path, store.path()).unwrap();
    assert!(lock.load(&config, &key, true).is_err());
    assert!(lock.save(&snapshot, &key).is_err());
    assert!(lock.clear().is_err());
}
