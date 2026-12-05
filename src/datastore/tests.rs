use serde_json::json;

use super::*;
use crate::entry::{Field, field};

#[test]
fn share_index_rebuilds_paths_without_crossing_share_or_deleted_boundaries() {
    let mut tree: Tree = serde_json::from_value(json!({
        "id": "root",
        "share_index": {"stale": {}},
        "folders": [
            {
                "id": "mount", "share_id": "shared", "share_secret_key": "fixture-key",
                "folders": [{"id": "hidden", "share_id": "other", "share_secret_key": "fixture-hidden"}]
            },
            {"id": "parent", "items": [
                {"id": "item", "share_id": "shared", "share_secret_key": "fixture-key"},
                {"id": "deleted-item", "deleted": true, "share_id": "other", "share_secret_key": "fixture-hidden"}
            ], "folders": [{"id": "incomplete", "share_id": "missing-key"}]},
            {"id": "deleted-parent", "deleted": true, "folders": [
                {"id": "deleted-child", "share_id": "other", "share_secret_key": "fixture-hidden"}
            ]}
        ]
    }))
    .unwrap();

    tree.sync_share_index().unwrap();
    assert!(
        tree.extra["share_index"]
            == json!({"shared": {"secret_key": "fixture-key", "paths": [["mount"], ["parent", "item"]]}})
    );
}

#[test]
fn share_index_disappears_when_the_last_pointer_is_removed() {
    let mut tree: Tree = serde_json::from_value(json!({
        "folders": [{"id": "mount", "share_id": "share", "share_secret_key": "fixture-key"}],
        "metadata": true
    }))
    .unwrap();
    tree.sync_share_index().unwrap();
    assert!(tree.extra.contains_key("share_index"));

    tree.folders.clear();
    tree.sync_share_index().unwrap();
    let saved = serde_json::to_value(tree).unwrap();
    assert!(saved == json!({"metadata": true}));
}

#[test]
fn walks_nested_folders_and_shares_without_listing_deleted_entries() {
    let key = "42".repeat(32);
    let tree = serde_json::from_value(json!({
        "items": [{"name": "Root", "secret_id": "root", "secret_key": key}],
        "folders": [
            {"deleted": true, "share_id": "never", "share_secret_key": key},
            {"name": "Team", "folders": [
                {"name": "Project", "share_id": "first", "share_secret_key": key}
            ]}
        ]
    }))
    .unwrap();
    let mut seen = Vec::new();
    let entries = Walker::new(|id: &str, key: &Key| {
        seen.push(id.to_owned());
        assert_eq!(**key, [0x42; 32]);
        let tree = match id {
            "first" => json!({
                "items": [{"deleted": true}],
                "folders": [{"name": "Nested", "share_id": "second", "share_secret_key": "42".repeat(32)}]
            }),
            "second" => json!({
                "items": [{
                    "name": "Account", "secret_id": "visible", "secret_key": "42".repeat(32),
                    "type": "website_password", "urlfilter": "example.com"
                }]
            }),
            _ => panic!("unexpected share"),
        };
        Ok(serde_json::from_value::<Tree>(tree).unwrap())
    })
    .collect(&tree)
    .unwrap();
    assert_eq!(seen, ["first", "second"]);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "");
    assert_eq!(entries[1].path, "Team/Project/Nested");
    assert!(entries[1].in_folder("Team/Pro"));
    assert!(entries[1].matches_query("example.com"));
    assert!(entries[1].matches_query("project/nes"));
    assert!(entries[1].matches_query("account"));
    let public = serde_json::to_value(&entries[1]).unwrap();
    assert_eq!(
        public,
        json!({
            "name": "Account", "secret_id": "visible", "type": "website_password",
            "path": "Team/Project/Nested", "urlfilter": "example.com"
        })
    );
}

#[test]
fn detects_share_cycles() {
    fn recursive_tree() -> Tree {
        serde_json::from_value(json!({
            "folders": [{"name": "Loop", "share_id": "loop", "share_secret_key": "00".repeat(32)}]
        }))
        .unwrap()
    }
    let result = Walker::new(|_: &str, _: &Key| Ok(recursive_tree())).collect(&recursive_tree());
    assert!(matches!(result, Err(Error::ShareCycle)));
}

#[test]
fn exact_id_takes_precedence_and_ambiguous_names_show_candidate_ids() {
    let tree = serde_json::from_value(json!({"items": [
        {"name": "Example", "secret_id": "a", "secret_key": "private"},
        {"name": "example", "secret_id": "b", "secret_key": "private"},
        {"name": "a", "secret_id": "c", "secret_key": "private"}
    ]}))
    .unwrap();
    let entries = Walker::new(|_: &str, _: &Key| -> Result<Tree, Error> { unreachable!() })
        .collect(&tree)
        .unwrap();
    assert_eq!(resolve(&entries, "a").unwrap().secret_id, "a");
    assert_eq!(resolve(&entries, "A").unwrap().secret_id, "c");
    let result = resolve(&entries, "EXAMPLE");
    assert!(matches!(result, Err(Error::Ambiguous(ref message)) if
        message.contains("\"a\"") && message.contains("\"b\"") && !message.contains("private")
    ));
    assert!(matches!(resolve(&entries, "Exam"), Err(Error::NotFound)));
}

#[test]
fn reads_fields_from_supported_entry_shapes() {
    let website = json!({
        "website_password_username": "alice",
        "website_password_password": "website",
        "website_password_url": "https://example.com",
        "website_password_notes": "web notes",
        "website_password_totp_code": "MY"
    });
    let application = json!({
        "application_password_username": "bob",
        "application_password_password": "application",
        "application_password_notes": "app notes"
    });
    let note = json!({"note_notes": "note"});
    let totp = json!({"totp_code": "MZXQ", "totp_notes": "totp notes"});
    let environment = json!({"environment_variables": {"EXAMPLE": "value"}});
    for (value, field_name, expected) in [
        (&website, Field::Username, "alice"),
        (&website, Field::Password, "website"),
        (&website, Field::Url, "https://example.com"),
        (&website, Field::Notes, "web notes"),
        (&website, Field::Totp, "MY"),
        (&application, Field::Username, "bob"),
        (&application, Field::Password, "application"),
        (&application, Field::Notes, "app notes"),
        (&note, Field::Notes, "note"),
        (&totp, Field::Totp, "MZXQ"),
        (&totp, Field::Notes, "totp notes"),
    ] {
        assert_eq!(
            field(value.as_object().unwrap(), field_name).unwrap(),
            expected
        );
    }
    assert!(matches!(
        field(environment.as_object().unwrap(), Field::Password),
        Err(Error::MissingField)
    ));
}
