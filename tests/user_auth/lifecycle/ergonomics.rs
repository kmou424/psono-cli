use super::*;

#[test]
fn completions_cover_all_supported_shells() {
    let dir = tempfile::tempdir().unwrap();
    for (shell, marker) in [
        ("bash", "complete -F"),
        ("zsh", "#compdef psono-cli"),
        ("fish", "complete -c psono-cli"),
    ] {
        let output = run(cli(dir.path()), &["completions", shell], None);
        assert!(output.stderr.is_empty());
        let script = String::from_utf8(success(output)).unwrap();
        assert!(script.contains(marker));
        for subcommand in ["run", "import", "export"] {
            assert!(script.contains(subcommand));
        }
        let mut syntax = Command::new(shell);
        syntax.arg("-n").stdin(Stdio::piped()).stderr(Stdio::null());
        match syntax.spawn() {
            Ok(mut parser) => {
                parser
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(script.as_bytes())
                    .unwrap();
                assert!(
                    parser.wait().unwrap().success(),
                    "{shell} rejected completion syntax"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("could not start shell parser: {error}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn broken_pipe_is_silent_for_list_text_and_json_and_local_commands() {
    for args in [["list"].as_slice(), ["list", "--json"].as_slice()] {
        let dir = tempfile::tempdir().unwrap();
        let (url, worker) = fixture_server(3, json!({"items":[entry()]}), HashMap::new());
        let mut command = cli(dir.path());
        command
            .env("PSONO_CREDENTIALS_JSON", credentials_env(&url))
            .args(args);
        assert_closed_pipe(command);
        worker.join().unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    for args in [
        ["completions", "bash"].as_slice(),
        ["--help"].as_slice(),
        ["generate"].as_slice(),
    ] {
        let mut command = cli(dir.path());
        command.args(args);
        assert_closed_pipe(command);
    }
    let (url, worker) = fixture_server(3, json!({"items": vec![entry(); 10_000]}), HashMap::new());
    let (reader, writer) = std::io::pipe().unwrap();
    let head = Command::new("head")
        .args(["-n", "1"])
        .stdin(reader)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = cli(dir.path())
        .env("PSONO_CREDENTIALS_JSON", credentials_env(&url))
        .arg("list")
        .stdout(writer)
        .output()
        .unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    let head = head.wait_with_output().unwrap();
    assert!(head.status.success());
    assert_eq!(head.stdout, b"Sample\tsample\t/\tnote\n");
    worker.join().unwrap();
}

#[cfg(unix)]
fn assert_closed_pipe(mut command: Command) {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = command.stdout(writer).output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
}

#[cfg(unix)]
fn credentials_env(url: &str) -> String {
    String::from_utf8(OWNER.credentials(url).to_vec()).unwrap()
}

#[cfg(unix)]
#[test]
fn run_injects_environment_and_mappings_and_returns_child_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let tree = json!({"items":[
        {"name":"Variables","type":"environment_variables","secret_id":"variables","secret_key":hex::encode(ENTRY_KEY)},
        {"name":"Account","type":"website_password","secret_id":"account","secret_key":hex::encode(ENTRY_KEY)},
        {"name":"Key","type":"ssh_key","secret_id":"key","secret_key":hex::encode(ENTRY_KEY)}
    ]});
    let (url, worker) = fixture_server(
        6,
        tree,
        HashMap::from([
            (
                "variables",
                json!({"environment_variables_variables":[
                    {"key":"CLI_FIRST","value":"first=fixture"},
                    {"key":"CLI_SECOND","value":"second fixture"}
                ]}),
            ),
            (
                "account",
                json!({
                    "website_password_password":"password fixture",
                    "website_password_username":"user fixture",
                    "website_password_url":"https://example.com",
                    "website_password_notes":"note fixture",
                    "website_password_totp_code":"totp fixture"
                }),
            ),
            (
                "key",
                json!({"ssh_key_public_key":"public fixture","ssh_key_private_key":"private fixture"}),
            ),
        ]),
    );
    let mut process = cli(dir.path());
    process.env("PSONO_CREDENTIALS_JSON", credentials_env(&url));
    let output = run(
        process,
        &[
            "--no-cache",
            "run",
            "--env-secret",
            "Variables",
            "--map",
            "CLI_MAPPED=Account",
            "--map",
            "CLI_FIRST=Account:username",
            "--map",
            "CLI_ENV=Variables:env:CLI_FIRST",
            "--map",
            "CLI_URL=Account:url",
            "--map",
            "CLI_NOTES=Account:notes",
            "--map",
            "CLI_TOTP=Account:totp",
            "--map",
            "CLI_PUBLIC=Key:public_key",
            "--map",
            "CLI_PRIVATE=Key:private_key",
            "--",
            "sh",
            "-c",
            r#"IFS= read -r line &&
           [ "$line" = stdin ] &&
           [ "$1" = --child-flag ] &&
           [ "$CLI_MAPPED" = 'password fixture' ] &&
           [ "$CLI_FIRST" = 'user fixture' ] &&
           [ "$CLI_SECOND" = 'second fixture' ] &&
           [ "$CLI_ENV" = 'first=fixture' ] &&
           [ "$CLI_URL" = 'https://example.com' ] &&
           [ "$CLI_NOTES" = 'note fixture' ] &&
           [ "$CLI_TOTP" = 'totp fixture' ] &&
           [ "$CLI_PUBLIC" = 'public fixture' ] &&
           [ "$CLI_PRIVATE" = 'private fixture' ] &&
           exit 37
           exit 1"#,
            "sh",
            "--child-flag",
        ],
        Some(b"stdin\n"),
    );
    assert_eq!(output.status.code(), Some(37));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    worker.join().unwrap();
}

#[cfg(unix)]
#[test]
fn run_resolves_the_command_on_the_parent_path_before_injecting_path() {
    use std::{env, fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    for (folder, mode, contents) in [
        ("non-executable", 0o644, "#!/bin/sh\nexit 18\n"),
        (
            "parent",
            0o755,
            "#!/bin/sh\n[ \"$PATH\" = \"$1\" ] && exit 37\nexit 19\n",
        ),
        ("injected", 0o755, "#!/bin/sh\nexit 20\n"),
    ] {
        let path = dir.path().join(folder);
        fs::create_dir(&path).unwrap();
        let program = path.join("fixture-command");
        fs::write(&program, contents).unwrap();
        fs::set_permissions(program, fs::Permissions::from_mode(mode)).unwrap();
    }
    let injected = dir.path().join("injected");
    let (url, worker) = fixture_server(
        4,
        json!({"items":[{"name":"Variables","type":"environment_variables","secret_id":"variables",
            "secret_key":hex::encode(ENTRY_KEY)}]}),
        HashMap::from([(
            "variables",
            json!({"environment_variables_variables":[{"key":"PATH","value":injected}]}),
        )]),
    );
    let mut process = cli(dir.path());
    process
        .current_dir(dir.path())
        .env(
            "PATH",
            env::join_paths(["non-executable", "parent"]).unwrap(),
        )
        .env("PSONO_CREDENTIALS_JSON", credentials_env(&url));
    let output = run(
        process,
        &[
            "run",
            "--env-secret",
            "Variables",
            "--",
            "fixture-command",
            injected.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(37));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    worker.join().unwrap();
}

#[cfg(unix)]
#[test]
fn run_forwards_actual_signal_status_and_child_streams() {
    use std::os::unix::process::ExitStatusExt;

    let dir = tempfile::tempdir().unwrap();
    let output = run(
        cli(dir.path()),
        &[
            "run",
            "--",
            "sh",
            "-c",
            "echo child-out; echo child-err >&2; kill -TERM $$",
        ],
        None,
    );
    assert_eq!(output.status.signal(), Some(15));
    assert_eq!(output.stdout, b"child-out\n");
    assert_eq!(output.stderr, b"child-err\n");
}

#[test]
fn bitwarden_import_plans_and_writes_and_psono_export_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let bitwarden = dir.path().join("migration.json");
    let backup = dir.path().join("backup.json");
    std::fs::write(&bitwarden, json!({
        "encrypted":false,
        "folders":[{"id":"work","name":"Work"}],
        "items":[
            {"type":1,"name":" sample ","login":{"username":"existing","password":"existing"}},
            {"type":1,"name":"Sample","folderId":"work","notes":"fixture",
                "fields":[{"name":"custom","value":"fixture"}],
                "login":{"username":"new-user","password":"new-password","totp":"totp-fixture",
                "uris":[{"uri":"https://example.com"},{"uri":"https://example.org"}],
                "fido2Credentials":[{"credentialId":"fixture"}]}},
            {"type":1,"name":"SAMPLE","login":{"username":"new-user","password":"new-password"}},
            {"type":2,"name":"Note","folderId":"work","notes":"fixture-note"},
            {"type":3,"name":"Card"},{"type":4,"name":"Identity"},
            {"type":1,"name":"Passkey","login":{"username":"fixture","fido2Credentials":[{}]}}
        ]
    }).to_string()).unwrap();
    let initial = json!({
        "folders":[{"name":"Migration","folders":[{"name":"Empty"}]}],
        "items":[{"name":"Sample","type":"website_password","secret_id":"sample",
            "secret_key":hex::encode(ENTRY_KEY)}]
    });
    // Dry run, apply, file export, stdout export, Psono dry run, Psono apply.
    let (url, worker) = fixture_server(
        4 + 14 + 5 + 5 + 6 + 19,
        initial,
        HashMap::from([(
            "sample",
            json!({
                "website_password_username":"existing","website_password_password":"existing"
            }),
        )]),
    );
    let bundle = OWNER.credentials(&url);
    let import = [
        "import",
        "--format",
        "bitwarden-json",
        bitwarden.to_str().unwrap(),
        "--folder",
        "Migration",
        "--skip-duplicates",
    ];
    let dry = [&import[..], &["--dry-run"]].concat();
    let summary = json_output(command(dir.path(), &bundle, &dry));
    assert_eq!(summary["dry_run"], true);
    assert_eq!(summary["folders_to_create"], 1);
    assert_eq!(summary["items_to_create"], 2);
    assert_eq!(summary["items_created"], 0);
    assert_eq!(summary["skipped_duplicates"], 2);
    assert_eq!(
        summary["skipped_unsupported_types"],
        json!({"card":1,"identity":1,"passkey":1})
    );
    assert_eq!(
        summary["skipped_unsupported_fields"],
        json!({"custom_fields":1,"passkeys":1})
    );
    let summary = json_output(command(dir.path(), &bundle, &import));
    assert_eq!(summary["folders_created"], 1);
    assert_eq!(summary["items_created"], 2);
    assert_eq!(summary["skipped_duplicates"], 2);

    let export = ["export", "--format", "psono-json", "--folder", "Migr"];
    let to_file = [&export[..], &["--output", backup.to_str().unwrap()]].concat();
    let output = command(dir.path(), &bundle, &to_file);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr == b"Exported 2 entries to a plaintext file.\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let file: Value = serde_json::from_slice(&std::fs::read(&backup).unwrap()).unwrap();
    let stdout = json_output(command(dir.path(), &bundle, &export));
    assert!(file == stdout);
    assert!(file["items"].as_array().unwrap().is_empty());
    let folders = file["folders"][0]["folders"].as_array().unwrap();
    assert!(folders[0]["name"] == "Empty" && folders[0]["items"].as_array().unwrap().is_empty());
    let items = &folders[1]["items"];
    assert!(items[0]["website_password_username"] == "new-user");
    assert!(items[0]["website_password_password"] == "new-password");
    assert!(items[0]["website_password_url"] == "https://example.com");
    assert!(items[0]["website_password_totp_code"] == "totp-fixture");
    assert!(
        items[0]["website_password_notes"] == "fixture\n\nAdditional URIs:\nhttps://example.org"
    );
    assert!(items[1]["note_notes"] == "fixture-note");

    let psono = [
        "import",
        "--format",
        "psono-json",
        backup.to_str().unwrap(),
        "--folder",
        "Copy",
    ];
    let dry = [&psono[..], &["--dry-run", "--skip-duplicates"]].concat();
    let summary = json_output(command(dir.path(), &bundle, &dry));
    assert_eq!(summary["items_to_create"], 0);
    assert_eq!(summary["folders_to_create"], 4);
    assert_eq!(summary["skipped_duplicates"], 2);
    let summary = json_output(command(dir.path(), &bundle, &psono));
    assert_eq!(summary["items_created"], 2);
    assert_eq!(summary["folders_created"], 4);
    worker.join().unwrap();
}

fn fixture_server(
    requests: usize,
    mut tree: Value,
    initial: HashMap<&'static str, Value>,
) -> (String, thread::JoinHandle<()>) {
    let mut created = HashMap::new();
    mock_server(requests, move |line, headers, mut body| {
        if line == LOGIN {
            return (200, OWNER.login(&body));
        }
        body = OWNER.request(headers, &body);
        match line {
            STORES => (200, stores()),
            STORE => (200, OWNER.store(&tree)),
            SAVE => {
                assert!(body["datastore_id"] == "store");
                tree = open_json(&OWNER.store, &body, "data", "data_nonce");
                (204, Value::Null)
            }
            "PUT /server/secret/ HTTP/1.1" => {
                assert!(body["parent_datastore_id"] == "store");
                let id = format!("created-{}", created.len());
                created.insert(id.clone(), body);
                response(OWNER, json!({"secret_id":id}))
            }
            _ => {
                let id = line
                    .strip_prefix("GET /server/secret/")
                    .unwrap()
                    .strip_suffix("/ HTTP/1.1")
                    .unwrap();
                let data = if let Some(item) = initial.get(id) {
                    wrap(
                        &ENTRY_KEY,
                        item.to_string().as_bytes(),
                        "data",
                        "data_nonce",
                    )
                } else {
                    created.get(id).unwrap().clone()
                };
                (
                    200,
                    json!({"data":data["data"], "data_nonce":data["data_nonce"]}),
                )
            }
        }
    })
}
