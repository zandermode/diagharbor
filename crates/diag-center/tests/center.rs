//! Integration tests for the self-hosted diagnostic center: real HTTP server
//! bound to 127.0.0.1:0, driven through `CenterClient`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use diag_center::{CenterClient, CenterConfig, CenterHandle, CenterServer, Role};
use tempfile::tempdir;

const ADMIN_TOKEN: &str = "admin-bootstrap-token-0123456789";

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
    let file = fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in entries {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap();
    path.to_path_buf()
}

fn sample_bundle(dir: &Path, name: &str, host: &str, log: &[u8]) -> PathBuf {
    let os_release = format!("NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.0\"\nHOSTNAME={host}\n");
    write_zip(
        &dir.join(name),
        &[
            ("etc/os-release", os_release.as_bytes()),
            ("var/log/app.log", log),
            ("etc/app.conf", b"listen_port=8080\n"),
        ],
    )
}

fn start_center(data_dir: &Path, bind: &str) -> (CenterHandle, CenterConfig) {
    let config = CenterConfig::new(data_dir)
        .with_bind(bind)
        .with_bootstrap_token(Some(ADMIN_TOKEN.to_string()));
    let server = CenterServer::bind(config.clone()).unwrap();
    let handle = server.spawn().unwrap();
    (handle, config)
}

fn admin_client(handle: &CenterHandle) -> CenterClient {
    CenterClient::new(handle.url(), Some(ADMIN_TOKEN.to_string())).unwrap()
}

#[test]
fn health_auth_and_user_management() {
    let dir = tempdir().unwrap();
    let (handle, _config) = start_center(&dir.path().join("data"), "127.0.0.1:0");

    let anonymous = CenterClient::new(handle.url(), None).unwrap();
    let health = anonymous.health().unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["service"], "diagharbor-center");
    assert_eq!(health["api_version"], "1.0");
    assert_eq!(health["bundles"], 0);
    let err = anonymous.me().unwrap_err();
    assert_eq!(err.exit_code(), 10);
    assert!(err.to_string().contains("401"), "{err}");

    let wrong = CenterClient::new(handle.url(), Some("wrong-token".into())).unwrap();
    assert!(wrong.list().is_err());

    let admin = admin_client(&handle);
    let me = admin.me().unwrap();
    assert_eq!(me["user"]["name"], "admin");
    assert_eq!(me["user"]["role"], "admin");

    // Admin creates a member and a viewer; tokens are returned once.
    let created = admin.create_user("alice", Role::Member).unwrap();
    assert_eq!(created["user"]["role"], "member");
    let alice_token = created["token"].as_str().unwrap().to_string();
    assert_eq!(alice_token.len(), 64);
    let created = admin.create_user("vera", Role::Viewer).unwrap();
    let vera_token = created["token"].as_str().unwrap().to_string();
    assert_eq!(created["user"]["role"], "viewer");
    // Duplicate names and invalid names/roles are rejected.
    assert!(admin.create_user("alice", Role::Viewer).is_err());
    assert!(admin.create_user("bad name", Role::Viewer).is_err());

    let users = admin.users().unwrap();
    let names: Vec<&str> = users["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&"admin") && names.contains(&"alice") && names.contains(&"vera"));
    assert!(users["users"][0].get("token_sha256").is_none());

    // Non-admin users cannot manage users.
    let alice = CenterClient::new(handle.url(), Some(alice_token.clone())).unwrap();
    assert!(alice.users().is_err());
    assert!(alice.create_user("mallory", Role::Admin).is_err());
    assert!(alice.delete_user("vera").is_err());
    assert_eq!(alice.me().unwrap()["user"]["role"], "member");

    // The last admin cannot be removed; other users can.
    let err = admin.delete_user("admin").unwrap_err();
    assert_eq!(err.exit_code(), 5);
    assert_eq!(admin.delete_user("vera").unwrap()["deleted"], "vera");
    let vera = CenterClient::new(handle.url(), Some(vera_token)).unwrap();
    assert!(vera.me().is_err());
    assert!(admin.delete_user("vera").is_err());
}

#[test]
fn upload_list_show_report_timeline_search_download_delete() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let (handle, _config) = start_center(&data_dir, "127.0.0.1:0");
    let admin = admin_client(&handle);

    let log = concat!(
        "2025-01-01T10:00:00Z INFO service started\n",
        "2025-01-01T10:00:01Z ERROR database connection refused\n",
        "2025-01-01T10:00:02Z ERROR login failed password=supersecret123\n",
    );
    let bundle_path = sample_bundle(dir.path(), "web-01.zip", "web-01", log.as_bytes());
    let original_bytes = fs::read(&bundle_path).unwrap();

    let pushed = admin.push(&bundle_path, Some("web-01.zip")).unwrap();
    assert_eq!(pushed["ok"], true);
    assert_eq!(pushed["duplicate"], false);
    let record = &pushed["bundle"];
    let id = record["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("bnd-"), "{id}");
    assert_eq!(record["name"], "web-01.zip");
    assert_eq!(record["sha256"], diag_core::sha256_hex(&original_bytes));
    assert_eq!(record["size_bytes"], original_bytes.len() as u64);
    assert_eq!(record["uploaded_by"], "admin");
    assert_eq!(record["adapter_id"], "generic");
    assert!(record["finding_count"].as_u64().unwrap() >= 1);
    assert!(record["error_count"].as_u64().unwrap() >= 2);
    assert_eq!(record["parse_status"], "parsed");
    assert_eq!(record["schema_version"], diag_core::SCHEMA_VERSION);

    // Re-uploading the same bytes deduplicates by content hash.
    let again = admin.push(&bundle_path, Some("other-name.zip")).unwrap();
    assert_eq!(again["duplicate"], true);
    assert_eq!(again["bundle"]["id"], id.as_str());
    assert_eq!(again["bundle"]["name"], "web-01.zip");

    let list = admin.list().unwrap();
    assert_eq!(list["bundles"].as_array().unwrap().len(), 1);
    let shown = admin.show(&id).unwrap();
    assert_eq!(shown["bundle"], *record);

    // Reports: html / markdown / json, redacted by default.
    let html = admin.report(&id, "html", true).unwrap();
    assert!(
        html.contains("<html") || html.contains("<!DOCTYPE"),
        "{html:.80}"
    );
    let markdown = admin.report(&id, "markdown", true).unwrap();
    assert!(markdown.contains('#'));
    let json_report = admin.report(&id, "json", true).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_report).unwrap();
    assert!(parsed.is_object());
    assert!(!json_report.contains("supersecret123"));
    assert!(admin.report(&id, "pdf", true).is_err());

    // Timeline and content search.
    let timeline = admin.timeline(&id, Some(50)).unwrap();
    assert_eq!(timeline["ok"], true);
    assert_eq!(timeline["bundle_id"], id.as_str());
    assert!(timeline["timeline"].is_object());
    assert!(admin.timeline(&id, Some(0)).is_err());

    let search = admin
        .search(&id, "connection refused", false, Some(10))
        .unwrap();
    assert_eq!(search["ok"], true);
    let hits = search["result"]["hits"].as_array().unwrap();
    assert!(!hits.is_empty());
    assert!(hits
        .iter()
        .any(|h| h["path"].as_str().unwrap_or("").ends_with("app.log")));
    let regex = admin
        .search(&id, r"login failed\s+password", true, None)
        .unwrap();
    assert!(!regex["result"]["hits"].as_array().unwrap().is_empty());
    assert!(admin.search(&id, "", false, None).is_err());
    assert!(admin.search(&id, "(", true, None).is_err());

    // Download returns the exact uploaded bytes.
    let downloaded = admin.download(&id).unwrap();
    assert_eq!(downloaded, original_bytes);

    // Single-bundle analysis works through the merge pipeline.
    let analysis = admin.analyze(std::slice::from_ref(&id)).unwrap();
    assert_eq!(analysis["ok"], true);
    assert_eq!(analysis["bundles"].as_array().unwrap().len(), 1);
    assert!(analysis["analysis"].is_object());

    // Delete removes the record and the stored archive.
    assert_eq!(admin.delete(&id).unwrap()["deleted"], id.as_str());
    assert!(admin.list().unwrap()["bundles"]
        .as_array()
        .unwrap()
        .is_empty());
    let err = admin.show(&id).unwrap_err();
    assert_eq!(err.exit_code(), 3);
    assert!(!data_dir.join("bundles").join(&id).exists());
    assert!(admin.delete(&id).is_err());
}

#[test]
fn role_permissions_for_bundles() {
    let dir = tempdir().unwrap();
    let (handle, _config) = start_center(&dir.path().join("data"), "127.0.0.1:0");
    let admin = admin_client(&handle);
    let member_token = admin.create_user("alice", Role::Member).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let viewer_token = admin.create_user("vera", Role::Viewer).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let member = CenterClient::new(handle.url(), Some(member_token)).unwrap();
    let viewer = CenterClient::new(handle.url(), Some(viewer_token)).unwrap();

    let first = sample_bundle(
        dir.path(),
        "first.zip",
        "host-a",
        b"2025-01-01T10:00:00Z ERROR first failure\n",
    );
    let second = sample_bundle(
        dir.path(),
        "second.zip",
        "host-b",
        b"2025-01-01T10:00:00Z ERROR second failure\n",
    );

    // Viewers can read but never write.
    let err = viewer.push(&first, None).unwrap_err();
    assert_eq!(err.exit_code(), 10);
    assert!(err.to_string().contains("403"), "{err}");
    assert!(viewer.list().unwrap()["ok"].as_bool().unwrap());
    let member_bundle = member.push(&first, Some("first.zip")).unwrap();
    let member_id = member_bundle["bundle"]["id"].as_str().unwrap().to_string();
    assert_eq!(member_bundle["bundle"]["uploaded_by"], "alice");
    assert!(viewer.show(&member_id).is_ok());
    assert!(viewer.report(&member_id, "markdown", true).is_ok());
    assert!(viewer.timeline(&member_id, None).is_ok());
    assert!(viewer.search(&member_id, "failure", false, None).is_ok());
    assert!(viewer.analyze(std::slice::from_ref(&member_id)).is_ok());
    assert!(viewer.delete(&member_id).is_err());

    // Members can delete their own bundles but not other users' bundles.
    let admin_bundle = admin.push(&second, Some("second.zip")).unwrap();
    let admin_id = admin_bundle["bundle"]["id"].as_str().unwrap().to_string();
    let err = member.delete(&admin_id).unwrap_err();
    assert_eq!(err.exit_code(), 10);
    assert!(err.to_string().contains("403"), "{err}");
    assert_eq!(
        member.delete(&member_id).unwrap()["deleted"],
        member_id.as_str()
    );
    assert!(member.show(&member_id).is_err());

    // Admins can delete any bundle.
    let admin_upload = admin.push(&first, Some("first.zip")).unwrap();
    let re_id = admin_upload["bundle"]["id"].as_str().unwrap().to_string();
    assert_eq!(admin.delete(&re_id).unwrap()["deleted"], re_id.as_str());
    assert!(admin.delete(&admin_id).is_ok());
}

#[test]
fn analyze_multiple_bundles_and_state_persists_on_disk() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let (handle, _config) = start_center(&data_dir, "127.0.0.1:0");
    let admin = admin_client(&handle);

    let first = sample_bundle(
        dir.path(),
        "a.zip",
        "host-a",
        b"2025-01-01T10:00:00Z ERROR database connection refused\n",
    );
    let second = sample_bundle(
        dir.path(),
        "b.zip",
        "host-b",
        b"2025-01-01T10:00:01Z ERROR database connection refused\n",
    );
    let id_a = admin.push(&first, None).unwrap()["bundle"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id_b = admin.push(&second, None).unwrap()["bundle"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(id_a, id_b);

    let analysis = admin.analyze(&[id_a.clone(), id_b.clone()]).unwrap();
    assert_eq!(analysis["ok"], true);
    assert_eq!(analysis["bundles"].as_array().unwrap().len(), 2);
    assert_eq!(analysis["analysis"]["hosts"].as_array().unwrap().len(), 2);
    assert!(analysis["analysis"]["entries"].as_array().unwrap().len() >= 2);

    // Invalid analysis requests.
    assert!(admin.analyze(&[]).is_err());
    assert!(admin.analyze(&[id_a.clone(), id_a.clone()]).is_err());
    let err = admin.analyze(&["bnd-missing".to_string()]).unwrap_err();
    assert_eq!(err.exit_code(), 3);

    // A fresh server bound to the same data directory reloads index and users.
    let (handle2, _config2) = start_center(&data_dir, "127.0.0.1:0");
    let admin2 = admin_client(&handle2);
    assert_eq!(admin2.health().unwrap()["bundles"], 2);
    let list = admin2.list().unwrap();
    assert_eq!(list["bundles"].as_array().unwrap().len(), 2);
    assert!(admin2.show(&id_a).is_ok());
    assert!(admin2.report(&id_b, "markdown", true).is_ok());
    let reloaded = admin2.analyze(&[id_a, id_b]).unwrap();
    assert_eq!(reloaded["analysis"]["hosts"].as_array().unwrap().len(), 2);
}

#[test]
fn rejects_oversized_invalid_and_excess_uploads() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let bundle = sample_bundle(
        dir.path(),
        "bundle.zip",
        "host-a",
        b"2025-01-01T10:00:00Z ERROR database connection refused\n",
    );
    let bundle_len = fs::metadata(&bundle).unwrap().len();

    // Upload larger than the configured limit.
    let small = CenterConfig::new(&data_dir)
        .with_bind("127.0.0.1:0")
        .with_bootstrap_token(Some(ADMIN_TOKEN.to_string()));
    let mut small_config = small.clone();
    small_config.max_bundle_bytes = bundle_len - 1;
    let handle = CenterServer::bind(small_config).unwrap().spawn().unwrap();
    let admin = admin_client(&handle);
    let err = admin.push(&bundle, None).unwrap_err();
    assert_eq!(err.exit_code(), 4);
    assert_eq!(err.code(), "E_LIMIT");

    // Garbage bytes are rejected by the import pipeline.
    let garbage = dir.path().join("garbage.zip");
    fs::write(&garbage, b"this is definitely not an archive").unwrap();
    let err = admin.push(&garbage, None).unwrap_err();
    assert_eq!(err.exit_code(), 5);
    assert!(err.to_string().contains("422"), "{err}");

    // Empty uploads are rejected as bad requests.
    let empty = dir.path().join("empty.zip");
    fs::write(&empty, b"").unwrap();
    let err = admin.push(&empty, None).unwrap_err();
    assert_eq!(err.exit_code(), 5);
    assert!(err.to_string().contains("400"), "{err}");

    // A second server with room for one bundle enforces max_bundles.
    let other_dir = dir.path().join("data2");
    let mut config = CenterConfig::new(&other_dir)
        .with_bind("127.0.0.1:0")
        .with_bootstrap_token(Some(ADMIN_TOKEN.to_string()));
    config.max_bundles = 1;
    let handle2 = CenterServer::bind(config).unwrap().spawn().unwrap();
    let admin2 = admin_client(&handle2);
    assert!(admin2.push(&bundle, None).is_ok());
    let second = sample_bundle(
        dir.path(),
        "second.zip",
        "host-b",
        b"2025-01-01T10:00:00Z ERROR other failure\n",
    );
    let err = admin2.push(&second, None).unwrap_err();
    assert_eq!(err.exit_code(), 4);
    assert_eq!(err.code(), "E_LIMIT");
}

#[test]
fn client_rejects_invalid_server_urls_and_unknown_endpoints() {
    assert!(CenterClient::new("ftp://example", None).is_err());
    let dir = tempdir().unwrap();
    let (handle, _config) = start_center(&dir.path().join("data"), "127.0.0.1:0");
    // Normalize trailing slash.
    let client = CenterClient::new(format!("{}/", handle.url()), None).unwrap();
    assert!(!client.server().ends_with('/'));
    assert!(client.health().is_ok());
    // Unreachable server maps to a transport error.
    let dead = CenterClient::new("http://127.0.0.1:9", None).unwrap();
    let err = dead.health().unwrap_err();
    assert_eq!(err.exit_code(), 10);
}
