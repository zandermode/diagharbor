use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use chrono::Utc;
use diag_core::*;
use diag_issue::*;

#[derive(Debug)]
struct CapturedRequest {
    request_line: String,
    headers: String,
    body: String,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<String> {
        self.headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case(name) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("request body must be JSON")
    }
}

fn spawn_mock(
    status: u16,
    reason: &'static str,
    response_body: &'static str,
) -> (
    String,
    mpsc::Receiver<CapturedRequest>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let captured = read_request(&stream);
        tx.send(captured).unwrap();
        let mut stream = stream;
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
    });
    (format!("http://{addr}"), rx, handle)
}

fn read_request(stream: &TcpStream) -> CapturedRequest {
    let mut reader = stream;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = reader.read(&mut chunk).unwrap();
        assert!(n > 0, "connection closed before headers");
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default().to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        let n = reader.read(&mut chunk).unwrap();
        assert!(n > 0, "connection closed before body");
        buffer.extend_from_slice(&chunk[..n]);
    }
    let body =
        String::from_utf8_lossy(&buffer[header_end..header_end + content_length]).to_string();
    CapturedRequest {
        request_line,
        headers: head,
        body,
    }
}

fn sample_bundle() -> DiagnosticBundle {
    let now = Utc::now();
    DiagnosticBundle {
        schema_version: SCHEMA_VERSION.into(),
        metadata: BundleMetadata {
            bundle_id: "b-9".into(),
            title: "app crash".into(),
            collected_at: Some(now),
            imported_at: now,
            parsed_at: now,
            adapter_id: "generic".into(),
            adapter_name: "Generic Archive".into(),
            adapter_version: "0.7.0".into(),
            schema_version: SCHEMA_VERSION.into(),
            format: "zip".into(),
            parse_status: ParseStatus::Parsed,
            trust_state: TrustState::Observed,
            source_file_name: "app.zip".into(),
            source_sha256: None,
            entry_count: 1,
            total_uncompressed_bytes: 10,
            warnings: vec![],
            limitations: vec![],
        },
        source: SourceInfo {
            kind: "generic".into(),
            archive_format: "zip".into(),
            detected_version: None,
            authenticity: AuthenticityStatus::NotVerified,
            root_prefix: None,
            manifest_path: None,
            notes: vec![],
        },
        host: HostInfo {
            hostname: Fact::observed("app-01".into()),
            ..HostInfo::default()
        },
        operating_system: OperatingSystem::default(),
        hardware: HardwareInfo::default(),
        runtime: vec![],
        packages: vec![],
        services: vec![],
        containers: vec![],
        processes: vec![],
        network: NetworkInfo::default(),
        files: vec![],
        logs: vec![],
        events: vec![],
        findings: vec![],
        evidence: vec![],
    }
}

#[test]
fn creates_github_issue_with_bearer_token() {
    let (base, rx, handle) = spawn_mock(
        201,
        "Created",
        r#"{"id": 123456, "number": 42, "html_url": "https://github.com/acme/app/issues/42"}"#,
    );
    let options = IssueOptions {
        target: IssueTarget::GitHub,
        repository: Some("acme/app".into()),
        api_base: Some(base),
        labels: vec!["support".into()],
        ..IssueOptions::default()
    };
    let draft = render_issue_draft(&sample_bundle(), &options).unwrap();
    let created = create_issue(&draft, &IssueCredentials::token("gh-secret")).unwrap();
    let request = rx.recv().unwrap();
    handle.join().unwrap();

    assert_eq!(request.request_line, "POST /repos/acme/app/issues HTTP/1.1");
    assert_eq!(
        request.header("authorization").as_deref(),
        Some("Bearer gh-secret")
    );
    assert_eq!(
        request.header("x-github-api-version").as_deref(),
        Some("2022-11-28")
    );
    assert!(request
        .header("user-agent")
        .unwrap()
        .starts_with("diagharbor/"));
    assert!(request
        .header("content-type")
        .unwrap()
        .starts_with("application/json"));
    let sent = request.json();
    assert_eq!(sent["title"], draft.title);
    assert_eq!(sent["body"], draft.body);
    assert_eq!(sent["labels"], serde_json::json!(["support"]));

    assert_eq!(created.target, IssueTarget::GitHub);
    assert_eq!(created.key, "#42");
    assert_eq!(
        created.url.as_deref(),
        Some("https://github.com/acme/app/issues/42")
    );
    assert_eq!(created.id.as_deref(), Some("123456"));
    assert_eq!(created.http_status, 201);
}

#[test]
fn creates_gitlab_issue_with_private_token() {
    let (base, rx, handle) = spawn_mock(
        201,
        "Created",
        r#"{"id": 7, "iid": 3, "web_url": "https://gitlab.example/group/app/-/issues/3"}"#,
    );
    let options = IssueOptions {
        target: IssueTarget::GitLab,
        repository: Some("group/app".into()),
        api_base: Some(base),
        labels: vec!["support".into(), "diagharbor".into()],
        ..IssueOptions::default()
    };
    let draft = render_issue_draft(&sample_bundle(), &options).unwrap();
    let created = create_issue(&draft, &IssueCredentials::token("gl-secret")).unwrap();
    let request = rx.recv().unwrap();
    handle.join().unwrap();

    assert_eq!(
        request.request_line,
        "POST /api/v4/projects/group%2Fapp/issues HTTP/1.1"
    );
    assert_eq!(
        request.header("private-token").as_deref(),
        Some("gl-secret")
    );
    assert!(request.header("authorization").is_none());
    let sent = request.json();
    assert_eq!(sent["labels"], "support,diagharbor");
    assert_eq!(sent["description"], draft.body);

    assert_eq!(created.key, "#3");
    assert_eq!(created.id.as_deref(), Some("7"));
    assert_eq!(
        created.url.as_deref(),
        Some("https://gitlab.example/group/app/-/issues/3")
    );
}

#[test]
fn creates_jira_issue_with_basic_auth_and_browse_url() {
    let (base, rx, handle) = spawn_mock(
        201,
        "Created",
        r#"{"id": "10001", "key": "OPS-45", "self": "https://acme.atlassian.net/rest/api/2/issue/10001"}"#,
    );
    let options = IssueOptions {
        target: IssueTarget::Jira,
        project: Some("OPS".into()),
        jira_base_url: Some(base),
        labels: vec!["diagharbor".into()],
        ..IssueOptions::default()
    };
    let draft = render_issue_draft(&sample_bundle(), &options).unwrap();
    let created = create_issue(
        &draft,
        &IssueCredentials::jira("ops@acme.test", "jira-secret"),
    )
    .unwrap();
    let request = rx.recv().unwrap();
    handle.join().unwrap();

    assert_eq!(request.request_line, "POST /rest/api/2/issue HTTP/1.1");
    // base64("ops@acme.test:jira-secret")
    assert_eq!(
        request.header("authorization").as_deref(),
        Some("Basic b3BzQGFjbWUudGVzdDpqaXJhLXNlY3JldA==")
    );
    let sent = request.json();
    assert_eq!(sent["fields"]["project"]["key"], "OPS");
    assert_eq!(sent["fields"]["issuetype"]["name"], "Bug");
    assert_eq!(sent["fields"]["summary"], draft.title);

    assert_eq!(created.key, "OPS-45");
    assert_eq!(created.id.as_deref(), Some("10001"));
    assert_eq!(
        created.url,
        Some(format!(
            "{}/browse/OPS-45",
            draft.web_base.as_deref().unwrap()
        ))
    );
}

#[test]
fn maps_http_errors_to_stable_error_variants() {
    let options = IssueOptions {
        target: IssueTarget::GitHub,
        repository: Some("acme/app".into()),
        ..IssueOptions::default()
    };
    let base_draft = render_issue_draft(&sample_bundle(), &options).unwrap();

    for (status, reason, body, expected_code, expected_exit) in [
        (
            401,
            "Unauthorized",
            r#"{"message":"Bad credentials"}"#,
            "E_OTHER",
            10,
        ),
        (
            403,
            "Forbidden",
            r#"{"message":"Resource not accessible"}"#,
            "E_OTHER",
            10,
        ),
        (
            404,
            "Not Found",
            r#"{"message":"Not Found"}"#,
            "E_NOT_FOUND",
            3,
        ),
        (
            422,
            "Unprocessable Entity",
            r#"{"message":"Validation Failed"}"#,
            "E_PARSE",
            5,
        ),
        (
            500,
            "Internal Server Error",
            r#"{"message":"boom"}"#,
            "E_OTHER",
            10,
        ),
    ] {
        let (base, rx, handle) = spawn_mock(status, reason, body);
        let draft = IssueDraft {
            endpoint: format!("{base}/repos/acme/app/issues"),
            ..base_draft.clone()
        };
        let error = create_issue(&draft, &IssueCredentials::token("tok")).unwrap_err();
        let _ = rx.recv();
        handle.join().unwrap();
        assert_eq!(error.code(), expected_code, "status {status}: {error}");
        assert_eq!(error.exit_code(), expected_exit, "status {status}: {error}");
    }
}

#[test]
fn validates_credentials_before_sending() {
    let options = IssueOptions {
        target: IssueTarget::Jira,
        project: Some("OPS".into()),
        jira_base_url: Some("http://127.0.0.1:9".into()),
        ..IssueOptions::default()
    };
    let draft = render_issue_draft(&sample_bundle(), &options).unwrap();
    let no_email = create_issue(&draft, &IssueCredentials::token("tok")).unwrap_err();
    assert_eq!(no_email.exit_code(), 5);
    let empty_token =
        create_issue(&draft, &IssueCredentials::jira("ops@acme.test", "   ")).unwrap_err();
    assert_eq!(empty_token.exit_code(), 5);
}

#[test]
fn draft_round_trips_through_json() {
    let options = IssueOptions {
        target: IssueTarget::GitHub,
        repository: Some("acme/app".into()),
        ..IssueOptions::default()
    };
    let draft = render_issue_draft(&sample_bundle(), &options).unwrap();
    let json = serde_json::to_string(&draft).unwrap();
    let parsed: IssueDraft = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, draft);
    assert_eq!(parsed.version, ISSUE_DRAFT_VERSION);
}
