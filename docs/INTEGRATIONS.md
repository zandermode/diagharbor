# Issue Tracker Integrations

DiagHarbor can turn a diagnostic bundle into a **redacted issue draft** for GitHub Issues, GitLab Issues or Jira, and optionally create the issue through the tracker's HTTP API. The same capability is available from the CLI (`diag-harbor issue`) and from the stable developer facade crate (`diagharbor::issue`).

The integration is implemented by the `diag-issue` crate (`ISSUE_DRAFT_VERSION` `1.0`).

## Quick start

```powershell
# Draft only (nothing is sent anywhere): prints a redacted Markdown issue body.
diag-harbor issue bundle.zip --target github --repo acme/app --label support

# Create the issue (token is read from GITHUB_TOKEN or GH_TOKEN, never from argv).
$env:GITHUB_TOKEN = "ghp_..."
diag-harbor issue bundle.zip --target github --repo acme/app --label support --create

# One click: collect the local system into a DiagHarbor Collection first, then draft.
diag-harbor issue --collect ./support-bundle.zip --log /var/log/app.log --target gitlab --repo group/app
```

`--json` emits the complete draft document plus `ok`, `created` and (after `--create`) the `issue` object returned by the tracker. `--out FILE` writes the draft JSON to disk (existing files are refused unless `--force` is given).

## Targets

| Target | `--target` | Required options | Default endpoint | Labels in payload |
| --- | --- | --- | --- | --- |
| GitHub Issues | `github` | `--repo owner/repo` | `https://api.github.com/repos/{owner}/{repo}/issues` | JSON array |
| GitLab Issues | `gitlab` | `--repo <project path or numeric id>` | `https://gitlab.com/api/v4/projects/{urlencoded project}/issues` | comma-separated string |
| Jira | `jira` | `--project KEY`, `--jira-base URL` (or `JIRA_BASE_URL`) | `{base}/rest/api/2/issue` | JSON array (no whitespace allowed) |

`--api-base URL` overrides the API base for every target — use it for GitHub Enterprise (`https://ghe.example/api/v3`), self-hosted GitLab (`https://gitlab.example`) or Jira. For Jira, `--api-base` and `--jira-base` are interchangeable.

Other options:

- `--title TITLE` overrides the generated title. The default is `[{host}] {most severe finding title}`, falling back to `[{host}] {bundle title}`.
- `--label LABEL` (repeatable) adds labels.
- `--issue-type NAME` sets the Jira issue type (default `Bug`).
- `--note TEXT` appends a note to the body (for example where the bundle archive is attached).
- `--max-findings N` caps the findings listed in the body (default `10`; `0` omits findings).
- `--no-redact` disables the default redaction pass over the title and body. The draft then says **Redaction: disabled** explicitly.

## Draft content

The Markdown body contains:

1. **Summary** — bundle id and title, host (with trust state), operating system, format and adapter, source file and SHA-256, collection time, counts (files, logs, events, findings) and trust status (parse status, authenticity).
2. **Findings** — the most severe findings first, each with severity, description, rule id, category, trust state (`inferred`), evidence references (`path:line`) and recommendation. Findings beyond `--max-findings` are summarised as an omission line.
3. **Limitations** — the bundle's own limitations, the optional `--note`, and the redaction status.
4. **Provenance footer** — generator version and timestamp, a reminder that findings are inferred conclusions that need human review, and a note that the bundle archive can be attached for raw evidence.

By default the title and body pass through `diag_redact`'s default redaction categories before the draft is finalised, so credentials that appear in finding titles or descriptions are replaced with `[REDACTED:...]` placeholders. Redaction is a safety net, not a guarantee: review the draft before posting, especially with `--no-redact`. The draft never uploads the bundle itself — attach the archive to the created issue manually when maintainers need raw evidence.

## Credentials

Tokens are **only** read from environment variables. There is no `--token` flag.

| Target | Default variables | Auth header | Extra requirements |
| --- | --- | --- | --- |
| GitHub | `GITHUB_TOKEN`, then `GH_TOKEN` | `Authorization: Bearer <token>` | `Accept: application/vnd.github+json` semantics via `Accept: application/json` and `X-GitHub-Api-Version: 2022-11-28` |
| GitLab | `GITLAB_TOKEN` | `PRIVATE-TOKEN: <token>` | — |
| Jira | `JIRA_TOKEN` | `Authorization: Basic base64(email:token)` | `JIRA_EMAIL` (account e-mail) is required |

`--token-env VAR` reads the token from a specific variable instead of the defaults. Missing or empty variables fail with exit code `5` (`E_PARSE`) before any network request is made.

## Request payloads

- **GitHub**: `{"title": ..., "body": ..., "labels": [...]}` POSTed to `/repos/{owner}/{repo}/issues`. The response `number` becomes the key `#42`; `html_url` is the issue URL.
- **GitLab**: `{"title": ..., "description": ..., "labels": "a,b"}` POSTed to `/api/v4/projects/{percent-encoded project}/issues`. The response `iid` becomes the key `#3`; `web_url` is the issue URL.
- **Jira**: `{"fields": {"project": {"key": ...}, "summary": ..., "description": ..., "issuetype": {"name": ...}, "labels": [...]}}` POSTed to `/rest/api/2/issue`. The response `key` (for example `OPS-45`) is the key; the browse URL is `{jira-base}/browse/{key}`.

HTTP requests use a 15 s connect timeout and a 60 s total timeout. Error mapping:

| Tracker response | Error code | Exit code |
| --- | --- | --- |
| 401 / 403 | `E_OTHER` (credentials rejected) | 10 |
| 404 | `E_NOT_FOUND` | 3 |
| 400 / 422 | `E_PARSE` (payload rejected) | 5 |
| Other non-2xx | `E_OTHER` | 10 |
| Transport failure | `E_OTHER` | 10 |
| Response without an issue identifier | `E_OTHER` | 10 |

## One-click bundles for third-party applications

`diag-harbor issue --collect OUT` (or `diagharbor::issue::collect_and_submit`) runs the local read-only collection from `diag-collect` into `OUT` (directory or `.zip`), then opens that collection through the `diagharbor-collect` adapter and renders the draft from it. The `--log`, `--system-logs`, `--max-log-bytes`, `--no-redact` and `--force` flags control collection; existing output is refused unless `--force` is given (exit code `7`). `--collect` cannot be combined with a bundle path.

Embedding in a Rust application through the facade crate:

```rust
use diagharbor::issue::{collect_and_submit, IssueOptions, IssueTarget};

let options = IssueOptions {
    target: IssueTarget::GitHub,
    repository: Some("acme/app".into()),
    labels: vec!["support".into()],
    ..IssueOptions::default()
};
// Draft only; pass Some(&credentials) to create the issue as well.
let outcome = collect_and_submit(
    &diagharbor::collect::CollectionOptions::default(),
    "support-bundle.zip",
    false,
    &options,
    None,
)?;
println!("{}", outcome.draft.body);
```

`diagharbor::issue::submit(path, &options, Some(&credentials))` opens an existing bundle and creates the issue in one call; `draft_from_path` renders a draft without network access.

## Testing

`diag-issue` unit tests cover draft rendering for all three targets, redaction of secrets in titles and bodies, finding ordering, truncation and input validation. Integration tests (`crates/diag-issue/tests/integrations.rs`) start a local `TcpListener` mock server and verify the exact request line, auth headers, JSON payloads, response parsing and HTTP error mapping. CLI integration tests (`crates/diag-cli/tests/cli.rs`, `issue_*`) exercise the same paths end to end, including `--collect` and missing-token failures. No live tracker is contacted by the test suite.
