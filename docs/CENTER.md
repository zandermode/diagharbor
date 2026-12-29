# Self-Hosted Diagnostic Center

The diagnostic center is the team infrastructure stage of DiagHarbor: a small self-hosted HTTP service that stores diagnostic bundles, manages team users and roles, renders reports and timelines for stored bundles, searches their contents, and merges several stored bundles for cross-host fault analysis. It is implemented by the `diag-center` crate (`CENTER_API_VERSION` `1.0`), which also ships the `diagharbor-center` server binary and the `CenterClient` used by `diag-harbor center ...`.

Everything is self-hosted and local to your network: the server binds to `127.0.0.1:8787` by default, stores bundles on the local filesystem and never calls out to third-party services.

## Quick start

```powershell
# 1. Generate an admin token (printed once).
$token = (diagharbor-center token --json | ConvertFrom-Json).token

# 2. Start the center. On first start with an empty users file the bootstrap
#    token becomes the "admin" user (stored only as its SHA-256 hash).
$env:DIAGHARBOR_CENTER_TOKEN = $token
diagharbor-center serve --data-dir ./center-data --bind 127.0.0.1:8787

# 3. In another shell: point the CLI client at the center.
$env:DIAGHARBOR_CENTER_URL = "http://127.0.0.1:8787"
$env:DIAGHARBOR_CENTER_TOKEN = $token
diag-harbor center health
diag-harbor center push bundle.zip --name web-01
diag-harbor center list
diag-harbor center report bnd-0123456789abcdef --format html --output report.html
diag-harbor center search bnd-0123456789abcdef "connection refused"
diag-harbor center analyze bnd-0123456789abcdef bnd-fedcba9876543210
```

`diag-harbor center` reads the server URL from `--server URL` or `$DIAGHARBOR_CENTER_URL`, and the bearer token from `--token-env VAR` (default `DIAGHARBOR_CENTER_TOKEN`). Tokens are never accepted on argv.

## Roles and permissions

| Action | `viewer` | `member` | `admin` |
| --- | --- | --- | --- |
| `health` (no auth) | yes | yes | yes |
| `whoami`, `list`, `show`, `report`, `timeline`, `search`, `download`, `analyze` | yes | yes | yes |
| `push` (upload a bundle) | no (403) | yes | yes |
| `delete` a bundle | no (403) | own uploads only | any bundle |
| `users`, `user-add`, `user-delete` | no (403) | no (403) | yes |

- Roles serialize as `admin`, `member` and `viewer`.
- The last remaining `admin` cannot be deleted (HTTP 409 `E_CONFLICT`).
- Tokens are 64 hex characters (32 random bytes) and are stored in the users file only as SHA-256 hashes (`token_sha256`).

## CLI client (`diag-harbor center`)

| Command | Purpose | Notable options |
| --- | --- | --- |
| `center health` | Check reachability (no token needed) | `--server`, `--json` |
| `center whoami` | Show the authenticated user and role | `--server`, `--token-env`, `--json` |
| `center push BUNDLE` | Upload a bundle archive (ZIP, 7z, TAR, TAR.GZ, TAR.XZ, or a collection) | `--name NAME` (defaults to the file name) |
| `center list` | List stored bundle records | `--json` |
| `center show ID` | Show one bundle record | `--json` |
| `center report ID` | Render a stored bundle as `html`, `markdown` or `json` | `--format`, `--no-redact`, `--output FILE`, `--force` |
| `center timeline ID` | Merged timeline of a stored bundle | `--limit N` (default 200) |
| `center search ID QUERY` | Search file contents of a stored bundle | `--regex`, `--limit N` (default 200) |
| `center analyze ID...` | Merge several stored bundles for cross-host fault analysis | one or more bundle ids |
| `center download ID` | Download the stored archive | `--output FILE`, `--force` |
| `center delete ID` | Delete a stored bundle | — |
| `center users` | List users (admin) | — |
| `center user-add NAME` | Create a user and print its token once (admin) | `--role admin\|member\|viewer` (default `member`) |
| `center user-delete NAME` | Delete a user (admin) | — |

`--output` and `--download --output` refuse to overwrite an existing file unless `--force` is given (exit code 7, `E_EXPORT`). `report` without `--output` writes the raw report document to stdout. With `--json`, every command prints the server's JSON response (plus `ok` and, for downloads/reports written to a file, `output` and `size_bytes`); errors are printed as JSON on stderr and exit with the CLI's stable error code. Help and human-readable output are localized (English / 简体中文).

## Server binary (`diagharbor-center`)

| Command | Description |
| --- | --- |
| `serve --data-dir DIR` | Run the HTTP server. Options: `--bind ADDR` (default `127.0.0.1:8787`), `--users FILE` (default `DIR/users.json`), `--bootstrap-token-env VAR` (default `DIAGHARBOR_CENTER_TOKEN`), `--max-bundle-bytes N` (default 536870912 = 512 MiB), `--max-bundles N` (default 500) |
| `token [--json]` | Generate a random bearer token and print it with its SHA-256 hash |
| `add-user --users FILE --name NAME --role ROLE [--token-env VAR] [--json]` | Add or update a user offline. When `--token-env` is omitted a new random token is generated and printed once |
| `hash-token [--token-env VAR] [--json]` | Print the SHA-256 hash of a token read from an environment variable |

Bootstrap behavior: when the users file contains no users and a bootstrap token is set, the server creates the user `admin` with role `admin` and stores only the token's SHA-256 hash. When the users file already has users, the bootstrap token is ignored.

## HTTP API v1

All endpoints live under `/api/v1`. Responses are JSON (`{"ok": true, ...}`) except `report` and `download`, which return the raw document. Errors use:

```json
{ "ok": false, "error": { "code": "E_NOT_FOUND", "message": "bundle 'bnd-...' not found" } }
```

### Authentication

Every endpoint except `GET /api/v1/health` requires `Authorization: Bearer <token>`. The server hashes the presented token with SHA-256 and looks it up in the users file. Missing or unknown tokens return `401 E_UNAUTHORIZED`; insufficient role returns `403 E_FORBIDDEN`.

### Endpoints

| Method and path | Role | Request | Response |
| --- | --- | --- | --- |
| `GET /api/v1/health` | none | — | `200 {"ok":true,"service":"diagharbor-center","api_version":"1.0","bundles":N}` |
| `GET /api/v1/me` | any | — | `200 {"ok":true,"user":{"name","role"}}` |
| `GET /api/v1/users` | admin | — | `200 {"ok":true,"users":[{"name","role"}]}` |
| `POST /api/v1/users` | admin | `{"name":"alice","role":"member"}` | `201 {"ok":true,"user":{"name","role"},"token":"<64 hex, shown once>"}` |
| `DELETE /api/v1/users/{name}` | admin | — | `200 {"ok":true,"deleted":"alice"}`; `404 E_NOT_FOUND`; `409 E_CONFLICT` when removing the last admin |
| `GET /api/v1/bundles` | any | — | `200 {"ok":true,"bundles":[BundleRecord]}` |
| `POST /api/v1/bundles?name=NAME` | member/admin | raw archive bytes (`application/octet-stream`) | `201 {"ok":true,"duplicate":false,"bundle":BundleRecord}`; `200` with `"duplicate":true` when the same bytes are already stored |
| `GET /api/v1/bundles/{id}` | any | — | `200 {"ok":true,"bundle":BundleRecord}`; `404 E_NOT_FOUND` |
| `DELETE /api/v1/bundles/{id}` | member/admin (uploader or admin) | — | `200 {"ok":true,"deleted":"bnd-..."}` |
| `GET /api/v1/bundles/{id}/report` | any | query: `format=html\|markdown\|json` (default `html`), `redact=true\|false` (default `true`) | `200` raw report (`text/html`, `text/markdown` or `application/json`); `400 E_PARSE` for an unknown format |
| `GET /api/v1/bundles/{id}/timeline` | any | query: `limit=N` (default 200, max 5000) | `200 {"ok":true,"bundle_id":id,"timeline":Timeline}` |
| `GET /api/v1/bundles/{id}/search` | any | query: `q=QUERY` (required), `regex=true\|false`, `limit=N` (default 200, max 2000) | `200 {"ok":true,"bundle_id":id,"result":SearchResult}`; `400 E_PARSE` for an empty `q`; `422` for an invalid regex |
| `GET /api/v1/bundles/{id}/download` | any | — | `200` raw archive bytes (`application/octet-stream`) |
| `POST /api/v1/analyze` | any | `{"bundle_ids":["bnd-...","bnd-..."]}` (1–32 unique ids) | `200 {"ok":true,"bundles":[BundleRecord],"analysis":MergedTimeline}`; `400 E_PARSE` for empty, duplicate or more than 32 ids; `404 E_NOT_FOUND` for an unknown id |

`BundleRecord` fields: `id`, `name`, `sha256`, `size_bytes`, `uploaded_by`, `uploaded_at`, `adapter_id`, `adapter_name`, `host` (optional), `title`, `finding_count`, `critical_finding_count`, `error_count`, `warning_count`, `event_count`, `file_count`, `parse_status`, `schema_version`.

`Timeline` is the same document `diag-harbor timeline --json` prints; `SearchResult` is the same document `diag-harbor search --json` prints; `MergedTimeline` is the same document `diag-harbor merge --json` prints (hosts, dated/undated entries, findings, correlation clusters, notes).

### Status codes and error codes

| HTTP | Error code | Meaning |
| --- | --- | --- |
| 400 | `E_PARSE` | Malformed request, invalid JSON body, invalid query parameter, unknown report format |
| 401 | `E_UNAUTHORIZED` | Missing or invalid bearer token |
| 403 | `E_FORBIDDEN` | Authenticated but the role or ownership does not allow the action |
| 404 | `E_NOT_FOUND` | Unknown endpoint, bundle id or user name |
| 409 | `E_CONFLICT` | Duplicate user name, or removing the last admin |
| 413 | `E_LIMIT` | Upload exceeds `--max-bundle-bytes`, or the center already holds `--max-bundles` bundles |
| 422 | importer code | The uploaded archive could not be imported (for example `E_INVALID_ARCHIVE`, `E_SECURITY`, `E_UNSUPPORTED_FORMAT`); or an invalid search regex |
| 500 | `E_IO` / importer code | Storage failure or a stored bundle could not be reopened |

Client-side mapping in `CenterClient` (and therefore `diag-harbor center`): 401/403 → `E_OTHER` (exit 10), 404 → `E_NOT_FOUND` (exit 3), 400/409/422 → `E_PARSE` (exit 5), 413 → `E_LIMIT` (exit 4), other HTTP errors and transport failures → `E_OTHER` (exit 10).

### Bundle ids and deduplication

A bundle id is `bnd-` followed by the first 16 hex characters of the archive's SHA-256 (`bnd-0123456789abcdef`). Uploading bytes whose id already exists returns `200` with `duplicate: true` and the existing record without storing a second copy. The stored `name` defaults to the uploaded file name and is sanitized to a safe display name: the last path segment is kept, only ASCII letters, digits and `. _ - +` survive, the result is bounded to 128 characters, and it never influences the storage path.

## Storage layout

```
<data-dir>/
  index.json                 bundle records (rewritten on every change)
  users.json                 users with SHA-256 token hashes (default; override with --users)
  bundles/
    bnd-<16 hex>/
      bundle.zip             the uploaded archive bytes, unmodified
  tmp/                       in-flight uploads; removed on failure
```

- Uploads are written to `tmp/`, imported and validated with the standard DiagHarbor adapter registry, and only then moved to `bundles/<id>/bundle.zip` and added to `index.json`. A failed import removes the temporary file and never appears in the index.
- Stored bundles are reopened on demand for `report`, `timeline`, `search` and `analyze`, so the index holds only metadata.
- Deleting a bundle removes its directory and its index entry.

## Rust library

```rust
use diag_center::{CenterClient, CenterConfig, CenterServer, Role};

let config = CenterConfig::new("./center-data")
    .with_bind("127.0.0.1:0")
    .with_bootstrap_token(Some(admin_token));
let server = CenterServer::bind(config)?;
let handle = server.spawn()?; // background thread; handle.url() is http://127.0.0.1:<port>
let client = CenterClient::new(handle.url(), Some(admin_token))?;
let pushed = client.push(std::path::Path::new("bundle.zip"), Some("web-01"))?;
let created = client.create_user("alice", Role::Member)?;
let _ = handle.join();
```

`CenterConfig` also exposes `with_users_file`, `max_bundle_bytes` and `max_bundles`. `CenterServer::bind` binds the listener eagerly so `local_addr()` is known before `serve()` (blocking) or `spawn()` (background thread). `UsersFile` supports offline `load`, `save`, `upsert`, `remove`, `find_by_token_hash` and `admin_count`; `hash_token`, `generate_token` and `new_token` provide token helpers.

## Security notes and limitations

- **Trusted internal networks only.** The bundled server is a minimal HTTP/1.1 implementation built on `std::net::TcpListener` (one thread per connection, 60 s read/write timeouts, 64 KiB header limit, `Content-Length` bodies with `Expect: 100-continue` support). It does **not** implement TLS termination, chunked request bodies, keep-alive, rate limiting or CORS. Run it behind a TLS-terminating reverse proxy (for example nginx, Caddy or an internal ingress) when traffic leaves localhost, and restrict network access accordingly.
- **Tokens.** Tokens are high-entropy random values stored only as SHA-256 hashes in `users.json`; they are transmitted as bearer tokens on every request, so use HTTPS (via a proxy) outside localhost. The bootstrap token is read from an environment variable and never persisted in plaintext.
- **Redaction on reports.** `report` applies `diag_redact` default redaction unless `redact=false` / `--no-redact` is passed. Stored archives are the original uploaded bytes, unmodified — upload redacted bundles when raw archives must not contain secrets.
- **Single-process server.** The index is kept in memory behind a mutex and persisted as `index.json`; run one server process per data directory.
- **Bundle size limits.** Default limits are 512 MiB per upload and 500 stored bundles (`--max-bundle-bytes`, `--max-bundles`). The whole upload is read into memory before import.

## Testing

- `crates/diag-center/src/lib.rs` unit tests (roles, users file round-trip and lookup, query/segment helpers, limit parsing).
- `crates/diag-center/tests/center.rs` integration tests start a real `CenterServer` on `127.0.0.1:0` and drive it through `CenterClient`: health/auth/user management, upload/list/show/report/timeline/search/download/delete, role permissions, multi-bundle analysis and on-disk persistence, oversized/invalid/excess upload rejection, and client URL/endpoint validation.
- `crates/diag-cli/tests/cli.rs` integration tests spawn a real center in-process and exercise every `diag-harbor center ...` subcommand as a subprocess (JSON and text output, roles, error exit codes, overwrite protection).
