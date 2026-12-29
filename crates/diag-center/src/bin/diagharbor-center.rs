//! `diagharbor-center` — self-hosted DiagHarbor diagnostic center server and
//! offline user/token administration.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use diag_center::{hash_token, new_token, CenterConfig, CenterServer, Role, User, UsersFile};

#[derive(Parser, Debug)]
#[command(
    name = "diagharbor-center",
    version,
    about = "Self-hosted DiagHarbor diagnostic center: bundle management, team roles and fault analysis"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RoleArg {
    #[value(name = "admin")]
    Admin,
    #[value(name = "member")]
    Member,
    #[value(name = "viewer")]
    Viewer,
}

impl From<RoleArg> for Role {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Admin => Self::Admin,
            RoleArg::Member => Self::Member,
            RoleArg::Viewer => Self::Viewer,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the diagnostic center HTTP server.
    Serve {
        /// Listen address (host:port).
        #[arg(long, default_value = diag_center::DEFAULT_BIND)]
        bind: String,
        /// Data directory holding bundles and index.json.
        #[arg(long)]
        data_dir: PathBuf,
        /// Users file. Defaults to DATA_DIR/users.json.
        #[arg(long)]
        users: Option<PathBuf>,
        /// Environment variable holding the bootstrap admin token. Used only when the users file has no users.
        #[arg(long, default_value = diag_center::DEFAULT_TOKEN_ENV)]
        bootstrap_token_env: String,
        /// Maximum accepted bundle upload size in bytes.
        #[arg(long, default_value_t = diag_center::DEFAULT_MAX_BUNDLE_BYTES)]
        max_bundle_bytes: u64,
        /// Maximum number of stored bundles.
        #[arg(long, default_value_t = diag_center::DEFAULT_MAX_BUNDLES)]
        max_bundles: usize,
    },
    /// Generate a random bearer token and print it with its SHA-256 hash.
    Token {
        /// Emit JSON instead of plain text.
        #[arg(long)]
        json: bool,
    },
    /// Add or update a user in a users file (offline user management).
    AddUser {
        /// Users file to update.
        #[arg(long)]
        users: PathBuf,
        /// User name (1-64 characters: letters, digits, '.', '_' or '-').
        #[arg(long)]
        name: String,
        /// Role: admin, member or viewer.
        #[arg(long, value_enum)]
        role: RoleArg,
        /// Environment variable holding the token to store. When omitted, a new random token is generated and printed once.
        #[arg(long)]
        token_env: Option<String>,
        /// Emit JSON instead of plain text.
        #[arg(long)]
        json: bool,
    },
    /// Print the SHA-256 hash of a token from an environment variable.
    HashToken {
        /// Environment variable holding the token.
        #[arg(long, default_value = diag_center::DEFAULT_TOKEN_ENV)]
        token_env: String,
        /// Emit JSON instead of plain text.
        #[arg(long)]
        json: bool,
    },
}

fn run(cli: Cli) -> Result<i32, diag_core::DiagError> {
    match cli.command {
        Commands::Serve {
            bind,
            data_dir,
            users,
            bootstrap_token_env,
            max_bundle_bytes,
            max_bundles,
        } => {
            let users_file = users.unwrap_or_else(|| data_dir.join("users.json"));
            let bootstrap_token = std::env::var(&bootstrap_token_env)
                .ok()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
            let mut config = CenterConfig::new(&data_dir)
                .with_bind(&bind)
                .with_users_file(&users_file)
                .with_bootstrap_token(bootstrap_token);
            config.max_bundle_bytes = max_bundle_bytes;
            config.max_bundles = max_bundles;
            let server = CenterServer::bind(config)?;
            let addr = server.local_addr()?;
            println!(
                "DiagHarbor center v{} listening on http://{addr} (data: {}, users: {})",
                diag_core::APP_VERSION,
                data_dir.display(),
                users_file.display()
            );
            server.serve()?;
            Ok(0)
        }
        Commands::Token { json } => {
            let (token, hash) = new_token();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "token": token,
                        "token_sha256": hash,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("{token}");
                eprintln!("token_sha256: {hash}");
            }
            Ok(0)
        }
        Commands::AddUser {
            users,
            name,
            role,
            token_env,
            json,
        } => {
            let name = name.trim();
            if name.is_empty()
                || name.len() > 64
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(diag_core::DiagError::Parse(
                    "user name must be 1-64 characters of letters, digits, '.', '_' or '-'"
                        .to_string(),
                ));
            }
            let mut file = UsersFile::load(&users)?;
            let (token, generated) = match token_env.as_deref() {
                Some(var) => {
                    let value = std::env::var(var)
                        .ok()
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| {
                            diag_core::DiagError::Parse(format!(
                                "environment variable {var} is not set or empty"
                            ))
                        })?;
                    (value, false)
                }
                None => {
                    let (token, _) = new_token();
                    (token, true)
                }
            };
            let role: Role = role.into();
            let replaced = file.upsert(User {
                name: name.to_string(),
                role,
                token_sha256: hash_token(&token),
            });
            file.save(&users)?;
            if json {
                let mut value = serde_json::json!({
                    "ok": true,
                    "replaced": replaced,
                    "user": { "name": name, "role": role },
                    "users_file": users.display().to_string(),
                });
                if generated {
                    value["token"] = serde_json::json!(token);
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).unwrap_or_default()
                );
            } else {
                println!(
                    "{} user '{name}' ({}) in {}",
                    if replaced { "Updated" } else { "Added" },
                    role.as_str(),
                    users.display()
                );
                if generated {
                    println!("Token (shown once, store it safely): {token}");
                }
            }
            Ok(0)
        }
        Commands::HashToken { token_env, json } => {
            let value = std::env::var(&token_env)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    diag_core::DiagError::Parse(format!(
                        "environment variable {token_env} is not set or empty"
                    ))
                })?;
            let hash = hash_token(&value);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "token_env": token_env,
                        "token_sha256": hash,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("{hash}");
            }
            Ok(0)
        }
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error[{}]: {err}", err.code());
            std::process::exit(err.exit_code());
        }
    }
}
