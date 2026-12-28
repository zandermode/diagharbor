//! Evidence integrity: SHA-256 manifests, optional detached Ed25519 signatures
//! and verification reports.
//!
//! Integrity is not authenticity. A passing verification report without a
//! trusted signature proves only that the archive members match the hashes
//! recorded in the supplied manifest. It does not prove who produced the bundle
//! or that the manifest itself is genuine.
//!
//! Signed manifests add a detached Ed25519 signature over the exact manifest
//! file bytes. The signature is only reported as `signed_trusted` when integrity
//! verification passes, the signature verifies, and the embedded public key
//! matches a public key supplied out of band. There is no PKI, certificate or
//! identity claim: a matching key means "consistent with that key", nothing more.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use diag_archive::{ArchiveEntry, ArchiveReader, EntryKind, MAX_RANGE_LENGTH};
use diag_core::{
    AuthenticityStatus, DiagError, DiagResult, DiagnosticBundle, APP_NAME, APP_VERSION,
    SCHEMA_VERSION,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

pub const MANIFEST_SCHEMA_VERSION: &str = "1.0.0";
pub const MANIFEST_TYPE: &str = "diagharbor.evidence_manifest";
pub const SIGNATURE_SCHEMA_VERSION: &str = "1.0.0";
pub const SIGNATURE_TYPE: &str = "diagharbor.manifest_signature";
pub const SIGNING_KEY_TYPE: &str = "diagharbor.signing_key";
pub const SIGNATURE_ALGORITHM: &str = "ed25519";
/// SHA-256 of the empty byte string. Used for non-regular entries (directories,
/// symlinks, special files) which have no readable content. Their `kind` field
/// records why the digest is the empty digest.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub const AUTHENTICITY_STATEMENT: &str = "SHA-256 integrity manifest. Hashes demonstrate internal consistency between this manifest and the archive members only; they do not authenticate the producer, origin, or collection integrity of the bundle.";
pub const SIGNATURE_STATEMENT: &str = "Detached Ed25519 signature over the exact bytes of the manifest file. A valid signature proves possession of the private key matching the embedded public key; it is not a PKI, certificate or identity attestation. Trust the public key only when you obtained it out of band.";
pub const SIGNED_TRUSTED_STATEMENT: &str = "The bundle matches the manifest and the manifest signature verified against the public key supplied out of band. This establishes consistency with that key only; it is not a PKI or third-party identity attestation.";
pub const PLUGIN_SIGNATURE_STATEMENT: &str = "Detached Ed25519 signature over the exact bytes of a WebAssembly plugin module. A valid signature proves possession of the private key matching the embedded public key; it is not a PKI or publisher identity attestation. Trust the public key only when you obtained it out of band.";
pub const SIGNING_KEY_WARNING: &str = "This file contains an unencrypted Ed25519 private key. Keep it private and backed up; anyone with this file can sign manifests that verify as this key.";
pub const PROTECTED_SIGNING_KEY_WARNING: &str = "This file contains an Ed25519 private key encrypted with Argon2id + AES-256-GCM under the passphrase you chose. The public key and metadata are not encrypted. Keep the file and passphrase separate; there is no recovery if the passphrase is lost.";
pub const KEY_ENCRYPTION_ALGORITHM: &str = "argon2id-aes256gcm";
const KEY_ENCRYPTION_AAD: &[u8] = b"diagharbor-signing-key-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratorInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBundle {
    pub bundle_id: String,
    pub title: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub schema_version: String,
    pub format: String,
    pub source_file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub archive_format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticityInfo {
    pub status: String,
    pub statement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceManifest {
    pub schema_version: String,
    pub manifest_type: String,
    pub generated_at: DateTime<Utc>,
    pub generator: GeneratorInfo,
    pub bundle: ManifestBundle,
    pub files: Vec<ManifestFile>,
    pub parser_versions: BTreeMap<String, String>,
    pub authenticity: AuthenticityInfo,
}

/// Hash one archive entry. Regular files are streamed in bounded chunks; the
/// number of bytes actually read is checked against the declared size.
pub fn hash_entry(source: &dyn ArchiveReader, entry: &ArchiveEntry) -> DiagResult<String> {
    if entry.kind != EntryKind::File {
        return Ok(EMPTY_SHA256.to_string());
    }
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    while offset < entry.size {
        if source.is_cancelled() {
            return Err(DiagError::Cancelled);
        }
        let want = (entry.size - offset).min(MAX_RANGE_LENGTH as u64) as usize;
        let chunk = source.read_range(&entry.path, offset, want)?;
        if chunk.is_empty() {
            return Err(DiagError::Verification(format!(
                "unexpected end of entry '{}' at byte {offset} of {}",
                entry.path, entry.size
            )));
        }
        offset += chunk.len() as u64;
        hasher.update(&chunk);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Build an integrity manifest for the current contents of `source`.
pub fn generate_manifest(
    bundle: &DiagnosticBundle,
    source: &dyn ArchiveReader,
) -> DiagResult<EvidenceManifest> {
    let mut files = Vec::with_capacity(source.entries().len());
    let mut total: u64 = 0;
    for entry in source.entries() {
        if source.is_cancelled() {
            return Err(DiagError::Cancelled);
        }
        let sha256 = hash_entry(source, entry)?;
        let size = if entry.kind == EntryKind::File {
            entry.size
        } else {
            0
        };
        if entry.kind == EntryKind::File {
            total += size;
        }
        files.push(ManifestFile {
            path: entry.path.clone(),
            kind: entry.kind.as_str().to_string(),
            size,
            sha256,
        });
    }
    let source_sha256 = source.source_hash().ok();
    let mut parser_versions = BTreeMap::new();
    parser_versions.insert(
        format!("adapter:{}", bundle.metadata.adapter_id),
        bundle.metadata.adapter_version.clone(),
    );
    parser_versions.insert("diag-ir".to_string(), SCHEMA_VERSION.to_string());
    parser_versions.insert("diag-harbor".to_string(), APP_VERSION.to_string());

    Ok(EvidenceManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        manifest_type: MANIFEST_TYPE.to_string(),
        generated_at: Utc::now(),
        generator: GeneratorInfo {
            name: APP_NAME.to_string(),
            version: APP_VERSION.to_string(),
        },
        bundle: ManifestBundle {
            bundle_id: bundle.metadata.bundle_id.clone(),
            title: bundle.metadata.title.clone(),
            adapter_id: bundle.metadata.adapter_id.clone(),
            adapter_version: bundle.metadata.adapter_version.clone(),
            schema_version: bundle.schema_version.clone(),
            format: bundle.metadata.format.clone(),
            source_file_name: bundle.metadata.source_file_name.clone(),
            source_sha256,
            entry_count: source.entries().len(),
            total_uncompressed_bytes: total,
            archive_format: source.format().as_str().to_string(),
        },
        files,
        parser_versions,
        authenticity: AuthenticityInfo {
            status: "not_verified".to_string(),
            statement: AUTHENTICITY_STATEMENT.to_string(),
        },
    })
}

pub fn manifest_to_json(manifest: &EvidenceManifest) -> DiagResult<String> {
    serde_json::to_string_pretty(manifest)
        .map_err(|e| DiagError::Other(format!("failed to serialize manifest: {e}")))
}

/// Exact bytes written to disk for a manifest: pretty JSON followed by a newline.
/// Signatures cover these bytes, not a re-serialization of the manifest.
pub fn manifest_file_bytes(manifest: &EvidenceManifest) -> DiagResult<Vec<u8>> {
    let mut bytes = manifest_to_json(manifest)?.into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_new_file(path: &Path, bytes: &[u8]) -> DiagResult<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                DiagError::Other(format!(
                    "refusing to overwrite existing file {}",
                    path.display()
                ))
            } else {
                DiagError::Io(format!("{}: {e}", path.display()))
            }
        })?;
    file.write_all(bytes)?;
    Ok(())
}

/// Write exact manifest bytes to a new file. Existing files are never overwritten.
pub fn write_manifest_bytes(path: impl AsRef<Path>, bytes: &[u8]) -> DiagResult<()> {
    write_new_file(path.as_ref(), bytes)
}

/// Write a manifest to a new file. Existing files are never overwritten.
pub fn write_manifest(path: impl AsRef<Path>, manifest: &EvidenceManifest) -> DiagResult<()> {
    let bytes = manifest_file_bytes(manifest)?;
    write_manifest_bytes(path, &bytes)
}

// ---------------------------------------------------------------------------
// Detached Ed25519 manifest signatures
// ---------------------------------------------------------------------------

/// A detached signature over the exact manifest file bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    pub schema_version: String,
    pub signature_type: String,
    pub algorithm: String,
    pub created_at: DateTime<Utc>,
    /// Short identifier derived from the public key (first 16 hex chars of its SHA-256).
    pub key_id: String,
    /// Embedded Ed25519 public key (32 bytes, hex). Self-asserted unless compared
    /// with an expected public key supplied out of band.
    pub public_key: String,
    /// SHA-256 of the exact manifest file bytes that were signed.
    pub manifest_sha256: String,
    /// Ed25519 signature (64 bytes, hex) over the manifest file bytes.
    pub signature: String,
    pub statement: String,
}

/// On-disk signing key file produced by [`generate_keypair`] or
/// [`generate_protected_keypair`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyFile {
    pub schema_version: String,
    pub key_type: String,
    pub algorithm: String,
    pub created_at: DateTime<Utc>,
    pub key_id: String,
    pub public_key: String,
    /// Ed25519 private key seed (32 bytes, hex). Empty when `encryption` is set.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    pub warning: String,
    /// Present when the private key seed is encrypted with a passphrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<KeyFileEncryption>,
}

/// Passphrase-based encryption parameters for a signing key file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFileEncryption {
    /// Always `argon2id-aes256gcm`.
    pub algorithm: String,
    /// Argon2id memory cost in KiB.
    pub memory_kib: u32,
    /// Argon2id iteration count.
    pub iterations: u32,
    /// Argon2id parallelism.
    pub parallelism: u32,
    /// 16-byte salt, hex.
    pub salt: String,
    /// 12-byte AES-GCM nonce, hex.
    pub nonce: String,
    /// AES-256-GCM ciphertext (encrypted 32-byte seed + 16-byte tag), hex.
    pub ciphertext: String,
}

/// Argon2id parameters used for new protected key files.
pub const KEY_ENCRYPTION_MEMORY_KIB: u32 = 19_456;
pub const KEY_ENCRYPTION_ITERATIONS: u32 = 2;
pub const KEY_ENCRYPTION_PARALLELISM: u32 = 1;

/// True when the key file stores an encrypted private key.
pub fn signing_key_file_is_encrypted(file: &SigningKeyFile) -> bool {
    file.encryption.is_some()
}

/// Short key identifier: first 8 bytes of SHA-256(public key), hex encoded.
pub fn key_id_for_public_key(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    hex::encode(&digest[..8])
}

/// Generate a fresh Ed25519 keypair and its serializable key file record.
pub fn generate_keypair() -> (SigningKey, SigningKeyFile) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let public_key = signing_key.verifying_key().to_bytes();
    let public_key_hex = hex::encode(public_key);
    let key_id = key_id_for_public_key(&public_key);
    let file = SigningKeyFile {
        schema_version: SIGNATURE_SCHEMA_VERSION.to_string(),
        key_type: SIGNING_KEY_TYPE.to_string(),
        algorithm: SIGNATURE_ALGORITHM.to_string(),
        created_at: Utc::now(),
        key_id,
        public_key: public_key_hex,
        private_key: hex::encode(signing_key.to_bytes()),
        warning: SIGNING_KEY_WARNING.to_string(),
        encryption: None,
    };
    (signing_key, file)
}

fn derive_key_encryption_key(
    passphrase: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> DiagResult<[u8; 32]> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| DiagError::Parse(format!("invalid key encryption parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| DiagError::Other(format!("key derivation failed: {e}")))?;
    Ok(key)
}

/// Encrypt the private key of `file` with a passphrase (Argon2id +
/// AES-256-GCM). The returned file has an empty `private_key` and an
/// `encryption` block; public key and metadata stay in clear text.
pub fn encrypt_signing_key_file(
    file: &SigningKeyFile,
    passphrase: &str,
) -> DiagResult<SigningKeyFile> {
    if passphrase.is_empty() {
        return Err(DiagError::Parse(
            "passphrase must not be empty when encrypting a signing key".into(),
        ));
    }
    if file.encryption.is_some() {
        return Err(DiagError::Parse(
            "signing key file is already encrypted".into(),
        ));
    }
    let seed = decode_fixed_hex::<32>(&file.private_key, "private key")?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key_encryption_key(
        passphrase,
        &salt,
        KEY_ENCRYPTION_MEMORY_KIB,
        KEY_ENCRYPTION_ITERATIONS,
        KEY_ENCRYPTION_PARALLELISM,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| DiagError::Other(format!("failed to initialize cipher: {e}")))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &seed,
                aad: KEY_ENCRYPTION_AAD,
            },
        )
        .map_err(|e| DiagError::Other(format!("failed to encrypt signing key: {e}")))?;
    let mut encrypted = file.clone();
    encrypted.private_key = String::new();
    encrypted.warning = PROTECTED_SIGNING_KEY_WARNING.to_string();
    encrypted.encryption = Some(KeyFileEncryption {
        algorithm: KEY_ENCRYPTION_ALGORITHM.to_string(),
        memory_kib: KEY_ENCRYPTION_MEMORY_KIB,
        iterations: KEY_ENCRYPTION_ITERATIONS,
        parallelism: KEY_ENCRYPTION_PARALLELISM,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    });
    Ok(encrypted)
}

/// Decrypt the private key of an encrypted key file and verify that it matches
/// the public key and key id stored in the file.
pub fn decrypt_signing_key_file(file: &SigningKeyFile, passphrase: &str) -> DiagResult<SigningKey> {
    validate_signing_key_header(file)?;
    let Some(enc) = &file.encryption else {
        return signing_key_from_hex(&file.private_key);
    };
    if enc.algorithm != KEY_ENCRYPTION_ALGORITHM {
        return Err(DiagError::UnsupportedFormat(format!(
            "unsupported signing key encryption algorithm '{}'",
            enc.algorithm
        )));
    }
    if !file.private_key.trim().is_empty() {
        return Err(DiagError::Parse(
            "signing key file contains both a private_key and an encryption block".into(),
        ));
    }
    if enc.memory_kib == 0 || enc.iterations == 0 || enc.parallelism == 0 {
        return Err(DiagError::Parse(
            "signing key encryption parameters must be non-zero".into(),
        ));
    }
    let salt =
        hex::decode(&enc.salt).map_err(|e| DiagError::Parse(format!("signing key salt: {e}")))?;
    let nonce =
        hex::decode(&enc.nonce).map_err(|e| DiagError::Parse(format!("signing key nonce: {e}")))?;
    if salt.len() != 16 || nonce.len() != 12 {
        return Err(DiagError::Parse(
            "signing key encryption salt/nonce have unexpected lengths".into(),
        ));
    }
    let ciphertext = hex::decode(&enc.ciphertext)
        .map_err(|e| DiagError::Parse(format!("signing key ciphertext: {e}")))?;
    let key = derive_key_encryption_key(
        passphrase,
        &salt,
        enc.memory_kib,
        enc.iterations,
        enc.parallelism,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| DiagError::Other(format!("failed to initialize cipher: {e}")))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: KEY_ENCRYPTION_AAD,
            },
        )
        .map_err(|_| {
            DiagError::Parse(
                "failed to decrypt signing key: wrong passphrase or corrupted key file".into(),
            )
        })?;
    let seed: [u8; 32] = plaintext.try_into().map_err(|v: Vec<u8>| {
        DiagError::Parse(format!(
            "decrypted signing key has unexpected length {}",
            v.len()
        ))
    })?;
    verify_key_matches_file(SigningKey::from_bytes(&seed), file)
}

/// Generate a fresh Ed25519 keypair whose private key is encrypted with
/// `passphrase` in the returned key file.
pub fn generate_protected_keypair(passphrase: &str) -> DiagResult<(SigningKey, SigningKeyFile)> {
    let (signing_key, file) = generate_keypair();
    let encrypted = encrypt_signing_key_file(&file, passphrase)?;
    Ok((signing_key, encrypted))
}

/// Serialize a signing key file. Encrypted key files contain no plaintext
/// private key; unencrypted key files do.
pub fn signing_key_to_json(file: &SigningKeyFile) -> DiagResult<String> {
    serde_json::to_string_pretty(file)
        .map_err(|e| DiagError::Other(format!("failed to serialize signing key: {e}")))
}

/// Write a signing key file to a new path. Existing files are never overwritten.
pub fn write_signing_key_file(path: impl AsRef<Path>, file: &SigningKeyFile) -> DiagResult<()> {
    let mut bytes = signing_key_to_json(file)?.into_bytes();
    bytes.push(b'\n');
    write_new_file(path.as_ref(), &bytes)
}

fn decode_fixed_hex<const N: usize>(value: &str, what: &str) -> DiagResult<[u8; N]> {
    let raw = hex::decode(value.trim()).map_err(|e| DiagError::Parse(format!("{what}: {e}")))?;
    let array: [u8; N] = raw.try_into().map_err(|v: Vec<u8>| {
        DiagError::Parse(format!("{what}: expected {N} bytes, got {}", v.len()))
    })?;
    Ok(array)
}

/// Parse an Ed25519 signing key from a 32-byte hex seed.
pub fn signing_key_from_hex(value: &str) -> DiagResult<SigningKey> {
    let seed = decode_fixed_hex::<32>(value, "private key")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn validate_signing_key_header(file: &SigningKeyFile) -> DiagResult<()> {
    if file.key_type != SIGNING_KEY_TYPE || file.algorithm != SIGNATURE_ALGORITHM {
        return Err(DiagError::Parse(
            "file is not a DiagHarbor Ed25519 signing key".into(),
        ));
    }
    if file.schema_version != SIGNATURE_SCHEMA_VERSION {
        return Err(DiagError::Parse(format!(
            "unsupported signing key schema version '{}'",
            file.schema_version
        )));
    }
    Ok(())
}

fn verify_key_matches_file(key: SigningKey, file: &SigningKeyFile) -> DiagResult<SigningKey> {
    let public_key = key.verifying_key().to_bytes();
    if hex::encode(public_key) != file.public_key.trim().to_ascii_lowercase() {
        return Err(DiagError::Parse(
            "signing key file public_key does not match its private_key".into(),
        ));
    }
    if key_id_for_public_key(&public_key) != file.key_id {
        return Err(DiagError::Parse(
            "signing key file key_id does not match its public key".into(),
        ));
    }
    Ok(key)
}

/// Parse a signing key file JSON document without decrypting it.
pub fn parse_signing_key_file(raw: &str) -> DiagResult<SigningKeyFile> {
    let file: SigningKeyFile = serde_json::from_str(raw)
        .map_err(|e| DiagError::Parse(format!("invalid signing key file: {e}")))?;
    validate_signing_key_header(&file)?;
    Ok(file)
}

/// Load and validate an unencrypted signing key file created by
/// [`generate_keypair`]. Encrypted key files are rejected with a message
/// pointing at [`read_signing_key_file_with_passphrase`].
pub fn read_signing_key_file(path: impl AsRef<Path>) -> DiagResult<SigningKey> {
    let raw = std::fs::read_to_string(path.as_ref())?;
    let file = parse_signing_key_file(&raw)?;
    if file.encryption.is_some() {
        return Err(DiagError::Parse(
            "signing key file is encrypted; supply a passphrase to use it".into(),
        ));
    }
    let key = signing_key_from_hex(&file.private_key)?;
    verify_key_matches_file(key, &file)
}

/// Load a signing key file that may be encrypted with `passphrase`.
/// Unencrypted key files are accepted and the passphrase is ignored.
pub fn read_signing_key_file_with_passphrase(
    path: impl AsRef<Path>,
    passphrase: &str,
) -> DiagResult<SigningKey> {
    let raw = std::fs::read_to_string(path.as_ref())?;
    let file = parse_signing_key_file(&raw)?;
    decrypt_signing_key_file(&file, passphrase)
}

/// Read a key file and return its metadata (including whether it is encrypted)
/// without decrypting the private key.
pub fn read_signing_key_file_metadata(path: impl AsRef<Path>) -> DiagResult<SigningKeyFile> {
    let raw = std::fs::read_to_string(path.as_ref())?;
    let mut file = parse_signing_key_file(&raw)?;
    // Never hand the plaintext private key to metadata callers.
    if file.encryption.is_none() {
        file.private_key.clear();
    }
    Ok(file)
}

/// Sign exact manifest file bytes with an Ed25519 key.
pub fn sign_manifest_bytes(manifest_bytes: &[u8], signing_key: &SigningKey) -> ManifestSignature {
    let signature = signing_key.sign(manifest_bytes);
    let public_key = signing_key.verifying_key().to_bytes();
    ManifestSignature {
        schema_version: SIGNATURE_SCHEMA_VERSION.to_string(),
        signature_type: SIGNATURE_TYPE.to_string(),
        algorithm: SIGNATURE_ALGORITHM.to_string(),
        created_at: Utc::now(),
        key_id: key_id_for_public_key(&public_key),
        public_key: hex::encode(public_key),
        manifest_sha256: hex::encode(Sha256::digest(manifest_bytes)),
        signature: hex::encode(signature.to_bytes()),
        statement: SIGNATURE_STATEMENT.to_string(),
    }
}

/// Sign exact WebAssembly plugin module bytes with an Ed25519 key. Uses the
/// same detached signature schema as manifest signatures, with a plugin
/// specific statement.
pub fn sign_plugin_bytes(wasm_bytes: &[u8], signing_key: &SigningKey) -> ManifestSignature {
    let mut signature = sign_manifest_bytes(wasm_bytes, signing_key);
    signature.statement = PLUGIN_SIGNATURE_STATEMENT.to_string();
    signature
}

/// Check a detached plugin signature against the exact `.wasm` bytes. Only a
/// signature that verifies and matches `expected_public_key` is `Valid`.
pub fn check_plugin_signature(
    wasm_bytes: &[u8],
    signature_json: &str,
    expected_public_key: Option<&str>,
) -> SignatureCheck {
    let mut check = check_signature(wasm_bytes, signature_json, expected_public_key);
    check.statement = PLUGIN_SIGNATURE_STATEMENT.to_string();
    check
}

pub fn signature_to_json(signature: &ManifestSignature) -> DiagResult<String> {
    serde_json::to_string_pretty(signature)
        .map_err(|e| DiagError::Other(format!("failed to serialize signature: {e}")))
}

/// Write a detached signature to a new path. Existing files are never overwritten.
pub fn write_signature(path: impl AsRef<Path>, signature: &ManifestSignature) -> DiagResult<()> {
    let mut bytes = signature_to_json(signature)?.into_bytes();
    bytes.push(b'\n');
    write_new_file(path.as_ref(), &bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Cryptographic signature matches the manifest bytes and the embedded key.
    Valid,
    /// Signature does not verify, or the signed digest does not match the bytes.
    Invalid,
    /// Signature is valid under the embedded key, which differs from the expected key.
    KeyMismatch,
    /// Signature file is not structurally valid.
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureCheck {
    pub status: SignatureStatus,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// `Some(true)` when an expected public key was supplied and matches the
    /// embedded key; `Some(false)` when it differs; `None` when none was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_key_match: Option<bool>,
    pub manifest_sha256_matches: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub statement: String,
}

fn malformed_signature(detail: impl Into<String>) -> SignatureCheck {
    SignatureCheck {
        status: SignatureStatus::Malformed,
        algorithm: SIGNATURE_ALGORITHM.to_string(),
        key_id: None,
        public_key: None,
        trusted_key_match: None,
        manifest_sha256_matches: false,
        detail: Some(detail.into()),
        statement: SIGNATURE_STATEMENT.to_string(),
    }
}

/// Check a detached signature JSON document against the exact manifest file
/// bytes. `expected_public_key`, when supplied, is a hex Ed25519 public key
/// obtained out of band; only a match allows `signed_trusted` authenticity.
pub fn check_signature(
    manifest_bytes: &[u8],
    signature_json: &str,
    expected_public_key: Option<&str>,
) -> SignatureCheck {
    let sig: ManifestSignature = match serde_json::from_str(signature_json) {
        Ok(s) => s,
        Err(e) => return malformed_signature(format!("signature is not valid JSON: {e}")),
    };
    if sig.schema_version != SIGNATURE_SCHEMA_VERSION {
        return malformed_signature(format!(
            "unsupported signature schema version '{}'",
            sig.schema_version
        ));
    }
    if sig.signature_type != SIGNATURE_TYPE || sig.algorithm != SIGNATURE_ALGORITHM {
        return malformed_signature(format!(
            "unexpected signature type '{}' / algorithm '{}'",
            sig.signature_type, sig.algorithm
        ));
    }
    let public_key = match decode_fixed_hex::<32>(&sig.public_key, "public key") {
        Ok(k) => k,
        Err(e) => return malformed_signature(e.to_string()),
    };
    let signature_bytes = match decode_fixed_hex::<64>(&sig.signature, "signature") {
        Ok(s) => s,
        Err(e) => return malformed_signature(e.to_string()),
    };
    let verifying_key = match VerifyingKey::from_bytes(&public_key) {
        Ok(k) => k,
        Err(e) => return malformed_signature(format!("invalid public key: {e}")),
    };
    let actual_key_id = key_id_for_public_key(&public_key);
    if sig.key_id.trim().to_ascii_lowercase() != actual_key_id {
        return malformed_signature("key_id does not match the embedded public key");
    }
    let public_key_hex = hex::encode(public_key);
    let key_id = Some(actual_key_id);
    let trusted_key_match = expected_public_key.map(|expected| {
        let normalized = expected.trim().to_ascii_lowercase();
        let normalized = normalized.strip_prefix("0x").unwrap_or(&normalized);
        normalized == public_key_hex
    });
    let actual_sha = hex::encode(Sha256::digest(manifest_bytes));
    let manifest_sha256_matches = sig.manifest_sha256.trim().to_ascii_lowercase() == actual_sha;
    if !manifest_sha256_matches {
        return SignatureCheck {
            status: SignatureStatus::Invalid,
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            key_id,
            public_key: Some(public_key_hex),
            trusted_key_match,
            manifest_sha256_matches: false,
            detail: Some(format!(
                "manifest bytes have sha256 {actual_sha}, but the signature covers {}",
                sig.manifest_sha256
            )),
            statement: SIGNATURE_STATEMENT.to_string(),
        };
    }
    let signature = Signature::from_bytes(&signature_bytes);
    if verifying_key.verify(manifest_bytes, &signature).is_err() {
        return SignatureCheck {
            status: SignatureStatus::Invalid,
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            key_id,
            public_key: Some(public_key_hex),
            trusted_key_match,
            manifest_sha256_matches: true,
            detail: Some("Ed25519 signature does not verify for the manifest bytes".into()),
            statement: SIGNATURE_STATEMENT.to_string(),
        };
    }
    if trusted_key_match == Some(false) {
        return SignatureCheck {
            status: SignatureStatus::KeyMismatch,
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            key_id,
            public_key: Some(public_key_hex),
            trusted_key_match,
            manifest_sha256_matches: true,
            detail: Some(
                "signature is valid under the embedded public key, which differs from the expected public key"
                    .into(),
            ),
            statement: SIGNATURE_STATEMENT.to_string(),
        };
    }
    SignatureCheck {
        status: SignatureStatus::Valid,
        algorithm: SIGNATURE_ALGORITHM.to_string(),
        key_id,
        public_key: Some(public_key_hex),
        trusted_key_match,
        manifest_sha256_matches: true,
        detail: None,
        statement: SIGNATURE_STATEMENT.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Mismatch,
    Missing,
    Unexpected,
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCheck {
    pub path: String,
    pub kind: String,
    pub declared_size: u64,
    pub actual_size: Option<u64>,
    pub declared_sha256: String,
    pub actual_sha256: Option<String>,
    pub status: CheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFieldCheck {
    pub field: String,
    pub expected: String,
    pub actual: String,
    pub status: CheckStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VerificationSummary {
    pub files_total: usize,
    pub files_ok: usize,
    pub files_mismatched: usize,
    pub files_missing: usize,
    pub files_unexpected: usize,
    pub files_unreadable: usize,
    pub bundle_fields_checked: usize,
    pub bundle_fields_mismatched: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    /// Whether the supplied manifest satisfied the bundled manifest schema.
    pub manifest_schema_valid: bool,
    #[serde(default)]
    pub manifest_schema_errors: Vec<String>,
    /// True only when the manifest schema is valid and every check passed.
    pub integrity_verified: bool,
    /// `not_verified` unless a supplied signature was valid over the exact
    /// manifest bytes *and* matched an explicitly expected public key.
    pub authenticity: AuthenticityStatus,
    pub authenticity_statement: String,
    pub verified_at: DateTime<Utc>,
    pub summary: VerificationSummary,
    pub files: Vec<FileCheck>,
    pub bundle_checks: Vec<BundleFieldCheck>,
    pub unexpected_entries: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Present only when a detached signature was supplied for verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureCheck>,
}

fn failed_report(schema_errors: Vec<String>) -> VerificationReport {
    VerificationReport {
        manifest_schema_valid: false,
        manifest_schema_errors: schema_errors,
        integrity_verified: false,
        authenticity: AuthenticityStatus::NotVerified,
        authenticity_statement: AUTHENTICITY_STATEMENT.to_string(),
        verified_at: Utc::now(),
        summary: VerificationSummary::default(),
        files: Vec::new(),
        bundle_checks: Vec::new(),
        unexpected_entries: Vec::new(),
        notes: vec!["Verification stopped because the manifest did not satisfy the schema.".into()],
        signature: None,
    }
}

/// Verify an archive reader against a parsed manifest.
pub fn verify_reader(
    source: &dyn ArchiveReader,
    manifest: &EvidenceManifest,
) -> DiagResult<VerificationReport> {
    let mut summary = VerificationSummary::default();
    let mut files = Vec::with_capacity(manifest.files.len());
    let mut notes = Vec::new();

    for mf in &manifest.files {
        if source.is_cancelled() {
            return Err(DiagError::Cancelled);
        }
        summary.files_total += 1;
        let Some(entry) = source.entry(&mf.path) else {
            summary.files_missing += 1;
            files.push(FileCheck {
                path: mf.path.clone(),
                kind: mf.kind.clone(),
                declared_size: mf.size,
                actual_size: None,
                declared_sha256: mf.sha256.clone(),
                actual_sha256: None,
                status: CheckStatus::Missing,
                detail: Some("entry is absent from the archive".into()),
            });
            continue;
        };
        let actual_size = entry.size;
        let actual_sha = match hash_entry(source, entry) {
            Ok(h) => Some(h),
            Err(DiagError::Cancelled) => return Err(DiagError::Cancelled),
            Err(e) => {
                summary.files_unreadable += 1;
                files.push(FileCheck {
                    path: mf.path.clone(),
                    kind: mf.kind.clone(),
                    declared_size: mf.size,
                    actual_size: Some(actual_size),
                    declared_sha256: mf.sha256.clone(),
                    actual_sha256: None,
                    status: CheckStatus::Unreadable,
                    detail: Some(e.to_string()),
                });
                continue;
            }
        };
        let mut problems = Vec::new();
        if entry.kind.as_str() != mf.kind {
            problems.push(format!(
                "kind declared {} but archive has {}",
                mf.kind,
                entry.kind.as_str()
            ));
        }
        if actual_size != mf.size {
            problems.push(format!(
                "size declared {} but archive has {}",
                mf.size, actual_size
            ));
        }
        if actual_sha.as_deref() != Some(mf.sha256.as_str()) {
            problems.push("sha256 differs from manifest".to_string());
        }
        let status = if problems.is_empty() {
            summary.files_ok += 1;
            CheckStatus::Ok
        } else {
            summary.files_mismatched += 1;
            CheckStatus::Mismatch
        };
        files.push(FileCheck {
            path: mf.path.clone(),
            kind: mf.kind.clone(),
            declared_size: mf.size,
            actual_size: Some(actual_size),
            declared_sha256: mf.sha256.clone(),
            actual_sha256: actual_sha,
            status,
            detail: if problems.is_empty() {
                None
            } else {
                Some(problems.join("; "))
            },
        });
    }

    let declared_paths: BTreeSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    let mut unexpected_entries = Vec::new();
    for entry in source.entries() {
        if !declared_paths.contains(entry.path.as_str()) {
            unexpected_entries.push(entry.path.clone());
        }
    }
    summary.files_unexpected = unexpected_entries.len();

    let mut bundle_checks = Vec::new();
    let mut push_check = |field: &str, expected: String, actual: String| {
        let status = if expected == actual {
            CheckStatus::Ok
        } else {
            CheckStatus::Mismatch
        };
        bundle_checks.push(BundleFieldCheck {
            field: field.to_string(),
            expected,
            actual,
            status,
        });
    };
    push_check(
        "bundle.entry_count",
        manifest.bundle.entry_count.to_string(),
        source.entries().len().to_string(),
    );
    let actual_total: u64 = source
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.size)
        .sum();
    push_check(
        "bundle.total_uncompressed_bytes",
        manifest.bundle.total_uncompressed_bytes.to_string(),
        actual_total.to_string(),
    );
    push_check(
        "bundle.archive_format",
        manifest.bundle.archive_format.clone(),
        source.format().as_str().to_string(),
    );
    if let Some(expected) = &manifest.bundle.source_sha256 {
        match source.source_hash() {
            Ok(actual) => push_check("bundle.source_sha256", expected.clone(), actual),
            Err(e) => {
                bundle_checks.push(BundleFieldCheck {
                    field: "bundle.source_sha256".into(),
                    expected: expected.clone(),
                    actual: String::new(),
                    status: CheckStatus::Unreadable,
                });
                notes.push(format!("source hash unavailable: {e}"));
            }
        }
    }
    summary.bundle_fields_checked = bundle_checks.len();
    summary.bundle_fields_mismatched = bundle_checks
        .iter()
        .filter(|c| c.status != CheckStatus::Ok)
        .count();

    let integrity_verified = summary.files_mismatched == 0
        && summary.files_missing == 0
        && summary.files_unexpected == 0
        && summary.files_unreadable == 0
        && summary.bundle_fields_mismatched == 0;
    if integrity_verified {
        notes.push(
            "All archive members and bundle-level fields match the manifest. Origin is still not authenticated.".into(),
        );
    }

    Ok(VerificationReport {
        manifest_schema_valid: true,
        manifest_schema_errors: Vec::new(),
        integrity_verified,
        authenticity: AuthenticityStatus::NotVerified,
        authenticity_statement: AUTHENTICITY_STATEMENT.to_string(),
        verified_at: Utc::now(),
        summary,
        files,
        bundle_checks,
        unexpected_entries,
        notes,
        signature: None,
    })
}

/// Parse and schema-validate manifest JSON, then verify the reader against it.
pub fn verify_manifest_json(
    source: &dyn ArchiveReader,
    manifest_json: &str,
) -> DiagResult<VerificationReport> {
    let value: serde_json::Value = serde_json::from_str(manifest_json)
        .map_err(|e| DiagError::Parse(format!("manifest is not valid JSON: {e}")))?;
    match diag_schema::validate_manifest_value(&value) {
        Ok(()) => {}
        Err(DiagError::Schema(msg)) => return Ok(failed_report(vec![msg])),
        Err(other) => return Err(other),
    }
    let manifest: EvidenceManifest = match serde_json::from_value(value) {
        Ok(m) => m,
        Err(e) => {
            return Ok(failed_report(vec![format!(
                "manifest could not be decoded: {e}"
            )]))
        }
    };
    verify_reader(source, &manifest)
}

/// Parse and schema-validate manifest JSON, verify the reader against it, and
/// optionally check a detached signature over the exact manifest bytes.
///
/// `authenticity` becomes `signed_trusted` only when integrity verification
/// passes, the signature is valid, and `expected_public_key` matches the
/// embedded key. A valid signature without an expected key leaves authenticity
/// at `not_verified`: the embedded key is self-asserted.
pub fn verify_manifest_json_signed(
    source: &dyn ArchiveReader,
    manifest_json: &str,
    signature_json: Option<&str>,
    expected_public_key: Option<&str>,
) -> DiagResult<VerificationReport> {
    let mut report = verify_manifest_json(source, manifest_json)?;
    if let Some(sig_json) = signature_json {
        let check = check_signature(manifest_json.as_bytes(), sig_json, expected_public_key);
        apply_signature(&mut report, check);
    }
    Ok(report)
}

fn apply_signature(report: &mut VerificationReport, check: SignatureCheck) {
    match check.status {
        SignatureStatus::Valid if check.trusted_key_match == Some(true) => {
            if report.integrity_verified {
                report.authenticity = AuthenticityStatus::SignedTrusted;
                report.authenticity_statement = SIGNED_TRUSTED_STATEMENT.to_string();
                report.notes.push(
                    "Manifest signature verified against the supplied public key. This establishes consistency with that key only, not a PKI identity."
                        .into(),
                );
            } else {
                report.notes.push(
                    "Manifest signature is valid against the supplied public key, but integrity verification failed; authenticity remains unverified."
                        .into(),
                );
            }
        }
        SignatureStatus::Valid => {
            report.notes.push(
                "Manifest signature is cryptographically valid under its embedded public key, but no expected public key was supplied; the embedded key is self-asserted and origin is not trusted."
                    .into(),
            );
        }
        SignatureStatus::KeyMismatch => {
            report.notes.push(
                "Manifest signature does NOT match the expected public key. Origin is not trusted."
                    .into(),
            );
        }
        SignatureStatus::Invalid => {
            report.notes.push(format!(
                "Manifest signature is INVALID: {}",
                check.detail.as_deref().unwrap_or("signature check failed")
            ));
        }
        SignatureStatus::Malformed => {
            report.notes.push(format!(
                "Manifest signature file is malformed: {}",
                check.detail.as_deref().unwrap_or("unreadable signature")
            ));
        }
    }
    report.signature = Some(check);
}

/// Open a bundle path with default archive limits and verify it.
pub fn verify_path(path: impl AsRef<Path>, manifest_json: &str) -> DiagResult<VerificationReport> {
    let reader = diag_archive::open(path)?;
    verify_manifest_json(reader.as_ref(), manifest_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use diag_core::{
        BundleMetadata, DiagnosticBundle, HardwareInfo, HostInfo, NetworkInfo, OperatingSystem,
        ParseStatus, SourceInfo, TrustState,
    };
    use std::path::PathBuf;

    fn build_zip(path: &Path, files: &[(&str, &[u8])]) {
        let file = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in files {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    fn temp_zip(name: &str, files: &[(&str, &[u8])]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        build_zip(&path, files);
        (dir, path)
    }

    fn dummy_bundle() -> DiagnosticBundle {
        let now = Utc::now();
        DiagnosticBundle {
            schema_version: SCHEMA_VERSION.into(),
            metadata: BundleMetadata {
                bundle_id: "b-1".into(),
                title: "fixture".into(),
                collected_at: None,
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic".into(),
                adapter_version: "0.1.0".into(),
                schema_version: SCHEMA_VERSION.into(),
                format: "zip".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "fixture.zip".into(),
                source_sha256: None,
                entry_count: 2,
                total_uncompressed_bytes: 11,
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
            host: HostInfo::default(),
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
    fn manifest_matches_schema_and_verifies() {
        let (_dir, path) = temp_zip("b.zip", &[("a.txt", b"hello"), ("b/c.txt", b"world")]);
        let reader = diag_archive::open(&path).unwrap();
        let manifest = generate_manifest(&dummy_bundle(), reader.as_ref()).unwrap();
        let json = manifest_to_json(&manifest).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        diag_schema::validate_manifest_value(&value).unwrap();

        let report = verify_manifest_json(reader.as_ref(), &json).unwrap();
        assert!(report.integrity_verified);
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        assert_eq!(report.summary.files_ok, 2);
        assert!(report.files.iter().all(|f| f.status == CheckStatus::Ok));
        assert_eq!(
            report.files[0].actual_sha256.as_deref().map(str::len),
            Some(64)
        );
    }

    #[test]
    fn tampered_content_is_detected_even_when_size_is_unchanged() {
        let (_dir, path) = temp_zip("b.zip", &[("a.txt", b"hello")]);
        let reader = diag_archive::open(&path).unwrap();
        let manifest = generate_manifest(&dummy_bundle(), reader.as_ref()).unwrap();
        drop(reader);
        // Rewrite with same-length different content.
        build_zip(&path, &[("a.txt", b"HELLO")]);
        let reader = diag_archive::open(&path).unwrap();
        let report = verify_reader(reader.as_ref(), &manifest).unwrap();
        assert!(!report.integrity_verified);
        assert_eq!(report.summary.files_mismatched, 1);
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        assert_eq!(report.files[0].status, CheckStatus::Mismatch);
    }

    #[test]
    fn missing_and_unexpected_entries_are_reported() {
        let (_dir, path) = temp_zip("b.zip", &[("a.txt", b"hello"), ("b.txt", b"world")]);
        let reader = diag_archive::open(&path).unwrap();
        let manifest = generate_manifest(&dummy_bundle(), reader.as_ref()).unwrap();
        drop(reader);
        build_zip(&path, &[("a.txt", b"hello"), ("c.txt", b"extra")]);
        let reader = diag_archive::open(&path).unwrap();
        let report = verify_reader(reader.as_ref(), &manifest).unwrap();
        assert!(!report.integrity_verified);
        assert_eq!(report.summary.files_missing, 1);
        assert_eq!(report.summary.files_unexpected, 1);
        assert_eq!(report.unexpected_entries, vec!["c.txt".to_string()]);
        let missing = report
            .files
            .iter()
            .find(|f| f.status == CheckStatus::Missing)
            .unwrap();
        assert_eq!(missing.path, "b.txt");
    }

    #[test]
    fn invalid_manifest_schema_fails_verification() {
        let (_dir, path) = temp_zip("b.zip", &[("a.txt", b"hello")]);
        let reader = diag_archive::open(&path).unwrap();
        let report =
            verify_manifest_json(reader.as_ref(), r#"{"schema_version":"1.0.0"}"#).unwrap();
        assert!(!report.manifest_schema_valid);
        assert!(!report.integrity_verified);
        assert!(!report.manifest_schema_errors.is_empty());
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
    }

    #[test]
    fn write_manifest_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let (_zdir, path) = temp_zip("b.zip", &[("a.txt", b"hello")]);
        let reader = diag_archive::open(&path).unwrap();
        let manifest = generate_manifest(&dummy_bundle(), reader.as_ref()).unwrap();
        let target = dir.path().join("manifest.json");
        write_manifest(&target, &manifest).unwrap();
        assert!(write_manifest(&target, &manifest).is_err());
    }

    #[test]
    fn signed_manifest_requires_expected_key_and_integrity() {
        let (_dir, path) = temp_zip("b.zip", &[("a.txt", b"hello")]);
        let reader = diag_archive::open(&path).unwrap();
        let manifest = generate_manifest(&dummy_bundle(), reader.as_ref()).unwrap();
        let manifest_bytes = manifest_file_bytes(&manifest).unwrap();
        let manifest_json = String::from_utf8(manifest_bytes.clone()).unwrap();
        let (signing_key, key_file) = generate_keypair();
        let signature = sign_manifest_bytes(&manifest_bytes, &signing_key);
        let signature_json = signature_to_json(&signature).unwrap();
        assert_eq!(signature.public_key, key_file.public_key);

        // Valid signature + matching out-of-band key + integrity => signed_trusted.
        let report = verify_manifest_json_signed(
            reader.as_ref(),
            &manifest_json,
            Some(&signature_json),
            Some(&key_file.public_key),
        )
        .unwrap();
        assert!(report.integrity_verified);
        assert_eq!(report.authenticity, AuthenticityStatus::SignedTrusted);
        let check = report.signature.as_ref().unwrap();
        assert_eq!(check.status, SignatureStatus::Valid);
        assert_eq!(check.trusted_key_match, Some(true));
        assert!(check.manifest_sha256_matches);

        // Valid signature without an expected key: self-asserted, not trusted.
        let report = verify_manifest_json_signed(
            reader.as_ref(),
            &manifest_json,
            Some(&signature_json),
            None,
        )
        .unwrap();
        assert!(report.integrity_verified);
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        assert_eq!(report.signature.as_ref().unwrap().trusted_key_match, None);

        // Different expected key: key mismatch, not trusted.
        let (_, other_key) = generate_keypair();
        let report = verify_manifest_json_signed(
            reader.as_ref(),
            &manifest_json,
            Some(&signature_json),
            Some(&other_key.public_key),
        )
        .unwrap();
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        assert_eq!(
            report.signature.as_ref().unwrap().status,
            SignatureStatus::KeyMismatch
        );
        assert_eq!(
            report.signature.as_ref().unwrap().trusted_key_match,
            Some(false)
        );
    }

    #[test]
    fn tampered_manifest_or_archive_invalidates_signed_trust() {
        let (_dir, path) = temp_zip("b.zip", &[("a.txt", b"hello")]);
        let reader = diag_archive::open(&path).unwrap();
        let manifest = generate_manifest(&dummy_bundle(), reader.as_ref()).unwrap();
        let manifest_bytes = manifest_file_bytes(&manifest).unwrap();
        let manifest_json = String::from_utf8(manifest_bytes.clone()).unwrap();
        let (signing_key, key_file) = generate_keypair();
        let signature_json =
            signature_to_json(&sign_manifest_bytes(&manifest_bytes, &signing_key)).unwrap();

        // Reformatting the manifest file changes the signed bytes even though
        // the manifest content is equivalent.
        let reformatted = serde_json::to_string(&manifest).unwrap();
        let report = verify_manifest_json_signed(
            reader.as_ref(),
            &reformatted,
            Some(&signature_json),
            Some(&key_file.public_key),
        )
        .unwrap();
        assert!(report.integrity_verified);
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        let check = report.signature.as_ref().unwrap();
        assert_eq!(check.status, SignatureStatus::Invalid);
        assert!(!check.manifest_sha256_matches);

        // A malformed signature file is reported, not trusted.
        let report = verify_manifest_json_signed(
            reader.as_ref(),
            &manifest_json,
            Some("{not json"),
            Some(&key_file.public_key),
        )
        .unwrap();
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        assert_eq!(
            report.signature.as_ref().unwrap().status,
            SignatureStatus::Malformed
        );

        // Valid signature over the original manifest, but archive content changed.
        drop(reader);
        build_zip(&path, &[("a.txt", b"HELLO")]);
        let reader = diag_archive::open(&path).unwrap();
        let report = verify_manifest_json_signed(
            reader.as_ref(),
            &manifest_json,
            Some(&signature_json),
            Some(&key_file.public_key),
        )
        .unwrap();
        assert!(!report.integrity_verified);
        assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
        assert_eq!(
            report.signature.as_ref().unwrap().status,
            SignatureStatus::Valid
        );
    }

    #[test]
    fn signing_key_file_roundtrip_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let (signing_key, key_file) = generate_keypair();
        let path = dir.path().join("signing-key.json");
        write_signing_key_file(&path, &key_file).unwrap();
        assert!(write_signing_key_file(&path, &key_file).is_err());
        let loaded = read_signing_key_file(&path).unwrap();
        assert_eq!(
            loaded.verifying_key().to_bytes(),
            signing_key.verifying_key().to_bytes()
        );

        let mut tampered = key_file.clone();
        tampered.public_key = generate_keypair().1.public_key;
        let tampered_path = dir.path().join("tampered.json");
        std::fs::write(&tampered_path, signing_key_to_json(&tampered).unwrap()).unwrap();
        assert!(read_signing_key_file(&tampered_path).is_err());
    }

    #[test]
    fn plugin_signature_covers_exact_wasm_bytes() {
        let (signing_key, _) = generate_keypair();
        let wasm = b"\0asm fake module bytes";
        let signature = sign_plugin_bytes(wasm, &signing_key);
        assert_eq!(signature.statement, PLUGIN_SIGNATURE_STATEMENT);
        let sig_json = signature_to_json(&signature).unwrap();
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());

        let ok = check_plugin_signature(wasm, &sig_json, Some(&public_key));
        assert_eq!(ok.status, SignatureStatus::Valid);
        assert_eq!(ok.trusted_key_match, Some(true));
        assert_eq!(ok.statement, PLUGIN_SIGNATURE_STATEMENT);

        // Without an expected key the signature is valid but not trusted.
        let untrusted = check_plugin_signature(wasm, &sig_json, None);
        assert_eq!(untrusted.status, SignatureStatus::Valid);
        assert_eq!(untrusted.trusted_key_match, None);

        // Modified module bytes invalidate the signature.
        let tampered = check_plugin_signature(b"\0asm other bytes", &sig_json, Some(&public_key));
        assert_eq!(tampered.status, SignatureStatus::Invalid);

        // A different expected key is a mismatch.
        let (_, other) = generate_keypair();
        let mismatch =
            check_plugin_signature(wasm, &sig_json, Some(&hex::encode(other.public_key)));
        assert_eq!(mismatch.status, SignatureStatus::KeyMismatch);
    }

    #[test]
    fn protected_signing_key_file_roundtrip_and_failures() {
        let dir = tempfile::tempdir().unwrap();
        let (signing_key, key_file) = generate_protected_keypair("correct horse").unwrap();
        assert!(key_file.private_key.is_empty());
        assert!(signing_key_file_is_encrypted(&key_file));
        let enc = key_file.encryption.as_ref().unwrap();
        assert_eq!(enc.algorithm, KEY_ENCRYPTION_ALGORITHM);
        assert_eq!(enc.salt.len(), 32);
        assert_eq!(enc.nonce.len(), 24);

        let path = dir.path().join("protected-key.json");
        write_signing_key_file(&path, &key_file).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&hex::encode(signing_key.to_bytes())));

        // Encrypted key files are rejected by the unencrypted reader.
        assert!(read_signing_key_file(&path).is_err());
        // Wrong passphrase fails.
        assert!(read_signing_key_file_with_passphrase(&path, "wrong").is_err());
        // Correct passphrase recovers the same key.
        let loaded = read_signing_key_file_with_passphrase(&path, "correct horse").unwrap();
        assert_eq!(
            loaded.verifying_key().to_bytes(),
            signing_key.verifying_key().to_bytes()
        );

        // Metadata reader never exposes the plaintext key.
        let meta = read_signing_key_file_metadata(&path).unwrap();
        assert!(meta.private_key.is_empty());
        assert!(signing_key_file_is_encrypted(&meta));

        // Tampering with ciphertext fails authentication.
        let mut tampered = key_file.clone();
        let mut bytes = hex::decode(&enc.ciphertext).unwrap();
        bytes[0] ^= 0xff;
        tampered.encryption.as_mut().unwrap().ciphertext = hex::encode(bytes);
        assert!(decrypt_signing_key_file(&tampered, "correct horse").is_err());

        // Tampering with the public key fails the consistency check.
        let mut mismatched = key_file.clone();
        mismatched.public_key = generate_keypair().1.public_key;
        assert!(decrypt_signing_key_file(&mismatched, "correct horse").is_err());

        // Empty passphrase is rejected.
        let (_, plain) = generate_keypair();
        assert!(encrypt_signing_key_file(&plain, "").is_err());
        // A file with both plaintext and encrypted keys is rejected.
        let mut both = key_file.clone();
        both.private_key = hex::encode(signing_key.to_bytes());
        assert!(decrypt_signing_key_file(&both, "correct horse").is_err());
    }
}
