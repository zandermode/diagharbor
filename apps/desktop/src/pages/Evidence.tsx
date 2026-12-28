import { useEffect, useState } from "react";
import { FileCheck2, FileSignature, KeyRound, Plus, ShieldCheck, ShieldQuestion, Trash2 } from "lucide-react";
import type { PageProps } from "../App";
import {
  deleteTrustedKey,
  errorMessage,
  generateManifest,
  generateSigningKey,
  listTrustedKeys,
  pickManifestPath,
  pickPublicKeyPath,
  pickSavePath,
  pickSignaturePath,
  pickSigningKeyPath,
  saveTrustedKey,
  signManifestFile,
  verifyBundle,
  writeManifestFile,
} from "../lib/api";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type {
  EvidenceManifest,
  ManifestSignature,
  SigningKeySummary,
  TrustedKey,
  VerificationReport,
} from "../types";
import { AuthenticityBadge, CheckStatusBadge } from "../components/badges";
import { Badge, Banner, Button, EmptyState, Field, Input, Panel, PanelHeader, Spinner } from "../components/ui";

function signatureTone(status: string): "success" | "danger" | "warning" {
  if (status === "valid") return "success";
  if (status === "invalid" || status === "key_mismatch") return "danger";
  return "warning";
}

export default function Evidence({ activeBundleId, bundles, navigate }: PageProps) {
  const { t } = useI18n();
  const bundleMeta = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;

  const [manifest, setManifest] = useState<EvidenceManifest | null>(null);
  const [manifestLoading, setManifestLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savedPath, setSavedPath] = useState<string | null>(null);

  const [manifestPath, setManifestPath] = useState("");
  const [signaturePath, setSignaturePath] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<VerificationReport | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  // Signing
  const [signManifestPath, setSignManifestPath] = useState("");
  const [signKeyPath, setSignKeyPath] = useState("");
  const [signPassphrase, setSignPassphrase] = useState("");
  const [signatureOutPath, setSignatureOutPath] = useState("");
  const [signing, setSigning] = useState(false);
  const [signatureResult, setSignatureResult] = useState<ManifestSignature | null>(null);
  const [signedTo, setSignedTo] = useState<string | null>(null);

  // Key generation
  const [newKeyPassphrase, setNewKeyPassphrase] = useState("");
  const [generatingKey, setGeneratingKey] = useState(false);
  const [keySummary, setKeySummary] = useState<SigningKeySummary | null>(null);

  // Locally pinned ("trusted") public keys — a user-managed pin list, not a PKI.
  const [trustedKeys, setTrustedKeys] = useState<TrustedKey[]>([]);
  const [trustLabel, setTrustLabel] = useState("");
  const [trustBusy, setTrustBusy] = useState(false);

  const refreshTrustedKeys = async () => {
    try {
      setTrustedKeys(await listTrustedKeys());
    } catch (err) {
      setActionError(errorMessage(err));
    }
  };

  useEffect(() => {
    let cancelled = false;
    listTrustedKeys()
      .then((keys) => {
        if (!cancelled) setTrustedKeys(keys);
      })
      .catch((err) => {
        if (!cancelled) setActionError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    setManifest(null);
    setSavedPath(null);
    setReport(null);
    setError(null);
    setActionError(null);
    setSignatureResult(null);
    setSignedTo(null);
  }, [activeBundleId]);

  if (!bundleMeta || !activeBundleId) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<ShieldCheck className="h-5 w-5" />}
            title={t("No bundle selected")}
            description={t("Import a bundle to generate a SHA-256 manifest, verify it, and check optional Ed25519 detached signatures.")}
            action={
              <Button variant="primary" onClick={() => navigate("import")}>
                {t("Import a bundle")}
              </Button>
            }
          />
        </Panel>
      </div>
    );
  }

  const loadManifest = async () => {
    setManifestLoading(true);
    setError(null);
    try {
      const m = await generateManifest(activeBundleId);
      setManifest(m);
    } catch (err) {
      setError(errorMessage(err));
      setManifest(null);
    } finally {
      setManifestLoading(false);
    }
  };

  const saveManifest = async () => {
    setActionError(null);
    const picked = await pickSavePath(t("Save SHA-256 manifest"), "manifest.json");
    if (!picked) return;
    setSaving(true);
    try {
      const path = await writeManifestFile(activeBundleId, picked);
      setSavedPath(path);
      setManifestPath(path);
      setSignManifestPath(path);
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const browse = async (picker: () => Promise<string | null>, setter: (value: string) => void) => {
    try {
      const picked = await picker();
      if (picked) setter(picked);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  };

  const runVerify = async () => {
    if (!manifestPath.trim()) {
      setActionError(t("Choose or enter a manifest path first."));
      return;
    }
    setVerifying(true);
    setActionError(null);
    setReport(null);
    try {
      const result = await verifyBundle(
        activeBundleId,
        manifestPath.trim(),
        signaturePath.trim() || null,
        publicKey.trim() || null,
      );
      setReport(result);
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setVerifying(false);
    }
  };

  const createKey = async () => {
    setActionError(null);
    const picked = await pickSavePath(t("Save new Ed25519 signing key"), "diagharbor-signing-key.json");
    if (!picked) return;
    setGeneratingKey(true);
    try {
      const summary = await generateSigningKey(picked, newKeyPassphrase || null);
      setKeySummary(summary);
      setSignKeyPath(summary.key_file);
      setNewKeyPassphrase("");
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setGeneratingKey(false);
    }
  };

  const runSign = async () => {
    if (!signManifestPath.trim() || !signKeyPath.trim()) {
      setActionError(t("Choose a manifest file and a signing key file first."));
      return;
    }
    setSigning(true);
    setActionError(null);
    setSignatureResult(null);
    setSignedTo(null);
    try {
      const manifest = signManifestPath.trim();
      const sigPath = signatureOutPath.trim() || `${manifest}.sig.json`;
      const result = await signManifestFile({
        manifestPath: manifest,
        keyPath: signKeyPath.trim(),
        passphrase: signPassphrase || null,
        signaturePath: signatureOutPath.trim() || null,
      });
      setSignatureResult(result);
      setSignedTo(sigPath);
      setSignaturePath(sigPath);
      setSignPassphrase("");
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setSigning(false);
    }
  };

  const addTrustedKey = async () => {
    if (!publicKey.trim()) {
      setActionError(t("Enter or browse a public key before pinning it."));
      return;
    }
    setTrustBusy(true);
    setActionError(null);
    try {
      await saveTrustedKey(publicKey.trim(), trustLabel.trim());
      setTrustLabel("");
      await refreshTrustedKeys();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setTrustBusy(false);
    }
  };

  const removeTrustedKey = async (key: string) => {
    setTrustBusy(true);
    setActionError(null);
    try {
      await deleteTrustedKey(key);
      await refreshTrustedKeys();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setTrustBusy(false);
    }
  };

  return (
    <div className="h-full space-y-4 overflow-auto p-4">
      {error ? <Banner tone="error" title={t("Manifest generation failed")}>{error}</Banner> : null}
      {actionError ? <Banner tone="error" title={t("Action failed")}>{actionError}</Banner> : null}

      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-2">
        <Panel>
          <PanelHeader
            title={t("SHA-256 manifest")}
            subtitle={t("{title} · {count} files", { title: bundleMeta.summary.title, count: bundleMeta.summary.file_count })}
            icon={<FileCheck2 className="h-4 w-4" />}
            actions={
              <>
                <Button variant="secondary" size="sm" loading={manifestLoading} onClick={() => void loadManifest()}>
                  {t("Preview manifest")}
                </Button>
                <Button variant="primary" size="sm" loading={saving} disabled={!manifest} onClick={() => void saveManifest()}>
                  {t("Save manifest…")}
                </Button>
              </>
            }
          />
          <div className="space-y-2 p-4 text-[12px] text-slate-400">
            <p>
              {t("A manifest records the size and SHA-256 of every regular file plus bundle metadata. It is written as pretty JSON with a trailing newline; that exact byte sequence is what a detached signature covers. Existing files are never overwritten.")}
            </p>
            {savedPath ? (
              <Banner tone="success" title={t("Manifest written")}>
                <span className="mono break-all">{savedPath}</span> {t("— you can now verify the bundle against it below.")}
              </Banner>
            ) : null}
            {manifestLoading ? <Spinner label={t("Hashing bundle entries…")} /> : null}
            {manifest ? (
              <div className="rounded-lg border border-ink-700/60 bg-ink-950/50 p-3">
                <div className="flex flex-wrap gap-2 text-[11.5px]">
                  <Badge tone="outline">{t("schema {version}", { version: manifest.schema_version })}</Badge>
                  <Badge tone="outline">{t("generated {date}", { date: formatDateTime(manifest.generated_at) })}</Badge>
                  <Badge tone="outline">{t("{count} files", { count: manifest.files.length })}</Badge>
                  <Badge tone="warning" title={t("A manifest alone does not authenticate the origin")}>{t(manifest.authenticity.status)}</Badge>
                </div>
                <p className="mt-2 text-[11.5px] text-slate-500">{manifest.authenticity.statement}</p>
                <div className="mt-2 max-h-[220px] overflow-auto rounded border border-ink-800/70">
                  <table className="w-full text-[11.5px]">
                    <thead className="sticky top-0 bg-ink-900/95 text-left text-[10px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-2 py-1.5 font-medium">{t("Path")}</th>
                        <th className="px-2 py-1.5 text-right font-medium">{t("Size")}</th>
                        <th className="px-2 py-1.5 font-medium">SHA-256</th>
                      </tr>
                    </thead>
                    <tbody>
                      {manifest.files.map((f) => (
                        <tr key={f.path} className="border-t border-ink-800/60">
                          <td className="mono break-all px-2 py-1 text-slate-300">{f.path}</td>
                          <td className="px-2 py-1 text-right font-mono text-slate-400">{f.size}</td>
                          <td className="mono px-2 py-1 text-slate-500" title={f.sha256}>{f.sha256.slice(0, 16)}…</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : !manifestLoading ? (
              <div className="text-[11.5px] text-slate-500">{t("Preview the manifest to inspect hashes before saving it.")}</div>
            ) : null}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title={t("Verify bundle")}
            subtitle={t("Integrity is not authenticity; signatures are checked separately")}
            icon={<FileSignature className="h-4 w-4" />}
          />
          <div className="space-y-3 p-4">
            <Field label={t("Manifest file")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder="C:\evidence\manifest.json"
                  value={manifestPath}
                  onChange={(e) => setManifestPath(e.target.value)}
                />
                <Button variant="outline" size="sm" onClick={() => void browse(pickManifestPath, setManifestPath)}>
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <Field label={t("Detached signature (optional)")} hint={t("Ed25519 signature JSON, e.g. manifest.json.sig.json")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder="C:\evidence\manifest.json.sig.json"
                  value={signaturePath}
                  onChange={(e) => setSignaturePath(e.target.value)}
                />
                <Button variant="outline" size="sm" onClick={() => void browse(pickSignaturePath, setSignaturePath)}>
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <Field
              label={t("Expected public key (optional)")}
              hint={t("Hex public key or path to a JSON key/signature file. Required for signed_trusted: when left empty, a key you pinned below is used; otherwise a valid signature is self-asserted and stays not_verified.")}
            >
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder="hex key or C:\keys\diagharbor.key.json"
                  value={publicKey}
                  onChange={(e) => setPublicKey(e.target.value)}
                />
                <Button variant="outline" size="sm" onClick={() => void browse(pickPublicKeyPath, setPublicKey)}>
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <div className="flex items-center gap-2">
              <Button variant="primary" loading={verifying} onClick={() => void runVerify()}>
                <ShieldCheck className="h-4 w-4" /> {t("Verify")}
              </Button>
              <span className="text-[11.5px] text-slate-500">
                {t("Keys are local files (create one below or with")} <span className="mono">diag-harbor keygen</span>
                {t("), not a PKI.")}
              </span>
            </div>
          </div>
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-3">
        <Panel>
          <PanelHeader
            title={t("Sign manifest")}
            subtitle={t("Detached Ed25519 signature over the exact manifest file bytes")}
            icon={<FileSignature className="h-4 w-4" />}
          />
          <div className="space-y-3 p-4">
            <Field label={t("Manifest file")} hint={t("A manifest already written to disk (signing covers its exact bytes)")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder="C:\evidence\manifest.json"
                  value={signManifestPath}
                  onChange={(e) => setSignManifestPath(e.target.value)}
                />
                <Button variant="outline" size="sm" onClick={() => void browse(pickManifestPath, setSignManifestPath)}>
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <Field label={t("Signing key file")} hint={t("Private key JSON created by keygen (unencrypted or passphrase-protected)")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder="C:\keys\diagharbor-signing-key.json"
                  value={signKeyPath}
                  onChange={(e) => setSignKeyPath(e.target.value)}
                />
                <Button variant="outline" size="sm" onClick={() => void browse(pickSigningKeyPath, setSignKeyPath)}>
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <Field label={t("Key passphrase (only for encrypted keys)")}>
              <Input
                type="password"
                autoComplete="off"
                placeholder={t("Leave empty for an unencrypted key file")}
                value={signPassphrase}
                onChange={(e) => setSignPassphrase(e.target.value)}
              />
            </Field>
            <Field label={t("Signature output (optional)")} hint={t("Defaults to <manifest>.sig.json. Existing files are never overwritten.")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder="C:\evidence\manifest.json.sig.json"
                  value={signatureOutPath}
                  onChange={(e) => setSignatureOutPath(e.target.value)}
                />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void browse(() => pickSavePath(t("Save detached signature"), "manifest.json.sig.json"), setSignatureOutPath)}
                >
                  {t("Choose…")}
                </Button>
              </div>
            </Field>
            <div className="flex items-center gap-2">
              <Button variant="primary" loading={signing} onClick={() => void runSign()}>
                <FileSignature className="h-4 w-4" /> {t("Sign manifest")}
              </Button>
              <span className="text-[11.5px] text-slate-500">{t("The passphrase stays in this window and is sent only to the local backend.")}</span>
            </div>
            {signatureResult && signedTo ? (
              <Banner tone="success" title={t("Signature written")}>
                <div className="space-y-1">
                  <div className="mono break-all">{signedTo}</div>
                  <div>
                    {t("key id")} <span className="mono">{signatureResult.key_id}</span> · {t("public key")}{" "}
                    <span className="mono break-all">{signatureResult.public_key}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">{signatureResult.statement}</div>
                </div>
              </Banner>
            ) : null}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title={t("Signing key")}
            subtitle={t("Generate a local Ed25519 keypair")}
            icon={<KeyRound className="h-4 w-4" />}
          />
          <div className="space-y-3 p-4">
            <p className="text-[12px] text-slate-400">
              {t("Optionally set a passphrase to encrypt the private key with Argon2id + AES-256-GCM. Leave it empty to store the private key unencrypted. The key file is never overwritten and the public key is not encrypted.")}
            </p>
            <Field label={t("Passphrase for the new key (optional)")}>
              <Input
                type="password"
                autoComplete="new-password"
                placeholder={t("Leave empty to store the key unencrypted")}
                value={newKeyPassphrase}
                onChange={(e) => setNewKeyPassphrase(e.target.value)}
              />
            </Field>
            <Button variant="primary" loading={generatingKey} onClick={() => void createKey()}>
              <KeyRound className="h-4 w-4" /> {t("Generate key…")}
            </Button>
            {keySummary ? (
              <Banner
                tone="success"
                title={t("Key generated ({state})", { state: keySummary.encrypted ? t("encrypted") : t("unencrypted") })}
              >
                <div className="space-y-1">
                  <div className="mono break-all">{keySummary.key_file}</div>
                  <div>
                    {t("key id")} <span className="mono">{keySummary.key_id}</span>
                  </div>
                  <div>
                    {t("public key")} <span className="mono break-all">{keySummary.public_key}</span>
                  </div>
                  <div className="text-[11px] text-amber-300/90">{keySummary.warning}</div>
                </div>
              </Banner>
            ) : null}
            <p className="text-[11.5px] text-slate-500">
              {t("Local keys are not a PKI or identity certificate. Share the public key out of band; a signature is only reported as")}{" "}
              <span className="mono">signed_trusted</span> {t("when it verifies against the expected key.")}
            </p>
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title={t("Pinned public keys")}
            subtitle={t("Local pin list used when no expected key is supplied")}
            icon={<ShieldCheck className="h-4 w-4" />}
          />
          <div className="space-y-3 p-4">
            <p className="text-[12px] text-slate-400">
              {t("Pin a public key you received out of band. During verification without an explicit expected key, a signature from a pinned key is checked against it. This is a local trust-on-first-use list, not a PKI.")}
            </p>
            <Field label={t("Public key to pin")} hint={t("Uses the public key currently entered in the Verify panel")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1 font-mono text-[11.5px]"
                  placeholder={t("64-character hex public key")}
                  value={publicKey}
                  onChange={(e) => setPublicKey(e.target.value)}
                />
                <Button variant="outline" size="sm" onClick={() => void browse(pickPublicKeyPath, setPublicKey)}>
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <Field label={t("Label (optional)")}>
              <div className="flex gap-2">
                <Input
                  className="flex-1"
                  placeholder={t("e.g. Release signing key")}
                  value={trustLabel}
                  onChange={(e) => setTrustLabel(e.target.value)}
                />
                <Button variant="primary" size="sm" loading={trustBusy} onClick={() => void addTrustedKey()}>
                  <Plus className="h-3.5 w-3.5" /> {t("Pin")}
                </Button>
              </div>
            </Field>
            {trustedKeys.length === 0 ? (
              <div className="rounded-lg border border-dashed border-ink-700/60 p-3 text-[11.5px] text-slate-500">
                {t("No public keys are pinned yet.")}
              </div>
            ) : (
              <div className="space-y-2">
                {trustedKeys.map((k) => (
                  <div key={k.public_key} className="rounded-lg border border-ink-700/60 bg-ink-950/50 p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-medium text-slate-200">{k.label}</span>
                      <div className="flex items-center gap-1">
                        <Button variant="outline" size="sm" onClick={() => setPublicKey(k.public_key)}>
                          {t("Use")}
                        </Button>
                        <Button variant="ghost" size="sm" disabled={trustBusy} onClick={() => void removeTrustedKey(k.public_key)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">
                      {t("key id")} <span className="mono">{k.key_id}</span>
                    </div>
                    <div className="mono break-all text-[10.5px] text-slate-600">{k.public_key}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>
      </div>

      {verifying ? (
        <Panel>
          <Spinner label={t("Recomputing hashes and checking the manifest…")} />
        </Panel>
      ) : null}

      {report ? (
        <Panel>
          <PanelHeader
            title={t("Verification report")}
            subtitle={t("Verified {date} · manifest schema {state}", {
              date: formatDateTime(report.verified_at),
              state: report.manifest_schema_valid ? t("valid") : t("invalid"),
            })}
            icon={<ShieldQuestion className="h-4 w-4" />}
            actions={
              <>
                <Badge tone={report.integrity_verified ? "success" : "danger"}>
                  {t("integrity {state}", { state: report.integrity_verified ? t("verified") : t("failed") })}
                </Badge>
                <AuthenticityBadge status={report.authenticity} />
              </>
            }
          />
          <div className="space-y-3 p-4">
            <p className="text-[12px] text-slate-400">{report.authenticity_statement}</p>

            {report.manifest_schema_errors.length > 0 ? (
              <Banner tone="error" title={t("Manifest schema errors")}>
                <ul className="list-disc pl-4">
                  {report.manifest_schema_errors.map((e, i) => (
                    <li key={i}>{e}</li>
                  ))}
                </ul>
              </Banner>
            ) : null}

            {report.signature ? (
              <div className="rounded-lg border border-ink-700/60 bg-ink-950/50 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <KeyRound className="h-4 w-4 text-harbor" />
                  <span className="text-[12.5px] font-semibold text-slate-200">{t("Signature check")}</span>
                  <Badge tone={signatureTone(report.signature.status)}>{t(report.signature.status)}</Badge>
                  <Badge tone="outline">{report.signature.algorithm}</Badge>
                  {report.signature.key_id ? <Badge tone="outline">{t("key id")} {report.signature.key_id}</Badge> : null}
                  {report.signature.trusted_key_match === true ? (
                    <Badge tone="success">{t("expected key matched")}</Badge>
                  ) : report.signature.trusted_key_match === false ? (
                    <Badge tone="danger">{t("expected key mismatch")}</Badge>
                  ) : (
                    <Badge tone="warning" title={t("No expected public key was supplied; the embedded key is self-asserted")}>
                      {t("no expected key supplied")}
                    </Badge>
                  )}
                  <Badge tone={report.signature.manifest_sha256_matches ? "success" : "danger"}>
                    {t("manifest digest {state}", { state: report.signature.manifest_sha256_matches ? t("matches") : t("differs") })}
                  </Badge>
                </div>
                <p className="mt-2 text-[11.5px] text-slate-500">{report.signature.statement}</p>
                {report.signature.detail ? (
                  <p className="mt-1 text-[11.5px] text-amber-300/90">{report.signature.detail}</p>
                ) : null}
                {report.signature.public_key ? (
                  <div className="mono mt-2 break-all text-[10.5px] text-slate-600">{t("embedded key: {key}", { key: report.signature.public_key })}</div>
                ) : null}
              </div>
            ) : (
              <div className="rounded-lg border border-dashed border-ink-700/60 p-3 text-[11.5px] text-slate-500">
                {t("No signature was supplied. Only file hashes and bundle fields were checked; the origin is not authenticated.")}
              </div>
            )}

            {report.notes.length > 0 ? (
              <Banner tone="info" title={t("Notes")}>
                <ul className="list-disc space-y-0.5 pl-4">
                  {report.notes.map((n, i) => (
                    <li key={i}>{n}</li>
                  ))}
                </ul>
              </Banner>
            ) : null}

            <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
              <div className="rounded-lg border border-ink-700/60">
                <div className="border-b border-ink-700/60 px-3 py-2 text-[12px] font-semibold text-slate-200">
                  {t("Files · {ok}/{total} ok", { ok: report.summary.files_ok, total: report.summary.files_total })}
                  {report.summary.files_mismatched + report.summary.files_missing + report.summary.files_unexpected + report.summary.files_unreadable > 0
                    ? t(" · {mismatched} mismatched, {missing} missing, {unexpected} unexpected, {unreadable} unreadable", {
                        mismatched: report.summary.files_mismatched,
                        missing: report.summary.files_missing,
                        unexpected: report.summary.files_unexpected,
                        unreadable: report.summary.files_unreadable,
                      })
                    : ""}
                </div>
                <div className="max-h-[280px] overflow-auto">
                  <table className="w-full text-[11.5px]">
                    <thead className="sticky top-0 bg-ink-900/95 text-left text-[10px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-1.5 font-medium">{t("Path")}</th>
                        <th className="px-3 py-1.5 font-medium">{t("Status")}</th>
                        <th className="px-3 py-1.5 font-medium">{t("Detail")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.files.map((f, i) => (
                        <tr key={`${f.path}:${i}`} className="border-t border-ink-800/60">
                          <td className="mono break-all px-3 py-1 text-slate-300">{f.path}</td>
                          <td className="px-3 py-1"><CheckStatusBadge status={f.status} /></td>
                          <td className="px-3 py-1 text-slate-500">{f.detail ?? ""}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="rounded-lg border border-ink-700/60">
                <div className="border-b border-ink-700/60 px-3 py-2 text-[12px] font-semibold text-slate-200">
                  {t("Bundle fields · {ok}/{total} ok", {
                    ok: report.summary.bundle_fields_checked - report.summary.bundle_fields_mismatched,
                    total: report.summary.bundle_fields_checked,
                  })}
                </div>
                <div className="max-h-[280px] overflow-auto">
                  {report.bundle_checks.length === 0 ? (
                    <div className="px-3 py-3 text-[11.5px] text-slate-500">{t("No bundle field checks were recorded.")}</div>
                  ) : (
                    <table className="w-full text-[11.5px]">
                      <thead className="sticky top-0 bg-ink-900/95 text-left text-[10px] uppercase tracking-wide text-slate-500">
                        <tr>
                          <th className="px-3 py-1.5 font-medium">{t("Field")}</th>
                          <th className="px-3 py-1.5 font-medium">{t("Expected")}</th>
                          <th className="px-3 py-1.5 font-medium">{t("Actual")}</th>
                          <th className="px-3 py-1.5 font-medium">{t("Status")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.bundle_checks.map((c, i) => (
                          <tr key={`${c.field}:${i}`} className="border-t border-ink-800/60">
                            <td className="mono px-3 py-1 text-slate-300">{c.field}</td>
                            <td className="mono break-all px-3 py-1 text-slate-400">{c.expected}</td>
                            <td className="mono break-all px-3 py-1 text-slate-400">{c.actual}</td>
                            <td className="px-3 py-1"><CheckStatusBadge status={c.status} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            </div>

            {report.unexpected_entries.length > 0 ? (
              <Banner tone="warning" title={t("{count} unexpected entry/entries in bundle", { count: report.unexpected_entries.length })}>
                <ul className="mono list-disc pl-4 text-[11.5px]">
                  {report.unexpected_entries.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              </Banner>
            ) : null}
          </div>
        </Panel>
      ) : null}
    </div>
  );
}
