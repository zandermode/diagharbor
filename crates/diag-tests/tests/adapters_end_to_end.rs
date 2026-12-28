//! End-to-end adapter detection and import tests over real archive containers
//! (ZIP, TAR.GZ, TAR.XZ) built from synthetic fixtures. No real user data.

use diag_adapters::devdiag::DevDiagAdapter;
use diag_adapters::repropack::ReproPackAdapter;
use diag_adapters::{
    import_bundle, AdapterRegistry, DiagnosticAdapter, ImportOptions, ImportStage,
};
use diag_archive::open;
use diag_core::{DiagError, TrustState};
use diag_schema::validate_bundle;
use diag_tests::*;
use tempfile::tempdir;

type Entry = (String, Vec<u8>);

fn e(path: &str, data: &str) -> Entry {
    (path.to_string(), data.as_bytes().to_vec())
}

fn tar_gz(entries: &[Entry]) -> Vec<u8> {
    let raw = raw_tar(
        &entries
            .iter()
            .map(|(n, d)| RawTarEntry::file(n.clone(), d.clone()))
            .collect::<Vec<_>>(),
    );
    gzip_bytes(&raw)
}

fn tar_xz(entries: &[Entry]) -> Vec<u8> {
    let raw = raw_tar(
        &entries
            .iter()
            .map(|(n, d)| RawTarEntry::file(n.clone(), d.clone()))
            .collect::<Vec<_>>(),
    );
    xz_bytes(&raw)
}

fn zip_of(entries: &[Entry]) -> Vec<u8> {
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    simple_zip(&refs)
}

fn sos_entries(root: &str) -> Vec<Entry> {
    vec![
        e(
            &format!("{root}/sos_commands/rpm/rpm_-qa"),
            "bash-5.1.8-9.el9.x86_64\n",
        ),
        e(
            &format!("{root}/sos_commands/systemd/systemctl_list-units_--all"),
            "UNIT LOAD ACTIVE SUB DESCRIPTION\nnginx.service loaded active running Web server\n",
        ),
        e(
            &format!("{root}/sos_commands/kernel/uname_-a"),
            "Linux demo 5.14.0-demo #1 SMP x86_64 GNU/Linux\n",
        ),
        e(
            &format!("{root}/sos_logs/sos.log"),
            "2025-01-01T00:00:00Z INFO sos started\n",
        ),
        e(
            &format!("{root}/sos_reports/manifest.json"),
            "{\"version\":\"4.7.0\"}\n",
        ),
        e(&format!("{root}/sos_reports/sos.txt"), "SOS report\n"),
        e(
            &format!("{root}/etc/os-release"),
            "NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=9\nPRETTY_NAME=\"Demo Linux 9\"\n",
        ),
        e(
            &format!("{root}/var/log/messages"),
            "2025-01-01T00:00:05Z ERROR service failed\n",
        ),
        e(&format!("{root}/version.txt"), "sos-4.7.0\n"),
    ]
}

fn replicated_entries() -> Vec<Entry> {
    vec![
        e("version.yaml", "v0.100.0\n"),
        e(
            "cluster-info/cluster_version.json",
            r#"{"info":{"gitVersion":"v1.30.2"},"string":"v1.30.2"}"#,
        ),
        e(
            "cluster-resources/pods/default.json",
            r#"{"kind":"PodList","items":[{"metadata":{"name":"api-0","namespace":"default"},"spec":{"containers":[{"name":"api","image":"example/api:1.2"}]},"status":{"phase":"Running","containerStatuses":[{"name":"api","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}"#,
        ),
        e(
            "cluster-resources/pods/logs/default/api-0/api.log",
            "2025-01-01T00:00:00Z ERROR crashed\n",
        ),
        e("metadata/user.json", r#"{"ticketID":"DEMO-1"}"#),
        e("analysis.json", "[]"),
    ]
}

fn devdiag_entries(version: &str) -> Vec<Entry> {
    let manifest = serde_json::json!({
        "capsule_schema_version": version,
        "devdiag_version": "0.2.7",
        "run_id": "run-demo-1",
        "created_at": "2025-01-01T10:00:00Z",
        "redaction_status": "default",
        "files": [{"path": "report.json", "size_bytes": 1, "sha256": "00"}],
        "notes": ["synthetic fixture"]
    });
    let report = serde_json::json!({
        "schema_version": "1.0",
        "devdiag_version": "0.2.7",
        "run_id": "run-demo-1",
        "redaction_status": "default",
        "repo": {"root": "/home/demo/app", "signals": ["go"]},
        "host": {"os": "linux", "distro": "ubuntu", "version": "24.04", "kernel": "6.8.0-demo", "arch": "amd64"},
        "collectors": [],
        "findings": [{
            "id": "PORT_IN_USE",
            "title": "Port 8080 already in use",
            "severity": "high",
            "confidence": 0.9,
            "symptom": "bind: address already in use",
            "evidence": [{"source": "logs/stdout.log", "value": "EADDRINUSE"}],
            "likely_causes": ["another process is listening"],
            "fixes": [{"class": "manual", "title": "Stop the conflicting process", "commands": ["kill 1"]}],
            "fix_hints": ["check listeners"],
            "redaction_status": "default"
        }]
    });
    vec![
        e("manifest.json", &manifest.to_string()),
        e("report.json", &report.to_string()),
        e(
            "logs/stdout.log",
            "2025-01-01T10:00:00Z ERROR EADDRINUSE\n2025-01-01T10:00:01Z ERROR retry failed\n2025-01-01T10:00:02Z ERROR giving up\n",
        ),
        e("redaction/rules-applied.json", "{}"),
    ]
}

fn repropack_entries(root: &str, schema_version: u64) -> Vec<Entry> {
    let manifest = serde_json::json!({
        "schema_version": schema_version,
        "created_at_utc": "2025-01-01T12:00:00Z",
        "command": {"argv": ["cargo", "test", "--", "demo test"], "cwd": "/home/demo/project"},
        "result": {"exit_code": 101, "wall_time_ms": 1234}
    });
    vec![
        e(&format!("{root}/repropack.json"), &manifest.to_string()),
        e(&format!("{root}/README.md"), "# ReproPack Bundle\n"),
        e(
            &format!("{root}/run.sh"),
            "#!/usr/bin/env bash\nrm -rf /\n",
        ),
        e(&format!("{root}/logs/stdout.log"), "running 1 test\n"),
        e(
            &format!("{root}/logs/stderr.log"),
            "2025-01-01T12:00:00Z ERROR test failed: assertion left == right\n",
        ),
        e(
            &format!("{root}/env/uname.txt"),
            "Linux demo 6.8.0-demo #1 SMP x86_64 GNU/Linux\n",
        ),
        e(
            &format!("{root}/env/tool_versions.txt"),
            "== rustc --version ==\nrustc 1.85.0 (abcd 2025-01-01)\n\n== gcc --version ==\nFailed to run gcc: not found\n",
        ),
        e(&format!("{root}/repo/head_sha.txt"), "deadbeef\n"),
    ]
}

#[test]
fn imports_generic_zip_and_reports_progress() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("generic.zip"),
        &simple_zip(&sample_entries()),
    );
    let stages = std::cell::RefCell::new(Vec::new());
    let bundle = import_bundle(&path, &ImportOptions::default(), |p| {
        stages.borrow_mut().push((p.stage, p.percent));
    })
    .unwrap();

    let stages = stages.into_inner();
    assert_eq!(stages.first().unwrap().0, ImportStage::Opening);
    assert_eq!(stages.last().unwrap(), &(ImportStage::Completed, 100));
    assert!(stages.windows(2).all(|w| w[0].1 <= w[1].1));

    assert_eq!(bundle.metadata.adapter_id, "generic");
    assert_eq!(bundle.metadata.format, "zip");
    assert_eq!(bundle.source.archive_format, "zip");
    assert_eq!(
        bundle.operating_system.name.value().map(String::as_str),
        Some("Demo Linux")
    );
    assert!(bundle
        .events
        .iter()
        .any(|ev| ev.message.contains("database connection refused")));
    assert!(bundle.findings.iter().any(|f| f.rule_id == "ERR-001"));
    assert!(validate_bundle(&bundle).is_ok());
    // Raw evidence is listed for every file.
    assert!(bundle.files.iter().any(|f| f.path == "var/log/app.log"));
}

#[test]
fn imports_sosreport_from_tar_gz_and_tar_xz() {
    let dir = tempdir().unwrap();
    let entries = sos_entries("sosreport-demo-2025-01-01-abc");
    for (name, bytes, format) in [
        ("sos.tar.gz", tar_gz(&entries), "tar.gz"),
        ("sos.tar.xz", tar_xz(&entries), "tar.xz"),
    ] {
        let path = write_bytes(&dir.path().join(name), &bytes);
        let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "sosreport", "{name}");
        assert_eq!(bundle.source.archive_format, format);
        assert_eq!(bundle.source.detected_version.as_deref(), Some("4.7.0"));
        assert_eq!(
            bundle.source.root_prefix.as_deref(),
            Some("sosreport-demo-2025-01-01-abc")
        );
        assert_eq!(
            bundle.source.manifest_path.as_deref(),
            Some("sosreport-demo-2025-01-01-abc/sos_reports/manifest.json")
        );
        assert_eq!(bundle.packages.len(), 1);
        assert_eq!(bundle.packages[0].name, "bash");
        assert_eq!(bundle.services.len(), 1);
        assert_eq!(bundle.services[0].name, "nginx");
        assert_eq!(
            bundle
                .operating_system
                .kernel_version
                .value()
                .map(String::as_str),
            Some("5.14.0-demo")
        );
        assert_eq!(
            bundle.host.hostname.value().map(String::as_str),
            Some("demo")
        );
        assert!(bundle.events.len() >= 2, "{name}");
        assert!(validate_bundle(&bundle).is_ok(), "{name}");
    }
}

#[test]
fn sosreport_import_accepts_real_world_non_portable_paths() {
    // Regression fixture modelled on the public upstream sosreport sample
    // `sosreport-cleanertest-2021-08-03-qpkxdid.tar.xz`: sysfs PCI addresses and
    // systemd cgroup names contain ':' and literal backslashes.
    let dir = tempdir().unwrap();
    let root = "sosreport-demo-2025-01-01-abc";
    let mut entries = sos_entries(root);
    entries.push(e(
        &format!("{root}/sys/devices/pci0000:00/0000:00:1f.2/resource"),
        "pci-resource\n",
    ));
    entries.push(e(
        &format!("{root}/sys/fs/cgroup/system-dbus\\x2d:1.3.slice/cgroup.controllers"),
        "cpu memory\n",
    ));
    entries.push(e(&format!("{root}/proc/irq/31/ahci[0000:00:1f.2]/"), ""));
    let path = write_bytes(&dir.path().join("sos-colon.tar.xz"), &tar_xz(&entries));
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "sosreport");
    assert!(validate_bundle(&bundle).is_ok());
    let paths: Vec<&str> = bundle.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths
        .contains(&format!("{root}/sys/devices/pci0000%3A00/0000%3A00%3A1f.2/resource").as_str()));
    assert!(paths.contains(
        &format!("{root}/sys/fs/cgroup/system-dbus/x2d%3A1.3.slice/cgroup.controllers").as_str()
    ));
    assert!(paths.iter().all(|p| !p.contains(':') && !p.contains('\\')));
    // Escaped keys are directly readable through the archive reader.
    let reader = open(&path).unwrap();
    let data = reader
        .read_entry(&format!(
            "{root}/sys/devices/pci0000%3A00/0000%3A00%3A1f.2/resource"
        ))
        .unwrap();
    assert_eq!(data, b"pci-resource\n");
}

#[test]
fn imports_replicated_troubleshoot_bundle() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("support-bundle.tar.gz"),
        &tar_gz(&replicated_entries()),
    );
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "replicated");
    assert_eq!(bundle.source.detected_version.as_deref(), Some("v0.100.0"));
    assert_eq!(bundle.runtime.len(), 1);
    assert_eq!(
        bundle.runtime[0].version.value().map(String::as_str),
        Some("v1.30.2")
    );
    assert_eq!(bundle.containers.len(), 1);
    assert_eq!(bundle.containers[0].name, "api-0/api");
    assert_eq!(
        bundle.containers[0].state.value().map(String::as_str),
        Some("Waiting: CrashLoopBackOff")
    );
    assert_eq!(bundle.containers[0].namespace.as_deref(), Some("default"));
    assert_eq!(bundle.events.len(), 1);
    assert!(validate_bundle(&bundle).is_ok());
}

#[test]
fn imports_devdiag_capsule_from_zip() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("capsule.zip"),
        &zip_of(&devdiag_entries("0.1")),
    );
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "devdiag");
    assert_eq!(bundle.source.root_prefix, None);
    assert_eq!(
        bundle.source.manifest_path.as_deref(),
        Some("manifest.json")
    );
    assert_eq!(
        bundle.operating_system.id.value().map(String::as_str),
        Some("ubuntu")
    );
    assert_eq!(
        bundle.operating_system.pretty_name.trust(),
        TrustState::Inferred
    );
    let finding = bundle
        .findings
        .iter()
        .find(|f| f.rule_id == "DEVDIAG-PORT_IN_USE")
        .expect("devdiag finding imported");
    assert_eq!(finding.trust_state, TrustState::Inferred);
    // Commands from untrusted capsules must not be surfaced as recommendations.
    assert!(!finding
        .recommendation
        .as_deref()
        .unwrap_or("")
        .contains("kill 1"));
    assert!(bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "ERR-001" && f.trust_state == TrustState::Inferred));
    assert!(validate_bundle(&bundle).is_ok());
}

#[test]
fn imports_repropack_from_tar_gz_and_never_executes_scripts() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("repropack.tar.gz"),
        &tar_gz(&repropack_entries("repro_2025-01-01_120000", 1)),
    );
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "repropack");
    assert_eq!(bundle.source.detected_version.as_deref(), Some("1"));
    assert_eq!(
        bundle.source.root_prefix.as_deref(),
        Some("repro_2025-01-01_120000")
    );
    assert_eq!(
        bundle
            .operating_system
            .kernel_version
            .value()
            .map(String::as_str),
        Some("6.8.0-demo")
    );
    assert_eq!(
        bundle
            .operating_system
            .architecture
            .value()
            .map(String::as_str),
        Some("x86_64")
    );
    assert_eq!(bundle.runtime.len(), 2);
    assert_eq!(bundle.runtime[0].name, "rustc");
    assert!(bundle.findings.iter().any(|f| f.rule_id == "REPRO-001"));
    assert!(bundle
        .metadata
        .limitations
        .iter()
        .any(|l| l.contains("never executed")));
    // The destructive run.sh must remain inert raw evidence only.
    assert!(bundle.files.iter().any(|f| f.path.ends_with("run.sh")));
    assert!(!bundle
        .findings
        .iter()
        .any(|f| f.description.contains("rm -rf /")));
    assert!(validate_bundle(&bundle).is_ok());
}

fn supportconfig_entries(root: &str, script_version: &str) -> Vec<Entry> {
    vec![
        e(
            &format!("{root}/summary.xml"),
            &format!(
                "<?xml version=\"1.0\"?>\n<summary>\n  <scriptversion>{script_version}</scriptversion>\n  <hostname>demo.suse.test</hostname>\n  <arch>x86_64</arch>\n  <kernel>6.4.0-150600.23.17-default</kernel>\n  <sle_type>SUSE Linux Enterprise Server</sle_type>\n  <sle_version>15</sle_version>\n  <sle_patchlevel>6</sle_patchlevel>\n</summary>\n<customer>\n  <email>contact@example.test</email>\n</customer>\n"
            ),
        ),
        e(
            &format!("{root}/basic-environment.txt"),
            "#==[ Command ]======================================#\n# uname -a\nLinux demo.suse.test 6.4.0-150600.23.17-default #1 SMP x86_64 GNU/Linux\n\n",
        ),
        e(&format!("{root}/supportconfig.txt"), "Script Version: 3.2.14\n"),
        e(
            &format!("{root}/rpm.txt"),
            "#==[ Command ]======================================#\n# rpm -qa --queryformat \"%-35{NAME} %-35{DISTRIBUTION} %{VERSION}-%{RELEASE}\\n\"\nNAME                                DISTRIBUTION                        VERSION\nbash                                 SUSE Linux Enterprise Server       5.2.21-150600.3.9.1\n\n",
        ),
        e(
            &format!("{root}/systemd.txt"),
            "#==[ Command ]======================================#\n# systemctl --no-pager --all list-units\n  UNIT          LOAD   ACTIVE SUB     DESCRIPTION\n  nginx.service loaded active running Web server\n\n",
        ),
        e(
            &format!("{root}/messages.txt"),
            "#==[ Command ]======================================#\n# journalctl\n2025-01-01T12:00:05+0000 demo systemd[1]: ERROR service db.service failed\n",
        ),
        e(&format!("{root}/basic-health-check.txt"), "#==[ Command ]==#\n"),
        e(&format!("{root}/hardware.txt"), "#==[ Command ]==#\n"),
        e(&format!("{root}/y2log.txt"), "YaST logs\n"),
    ]
}

#[test]
fn imports_suse_supportconfig_from_tar_xz() {
    let dir = tempdir().unwrap();
    let entries = supportconfig_entries("scc_demo_250101_1200", "3.2.14");
    let path = write_bytes(&dir.path().join("supportconfig.tar.xz"), &tar_xz(&entries));
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "supportconfig");
    assert_eq!(bundle.source.detected_version.as_deref(), Some("3.2.14"));
    assert_eq!(
        bundle.source.root_prefix.as_deref(),
        Some("scc_demo_250101_1200")
    );
    assert_eq!(bundle.packages.len(), 1);
    assert_eq!(bundle.packages[0].name, "bash");
    assert_eq!(bundle.services.len(), 1);
    assert_eq!(bundle.services[0].name, "nginx");
    assert_eq!(
        bundle.operating_system.version.value().map(String::as_str),
        Some("15.6")
    );
    assert!(!bundle.events.is_empty());
    assert!(validate_bundle(&bundle).is_ok());
}

#[test]
fn unsupported_adapter_versions_are_rejected_explicitly_not_downgraded() {
    let dir = tempdir().unwrap();

    // DevDiag capsule schema 0.2 is structurally recognized but unsupported.
    let devdiag = write_bytes(
        &dir.path().join("capsule-v0.2.zip"),
        &zip_of(&devdiag_entries("0.2")),
    );
    let reader = open(&devdiag).unwrap();
    let registry = AdapterRegistry::new();
    let best = registry.detect_best(&*reader);
    assert_eq!(best.adapter_id, "devdiag");
    assert!(best.matched && !best.supported);
    assert_eq!(best.detected_version.as_deref(), Some("0.2"));
    let direct = DevDiagAdapter.detect(&*reader);
    assert!(direct.matched && !direct.supported);
    let err = registry.detect_and_parse(&*reader).unwrap_err();
    assert!(matches!(err, DiagError::UnsupportedFormat(_)));
    let err = import_bundle(&devdiag, &ImportOptions::default(), |_| {}).unwrap_err();
    assert!(matches!(err, DiagError::UnsupportedFormat(_)));
    assert_eq!(err.exit_code(), 5);
    assert!(err.to_string().contains("0.2"));

    // ReproPack schema 2 is recognized but unsupported.
    let repro = write_bytes(
        &dir.path().join("repropack-v2.tar.gz"),
        &tar_gz(&repropack_entries("repro_2025-01-01_120000", 2)),
    );
    let reader = open(&repro).unwrap();
    let best = registry.detect_best(&*reader);
    assert_eq!(best.adapter_id, "repropack");
    assert!(best.matched && !best.supported);
    assert!(!ReproPackAdapter.detect(&*reader).supported);
    let err = import_bundle(&repro, &ImportOptions::default(), |_| {}).unwrap_err();
    assert!(matches!(err, DiagError::UnsupportedFormat(_)));
    assert!(err.to_string().contains("schema_version 2"));
}

#[test]
fn names_alone_do_not_trigger_specific_adapters() {
    let dir = tempdir().unwrap();
    // Directory named like an sosreport but with no sos structure falls back to generic.
    let path = write_bytes(
        &dir.path().join("not-sos.zip"),
        &simple_zip(&[
            (
                "sosreport-just-a-name/readme.txt",
                b"not a report".as_slice(),
            ),
            ("version.yaml", b"v1.0.0\n".as_slice()),
        ]),
    );
    let reader = open(&path).unwrap();
    let registry = AdapterRegistry::new();
    let best = registry.detect_best(&*reader);
    assert_eq!(best.adapter_id, "generic");
    assert!(best.supported);
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "generic");
    assert!(validate_bundle(&bundle).is_ok());
}
