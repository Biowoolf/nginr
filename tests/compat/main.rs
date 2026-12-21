//! COMPAT-01: stock-shaped nginx config fixtures and the fail-closed gate.
//!
//! These tests are a compatibility contract, not a claim that every nginx
//! directive or runtime behavior is implemented. Accepted fixtures must load
//! through the public `nginr::load` and pass `nginr --test`; rejected fixtures
//! must fail and name the unsupported directive or variable. Nothing here
//! binds a listener or connects to a remote host.
//!
//! `tests/compat/inventory.tsv` is the authoritative list of directive names
//! expected in each accepted fixture. `tests/compat/fixtures/rejected/cases.tsv`
//! maps each rejected fixture to a substring that both the library and CLI
//! errors must contain. See `tests/compat/README.md` for the maintenance rules.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

use nginr::load;

fn compat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("compat")
}

fn fixtures_dir() -> PathBuf {
    compat_dir().join("fixtures")
}

fn accepted_dir() -> PathBuf {
    fixtures_dir().join("accepted")
}

fn rejected_dir() -> PathBuf {
    fixtures_dir().join("rejected")
}

fn fixture_config(fixture: &Path) -> PathBuf {
    ensure_compat_pki();
    fixture.join("nginx.conf")
}

fn ensure_compat_pki() {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().expect("compat pki lock");
    let dir = fixtures_dir().join("pki");
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if ca_path.is_file() && cert_path.is_file() && key_path.is_file() {
        return;
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("create {}: {err}", dir.display()));

    let mut ca_params = rcgen::CertificateParams::new(vec!["compat-ca.example.test".to_string()])
        .expect("compat ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().expect("compat ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("compat ca cert");

    let key = rcgen::KeyPair::generate().expect("compat server key");
    let mut params = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "secure.example.test".to_string(),
        "mtls.example.test".to_string(),
        "mail.example.test".to_string(),
    ])
    .expect("compat server params");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let cert = params.signed_by(&key, &issuer).expect("compat server cert");

    fs::write(&ca_path, ca_cert.pem())
        .unwrap_or_else(|err| panic!("write {}: {err}", ca_path.display()));
    fs::write(&cert_path, cert.pem())
        .unwrap_or_else(|err| panic!("write {}: {err}", cert_path.display()));
    fs::write(&key_path, key.serialize_pem())
        .unwrap_or_else(|err| panic!("write {}: {err}", key_path.display()));
}

fn fixture_dirs(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let entries =
        fs::read_dir(root).unwrap_or_else(|err| panic!("read directory {}: {err}", root.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("read directory {}: {err}", root.display()));
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().into_string().unwrap_or_else(|name| {
            panic!(
                "fixture directory under {} is not UTF-8: {name:?}",
                root.display()
            )
        });
        out.push((name, path));
    }
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out
}

fn read_inventory() -> BTreeMap<String, BTreeSet<String>> {
    let path = compat_dir().join("inventory.tsv");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let mut inventory: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index + 1;
        let mut columns = line.split('\t');
        let fixture = columns.next().unwrap_or_default();
        let directive = columns.next().unwrap_or_else(|| {
            panic!(
                "{}:{line_no}: expected fixture<TAB>directive",
                path.display()
            )
        });
        assert!(
            columns.next().is_none(),
            "{}:{line_no}: extra column",
            path.display()
        );
        assert!(
            !fixture.is_empty() && !directive.is_empty(),
            "{}:{line_no}: empty column",
            path.display()
        );
        assert!(
            directive
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "{}:{line_no}: {directive:?} is not a lowercase directive token",
            path.display()
        );
        let inserted = inventory
            .entry(fixture.to_string())
            .or_default()
            .insert(directive.to_string());
        assert!(
            inserted,
            "{}:{line_no}: duplicate row {fixture}/{directive}",
            path.display()
        );
    }
    assert!(
        !inventory.is_empty(),
        "{}: inventory is empty",
        path.display()
    );
    inventory
}

fn read_rejected_manifest() -> BTreeMap<String, String> {
    let path = rejected_dir().join("cases.tsv");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let mut manifest = BTreeMap::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index + 1;
        let mut columns = line.split('\t');
        let case = columns.next().unwrap_or_default();
        let expected = columns.next().unwrap_or_else(|| {
            panic!(
                "{}:{line_no}: expected case<TAB>expected_error_contains",
                path.display()
            )
        });
        assert!(
            columns.next().is_none(),
            "{}:{line_no}: extra column",
            path.display()
        );
        assert!(
            !case.is_empty() && !expected.is_empty(),
            "{}:{line_no}: empty column",
            path.display()
        );
        let previous = manifest.insert(case.to_string(), expected.to_string());
        assert!(
            previous.is_none(),
            "{}:{line_no}: duplicate case {case}",
            path.display()
        );
    }
    assert!(
        !manifest.is_empty(),
        "{}: rejected manifest is empty",
        path.display()
    );
    manifest
}

// A deliberately small nginx-config tokenizer. It only needs to extract
// statement names and `include` arguments from the fixtures; it does not try
// to replace or mirror the production parser's validation.

#[derive(Debug)]
struct Statement {
    name: String,
    args: Vec<String>,
    opens_block: bool,
}

#[derive(Debug)]
enum ScannedItem {
    Statement(Statement),
    Close,
}

fn push_statement(
    words: &mut Vec<String>,
    opens_block: bool,
    out: &mut Vec<ScannedItem>,
) -> Result<(), String> {
    if words.is_empty() {
        return Err("empty statement or stray separator".to_string());
    }
    let name = words.remove(0);
    let args = std::mem::take(words);
    out.push(ScannedItem::Statement(Statement {
        name,
        args,
        opens_block,
    }));
    Ok(())
}

fn quoted_word(text: &str, start: usize, quote: u8) -> Result<(String, usize), String> {
    let bytes = text.as_bytes();
    let mut index = start + 1;
    let mut out = Vec::new();
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == quote {
            let word = String::from_utf8(out)
                .map_err(|_| "quoted string is not valid UTF-8".to_string())?;
            return Ok((word, index + 1));
        }
        if quote == b'"' && byte == b'\\' {
            index += 1;
            let Some(&escaped) = bytes.get(index) else {
                return Err("dangling escape in quoted string".to_string());
            };
            let decoded = match escaped {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'\\' => b'\\',
                b'"' => b'"',
                b'\'' => b'\'',
                b'$' => b'$',
                other => other,
            };
            out.push(decoded);
            index += 1;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    Err("unterminated quoted string".to_string())
}

fn scan(text: &str) -> Result<Vec<ScannedItem>, String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut words: Vec<String> = Vec::new();
    let mut items: Vec<ScannedItem> = Vec::new();
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if byte == b'#' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        match byte {
            b';' => {
                push_statement(&mut words, false, &mut items)?;
                index += 1;
            }
            b'{' => {
                push_statement(&mut words, true, &mut items)?;
                index += 1;
            }
            b'}' => {
                if !words.is_empty() {
                    return Err(format!("tokens before '}}': {words:?}"));
                }
                items.push(ScannedItem::Close);
                index += 1;
            }
            b'"' | b'\'' => {
                let (word, next) = quoted_word(text, index, byte)?;
                words.push(word);
                index = next;
            }
            _ => {
                let start = index;
                while index < bytes.len() {
                    let current = bytes[index];
                    if current.is_ascii_whitespace()
                        || matches!(current, b';' | b'{' | b'}' | b'#' | b'"' | b'\'')
                    {
                        break;
                    }
                    if current == b'$' && bytes.get(index + 1) == Some(&b'{') {
                        index += 2;
                        while index < bytes.len() && bytes[index] != b'}' {
                            index += 1;
                        }
                        if index < bytes.len() {
                            index += 1;
                        }
                        continue;
                    }
                    index += 1;
                }
                if index == start {
                    return Err(format!("unexpected byte {byte:#x} at offset {index}"));
                }
                words.push(text[start..index].to_string());
            }
        }
    }
    if !words.is_empty() {
        return Err(format!("unterminated statement: {words:?}"));
    }
    Ok(items)
}

fn glob_match(pattern: &[u8], name: &[u8]) -> bool {
    if pattern.is_empty() {
        return name.is_empty();
    }
    match pattern[0] {
        b'*' => (0..=name.len()).any(|skip| glob_match(&pattern[1..], &name[skip..])),
        b'?' => !name.is_empty() && glob_match(&pattern[1..], &name[1..]),
        byte => name.first() == Some(&byte) && glob_match(&pattern[1..], &name[1..]),
    }
}

fn expand_include(current_file: &Path, spec: &str) -> Result<Vec<PathBuf>, String> {
    let base = current_file.parent().unwrap_or_else(|| Path::new("."));
    let raw = Path::new(spec);
    let path = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| format!("include without a UTF-8 file name: {spec}"))?;
    if !name.contains('*') && !name.contains('?') {
        return Ok(vec![path]);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let entries = fs::read_dir(parent)
        .map_err(|err| format!("read include directory {}: {err}", parent.display()))?;
    let mut matches = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("read include directory {}: {err}", parent.display()))?;
        let entry_path = entry.path();
        if !entry_path.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if glob_match(name.as_bytes(), file_name.as_bytes()) {
            matches.push(entry_path);
        }
    }
    matches.sort();
    if matches.is_empty() {
        return Err(format!(
            "include matched no files: {spec} (from {})",
            current_file.display()
        ));
    }
    Ok(matches)
}

fn collect_directives(
    file: &Path,
    open_files: &mut Vec<PathBuf>,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let canonical =
        fs::canonicalize(file).map_err(|err| format!("canonicalize {}: {err}", file.display()))?;
    if open_files.iter().any(|open| open == &canonical) {
        return Err(format!("include cycle at {}", file.display()));
    }
    let text = fs::read_to_string(file).map_err(|err| format!("read {}: {err}", file.display()))?;
    let items = scan(&text).map_err(|err| format!("scan {}: {err}", file.display()))?;
    open_files.push(canonical);
    // `types` bodies are MIME entries, not directive names. Every other block's
    // first word is a regular directive for the fixtures in this directory.
    let mut types_block: Vec<bool> = Vec::new();
    for item in items {
        match item {
            ScannedItem::Close => {
                if types_block.pop().is_none() {
                    return Err(format!("unbalanced '}}' in {}", file.display()));
                }
            }
            ScannedItem::Statement(statement) => {
                let in_types = types_block.last().copied().unwrap_or(false);
                if in_types {
                    if statement.name == "include" || statement.opens_block {
                        return Err(format!(
                            "include or nested block inside types is not supported by this scanner ({})",
                            file.display()
                        ));
                    }
                    continue;
                }
                out.insert(statement.name.clone());
                if statement.name == "include" {
                    let [spec] = statement.args.as_slice() else {
                        return Err(format!(
                            "include needs exactly one path in {}",
                            file.display()
                        ));
                    };
                    for included in expand_include(file, spec)? {
                        collect_directives(&included, open_files, out)?;
                    }
                }
                if statement.opens_block {
                    types_block.push(statement.name == "types");
                }
            }
        }
    }
    if !types_block.is_empty() {
        return Err(format!("unclosed block in {}", file.display()));
    }
    open_files.pop();
    Ok(())
}

fn actual_directives(fixture_root: &Path) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut open_files = Vec::new();
    collect_directives(&fixture_config(fixture_root), &mut open_files, &mut out)?;
    Ok(out)
}

fn nginr_binary() -> PathBuf {
    match std::env::var_os("NGINR_COMPAT_BINARY") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(env!("CARGO_BIN_EXE_nginr")),
    }
}

fn run_test_mode(conf: &Path) -> Output {
    let binary = nginr_binary();
    Command::new(&binary)
        .arg("--test")
        .arg(conf)
        .output()
        .unwrap_or_else(|err| panic!("run {} --test {}: {err}", binary.display(), conf.display()))
}

fn output_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn tree_snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let entries = fs::read_dir(dir)
            .unwrap_or_else(|err| panic!("read directory {}: {err}", dir.display()));
        for entry in entries {
            let entry =
                entry.unwrap_or_else(|err| panic!("read directory {}: {err}", dir.display()));
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .expect("walk stays below the snapshot root")
                .to_path_buf();
            let metadata = entry
                .metadata()
                .unwrap_or_else(|err| panic!("metadata for {}: {err}", path.display()));
            if metadata.is_dir() {
                out.insert(relative, None);
                walk(root, &path, out);
            } else if metadata.is_file() {
                let bytes =
                    fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
                out.insert(relative, Some(bytes));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn accepted_fixture_set_matches_inventory() {
    let inventory = read_inventory();
    let fixtures = fixture_dirs(&accepted_dir());
    let names: BTreeSet<String> = fixtures.iter().map(|(name, _)| name.clone()).collect();
    let listed: BTreeSet<String> = inventory.keys().cloned().collect();
    assert_eq!(
        names, listed,
        "tests/compat/inventory.tsv must list exactly the accepted fixture directories"
    );
    for (name, root) in &fixtures {
        assert!(
            fixture_config(root).is_file(),
            "accepted fixture {name} is missing nginx.conf"
        );
    }
}

#[test]
fn accepted_fixtures_load_through_public_api() {
    let fixtures = fixture_dirs(&accepted_dir());
    assert!(!fixtures.is_empty(), "no accepted fixtures found");
    for (name, root) in fixtures {
        let conf = fixture_config(&root);
        if let Err(err) = load(&conf) {
            panic!(
                "accepted fixture {name} must load via nginr::load ({}): {err}",
                conf.display()
            );
        }
    }
}

#[test]
fn accepted_fixture_directives_are_exactly_inventoried() {
    let inventory = read_inventory();
    for (name, root) in fixture_dirs(&accepted_dir()) {
        let actual = actual_directives(&root)
            .unwrap_or_else(|err| panic!("scan accepted fixture {name}: {err}"));
        let expected = inventory
            .get(&name)
            .unwrap_or_else(|| panic!("inventory.tsv has no rows for accepted fixture {name}"));
        let missing: Vec<&String> = actual.difference(expected).collect();
        let stale: Vec<&String> = expected.difference(&actual).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "accepted fixture {name} is out of sync with inventory.tsv: present but not inventoried {missing:?}; inventoried but absent {stale:?}"
        );
    }
}

#[test]
fn accepted_fixtures_pass_cli_test_mode() {
    // `nginr --test` calls only nginr::load and never binds listeners (CLI contract).
    for (name, root) in fixture_dirs(&accepted_dir()) {
        let conf = fixture_config(&root);
        let output = run_test_mode(&conf);
        let stdout = output_text(&output.stdout);
        let stderr = output_text(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "accepted fixture {name} failed nginr --test: {stderr}"
        );
        assert!(
            !stdout.trim().is_empty(),
            "accepted fixture {name}: --test printed no success line"
        );
        assert!(
            stdout.contains(&conf.display().to_string()),
            "accepted fixture {name}: --test success line does not name the config: {stdout}"
        );
    }
}

#[test]
fn static_mime_fixture_reports_hint_warnings() {
    let conf = fixture_config(&accepted_dir().join("static-mime"));
    let config = load(&conf).unwrap_or_else(|err| panic!("load {}: {err}", conf.display()));
    let hints = [
        "sendfile",
        "tcp_nopush",
        "tcp_nodelay",
        "types_hash_max_size",
        "server_names_hash_bucket_size",
    ];
    for hint in hints {
        assert!(
            config.warnings.iter().any(|warning| warning.contains(hint)),
            "accepted hint {hint} is missing from Config::warnings: {:?}",
            config.warnings
        );
    }
}

#[test]
fn rejected_fixture_set_matches_manifest() {
    let manifest = read_rejected_manifest();
    let fixtures = fixture_dirs(&rejected_dir());
    let names: BTreeSet<String> = fixtures.iter().map(|(name, _)| name.clone()).collect();
    let listed: BTreeSet<String> = manifest.keys().cloned().collect();
    assert_eq!(
        names, listed,
        "tests/compat/fixtures/rejected/cases.tsv must list exactly the rejected fixture directories"
    );
    for (name, root) in &fixtures {
        assert!(
            fixture_config(root).is_file(),
            "rejected fixture {name} is missing nginx.conf"
        );
    }
}

#[test]
fn rejected_fixtures_fail_closed_and_name_the_offending_directive() {
    for (name, expected) in read_rejected_manifest() {
        let conf = fixture_config(&rejected_dir().join(&name));
        let error = match load(&conf) {
            Ok(_) => panic!(
                "rejected fixture {name} was accepted by nginr::load; expected an error naming {expected:?}"
            ),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains(&expected),
            "rejected fixture {name}: error {error:?} does not name {expected:?}"
        );
    }
}

#[test]
fn rejected_fixtures_fail_cli_test_mode_with_named_directive() {
    for (name, expected) in read_rejected_manifest() {
        let conf = fixture_config(&rejected_dir().join(&name));
        let output = run_test_mode(&conf);
        let stdout = output_text(&output.stdout);
        let stderr = output_text(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "rejected fixture {name}: expected CLI exit 1, stderr: {stderr}"
        );
        assert!(
            stdout.is_empty(),
            "rejected fixture {name}: CLI failure wrote to stdout: {stdout:?}"
        );
        assert!(
            stderr.contains(&expected),
            "rejected fixture {name}: CLI stderr {stderr:?} does not name {expected:?}"
        );
    }
}

#[test]
fn fixtures_are_read_only_for_load_and_cli_test() {
    ensure_compat_pki();
    let root = fixtures_dir();
    let before = tree_snapshot(&root);
    for (name, fixture) in fixture_dirs(&accepted_dir()) {
        let conf = fixture_config(&fixture);
        load(&conf).unwrap_or_else(|err| panic!("load accepted fixture {name}: {err}"));
        let output = run_test_mode(&conf);
        assert_eq!(
            output.status.code(),
            Some(0),
            "accepted fixture {name}: {}",
            output_text(&output.stderr)
        );
    }
    for (name, _) in fixture_dirs(&rejected_dir()) {
        let conf = fixture_config(&rejected_dir().join(&name));
        assert!(
            load(&conf).is_err(),
            "rejected fixture {name} unexpectedly loaded"
        );
        let output = run_test_mode(&conf);
        assert_eq!(
            output.status.code(),
            Some(1),
            "rejected fixture {name}: {}",
            output_text(&output.stderr)
        );
    }
    let after = tree_snapshot(&root);
    assert_eq!(
        before, after,
        "loading and `nginr --test` must not create, delete or change files under tests/compat/fixtures"
    );
}
