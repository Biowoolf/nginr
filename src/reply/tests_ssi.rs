//! Runtime SSI command tests for the extended, configuration-free subset.
//!
//! This sibling module is self-contained and only uses `super::ssi` plus the
//! public body-edit model; it does not rely on helpers from `reply::tests`.

use time::OffsetDateTime;

use super::ssi::{format_ssi_time, ssi_bytes, SsiStats};
use crate::config::{BodyEdit, BodyJail, FileBase, LocationKind};

const ERROR: &str = "[an error occurred while processing the directive]";

fn edit_with_limit(limit: usize) -> BodyEdit {
    BodyEdit {
        ssi: true,
        ssi_value_length: limit,
        doc_uri: "/page.html".to_string(),
        ..BodyEdit::default()
    }
}

async fn render_with(edit: &BodyEdit, body: &str) -> (String, SsiStats) {
    let (out, stats) = ssi_bytes(body.as_bytes(), edit, 1 << 20).await;
    (
        String::from_utf8(out).expect("SSI output must stay valid UTF-8"),
        stats,
    )
}

async fn render(body: &str) -> (String, SsiStats) {
    render_with(&edit_with_limit(255), body).await
}

#[tokio::test]
async fn echo_defaults_escape_and_encoding_is_sticky() {
    let page = concat!(
        r#"<!--# set var=v value='<b>&"x"</b>' -->"#,
        r#"<!--# echo var=v -->|"#,
        r#"<!--# echo var=missing default="<i>&\"q\"</i>" -->|"#,
        r#"<!--# echo var=v encoding=none -->|"#,
        r#"<!--# echo var=v -->|"#,
        r#"<!--# echo var=v encoding=url -->|"#,
        r#"<!--# echo var=v -->|"#,
        r#"<!--# echo var=missing -->|"#,
        r#"<!--# echo var=v encoding=bogus -->|"#,
        r#"<!--# echo var=v -->"#,
    );
    let (out, stats) = render(page).await;
    let entity = "&lt;b&gt;&amp;&quot;x&quot;&lt;/b&gt;";
    let default_entity = "&lt;i&gt;&amp;&quot;q&quot;&lt;/i&gt;";
    let raw = r#"<b>&"x"</b>"#;
    let url = "%3Cb%3E&%22x%22%3C/b%3E";
    assert_eq!(
        out,
        format!("{entity}|{default_entity}|{raw}|{raw}|{url}|{url}||{url}|{url}")
    );
    assert_eq!(stats.directives, 10);
    assert_eq!(stats.includes, 0);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn set_expands_variables_once_and_echo_default_is_literal() {
    let page = concat!(
        "<!--# set var=who value=World -->",
        r#"<!--# set var=greeting value="Hello $who" -->"#,
        "<!--# echo var=greeting -->|",
        "<!--# set var=who value=Bob -->",
        "<!--# echo var=greeting -->|",
        r#"<!--# set var=greeting value="${who}, $who!" -->"#,
        "<!--# echo var=greeting -->|",
        r#"<!--# echo var=missing default="$who" -->|"#,
        "<!--# echo var=missing default=Fallback -->|",
        "<!--# set var=Mixed value=Upper -->",
        "<!--# echo var=mixed default=lower -->",
    );
    let (out, _) = render(page).await;
    assert_eq!(out, "Hello World|Hello World|Bob, Bob!|$who|Fallback|lower");
}

#[tokio::test]
async fn if_comparisons_elif_else_truthiness_and_variables() {
    let page = concat!(
        "<!--# set var=name value=Bob -->",
        "<!--# set var=age value=7 -->",
        r#"<!--# if expr="$name = Bob" -->eq"#,
        r#"<!--# elif expr="1 = 1" -->late"#,
        r#"<!--# else -->wrong"#,
        "<!--# endif -->|",
        r#"<!--# if expr="$name != Alice" -->ne<!--# else -->wrong<!--# endif -->|"#,
        r#"<!--# if expr="$age = 07" -->wrong<!--# else -->leading-zero-is-literal<!--# endif -->|"#,
        r#"<!--# if expr="$missing" -->wrong<!--# else -->empty-is-false<!--# endif -->|"#,
        r#"<!--# if expr="$name" -->nonempty-is-true<!--# endif -->|"#,
        r#"<!--# if expr="$name = bob" -->wrong<!--# else -->case-sensitive<!--# endif -->|"#,
        r#"<!--# if expr="$name = $age" -->wrong<!--# else -->right-side-variable<!--# endif -->|"#,
        r#"<!--# if expr="$age=8" -->wrong<!--# elif expr="$name = Bob" -->elif-hit"#,
        r#"<!--# elif expr="1=1" -->late<!--# else -->wrong<!--# endif -->|"#,
        r#"<!--# if expr="$age = 8" -->wrong<!--# else -->else-hit<!--# endif -->|"#,
        r#"<!--# if expr="$age=7" -->spaces-are-optional<!--# endif -->"#,
    );
    let (out, _) = render(page).await;
    assert_eq!(
        out,
        concat!(
            "eq|ne|leading-zero-is-literal|empty-is-false|nonempty-is-true|",
            "case-sensitive|right-side-variable|elif-hit|else-hit|spaces-are-optional"
        )
    );
}

#[tokio::test]
async fn regex_if_binds_numeric_and_named_captures_and_keeps_them_on_miss() {
    let page = concat!(
        "<!--# set var=path value=api/v2/users -->",
        r#"<!--# if expr='$path = /^api[/]v([0-9]+)[/]/' -->version-<!--# echo var=1 -->:<!--# echo var=1 -->"#,
        "<!--# else -->no<!--# endif -->|",
        "<!--# set var=path value=api/v7/orders -->",
        r#"<!--# if expr='$path = /^api[/]v([0-9]+)[/]/' -->v<!--# echo var=1 -->-ok"#,
        r#"<!--# elif expr='$path = /[/]/' -->slash-elif"#,
        "<!--# else -->no<!--# endif -->|",
        r#"<!--# if expr='$path != /^admin[/]/' -->not-admin<!--# endif -->|"#,
        r#"<!--# if expr='$path = /^api[/]v(?<ver>[0-9]+)[/]/' -->named-<!--# echo var=ver --><!--# endif -->|"#,
        "<!--# set var=path value=other -->",
        r#"<!--# if expr='$path = /^api[/]/' -->no<!--# else -->regex-miss-keeps-<!--# echo var=1 --><!--# endif -->"#,
    );
    let (out, _) = render(page).await;
    assert_eq!(
        out,
        "version-2:2|v7-ok|not-admin|named-7|regex-miss-keeps-7"
    );
}

#[tokio::test]
async fn if_and_or_are_left_associative_and_short_circuit() {
    let page = concat!(
        "<!--# set var=a value=yes -->",
        "<!--# set var=b value=\"\" -->",
        "<!--# set var=c value=yes -->",
        r#"<!--# if expr="$a && $c" -->and-yes<!--# else -->and-no<!--# endif -->|"#,
        r#"<!--# if expr="$a && $b" -->and-yes<!--# else -->and-no<!--# endif -->|"#,
        r#"<!--# if expr="$a || $b" -->or-yes<!--# else -->or-no<!--# endif -->|"#,
        r#"<!--# if expr="$b || $missing" -->or-yes<!--# else -->or-no<!--# endif -->|"#,
        // (true || false) && false = false. Higher precedence for && would be true.
        r#"<!--# if expr="$a || $b && $missing" -->assoc-show<!--# else -->assoc-skip<!--# endif -->|"#,
        // (false && false) || true = true.
        r#"<!--# if expr="$b && $missing || $c" -->assoc-show<!--# else -->assoc-skip<!--# endif -->|"#,
        r#"<!--# if expr="$a  &&  $c" -->spaced<!--# else -->no<!--# endif -->|"#,
        r#"<!--# if expr="0 && 0" -->zero<!--# else -->no<!--# endif -->|"#,
        "<!--# set var=path value=api/v9/ -->",
        r#"<!--# if expr='$path = /^api[/]v([0-9]+)[/]/' -->primed-<!--# echo var=1 --><!--# endif -->|"#,
        "<!--# set var=path value=api/v3/ -->",
        // Left is false, so the regex that would capture 3 must not run.
        r#"<!--# if expr='$b && $path = /^api[/]v([0-9]+)[/]/' -->updated<!--# else -->kept-<!--# echo var=1 --><!--# endif -->|"#,
        // Left is true, so the right regex is skipped and the capture stays 9.
        r#"<!--# if expr='$a || $path = /^api[/]v([0-9]+)[/]/' -->still-<!--# echo var=1 --><!--# endif -->|"#,
        // Left is false, so || does evaluate the regex and installs 3.
        r#"<!--# if expr='$b || $path = /^api[/]v([0-9]+)[/]/' -->now-<!--# echo var=1 --><!--# endif -->|"#,
        // Invalid regex on the right of a false && is not compiled.
        r#"<!--# if expr="$b && $path = /[/" -->bad<!--# else -->skip-bad<!--# endif -->|"#,
        "<!--# set var=sig value=a&&b -->",
        r#"<!--# if expr="$a && $sig = /a&&b/" -->regex-and<!--# else -->no<!--# endif -->|"#,
        r#"<!--# set var=q value='"a&&b"' -->"#,
        r#"<!--# if expr='$q = "a&&b"' -->quoted<!--# else -->no<!--# endif -->|"#,
        r#"<!--# if expr="$b && $a" -->no<!--# elif expr="$b || $a" -->elif-or<!--# else -->no<!--# endif -->|"#,
        r#"<!--# config errmsg="<ERR>" -->"#,
        r#"<!--# if expr="$a & $c" -->never<!--# endif -->|"#,
        r#"<!--# if expr="$a &&" -->never<!--# endif -->|"#,
        r#"<!--# if expr="&& $a" -->never<!--# endif -->|"#,
        r#"<!--# if expr="$a && && $c" -->never<!--# endif -->"#,
    );
    let (out, _) = render(page).await;
    assert_eq!(
        out,
        concat!(
            "and-yes|and-no|or-yes|or-no|assoc-skip|assoc-show|spaced|zero|",
            "primed-9|kept-9|still-9|now-3|skip-bad|regex-and|quoted|elif-or|",
            "<ERR>|<ERR>|<ERR>|<ERR>"
        )
    );
}

#[tokio::test]
async fn nested_if_elif_else_do_not_leak_from_hidden_branches() {
    let page = concat!(
        "<!--# set var=outer value=yes -->",
        "<!--# set var=inner value=no -->",
        r#"A<!--# if expr="$outer" -->O"#,
        r#"<!--# if expr="$inner = yes" -->I1<!--# elif expr="$inner = no" -->I0<!--# else -->IB<!--# endif -->"#,
        "<!--# else -->",
        r#"<!--# if expr="1 = 1" -->hidden-nested-true<!--# else -->hidden-nested-else<!--# endif -->"#,
        "<!--# endif -->Z",
        r#"<!--# if expr="$outer = no" -->"#,
        r#"<!--# if expr="1 = 1" -->hidden-in-false<!--# endif -->"#,
        "<!--# else -->E",
        r#"<!--# if expr="1 = 1" -->T<!--# endif -->"#,
        "<!--# endif -->",
    );
    let (out, _) = render(page).await;
    assert_eq!(out, "AOI0ZET");
}

#[tokio::test]
async fn config_errmsg_timefmt_and_legacy_silent_commands() {
    let page = concat!(
        r#"<!--# config errmsg="<ERR>" -->"#,
        r#"<!--# if expr="$x ~~ 1" -->never<!--# endif -->"#,
        r#"<!--# if expr="$x = /[/" -->never<!--# endif -->"#,
        r#"<!--# exec cmd="echo must-not-run" -->"#,
        r#"<!--# include virtual="/../secret" -->"#,
        "<!--# echo var=missing -->",
        r#"<!--# config errmsg="E2" -->"#,
        "<!--# echo default=missing-var -->",
        r#"<!--# config timefmt="%Y" errmsg=Y -->"#,
        "<!--# echo var=date_gmt default=no-date -->",
        "<!--# config errmsg=LAST -->",
        "<!--# echo var=still-missing -->",
    );
    let (out, stats) = render(page).await;
    let year = OffsetDateTime::now_utc().year();
    assert_eq!(out, format!("<ERR><ERR>E2{year}"));
    assert_eq!(stats.directives, 14);
    assert_eq!(stats.includes, 0);
    // Only the real include attempt is a miss; evaluator errors are not
    // include statistics, and the invalid traversal never reads a file.
    assert_eq!(stats.misses, 1);
}

#[tokio::test]
async fn expansion_cap_and_nesting_cap_bound_runtime_work() {
    let mut page = String::from("<!--# set var=a value=abcd -->");
    for _ in 0..20 {
        page.push_str(r#"<!--# set var=a value="$a$a" -->"#);
    }
    page.push_str(r#"<!--# echo var=a -->|<!--# echo var=b default=tail -->"#);
    let (out, stats) = render(&page).await;
    // 4 -> 8 -> ... -> 65536 succeeds (14 doublings); 20 - 14 = 6 commands
    // exceed the expansion cap and leave the previous value unchanged.
    assert_eq!(out.matches(ERROR).count(), 6);
    let cleaned = out.replace(ERROR, "");
    let (value, tail) = cleaned.split_once('|').expect("echo separator");
    assert_eq!(value.len(), 64 * 1024);
    assert!(value.starts_with("abcdabcd"));
    assert_eq!(tail, "tail");
    assert_eq!(stats.directives, 23);

    let mut nested = String::new();
    for _ in 0..70 {
        nested.push_str(r#"<!--# if expr="1 = 1" -->"#);
    }
    nested.push('X');
    for _ in 0..70 {
        nested.push_str("<!--# endif -->");
    }
    nested.push_str("TAIL");
    let (out, _) = render(&nested).await;
    // The 65th open if is skipped (with one error); all deeper content is
    // hidden, the extra endif commands pair with the inert frames, and the
    // outer 64 frames pop cleanly before TAIL.
    assert_eq!(out, format!("{ERROR}TAIL"));
}

#[tokio::test]
async fn unbalanced_control_commands_emit_bounded_errors_and_do_not_panic() {
    let page = r#"A<!--# endif --><!--# else --><!--# elif expr="1=1" --><!--# endif -->B"#;
    let (out, stats) = render(page).await;
    assert_eq!(out, format!("A{ERROR}{ERROR}{ERROR}{ERROR}B"));
    assert_eq!(stats.directives, 4);

    let (out, _) = render("A<!--# endif -->").await;
    assert_eq!(out, format!("A{ERROR}"));
}

struct IncludeFixture {
    _dir: tempfile::TempDir,
    edit: BodyEdit,
}

fn include_fixture(limit: usize) -> IncludeFixture {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(www.join("sub")).unwrap();
    std::fs::write(www.join("virtual.txt"), b"VIRTUAL").unwrap();
    std::fs::write(www.join("longvirtual.txt"), b"LONG").unwrap();
    std::fs::write(www.join("sub/local.txt"), b"LOCAL").unwrap();
    std::fs::write(www.join("s.txt"), b"SECRET").unwrap();
    let mut edit = edit_with_limit(limit);
    edit.doc_uri = "/sub/page.html".to_string();
    edit.jail = Some(BodyJail {
        base: FileBase::Root(www),
        kind: LocationKind::Prefix {
            path: "/".to_string(),
            skip_regex: false,
        },
    });
    IncludeFixture { _dir: dir, edit }
}

#[tokio::test]
async fn existing_include_file_virtual_jail_and_value_limit_still_work() {
    let fixture = include_fixture(12);
    let page = concat!(
        r#"A<!--# include file="local.txt" -->"#,
        r#"B<!--# include virtual="/virtual.txt" -->"#,
        r#"C<!--# include virtual="/longvirtual.txt" -->"#,
        r#"D<!--# include file="../s.txt" -->"#,
        r#"E<!--# include virtual="/../s.txt" -->F"#,
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "ALOCALBVIRTUALCDEF");
    assert!(!out.contains("SECRET"));
    assert!(!out.contains("LONG"));
    assert!(!out.contains("<!--#"));
    assert_eq!(stats.directives, 5);
    assert_eq!(stats.includes, 2);
    // The 16-byte virtual value is over the 12-byte limit: the whole command
    // is rejected without truncation or a read. Two jail escapes also miss.
    assert_eq!(stats.misses, 3);
}

#[tokio::test]
async fn include_jail_reads_the_opened_handle_after_path_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(&www).unwrap();
    let inside = www.join("piece.txt");
    std::fs::write(&inside, b"INSIDE").unwrap();
    let jail = BodyJail {
        base: FileBase::Root(www.clone()),
        kind: LocationKind::Prefix {
            path: "/".to_string(),
            skip_regex: false,
        },
    };
    let virtual_file = super::files::locate_uri(&jail, "/piece.txt").await.unwrap();
    let local_file = super::files::locate_ssi_file(&jail, "/page.html", "piece.txt")
        .await
        .unwrap();

    let replacement = www.join("replacement.txt");
    std::fs::write(&replacement, b"REPLACED").unwrap();
    std::fs::remove_file(&inside).unwrap();
    std::fs::rename(&replacement, &inside).unwrap();

    assert_eq!(
        super::files::read_capped(virtual_file, 1024)
            .await
            .unwrap()
            .as_slice(),
        b"INSIDE"
    );
    assert_eq!(
        super::files::read_capped(local_file, 1024)
            .await
            .unwrap()
            .as_slice(),
        b"INSIDE"
    );
}

#[tokio::test]
async fn include_paths_can_use_ssi_variables_after_the_old_length_check() {
    let fixture = include_fixture(255);
    let page = concat!(
        "<!--# set var=target value=/virtual.txt -->",
        r#"<!--# include virtual="$target" -->"#,
        "<!--# set var=target value=/absent.txt -->",
        r#"A<!--# include virtual="$target" stub=missing -->B"#,
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "VIRTUALAB");
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 1);
}

#[tokio::test]
async fn block_stub_include_renders_at_definition_and_first_definition_wins() {
    let fixture = include_fixture(255);
    let page = concat!(
        r#"<!--# block name="fallback" --><em>missing</em>"#,
        "<!--# set var=who value=block --><!--# echo var=who --><!--# endblock -->",
        r#"[<!--# include virtual="/absent.html" stub="fallback" -->]"#,
        r#"[<!--# include virtual="/virtual.txt" stub="fallback" -->]"#,
        r#"<!--# block name="fallback" -->SECOND<!--# endblock -->"#,
        r#"[<!--# include file="absent-local.txt" stub="fallback" -->]"#,
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(
        out,
        "[<em>missing</em>block][VIRTUAL][<em>missing</em>block]"
    );
    assert_eq!(stats.includes, 3);
    assert_eq!(stats.misses, 0);

    // A stub fallback does not require a readable jail or an actual file; the
    // missing include itself is converted to a stub hit.
    let edit = edit_with_limit(255);
    let body = concat!(
        r#"<!--# block name=only_stub -->FALLBACK<!--# endblock -->"#,
        r#"[<!--# include file="no-file.txt" stub=only_stub -->]"#,
    );
    let (out, stats) = render_with(&edit, body).await;
    assert_eq!(out, "[FALLBACK]");
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn include_set_stores_without_inline_and_repeated_set_overwrites() {
    let fixture = include_fixture(255);
    let page = concat!(
        r#"A<!--# include virtual="/virtual.txt" set=stored -->"#,
        "B<!--# echo var=stored -->|",
        r#"<!--# include file="local.txt" set=stored -->"#,
        "C<!--# echo var=stored -->|",
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "ABVIRTUAL|CLOCAL|");
    assert_eq!(stats.directives, 4);
    assert_eq!(stats.includes, 2);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn include_set_creates_missing_variables_empty_and_preserves_existing_on_miss() {
    let fixture = include_fixture(255);
    let page = concat!(
        "<!--# set var=keep value=old -->A",
        r#"<!--# include virtual="/absent.html" set=keep -->"#,
        "B<!--# echo var=keep -->|",
        r#"[<!--# include virtual="/absent.html" set=fresh -->]"#,
        "<!--# echo var=fresh default=FALLBACK -->|",
        r#"<!--# include virtual="/virtual.txt" set=fresh -->"#,
        "<!--# echo var=fresh -->",
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "ABold|[]|VIRTUAL");
    assert_eq!(stats.directives, 7);
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 2);
}

#[tokio::test]
async fn include_set_value_length_accepts_the_limit_and_rejects_the_whole_command() {
    let fixture = include_fixture(10);
    let page = concat!(
        r#"A<!--# include file="local.txt" set=captured10 -->B"#,
        "<!--# echo var=captured10 -->|",
        r#"C<!--# include file="local.txt" set="12345678901" -->D"#,
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "ABLOCAL|CD");
    assert_eq!(stats.directives, 3);
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 1);
}

#[tokio::test]
async fn include_set_enforces_project_output_cap_and_keeps_existing_value() {
    let fixture = include_fixture(255);
    let sub = fixture._dir.path().join("www").join("sub");
    std::fs::write(sub.join("big.txt"), vec![b'B'; 64 * 1024 + 1]).unwrap();
    std::fs::write(sub.join("exact.txt"), vec![b'E'; 64 * 1024]).unwrap();
    let page = concat!(
        "<!--# set var=big value=old -->[",
        r#"<!--# include file="big.txt" set=big -->]"#,
        "<!--# echo var=big -->|",
        r#"<!--# include file="exact.txt" set=exact -->"#,
        "<!--# echo var=exact -->",
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(stats.directives, 5);
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 1);
    let prefix = "[]old|";
    assert!(out.starts_with(prefix));
    let tail = &out[prefix.len()..];
    assert_eq!(tail.len(), 64 * 1024);
    assert!(tail.bytes().all(|byte| byte == b'E'));
}

#[tokio::test]
async fn include_wait_is_synchronous_for_yes_no_and_validates_its_value() {
    let fixture = include_fixture(255);
    let ok = concat!(
        r#"A[<!--# include virtual="/virtual.txt" wait=yes -->]|"#,
        r#"[<!--# include virtual="/virtual.txt" wait=NO -->]|"#,
        r#"[<!--# include virtual="/virtual.txt" -->]|"#,
        r#"[<!--# include virtual="/virtual.txt" set=waited wait=YES -->]"#,
        "<!--# echo var=waited -->",
    );
    let (out, stats) = render_with(&fixture.edit, ok).await;
    assert_eq!(out, "A[VIRTUAL]|[VIRTUAL]|[VIRTUAL]|[]VIRTUAL");
    assert_eq!(stats.includes, 4);
    assert_eq!(stats.misses, 0);

    let bad = concat!(
        r#"<!--# config errmsg="<WAIT>" -->"#,
        r#"<!--# include virtual="/virtual.txt" wait=maybe -->|"#,
        r#"<!--# include file="local.txt" wait=yes -->|"#,
        r#"<!--# include virtual="/virtual.txt" wait=yes wait=no -->|"#,
        "END",
    );
    let (out, stats) = render_with(&fixture.edit, bad).await;
    assert_eq!(out, "<WAIT>|<WAIT>|<WAIT>|END");
    // config plus three rejected include commands; none of the includes ran.
    assert_eq!(stats.directives, 4);
    assert_eq!(stats.includes, 0);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn include_set_rejects_stub_and_repeated_parameters_before_side_effects() {
    let fixture = include_fixture(255);
    let page = concat!(
        r#"<!--# config errmsg="<BAD>" -->"#,
        r#"A<!--# include virtual="/virtual.txt" set=conflict stub=fallback -->B"#,
        r#"<!--# echo var=conflict default=MISSING -->|"#,
        r#"<!--# include virtual="/virtual.txt" set=one set=two -->"#,
        r#"<!--# echo var=two default=NOTSET -->|"#,
        r#"<!--# include virtual="/virtual.txt" set=ok wait=YES -->"#,
        r#"<!--# echo var=ok -->END"#,
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "A<BAD>BMISSING|<BAD>NOTSET|VIRTUALEND");
    assert_eq!(stats.directives, 7);
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn deferred_block_definition_is_silent_and_missing_include_replays_it() {
    let page = concat!(
        "A<!--# block name=hello -->HELLO<!--# endblock -->B",
        r#"[<!--# include virtual="/absent.html" stub=hello -->]"#,
        "C",
    );
    let (out, stats) = render(page).await;
    assert_eq!(out, "AB[HELLO]C");
    assert_eq!(stats.directives, 3);
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn include_stub_replaces_empty_body_but_not_nonempty_hit() {
    let fixture = include_fixture(255);
    std::fs::write(fixture._dir.path().join("www").join("empty.txt"), b"").unwrap();
    let page = concat!(
        "<!--# block name=fallback -->EMPTY-FALLBACK<!--# endblock -->",
        r#"[<!--# include virtual="/empty.txt" stub=fallback -->]"#,
        "|",
        r#"[<!--# include virtual="/virtual.txt" stub=fallback -->]"#,
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(out, "[EMPTY-FALLBACK]|[VIRTUAL]");
    assert_eq!(stats.includes, 2);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn repeated_block_name_keeps_first_deferred_definition() {
    let page = concat!(
        "<!--# block name=repeat -->FIRST<!--# endblock -->",
        "<!--# block name=repeat -->SECOND<!--# endblock -->",
        r#"[<!--# include virtual="/absent.html" stub=repeat -->]"#,
    );
    let (out, stats) = render(page).await;
    assert_eq!(out, "[FIRST]");
    assert_eq!(stats.includes, 1);
}

#[tokio::test]
async fn nested_block_is_deferred_until_outer_stub_is_rendered() {
    let page = concat!(
        "A<!--# block name=outer -->O1",
        "<!--# block name=inner -->I1",
        "<!--# endblock -->O2<!--# endblock -->B[",
        r#"<!--# include virtual="/absent.html" stub=outer -->"#,
        "]|[",
        r#"<!--# include virtual="/absent.html" stub=inner -->"#,
        "]",
    );
    let (out, _) = render(page).await;
    // nginx has one block flag, not a nesting stack: the first endblock
    // closes the outer definition, so O2 and the second endblock are already
    // outside it. Stub outer registers the deferred inner block; because the
    // first endblock consumed outer's close, inner is committed at EOF with
    // I1 and becomes usable for the second stub include.
    assert_eq!(out, "AO2B[O1]|[I1]");
}

#[tokio::test]
async fn deferred_block_commands_expand_variables_at_stub_use_time() {
    let page = concat!(
        "<!--# set var=who value=before -->",
        "<!--# block name=timing -->",
        "[<!--# echo var=who -->|",
        r#"<!--# set var=copy value="$who" --><!--# echo var=copy -->|"#,
        "<!--# set var=who value=inside --><!--# echo var=who -->]",
        "<!--# endblock -->",
        "<!--# set var=who value=after -->",
        r#"<!--# include virtual="/absent.html" stub=timing -->"#,
        "|<!--# echo var=who -->",
    );
    let (out, stats) = render(page).await;
    assert_eq!(out, "[after|after|inside]|inside");
    assert_eq!(stats.includes, 1);
}

#[tokio::test]
async fn block_size_cap_rejects_an_oversized_deferred_block() {
    let oversized = "x".repeat(64 * 1024 + 1);
    let page = format!(
        r#"A<!--# block name=big -->{oversized}<!--# endblock -->B[<!--# include virtual="/absent.html" stub=big -->]C"#
    );
    let (out, stats) = render(&page).await;
    assert_eq!(out, format!("A{ERROR}B[]C"));
    assert_eq!(stats.directives, 3);
    assert_eq!(stats.includes, 0);
    assert_eq!(stats.misses, 1);
}

#[tokio::test]
async fn block_count_cap_keeps_the_first_128_definitions() {
    let mut page = String::new();
    for index in 0..129 {
        page.push_str(&format!(
            "<!--# block name=b{index} -->{index}<!--# endblock -->"
        ));
    }
    page.push_str(
        r#"[<!--# include virtual="/absent.html" stub=b127 -->]|[<!--# include virtual="/absent.html" stub=b128 -->]"#,
    );
    let (out, stats) = render(&page).await;
    assert_eq!(out, format!("{ERROR}[127]|[]"));
    assert_eq!(stats.includes, 1);
    assert_eq!(stats.misses, 1);
}

#[tokio::test]
async fn self_referencing_stub_stops_at_the_recursion_limit() {
    let page = concat!(
        "<!--# block name=loop -->L",
        r#"<!--# include virtual="/absent.html" stub=loop -->"#,
        "<!--# endblock -->",
        r#"[<!--# include virtual="/absent.html" stub=loop -->]"#,
    );
    let (out, stats) = render(page).await;
    assert_eq!(out, format!("[{}{ERROR}]", "L".repeat(32)));
    assert_eq!(stats.includes, 32);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn request_variables_are_available_with_nginx_precedence_in_echo() {
    let mut edit = edit_with_limit(255);
    edit.set_ssi_request_snapshot(
        "/dir/a&b".to_string(),
        "x=1&y=<2>".to_string(),
        "/orig/a&b?x=1&y=<2>".to_string(),
        "GET".to_string(),
        "/srv/www&root".to_string(),
        vec![
            ("x_test".to_string(), "one".to_string()),
            ("x_test".to_string(), "two".to_string()),
            ("x_custom_header".to_string(), "custom&value".to_string()),
            ("authorization".to_string(), "Bearer TOPSECRET".to_string()),
            ("cookie".to_string(), "sid=secret".to_string()),
        ],
    );
    let page = concat!(
        "<!--# echo var=uri -->|",
        "<!--# echo var=document_uri -->|",
        "<!--# echo var=args -->|",
        "<!--# echo var=query_string -->|",
        "<!--# echo var=request_uri -->|",
        "<!--# echo var=request_method -->|",
        "<!--# echo var=document_root -->|",
        "<!--# echo var=http_x_test -->|",
        "<!--# echo var=http_x_custom_header -->|",
        "<!--# echo var=http_missing default=FALLBACK -->|",
        "<!--# echo var=sent_http_content_type default=SENT -->|",
        "<!--# echo var=args encoding=none -->|",
        "<!--# echo var=args encoding=entity -->|",
        "<!--# set var=uri value=local -->",
        "<!--# echo var=uri -->|",
        "<!--# echo var=document_uri -->",
    );
    let (out, stats) = render_with(&edit, page).await;
    let uri = "/dir/a&amp;b";
    let args = "x=1&amp;y=&lt;2&gt;";
    let request_uri = "/orig/a&amp;b?x=1&amp;y=&lt;2&gt;";
    let root = "/srv/www&amp;root";
    assert_eq!(
        out,
        format!(
            "{uri}|{uri}|{args}|{args}|{request_uri}|GET|{root}|one, two|custom&amp;value|FALLBACK|SENT|x=1&y=<2>|{args}|local|{uri}"
        )
    );
    assert_eq!(stats.includes, 0);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn request_variables_expand_in_set_if_and_include_paths_with_local_precedence() {
    let mut fixture = include_fixture(255);
    fixture.edit.set_ssi_request_snapshot(
        "/sub/page.html".to_string(),
        "virtual.txt".to_string(),
        "/orig?x=1&y=2".to_string(),
        "POST".to_string(),
        "/srv/www&root".to_string(),
        vec![
            ("x_mode".to_string(), "yes".to_string()),
            ("x_path".to_string(), "virtual.txt".to_string()),
        ],
    );
    let page = concat!(
        r#"<!--# set var=copied value="$request_uri|$args|$http_x_mode" -->"#,
        "[<!--# echo var=copied -->]|",
        r#"<!--# if expr="$request_method = POST" -->post<!--# else -->wrong<!--# endif -->|"#,
        r#"<!--# if expr="$http_x_mode = yes" -->header-yes<!--# else -->wrong<!--# endif -->|"#,
        r#"<!--# if expr='$args = /^virtual[.]txt/' -->args-regex<!--# else -->wrong<!--# endif -->|"#,
        r#"<!--# if expr='$document_root = /^[/]srv[/]www/' -->root-yes<!--# else -->wrong<!--# endif -->|"#,
        r#"<!--# include virtual="/$args" -->|"#,
        r#"<!--# include virtual="/$http_x_path" -->|"#,
        r#"<!--# set var=target value="/$args" --><!--# include virtual="$target" -->|"#,
        "<!--# set var=args value=local-args --><!--# echo var=args -->",
    );
    let (out, stats) = render_with(&fixture.edit, page).await;
    assert_eq!(
        out,
        concat!(
            "[/orig?x=1&amp;y=2|virtual.txt|yes]|post|header-yes|",
            "args-regex|root-yes|VIRTUAL|VIRTUAL|VIRTUAL|local-args"
        )
    );
    assert_eq!(stats.includes, 3);
    assert_eq!(stats.misses, 0);
}

#[tokio::test]
async fn request_header_snapshot_exposes_authorization_and_cookie_like_nginx() {
    let mut edit = edit_with_limit(255);
    edit.set_ssi_request_snapshot(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        vec![
            ("authorization".to_string(), "Bearer TOPSECRET".to_string()),
            ("cookie".to_string(), "sid=secret".to_string()),
        ],
    );
    let page = "<!--# echo var=http_authorization -->|<!--# echo var=http_cookie -->";
    let (out, _) = render_with(&edit, page).await;
    // This is nginx's documented `$http_*` surface, not redaction. Templates
    // must not echo credentials into untrusted pages; see the ssi.rs warning.
    assert_eq!(out, "Bearer TOPSECRET|sid=secret");
}

#[tokio::test]
async fn silent_errors_omit_errmsg_from_the_body() {
    let page = concat!(
        "A",
        r#"<!--# echo default=missing-var -->"#,
        "B",
        r#"<!--# config errmsg="<ERR>" -->"#,
        r#"<!--# echo default=still-missing -->"#,
        "C",
    );
    let (loud, _) = render(page).await;
    assert_eq!(loud, format!("A{ERROR}B<ERR>C"));

    let mut edit = edit_with_limit(255);
    edit.ssi_silent_errors = true;
    let (quiet, stats) = render_with(&edit, page).await;
    assert_eq!(quiet, "ABC");
    assert!(!quiet.contains(ERROR), "{quiet}");
    assert!(!quiet.contains("<ERR>"), "{quiet}");
    assert_eq!(stats.directives, 3);
}

#[tokio::test]
async fn time_formatter_supports_the_documented_strftime_subset() {
    // 2000-02-29 12:34:56 UTC, a leap-day Tuesday.
    let dt = OffsetDateTime::from_unix_timestamp(951_827_696).unwrap();
    assert_eq!(
        format_ssi_time(
            dt,
            "%Y-%m-%d %H:%M:%S %a %A %b %B %s %u %w %j %I %p %% %n",
            true,
        ),
        "2000-02-29 12:34:56 Tue Tuesday Feb February 951827696 2 2 060 12 PM % \n"
    );
    assert_eq!(
        format_ssi_time(dt, "%F %T %R %D %z %Z %e", true),
        "2000-02-29 12:34:56 12:34 00/02/29 +0000 GMT 29"
    );
    // Unknown conversions (and a trailing percent) remain literal.
    assert_eq!(format_ssi_time(dt, "%Q%", true), "%Q%");
}
