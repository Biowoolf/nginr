//! Runtime for the SSI subset available without extra configuration directives.
//!
//! The config parser already accepts `ssi`, `ssi_types` and `ssi_value_length`.
//! This module keeps the original reduced `include` path handling and adds the
//! commands that need no new configuration surface: `echo`, `set`, `if`/`elif`/
//! `else`/`endif`, `config`, `block`/`endblock`, and `include` with
//! `stub=`, `wait=` and `set=`.
//!
//! Deliberate limits of this runtime:
//! * Lookup order is numeric regex captures, page-local SSI variables (`set`/
//!   `include set=`), then builtins. Builtins are `date_gmt`/`date_local`,
//!   `$uri`/`$document_uri`, `$args`/`$query_string`, `$request_uri`,
//!   `$request_method`, `$document_root`, and bounded `$http_*` request-header
//!   snapshots. `$sent_http_*` is not populated because the body filter has no
//!   final response-header snapshot. Request variables are available to echo,
//!   set/if/include operand expansion and `if` regex/literals exactly like
//!   page-local variables. A missing `$http_*` header is not_found (echo uses
//!   `default=`), while a present header with an empty value is found.
//! * SECURITY: nginx exposes all request headers as `$http_*`, including
//!   `Authorization`, `Cookie`, tokens and client addresses. The bounded
//!   snapshot does the same, so an SSI template or include-path expression can
//!   copy credentials into a response, redirect target or stored variable.
//!   Values are not logged by this runtime and echo's default entity encoding
//!   prevents HTML markup injection, but it is not redaction; do not render
//!   untrusted SSI templates over authenticated requests. `BodyEdit` derives
//!   `Debug` and now contains this sensitive snapshot, so log configuration or
//!   reply structures with care.
//! * `if` uses nginx SSI's operators: bare truthiness, `=`/`!=`, and `/regex/`
//!   right-hand sides, combined with `&&` and `||`. Those two operators have
//!   the same precedence, associate left to right, and short-circuit (a skipped
//!   atom is not expanded and a skipped regex installs no captures). There is
//!   still no `~` operator and no arithmetic. Regex uses Rust's linear-time
//!   `regex` crate (no look-around/backreferences), with bounded compiled-program
//!   size. Named captures and `$0`..`$9` are bound. Text operands are verbatim
//!   after variable expansion, so use `expr="$name = Bob"` (nginx does not strip
//!   quotes inside `expr`).
//! * Nested `if` is supported with an explicit depth bound (nginx's SSI module
//!   rejects nesting). Elif/else matching is frame-based.
//! * `echo` defaults to HTML entity encoding (`<`, `>`, `&`, `"`), supports
//!   `entity`, `url` and `none`, and retains the encoding between commands like
//!   nginx. Missing variables with no `default` are omitted instead of emitting
//!   nginx's `(none)`; this preserves the existing reduced-SSI behaviour where
//!   an unknown `echo` produced no output.
//! * `config timefmt` drives `date_gmt`/`date_local`; the formatter implements a
//!   documented strftime subset and leaves unknown `%` sequences literal.
//! * Blocks are deferred like nginx's buffers: a definition emits nothing and
//!   stores source bytes, not rendered output. Commands inside are not executed
//!   at definition time; `include stub=` (for a missing or empty body) replays
//!   the stored bytes through this SSI runtime, so variables and `set`/`echo`
//!   attributes expand at use time. nginx has one active block flag, not a
//!   nesting stack: a nested `block` command is deferred text, the first
//!   `endblock` closes the outer definition, and the inner block is registered
//!   only when the outer block is eventually replayed. A block without a
//!   closing `endblock` is registered with the bytes collected up to EOF.
//!   First definition of a repeated name wins. A non-empty successful include
//!   never uses `stub=`; a missing stub block remains a silent miss for
//!   compatibility with the reduced runtime (nginx emits errmsg there).
//! * Includes are synchronous: the file/URI is read completely before the
//!   scanner continues, so `wait=yes`'s ordering requirement is already met.
//!   `wait=no` and an omitted wait use that same synchronous path (nginx may
//!   defer those); `wait` is valid only with `virtual`, takes case-insensitive
//!   `yes`/`no`, and cannot be repeated.
//! * `include set=variable` stores the included bytes in a page-local SSI
//!   variable and, as in nginx's in-memory subrequest path, does not inline
//!   them. The result is capped by `MAX_INCLUDE_SET_BYTES` in addition to the
//!   existing body-read cap; a miss creates a missing variable empty or keeps
//!   an existing value. Because page-local variables are UTF-8 strings here,
//!   non-UTF-8 included bytes cannot be stored (the variable is left empty or
//!   unchanged). `set` and `stub` together are rejected, as are repeated new
//!   include parameters. Includes stay raw-byte insertion: included bytes are
//!   not recursively filtered.
//! * Runtime work is bounded by constant expansion/variable/nesting/block caps.
//!   Normal emitted output is never rescanned; only deferred block source is
//!   replayed, through a separate `MAX_STUB_DEPTH` recursion bound. Invalid
//!   commands that used to disappear in the reduced runtime still disappear;
//!   `config errmsg` is emitted for errors in the command evaluator.

use std::future::Future;
use std::pin::Pin;

use regex::{Regex, RegexBuilder};
use time::{OffsetDateTime, UtcOffset};

use crate::config::BodyEdit;

use super::files::{locate_ssi_file, locate_uri, read_capped};
use super::util::find_bytes;

const DEFAULT_ERRMSG: &str = "[an error occurred while processing the directive]";
const DEFAULT_TIMEFMT: &str = "%A, %d-%b-%Y %H:%M:%S %Z";
/// Hard cap for variable substitution in `set` and in condition operands.
const MAX_EXPANDED_BYTES: usize = 64 * 1024;
/// Project cap for an `include set=` result, replacing nginx's configurable
/// `subrequest_output_buffer_size` (default 4 KiB). Equality is accepted, like
/// nginx's `len > end - last` check; normal includes use the body-read cap only.
const MAX_INCLUDE_SET_BYTES: usize = MAX_EXPANDED_BYTES;
/// Hard cap for the number of distinct SSI variables in one document.
const MAX_SSI_VARIABLES: usize = 1024;
/// Maximum number of open `if` frames. Deeper `if` commands are skipped until
/// their matching `endif`, without growing the frame vector.
const MAX_CONDITIONAL_DEPTH: usize = 64;
/// Maximum number of open `block` captures.
const MAX_BLOCK_DEPTH: usize = 32;
/// Maximum number of stored block definitions in one document.
const MAX_BLOCKS: usize = 128;
/// Maximum rendered bytes captured by one block.
const MAX_BLOCK_BYTES: usize = 64 * 1024;
/// Maximum nested deferred-stub replays before the include fails with errmsg.
const MAX_STUB_DEPTH: usize = 32;
/// Maximum total deferred-stub replays in one document, independent of depth.
const MAX_STUB_EXPANSIONS: usize = 64;
/// Bounds handed to the regex compiler's NFA/DFA program builders.
const REGEX_SIZE_LIMIT: usize = 64 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;

const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const WEEKDAYS_ABBR: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MONTHS_ABBR: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[derive(Default)]
pub(super) struct SsiStats {
    pub(super) directives: usize,
    pub(super) includes: usize,
    pub(super) misses: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsiError {
    Invalid,
}

type SsiResult<T> = Result<T, SsiError>;

/// Boolean combinators in an `if`/`elif` expression. Same precedence,
/// left-associative: `a || b && c` is `(a || b) && c`.
#[derive(Clone, Copy)]
enum BoolOp {
    And,
    Or,
}

enum SsiInclude {
    Miss {
        stub: Option<String>,
        set: Option<String>,
    },
    Hit {
        bytes: Vec<u8>,
        set: Option<String>,
        stub: Option<String>,
    },
    Invalid,
}

enum SsiAttr {
    Missing,
    Value(String),
    TooLong,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Entity,
    Url,
    None,
}

struct Conditional {
    parent_visible: bool,
    active: bool,
    taken: bool,
    in_else: bool,
}

struct BlockCapture {
    name: String,
    active: bool,
    buf: Vec<u8>,
    overflow: bool,
}

enum DirectiveOutcome {
    Neutral,
    IncludeHit,
    IncludeMiss,
}

struct SsiRuntime {
    vars: Vec<(String, String)>,
    captures: Vec<Option<String>>,
    frames: Vec<Conditional>,
    inert_if_depth: usize,
    encoding: Encoding,
    errmsg: String,
    silent_errors: bool,
    timefmt: String,
    blocks: Vec<(String, Vec<u8>)>,
    block_captures: Vec<BlockCapture>,
    inert_block_depth: usize,
    stub_expansions: usize,
    out: Vec<u8>,
    out_limit: usize,
    out_overflow: bool,
    stats: SsiStats,
    value_limit: usize,
    req_uri: String,
    req_args: String,
    req_request_uri: String,
    req_method: String,
    req_document_root: String,
    req_headers: Vec<(String, String)>,
}

pub(super) async fn ssi_bytes(body: &[u8], edit: &BodyEdit, max_body: u64) -> (Vec<u8>, SsiStats) {
    let limit = usize::try_from(max_body).unwrap_or(usize::MAX);
    let mut runtime = SsiRuntime::new(edit, limit);
    runtime.process_body(body, edit, max_body, 0).await;
    let (mut out, stats) = runtime.finish();
    if out.len() > limit {
        out.truncate(limit);
    }
    (out, stats)
}

impl SsiRuntime {
    fn new(edit: &BodyEdit, out_limit: usize) -> Self {
        Self {
            vars: Vec::new(),
            captures: Vec::new(),
            frames: Vec::new(),
            inert_if_depth: 0,
            encoding: Encoding::Entity,
            errmsg: DEFAULT_ERRMSG.to_string(),
            silent_errors: edit.ssi_silent_errors,
            timefmt: DEFAULT_TIMEFMT.to_string(),
            blocks: Vec::new(),
            block_captures: Vec::new(),
            inert_block_depth: 0,
            stub_expansions: 0,
            out: Vec::new(),
            out_limit,
            out_overflow: false,
            stats: SsiStats::default(),
            value_limit: edit.ssi_value_length,
            req_uri: edit.ssi_request.uri.clone(),
            req_args: edit.ssi_request.args.clone(),
            req_request_uri: edit.ssi_request.request_uri.clone(),
            req_method: edit.ssi_request.method.clone(),
            req_document_root: edit.ssi_request.document_root.clone(),
            req_headers: edit.ssi_request.headers.clone(),
        }
    }

    fn finish(self) -> (Vec<u8>, SsiStats) {
        (self.out, self.stats)
    }

    /// Recursive body processing is reached only through `include stub=`. The
    /// returned future is boxed to give the async call graph a finite size;
    /// `stub_depth` bounds runaway self/mutually recursive block references.
    fn process_body<'a>(
        &'a mut self,
        body: &'a [u8],
        edit: &'a BodyEdit,
        max_body: u64,
        stub_depth: usize,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.process_body_inner(body, edit, max_body, stub_depth)
                .await;
        })
    }

    async fn process_body_inner(
        &mut self,
        body: &[u8],
        edit: &BodyEdit,
        max_body: u64,
        stub_depth: usize,
    ) {
        let mut rest = body;
        while let Some(pos) = find_bytes(rest, b"<!--#") {
            self.emit_literal(&rest[..pos]);
            if self.out_overflow {
                self.fail();
                return;
            }
            let after = &rest[pos + 5..];
            let Some(end) = find_bytes(after, b"-->") else {
                self.emit_literal(&rest[pos..]);
                // nginx registers a block when its `block` command runs, so an
                // unclosed block still exists with whatever was collected.
                self.commit_unclosed_blocks();
                return;
            };
            self.stats.directives += 1;
            match self
                .directive(&after[..end], edit, max_body, stub_depth)
                .await
            {
                DirectiveOutcome::IncludeHit => self.stats.includes += 1,
                DirectiveOutcome::IncludeMiss => self.stats.misses += 1,
                DirectiveOutcome::Neutral => {}
            }
            if self.out_overflow {
                return;
            }
            rest = &after[end + 3..];
        }
        self.emit_literal(rest);
        if self.out_overflow {
            self.fail();
            return;
        }
        self.commit_unclosed_blocks();
    }

    fn visible(&self) -> bool {
        if self.inert_if_depth > 0 {
            return false;
        }
        match self.frames.last() {
            Some(frame) => frame.parent_visible && frame.active,
            None => true,
        }
    }

    fn emit(&mut self, data: &[u8]) -> bool {
        if let Some(capture) = self.block_captures.last_mut() {
            if !capture.active || capture.overflow {
                return true;
            }
            if capture.buf.len().saturating_add(data.len()) > MAX_BLOCK_BYTES {
                capture.overflow = true;
                capture.buf.clear();
                return false;
            }
            capture.buf.extend_from_slice(data);
            return true;
        }
        if self.out_overflow {
            return false;
        }
        if self.out.len().saturating_add(data.len()) > self.out_limit {
            self.out_overflow = true;
            return false;
        }
        self.out.extend_from_slice(data);
        true
    }

    /// Literal document bytes are visible only inside the active branch. The
    /// raw `emit` above is also used by command handlers that deliberately
    /// report errors (for example a failing `elif` whose preceding frame is
    /// currently inactive) after deciding that their output belongs to an
    /// enclosing visible scope.
    fn emit_literal(&mut self, data: &[u8]) {
        if self.visible() {
            self.emit(data);
        }
    }

    /// Store one SSI command as deferred source inside the active block. nginx
    /// reconstructs recognized commands from their parsed parameters; keeping
    /// the original command bytes is equivalent for this parser and preserves
    /// all variable references until the block is rendered by a stub include.
    fn defer_command(&mut self, inner: &[u8]) {
        self.emit(b"<!--#");
        self.emit(inner);
        self.emit(b"-->");
    }

    /// Emit the currently configured error text. Callers decide whether the
    /// command's surrounding conditional scope makes that error visible.
    /// `ssi_silent_errors on` suppresses every errmsg, including a custom
    /// `config errmsg`, so a failed command contributes no body bytes.
    fn fail(&mut self) {
        if self.silent_errors {
            return;
        }
        let msg = self.errmsg.clone();
        if self.block_captures.last().is_some() {
            self.emit(msg.as_bytes());
        } else {
            let remaining = self.out_limit.saturating_sub(self.out.len());
            let take = remaining.min(msg.len());
            self.out.extend_from_slice(&msg.as_bytes()[..take]);
            if self.out.len() >= self.out_limit {
                self.out_overflow = true;
            }
        }
    }

    async fn directive(
        &mut self,
        inner: &[u8],
        edit: &BodyEdit,
        max_body: u64,
        stub_depth: usize,
    ) -> DirectiveOutcome {
        let active_capture = self
            .block_captures
            .last()
            .is_some_and(|capture| capture.active);
        let Ok(text) = std::str::from_utf8(inner) else {
            if active_capture {
                self.defer_command(inner);
            }
            return DirectiveOutcome::Neutral;
        };
        let text = text.trim();
        let Some(command) = text.split_whitespace().next() else {
            if active_capture {
                self.defer_command(inner);
            }
            return DirectiveOutcome::Neutral;
        };
        // `text` was trimmed, so the first command starts at byte zero.
        let rest = text[command.len()..].trim();
        // nginx's `ctx->output == 0 && cmd->block == 0` path reconstructs every
        // command except `endblock` into the active block instead of executing
        // it. In particular a nested `block` command is just deferred text;
        // the first `endblock` closes the currently defining block.
        if active_capture && command != "endblock" {
            self.defer_command(inner);
            return DirectiveOutcome::Neutral;
        }
        match command {
            "if" => {
                self.command_if(rest);
                DirectiveOutcome::Neutral
            }
            "elif" => {
                self.command_elif(rest);
                DirectiveOutcome::Neutral
            }
            "else" => {
                self.command_else(rest);
                DirectiveOutcome::Neutral
            }
            "endif" => {
                self.command_endif(rest);
                DirectiveOutcome::Neutral
            }
            "block" => {
                self.command_block(rest);
                DirectiveOutcome::Neutral
            }
            "endblock" => {
                self.command_endblock(rest);
                DirectiveOutcome::Neutral
            }
            "include" => {
                if !self.visible() {
                    return DirectiveOutcome::Neutral;
                }
                match ssi_include(rest, edit, max_body, self).await {
                    SsiInclude::Invalid => {
                        self.fail();
                        DirectiveOutcome::Neutral
                    }
                    SsiInclude::Hit { bytes, set, stub } => {
                        if let Some(name) = set {
                            // nginx's IN_MEMORY subrequest captures the body
                            // for the variable and does not pass it to the
                            // parent output filter. A read error/cap/encoding
                            // failure must likewise never inline the bytes.
                            if self.apply_include_set(&name, Some(&bytes)) {
                                DirectiveOutcome::IncludeHit
                            } else {
                                self.fail();
                                DirectiveOutcome::IncludeMiss
                            }
                        } else if bytes.is_empty() {
                            if let Some(name) = stub {
                                self.include_stub(&name, edit, max_body, stub_depth).await
                            } else {
                                DirectiveOutcome::IncludeHit
                            }
                        } else {
                            if !self.emit(&bytes) {
                                self.fail();
                            }
                            DirectiveOutcome::IncludeHit
                        }
                    }
                    SsiInclude::Miss { stub, set } => {
                        if let Some(name) = set {
                            if self.apply_include_set(&name, None) {
                                DirectiveOutcome::IncludeMiss
                            } else {
                                self.fail();
                                DirectiveOutcome::Neutral
                            }
                        } else if let Some(name) = stub {
                            self.include_stub(&name, edit, max_body, stub_depth).await
                        } else {
                            DirectiveOutcome::IncludeMiss
                        }
                    }
                }
            }
            "echo" => {
                if self.visible() {
                    self.command_echo(rest);
                }
                DirectiveOutcome::Neutral
            }
            "set" => {
                if self.visible() {
                    self.command_set(rest);
                }
                DirectiveOutcome::Neutral
            }
            "config" => {
                if self.visible() {
                    self.command_config(rest);
                }
                DirectiveOutcome::Neutral
            }
            // Unknown commands, `exec` included, stay removed exactly as in
            // the reduced SSI runtime: no command is ever handed to a shell.
            _ => DirectiveOutcome::Neutral,
        }
    }

    async fn include_stub(
        &mut self,
        name: &str,
        edit: &BodyEdit,
        max_body: u64,
        stub_depth: usize,
    ) -> DirectiveOutcome {
        let block = self
            .blocks
            .iter()
            .find(|(block_name, _)| block_name == name)
            .map(|(_, bytes)| bytes.clone());
        let Some(bytes) = block else {
            // The reduced runtime historically treated a missing stub block as
            // a silent miss rather than nginx's errmsg; keep that behaviour.
            return DirectiveOutcome::IncludeMiss;
        };
        if stub_depth >= MAX_STUB_DEPTH || self.stub_expansions >= MAX_STUB_EXPANSIONS {
            self.fail();
            return DirectiveOutcome::Neutral;
        }
        self.stub_expansions += 1;
        self.process_body(&bytes, edit, max_body, stub_depth + 1)
            .await;
        DirectiveOutcome::IncludeHit
    }

    fn command_echo(&mut self, rest: &str) {
        let params = match parse_params(rest, &["var", "default", "encoding"], self.value_limit) {
            Ok(params) => params,
            Err(_) => {
                self.fail();
                return;
            }
        };
        let Some(var) = param(&params, "var") else {
            self.fail();
            return;
        };
        let value = match self.variable(var) {
            Some(value) => value,
            None => match param(&params, "default") {
                Some(default) => default.to_string(),
                // Compatibility with the pre-existing reduced runtime: an
                // unknown variable without a default produces no bytes rather
                // than nginx's "(none)".
                None => return,
            },
        };
        if value.is_empty() {
            return;
        }
        if let Some(enc) = param(&params, "encoding") {
            match enc {
                "none" => self.encoding = Encoding::None,
                "url" => self.encoding = Encoding::Url,
                "entity" => self.encoding = Encoding::Entity,
                // nginx logs an unknown encoding but neither fails the command
                // nor resets the encoding selected by an earlier `echo`.
                _ => {}
            }
        }
        let encoded = match self.encoding {
            Encoding::Entity => escape_entity(&value),
            Encoding::Url => escape_url_html(&value),
            Encoding::None => value,
        };
        if !self.emit(encoded.as_bytes()) {
            self.fail();
        }
    }

    fn command_set(&mut self, rest: &str) {
        let params = match parse_params(rest, &["var", "value"], self.value_limit) {
            Ok(params) => params,
            Err(_) => {
                self.fail();
                return;
            }
        };
        let (Some(name), Some(value)) = (param(&params, "var"), param(&params, "value")) else {
            self.fail();
            return;
        };
        let expanded = match self.expand(value, MAX_EXPANDED_BYTES) {
            Ok(expanded) => expanded,
            Err(_) => {
                self.fail();
                return;
            }
        };
        if !self.put_variable(name.to_string(), expanded) {
            self.fail();
        }
    }

    fn command_config(&mut self, rest: &str) {
        let params = match parse_params(rest, &["errmsg", "timefmt"], self.value_limit) {
            Ok(params) => params,
            Err(_) => {
                self.fail();
                return;
            }
        };
        if let Some(errmsg) = param(&params, "errmsg") {
            self.errmsg = errmsg.to_string();
        }
        if let Some(timefmt) = param(&params, "timefmt") {
            self.timefmt = timefmt.to_string();
        }
    }

    fn command_if(&mut self, rest: &str) {
        let parent_visible = self.visible();
        if self.inert_if_depth > 0 {
            self.inert_if_depth += 1;
            return;
        }
        if self.frames.len() >= MAX_CONDITIONAL_DEPTH {
            self.inert_if_depth = 1;
            if parent_visible {
                self.fail();
            }
            return;
        }
        let mut active = false;
        if parent_visible {
            match parse_params(rest, &["expr"], self.value_limit) {
                Ok(params) => match param(&params, "expr") {
                    Some(expr) => match self.eval_condition(expr) {
                        Ok(value) => active = value,
                        Err(_) => self.fail(),
                    },
                    None => self.fail(),
                },
                Err(_) => self.fail(),
            }
        }
        let taken = if parent_visible { active } else { true };
        self.frames.push(Conditional {
            parent_visible,
            active,
            taken,
            in_else: false,
        });
    }

    fn command_elif(&mut self, rest: &str) {
        if self.inert_if_depth > 0 {
            return;
        }
        let (parent_visible, taken, in_else) = match self.frames.last() {
            Some(frame) => (frame.parent_visible, frame.taken, frame.in_else),
            None => {
                if self.visible() {
                    self.fail();
                }
                return;
            }
        };
        if in_else {
            if parent_visible {
                self.fail();
            }
            return;
        }
        if !parent_visible || taken {
            if let Some(frame) = self.frames.last_mut() {
                frame.active = false;
            }
            return;
        }
        let mut active = false;
        match parse_params(rest, &["expr"], self.value_limit) {
            Ok(params) => match param(&params, "expr") {
                Some(expr) => match self.eval_condition(expr) {
                    Ok(value) => active = value,
                    Err(_) => self.fail(),
                },
                None => self.fail(),
            },
            Err(_) => self.fail(),
        }
        if let Some(frame) = self.frames.last_mut() {
            frame.active = active;
            if active {
                frame.taken = true;
            }
        }
    }

    fn command_else(&mut self, rest: &str) {
        if self.inert_if_depth > 0 {
            return;
        }
        let (parent_visible, taken, in_else) = match self.frames.last() {
            Some(frame) => (frame.parent_visible, frame.taken, frame.in_else),
            None => {
                if self.visible() {
                    self.fail();
                }
                return;
            }
        };
        if in_else {
            if parent_visible {
                self.fail();
            }
            return;
        }
        if !params_empty(rest) && parent_visible {
            // `else` takes no parameters. Keep the frame balanced, but report
            // the malformed command before choosing the branch.
            self.fail();
        }
        let active = parent_visible && !taken;
        if let Some(frame) = self.frames.last_mut() {
            frame.in_else = true;
            frame.active = active;
            if active {
                frame.taken = true;
            }
        }
    }

    fn command_endif(&mut self, rest: &str) {
        if self.inert_if_depth > 0 {
            self.inert_if_depth -= 1;
            return;
        }
        let Some(frame) = self.frames.pop() else {
            if self.visible() {
                self.fail();
            }
            return;
        };
        if !params_empty(rest) && frame.parent_visible {
            self.fail();
        }
    }

    fn command_block(&mut self, rest: &str) {
        let active = self.visible();
        if self.inert_block_depth > 0 {
            self.inert_block_depth += 1;
            return;
        }
        if self.block_captures.len() >= MAX_BLOCK_DEPTH {
            self.inert_block_depth = 1;
            if active {
                self.fail();
            }
            return;
        }
        let name = match parse_params(rest, &["name"], self.value_limit) {
            Ok(params) => param(&params, "name").map(str::to_string),
            Err(_) => None,
        };
        match name {
            Some(name) => self.block_captures.push(BlockCapture {
                name,
                active,
                buf: Vec::new(),
                overflow: false,
            }),
            None => {
                if active {
                    self.fail();
                }
                // Keep endblock pairing stable after a malformed block command.
                self.block_captures.push(BlockCapture {
                    name: String::new(),
                    active: false,
                    buf: Vec::new(),
                    overflow: false,
                });
            }
        }
    }

    fn command_endblock(&mut self, rest: &str) {
        if self.inert_block_depth > 0 {
            self.inert_block_depth -= 1;
            return;
        }
        let Some(capture) = self.block_captures.pop() else {
            // nginx's `ngx_http_ssi_endblock` merely restores output/block
            // flags; an unmatched endblock is not an error. This also lets
            // the second endblock in nested-block source be harmless after
            // the first one closed the outer definition.
            return;
        };
        let visible = self.visible();
        if !params_empty(rest) && visible {
            self.fail();
        }
        if !self.commit_block(capture) && visible {
            self.fail();
        }
    }

    /// Commit a collected deferred block. nginx looks block names up from the
    /// start of its list, so the first definition of a name wins; later blocks
    /// are still consumed (and their inline output suppressed).
    fn commit_block(&mut self, capture: BlockCapture) -> bool {
        if !capture.active {
            return true;
        }
        if capture.overflow {
            return false;
        }
        if self.blocks.iter().any(|(name, _)| name == &capture.name) {
            return true;
        }
        if self.blocks.len() >= MAX_BLOCKS {
            return false;
        }
        self.blocks.push((capture.name, capture.buf));
        true
    }

    /// nginx registers a block as soon as its `block` command runs, so a block
    /// without a matching `endblock` still exists with the bytes collected so
    /// far. This matters for a deferred nested `block` inside another block:
    /// the first `endblock` closes the outer definition, and the nested block
    /// is registered only when the outer block is rendered by a stub.
    fn commit_unclosed_blocks(&mut self) {
        while let Some(capture) = self.block_captures.pop() {
            if !self.commit_block(capture) && self.visible() {
                self.fail();
            }
        }
    }

    fn variable(&self, name: &str) -> Option<String> {
        if name.len() == 1 {
            let byte = name.as_bytes()[0];
            if byte.is_ascii_digit() {
                let index = usize::from(byte - b'0');
                if let Some(capture) = self.captures.get(index) {
                    return Some(capture.clone().unwrap_or_default());
                }
            }
        }
        if let Some((_, value)) = self.vars.iter().find(|(key, _)| key.as_str() == name) {
            return Some(value.clone());
        }
        match name {
            "date_gmt" => Some(self.date_value(true)),
            "date_local" => Some(self.date_value(false)),
            _ => self.request_variable(name),
        }
    }

    /// Request variables are the fallback after numeric captures and page-local
    /// `set` variables, matching nginx's `ngx_http_ssi_get_variable` order.
    fn request_variable(&self, name: &str) -> Option<String> {
        match name {
            "uri" | "document_uri" => Some(self.req_uri.clone()),
            "args" | "query_string" => Some(self.req_args.clone()),
            "request_uri" => Some(self.req_request_uri.clone()),
            "request_method" => Some(self.req_method.clone()),
            "document_root" => Some(self.req_document_root.clone()),
            _ => {
                let suffix = name.strip_prefix("http_")?;
                let normalize = |byte: u8| {
                    if byte == b'-' {
                        b'_'
                    } else {
                        byte.to_ascii_lowercase()
                    }
                };
                let wanted: Vec<u8> = suffix.bytes().map(normalize).collect();
                let mut out = String::new();
                let mut found = false;
                for (key, value) in &self.req_headers {
                    if key.len() != wanted.len() {
                        continue;
                    }
                    if !key
                        .bytes()
                        .zip(wanted.iter())
                        .all(|(byte, want)| normalize(byte) == *want)
                    {
                        continue;
                    }
                    found = true;
                    if !out.is_empty() {
                        out.push_str(", ");
                    }
                    out.push_str(value);
                }
                // nginx's unknown-header handler sets `not_found` when no
                // matching header exists, so echo's default= (or a non-regex
                // if operand) sees a missing variable. A present empty header
                // is still a found value and does not trigger default=.
                if found {
                    Some(out)
                } else {
                    None
                }
            }
        }
    }

    fn put_variable(&mut self, name: String, value: String) -> bool {
        if let Some((_, slot)) = self.vars.iter_mut().find(|(key, _)| key == &name) {
            *slot = value;
            return true;
        }
        if self.vars.len() >= MAX_SSI_VARIABLES {
            return false;
        }
        self.vars.push((name, value));
        true
    }

    /// Create the destination of `include set=` before the subrequest result is
    /// known (nginx's include handler does this), then overwrite it only when
    /// bytes were returned. An existing variable keeps its old value on a
    /// miss; a newly created one is defined as empty, so `echo ... default=`
    /// does not treat it as missing.
    fn apply_include_set(&mut self, name: &str, bytes: Option<&[u8]>) -> bool {
        if !self.vars.iter().any(|(key, _)| key == name) {
            if self.vars.len() >= MAX_SSI_VARIABLES {
                return false;
            }
            self.vars.push((name.to_string(), String::new()));
        }
        let Some(bytes) = bytes else {
            return true;
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return false;
        };
        if let Some((_, slot)) = self.vars.iter_mut().find(|(key, _)| key == name) {
            *slot = text.to_string();
        }
        true
    }

    fn date_value(&self, gmt: bool) -> String {
        let utc = OffsetDateTime::now_utc();
        if gmt {
            format_ssi_time(utc, &self.timefmt, true)
        } else {
            let offset = UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC);
            format_ssi_time(utc.to_offset(offset), &self.timefmt, false)
        }
    }

    /// Expand SSI variables in a command value/expression operand. Unknown
    /// variables become empty, as nginx's SSI variable lookup does. A single
    /// pass is made and expanded variable values are never rescanned.
    fn expand(&self, text: &str, max: usize) -> SsiResult<String> {
        let bytes = text.as_bytes();
        let mut out = String::new();
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index] == b'\\' {
                if index + 1 >= bytes.len() {
                    // nginx consumes a dangling backslash as an unfinished
                    // escape rather than emitting it.
                    index += 1;
                    continue;
                }
                let ch = text[index + 1..].chars().next().ok_or(SsiError::Invalid)?;
                if matches!(ch, '\\' | '\'' | '"' | '$') {
                    push_char_limited(&mut out, ch, max)?;
                } else {
                    push_char_limited(&mut out, '\\', max)?;
                    push_char_limited(&mut out, ch, max)?;
                }
                index += 1 + ch.len_utf8();
                continue;
            }
            if bytes[index] == b'$' {
                let start = index + 1;
                if start >= bytes.len() {
                    return Err(SsiError::Invalid);
                }
                let (name, next) = if bytes[start] == b'{' {
                    let mut end = start + 1;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    if end == start + 1 || end >= bytes.len() || bytes[end] != b'}' {
                        return Err(SsiError::Invalid);
                    }
                    (&text[start + 1..end], end + 1)
                } else {
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    if end == start {
                        return Err(SsiError::Invalid);
                    }
                    (&text[start..end], end)
                };
                let value = self.variable(name).unwrap_or_default();
                if out.len().saturating_add(value.len()) > max {
                    return Err(SsiError::Invalid);
                }
                out.push_str(&value);
                index = next;
                continue;
            }
            let ch = text[index..].chars().next().ok_or(SsiError::Invalid)?;
            push_char_limited(&mut out, ch, max)?;
            index += ch.len_utf8();
        }
        Ok(out)
    }

    fn install_captures(&mut self, regex: &Regex, captures: &regex::Captures<'_>) {
        let mut values = Vec::with_capacity(captures.len());
        for index in 0..captures.len() {
            values.push(captures.get(index).map(|found| found.as_str().to_string()));
        }
        self.captures = values;
        for name in regex.capture_names().flatten() {
            let value = captures
                .name(name)
                .map(|found| found.as_str())
                .unwrap_or("");
            self.put_variable(name.to_string(), value.to_string());
        }
    }

    /// nginx SSI expression subset. Atoms are `left`, `left = right`, and
    /// `left != right`, with `/.../` making the right operand a regex. Atoms
    /// combine with `&&` and `||` at equal precedence, left-associative, and
    /// short-circuit left to right. `~` and arithmetic are intentionally absent.
    fn eval_condition(&mut self, expr: &str) -> SsiResult<bool> {
        let terms = split_bool_expr(expr)?;
        let mut terms = terms.into_iter();
        let Some((None, first)) = terms.next() else {
            return Err(SsiError::Invalid);
        };
        let mut result = self.eval_atom(first)?;
        for (op, atom) in terms {
            let Some(op) = op else {
                return Err(SsiError::Invalid);
            };
            let skip = match op {
                BoolOp::And => !result,
                BoolOp::Or => result,
            };
            if skip {
                continue;
            }
            result = self.eval_atom(atom)?;
        }
        Ok(result)
    }

    /// One comparison atom. Left operand is lowercased before expansion; the
    /// right operand is not. Truth is a non-empty string. Regex captures are
    /// installed only when the pattern matches.
    fn eval_atom(&mut self, expr: &str) -> SsiResult<bool> {
        let bytes = expr.as_bytes();
        let len = bytes.len();
        let mut pos = 0usize;
        while pos < len {
            let byte = bytes[pos];
            if byte.is_ascii_uppercase()
                || byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'$' | b'{' | b'}' | b'_' | b'"' | b'\'')
            {
                pos += 1;
            } else {
                break;
            }
        }
        // nginx lowercases only the left operand region before expanding it;
        // variable values and the right operand keep their case.
        let left_raw = expr[..pos].to_ascii_lowercase();
        let left = self.expand(&left_raw, MAX_EXPANDED_BYTES)?;
        while pos < len && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos == len {
            return Ok(!left.is_empty());
        }
        let negative = if bytes[pos] == b'=' {
            pos += 1;
            false
        } else if pos + 1 < len && bytes[pos] == b'!' && bytes[pos + 1] == b'=' {
            pos += 2;
            true
        } else {
            return Err(SsiError::Invalid);
        };
        while pos < len && bytes[pos] == b' ' {
            pos += 1;
        }
        let regex_operand;
        let mut right_end = len;
        if pos + 1 < len && bytes[pos] == b'/' {
            if bytes[len - 1] != b'/' {
                return Err(SsiError::Invalid);
            }
            regex_operand = true;
            pos += 1;
            right_end = len - 1;
        } else {
            regex_operand = false;
            if pos + 1 < len && bytes[pos] == b'\\' && bytes[pos + 1] == b'/' {
                pos += 1;
            }
        }
        let right = self.expand(&expr[pos..right_end], MAX_EXPANDED_BYTES)?;
        let matched = if regex_operand {
            let regex = RegexBuilder::new(&right)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                .build()
                .map_err(|_| SsiError::Invalid)?;
            if let Some(captures) = regex.captures(&left) {
                self.install_captures(&regex, &captures);
                true
            } else {
                false
            }
        } else {
            left == right
        };
        Ok(matched != negative)
    }
}

/// Split `&&` / `||` only outside quotes and `/regex/` spans. A `/` starts a
/// regex span that ends at the next unescaped `/`. `"` and `'` toggle quotes.
/// A one-character `&` or `|` is not an operator and stays inside the atom.
/// An operator with an empty side is invalid.
fn split_bool_expr(expr: &str) -> SsiResult<Vec<(Option<BoolOp>, &str)>> {
    let bytes = expr.as_bytes();
    let len = bytes.len();
    let mut terms: Vec<(Option<BoolOp>, &str)> = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_regex = false;
    let mut pending: Option<BoolOp> = None;
    let mut found = false;

    while index < len {
        let byte = bytes[index];
        if let Some(active) = quote {
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if in_regex {
            if byte == b'\\' && index + 1 < len && bytes[index + 1] == b'/' {
                index += 2;
                continue;
            }
            if byte == b'/' {
                in_regex = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if byte == b'/' {
            in_regex = true;
            index += 1;
            continue;
        }
        let op = if byte == b'&' && index + 1 < len && bytes[index + 1] == b'&' {
            Some(BoolOp::And)
        } else if byte == b'|' && index + 1 < len && bytes[index + 1] == b'|' {
            Some(BoolOp::Or)
        } else {
            None
        };
        let Some(op) = op else {
            index += 1;
            continue;
        };
        let mut end = index;
        while end > start && bytes[end - 1] == b' ' {
            end -= 1;
        }
        if end == start {
            return Err(SsiError::Invalid);
        }
        terms.push((pending, &expr[start..end]));
        pending = Some(op);
        found = true;
        index += 2;
        while index < len && bytes[index] == b' ' {
            index += 1;
        }
        start = index;
    }
    if !found {
        return Ok(vec![(None, expr)]);
    }
    if start >= len {
        return Err(SsiError::Invalid);
    }
    terms.push((pending, &expr[start..]));
    Ok(terms)
}

fn params_empty(rest: &str) -> bool {
    rest.trim().is_empty()
}

fn param<'a>(params: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.as_str())
}

/// Strict parameter parser for the extended commands. nginx rejects duplicate
/// and unknown parameters, unterminated/dangling quoted values, junk after a
/// closing quote, and values whose decoded byte length exceeds `value_len`.
fn parse_params(
    rest: &str,
    allowed: &[&'static str],
    limit: usize,
) -> SsiResult<Vec<(&'static str, String)>> {
    let bytes = rest.as_bytes();
    let len = bytes.len();
    let mut params: Vec<(&'static str, String)> = Vec::new();
    let mut index = 0usize;
    loop {
        while index < len && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= len {
            break;
        }
        let key_start = index;
        while index < len && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
            index += 1;
        }
        if index == key_start || index >= len || bytes[index] != b'=' {
            return Err(SsiError::Invalid);
        }
        let key = &rest[key_start..index];
        index += 1;
        let Some(name) = allowed.iter().copied().find(|name| *name == key) else {
            return Err(SsiError::Invalid);
        };
        if params.iter().any(|(existing, _)| *existing == name) {
            return Err(SsiError::Invalid);
        }
        let mut value = String::new();
        if index < len && (bytes[index] == b'"' || bytes[index] == b'\'') {
            let quote = bytes[index];
            index += 1;
            loop {
                if index >= len {
                    return Err(SsiError::Invalid);
                }
                if bytes[index] == quote {
                    index += 1;
                    break;
                }
                let ch = rest[index..].chars().next().ok_or(SsiError::Invalid)?;
                let (decoded, next) = if ch == '\\' {
                    let after = index + 1;
                    if after >= len {
                        return Err(SsiError::Invalid);
                    }
                    let escaped = rest[after..].chars().next().ok_or(SsiError::Invalid)?;
                    (escaped, after + escaped.len_utf8())
                } else {
                    (ch, index + ch.len_utf8())
                };
                if value.len().saturating_add(decoded.len_utf8()) > limit {
                    return Err(SsiError::Invalid);
                }
                value.push(decoded);
                index = next;
            }
            if index < len && !bytes[index].is_ascii_whitespace() {
                return Err(SsiError::Invalid);
            }
        } else {
            let value_start = index;
            while index < len && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index == value_start {
                return Err(SsiError::Invalid);
            }
            let raw = &rest[value_start..index];
            if raw.len() > limit {
                return Err(SsiError::Invalid);
            }
            value.push_str(raw);
        }
        params.push((name, value));
    }
    Ok(params)
}

fn push_char_limited(out: &mut String, ch: char, max: usize) -> SsiResult<()> {
    if out.len().saturating_add(ch.len_utf8()) > max {
        return Err(SsiError::Invalid);
    }
    out.push(ch);
    Ok(())
}

/// nginx `ngx_escape_html`: entity-encode the four characters relevant in HTML
/// text/attribute values. Apostrophes are deliberately not changed.
fn escape_entity(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// SSI `echo encoding="url"` uses nginx `NGX_ESCAPE_HTML` percent encoding: the
/// set below is the HTML URI bitmap from ngx_string.c, not query-argument
/// encoding.
fn escape_url_html(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        let escape = !(0x20..0x7f).contains(&byte)
            || matches!(
                byte,
                b' ' | b'"'
                    | b'#'
                    | b'%'
                    | b'\''
                    | b'<'
                    | b'>'
                    | b'\\'
                    | b'^'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
            );
        if escape {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        } else {
            out.push(byte as char);
        }
    }
    out
}

/// Small, deterministic `strftime` subset used by `date_gmt`/`date_local`.
/// Supported: `%A %a %B %b %h %d %e %m %Y %y %H %I %M %S %p %s %Z %z %j %u %w
/// %F %T %R %D %n %t %%`. Other `%` sequences are copied literally. `%Z`
/// yields GMT/UTC or the numeric local offset because this runtime has no
/// timezone-name database.
pub(super) fn format_ssi_time(dt: OffsetDateTime, format: &str, gmt: bool) -> String {
    let weekday = usize::from(dt.weekday().number_days_from_monday());
    let month = usize::from(u8::from(dt.month())) - 1;
    let offset = dt.offset().whole_seconds();
    let sign = if offset < 0 { '-' } else { '+' };
    let absolute = offset.unsigned_abs();
    let offset_plain = format!("{sign}{:02}{:02}", absolute / 3600, (absolute % 3600) / 60);
    let offset_colon = format!("{sign}{:02}:{:02}", absolute / 3600, (absolute % 3600) / 60);
    let year = dt.year();
    let month_number = month + 1;
    let day = dt.day();
    let hour = dt.hour();
    let minute = dt.minute();
    let second = dt.second();
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        match spec {
            '%' => out.push('%'),
            'A' => out.push_str(WEEKDAYS[weekday]),
            'a' => out.push_str(WEEKDAYS_ABBR[weekday]),
            'B' => out.push_str(MONTHS[month]),
            'b' | 'h' => out.push_str(MONTHS_ABBR[month]),
            'd' => out.push_str(&format!("{day:02}")),
            'e' => out.push_str(&format!("{day:2}")),
            'm' => out.push_str(&format!("{month_number:02}")),
            'Y' => out.push_str(&format!("{year:04}")),
            'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            'H' => out.push_str(&format!("{hour:02}")),
            'I' => {
                let hour12 = if hour.is_multiple_of(12) {
                    12
                } else {
                    hour % 12
                };
                out.push_str(&format!("{hour12:02}"));
            }
            'M' => out.push_str(&format!("{minute:02}")),
            'S' => out.push_str(&format!("{second:02}")),
            'p' => out.push_str(if hour < 12 { "AM" } else { "PM" }),
            's' => out.push_str(&dt.unix_timestamp().to_string()),
            'Z' => {
                if gmt {
                    out.push_str("GMT");
                } else if offset == 0 {
                    out.push_str("UTC");
                } else {
                    out.push_str(&offset_colon);
                }
            }
            'z' => out.push_str(&offset_plain),
            'j' => out.push_str(&format!("{:03}", dt.ordinal())),
            'u' => out.push_str(&format!("{}", weekday + 1)),
            'w' => out.push_str(&format!("{}", dt.weekday().number_days_from_sunday())),
            'F' => out.push_str(&format!("{year:04}-{month_number:02}-{day:02}")),
            'T' => out.push_str(&format!("{hour:02}:{minute:02}:{second:02}")),
            'R' => out.push_str(&format!("{hour:02}:{minute:02}")),
            'D' => out.push_str(&format!(
                "{:02}/{:02}/{:02}",
                year.rem_euclid(100),
                month_number,
                day
            )),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

async fn ssi_include(
    rest: &str,
    edit: &BodyEdit,
    max_body: u64,
    runtime: &SsiRuntime,
) -> SsiInclude {
    let limit = edit.ssi_value_length;
    let (file, _) = ssi_attr_collect(rest, "file", limit);
    let (virtual_file, _) = ssi_attr_collect(rest, "virtual", limit);
    let (wait_attr, wait_duplicate) = ssi_attr_collect(rest, "wait", limit);
    let (set_attr, set_duplicate) = ssi_attr_collect(rest, "set", limit);
    let (stub_attr, stub_duplicate) = ssi_attr_collect(rest, "stub", limit);
    // nginx `ngx_http_ssi_parse`: значение параметра длиннее value_len — это
    // ошибка разбора всей SSI-команды; она не исполняется (не обрезается).
    // Сохраняем старое reduced-поведение: такая команда молча пропускается и
    // не создаёт переменную set=.
    let too_long = matches!(file, SsiAttr::TooLong)
        || matches!(virtual_file, SsiAttr::TooLong)
        || matches!(wait_attr, SsiAttr::TooLong)
        || matches!(set_attr, SsiAttr::TooLong)
        || matches!(stub_attr, SsiAttr::TooLong);
    if too_long {
        return SsiInclude::Miss {
            stub: None,
            set: None,
        };
    }
    let wait_value = match wait_attr {
        SsiAttr::Value(value) => Some(value),
        _ => None,
    };
    let set = match set_attr {
        SsiAttr::Value(value) => Some(value),
        _ => None,
    };
    let stub = match stub_attr {
        SsiAttr::Value(value) => Some(value),
        _ => None,
    };
    // nginx rejects repeated parameters for include. file/virtual keep their
    // old first-value reduced behaviour; the new wait/set/stub parameters have
    // to be unambiguous because they drive state and output routing.
    if wait_duplicate || set_duplicate || stub_duplicate {
        return SsiInclude::Invalid;
    }
    // ngx_http_ssi_include rejects these combinations before creating a
    // subrequest or the set= destination variable.
    if set.is_some() && stub.is_some() {
        return SsiInclude::Invalid;
    }
    if let Some(wait) = wait_value.as_deref() {
        let virtual_param = matches!(virtual_file, SsiAttr::Value(_));
        if !virtual_param || (!wait.eq_ignore_ascii_case("yes") && !wait.eq_ignore_ascii_case("no"))
        {
            return SsiInclude::Invalid;
        }
        // All includes in this runtime are synchronous: read_capped completes
        // before ssi_include returns, so wait=yes has already waited before
        // the scanner can emit anything after this command. wait=no/default
        // use the same safe synchronous path.
    }
    let file_present = matches!(file, SsiAttr::Value(_));
    let virtual_present = matches!(virtual_file, SsiAttr::Value(_));
    if file_present && virtual_present {
        return SsiInclude::Invalid;
    }
    let Some((spec, virtual_path)) = (match (file, virtual_file) {
        (SsiAttr::Value(value), _) => Some((value, false)),
        (SsiAttr::Missing, SsiAttr::Value(value)) => Some((value, true)),
        _ => None,
    }) else {
        return SsiInclude::Invalid;
    };
    // SSI variables may build an include path. Unknown variables become empty
    // just as in nginx's `ngx_http_ssi_evaluate_string`; the resulting path is
    // then subjected to the same URI/file jail as before.
    let Ok(spec) = runtime.expand(&spec, MAX_EXPANDED_BYTES) else {
        return SsiInclude::Miss { stub, set };
    };
    let Some(jail) = edit.jail.as_ref() else {
        return SsiInclude::Miss { stub, set };
    };
    let file = if virtual_path {
        if !spec.starts_with('/') {
            return SsiInclude::Miss { stub, set };
        }
        match locate_uri(jail, &spec).await {
            Some(file) => file,
            None => return SsiInclude::Miss { stub, set },
        }
    } else {
        match locate_ssi_file(jail, &edit.doc_uri, &spec).await {
            Some(file) => file,
            None => return SsiInclude::Miss { stub, set },
        }
    };
    match read_capped(file, max_body).await {
        Some(bytes) => {
            if set.is_some() && bytes.len() > MAX_INCLUDE_SET_BYTES {
                SsiInclude::Miss { stub: None, set }
            } else {
                SsiInclude::Hit { bytes, set, stub }
            }
        }
        None => SsiInclude::Miss { stub, set },
    }
}

/// Read all boundary-aligned `name=value` occurrences of one include
/// parameter and report whether it was repeated. If a later duplicate is too
/// long the result becomes `TooLong` so the caller still applies the legacy
/// silent length rejection before duplicate validation.
fn ssi_attr_collect(rest: &str, name: &str, limit: usize) -> (SsiAttr, bool) {
    let key = name.as_bytes();
    let bytes = rest.as_bytes();
    let mut result = SsiAttr::Missing;
    let mut seen = false;
    let mut duplicate = false;
    let mut index = 0;
    while index + key.len() < bytes.len() {
        let boundary = index == 0 || bytes[index - 1].is_ascii_whitespace();
        if boundary
            && bytes[index..].starts_with(key)
            && bytes.get(index + key.len()) == Some(&b'=')
        {
            let value = attr_value(&rest[index + key.len() + 1..], limit);
            if !seen {
                result = value;
                seen = true;
            } else {
                duplicate = true;
                if matches!(value, SsiAttr::TooLong) {
                    result = SsiAttr::TooLong;
                }
            }
        }
        index += 1;
    }
    (result, duplicate)
}

fn attr_value(rest: &str, limit: usize) -> SsiAttr {
    let rest = rest.trim_start();
    let Some(&quote) = rest.as_bytes().first() else {
        return SsiAttr::Missing;
    };
    if quote == b'"' || quote == b'\'' {
        let body = &rest[1..];
        let mut value = String::new();
        let mut index = 0;
        while index < body.len() {
            let ch = body[index..].chars().next().unwrap();
            if ch == quote as char {
                return SsiAttr::Value(value);
            }
            // В кавычках nginx после `\` берёт следующий символ буквально;
            // сам обратный слэш в значение и в его длину не входит.
            let (decoded, next) = if ch == '\\' {
                let after = index + 1;
                if after >= body.len() {
                    return SsiAttr::Missing;
                }
                let escaped = body[after..].chars().next().unwrap();
                (escaped, after + escaped.len_utf8())
            } else {
                (ch, index + ch.len_utf8())
            };
            if value.len() + decoded.len_utf8() > limit {
                return SsiAttr::TooLong;
            }
            value.push(decoded);
            index = next;
        }
        SsiAttr::Missing
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            SsiAttr::Missing
        } else if end > limit {
            SsiAttr::TooLong
        } else {
            SsiAttr::Value(rest[..end].to_string())
        }
    }
}
