use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::Duration;

use html5gum::{DefaultEmitter, Error as HtmlError, State, Token, Tokenizer};
use subtle::ConstantTimeEq;

use crate::VerifyError;
use crate::manifest::{ManifestArtifact, ReleaseManifestV1};

/// Maximum HTML or served asset size fetched/audited (`16 MiB`).
pub const MAX_AUDIT_BODY_LEN: usize = 16 * 1024 * 1024;
/// Maximum distinct external `<link rel="stylesheet">` URLs audited per page.
pub const MAX_AUDIT_STYLESHEETS: usize = 32;
/// Global HTTP request timeout (`30 s`).
const HTTP_GLOBAL_TIMEOUT: Duration = Duration::from_secs(30);
/// TCP connect timeout (`10 s`).
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const FORBIDDEN_ELEMENTS: &[&str] = &[
    "iframe",
    "fencedframe",
    "object",
    "embed",
    "applet",
    "svg",
    "math",
    "portal",
    "frame",
    "frameset",
    "template",
    "noscript",
    "noembed",
    "noframes",
    "noframe",
    "xmp",
    "plaintext",
];

const ALLOWED_CSP_DIRECTIVES: &[&str] = &[
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "media-src",
    "connect-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "fenced-frame-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
    "upgrade-insecure-requests",
    "block-all-mixed-content",
];

const URI_ATTRS: &[&str] = &[
    "href",
    "src",
    "action",
    "formaction",
    "xlink:href",
    "data",
    "poster",
];

/// Multi-valued HTTP response header map (`lowercase-name -> Vec<value>`).
pub type HeaderMap = BTreeMap<String, Vec<String>>;

/// A verified `<script src="..." integrity="...">` tag observed in checkout HTML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedScriptTag {
    pub src_path: String,
    pub integrity: String,
}

/// Detailed HTML audit report returned by [`audit_html_page`], including verified scripts,
/// discovered same-origin stylesheet paths, and audited `<html>` cryptographic dataset
/// configuration (`data-privacy-tier`, `data-tenant-id-hex`, `data-store-slug`,
/// `data-skl-checkpoint-json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlAuditReport {
    pub scripts_verified: Vec<VerifiedScriptTag>,
    pub stylesheets: Vec<String>,
    pub html_privacy_tier: Option<String>,
    pub html_tenant_id_hex: Option<String>,
    pub html_store_slug: Option<String>,
    pub html_skl_checkpoint_json: Option<String>,
}

/// Summary report returned after auditing a live checkout origin's CSP, HTML scripts, stylesheets,
/// and served assets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteAuditReport {
    pub page_url: String,
    pub scripts_verified: Vec<VerifiedScriptTag>,
    pub stylesheets_verified: usize,
    pub artifacts_verified: usize,
    pub html_privacy_tier: Option<String>,
    pub html_tenant_id_hex: Option<String>,
    pub html_store_slug: Option<String>,
    pub html_skl_checkpoint_json: Option<String>,
}

fn is_allowed_script_src(tokens: &[String], allow_wasm_unsafe_eval: bool) -> bool {
    if tokens.is_empty() {
        return false;
    }
    if tokens == ["'none'"] {
        return true;
    }
    let mut has_self = false;
    for tok in tokens {
        match tok.as_str() {
            "'self'" => has_self = true,
            "'wasm-unsafe-eval'" if allow_wasm_unsafe_eval => {}
            _ => return false,
        }
    }
    has_self
}

fn is_allowed_none_or_self(tokens: &[String]) -> bool {
    tokens == ["'none'"] || tokens == ["'self'"]
}

fn is_allowed_style_src(tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    if tokens == ["'none'"] {
        return true;
    }
    tokens
        .iter()
        .all(|tok| matches!(tok.as_str(), "'self'" | "'unsafe-inline'"))
}

fn is_allowed_same_origin_or_blob(tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    if tokens == ["'none'"] {
        return true;
    }
    let mut has_self = false;
    for tok in tokens {
        match tok.as_str() {
            "'self'" => has_self = true,
            "blob:" => {}
            _ => return false,
        }
    }
    has_self
}

/// Parses a single CSP policy (already split on `,`) and checks syntax + duplicate directives.
fn parse_single_csp_policy(policy: &str) -> Result<BTreeMap<String, Vec<String>>, VerifyError> {
    let trimmed_policy = policy.trim();
    if trimmed_policy.is_empty() {
        return Err(VerifyError::InvalidCsp(
            "empty Content-Security-Policy policy segment".to_owned(),
        ));
    }

    let mut directives: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw_dir in trimmed_policy.split(';') {
        let trimmed = raw_dir.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_ascii_whitespace();
        let Some(name_raw) = tokens.next() else {
            continue;
        };
        let name = name_raw.to_ascii_lowercase();
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(VerifyError::InvalidCsp(format!(
                "invalid CSP directive name '{name}'"
            )));
        }
        if matches!(name.as_str(), "report-uri" | "report-to") {
            return Err(VerifyError::InvalidCsp(format!(
                "forbidden CSP reporting directive '{name}'"
            )));
        }
        if !ALLOWED_CSP_DIRECTIVES.contains(&name.as_str()) {
            return Err(VerifyError::InvalidCsp(format!(
                "unknown or disallowed CSP directive '{name}'"
            )));
        }
        let values: Vec<String> = tokens.map(str::to_ascii_lowercase).collect();
        if matches!(
            name.as_str(),
            "upgrade-insecure-requests" | "block-all-mixed-content"
        ) {
            if !values.is_empty() {
                return Err(VerifyError::InvalidCsp(format!(
                    "valueless CSP directive '{name}' must not take arguments"
                )));
            }
        } else if values.is_empty() {
            return Err(VerifyError::InvalidCsp(format!(
                "CSP directive '{name}' must specify at least one source expression"
            )));
        }
        if directives.insert(name.clone(), values).is_some() {
            return Err(VerifyError::InvalidCsp(format!(
                "duplicate CSP directive '{name}' is forbidden"
            )));
        }
    }
    if directives.is_empty() {
        return Err(VerifyError::InvalidCsp(
            "Content-Security-Policy contains no directives".to_owned(),
        ));
    }
    Ok(directives)
}

/// Evaluates whether a single parsed CSP policy satisfies all strict JS-Proof allowlist invariants.
#[allow(clippy::too_many_lines)]
fn check_strict_csp_policy(directives: &BTreeMap<String, Vec<String>>) -> Result<(), VerifyError> {
    if directives.get("default-src").map(Vec::as_slice) != Some(&["'none'".to_owned()]) {
        return Err(VerifyError::InvalidCsp(
            "CSP must explicitly declare default-src 'none'".to_owned(),
        ));
    }

    for restricted in ["child-src", "manifest-src", "fenced-frame-src"] {
        if let Some(vals) = directives.get(restricted)
            && vals.as_slice() != ["'none'"]
        {
            return Err(VerifyError::InvalidCsp(format!(
                "CSP {restricted} must be strictly 'none', got '{}'",
                vals.join(" ")
            )));
        }
    }

    let script_vals = directives
        .get("script-src")
        .or_else(|| directives.get("default-src"))
        .ok_or_else(|| {
            VerifyError::InvalidCsp(
                "CSP must declare script-src (or default-src fallback)".to_owned(),
            )
        })?;
    if !is_allowed_script_src(script_vals, true) {
        return Err(VerifyError::InvalidCsp(format!(
            "script-src/default-src must be strictly 'none' or 'self' [optional 'wasm-unsafe-eval'], got '{}'",
            script_vals.join(" ")
        )));
    }

    if let Some(elem_vals) = directives.get("script-src-elem")
        && !is_allowed_script_src(elem_vals, false)
    {
        return Err(VerifyError::InvalidCsp(format!(
            "script-src-elem must be strictly 'none' or 'self', got '{}'",
            elem_vals.join(" ")
        )));
    }

    if let Some(attr_vals) = directives.get("script-src-attr")
        && attr_vals.as_slice() != ["'none'"]
    {
        return Err(VerifyError::InvalidCsp(format!(
            "script-src-attr must be strictly 'none', got '{}'",
            attr_vals.join(" ")
        )));
    }

    let obj_vals = directives
        .get("object-src")
        .or_else(|| directives.get("default-src"));
    if obj_vals.map(Vec::as_slice) != Some(&["'none'".to_owned()]) {
        return Err(VerifyError::InvalidCsp(
            "CSP effective object-src must be 'none'".to_owned(),
        ));
    }

    let base_vals = directives.get("base-uri").ok_or_else(|| {
        VerifyError::InvalidCsp("CSP must explicitly set base-uri 'none' or 'self'".to_owned())
    })?;
    if base_vals.as_slice() != ["'none'"] && base_vals.as_slice() != ["'self'"] {
        return Err(VerifyError::InvalidCsp(
            "CSP base-uri must be strictly 'none' or 'self'".to_owned(),
        ));
    }

    // Effective worker-src fallback chain per W3C CSP3: worker-src -> child-src -> script-src -> default-src.
    let worker_vals = directives
        .get("worker-src")
        .or_else(|| directives.get("child-src"))
        .or_else(|| directives.get("script-src"))
        .or_else(|| directives.get("default-src"));
    if worker_vals.map(Vec::as_slice) != Some(&["'none'".to_owned()]) {
        return Err(VerifyError::InvalidCsp(
            "CSP effective worker-src (via worker-src/child-src) must resolve to 'none'".to_owned(),
        ));
    }

    // Effective connect-src must be strictly 'none' or 'self' (same-origin fetch and WebSocket only).
    let connect_vals = directives
        .get("connect-src")
        .or_else(|| directives.get("default-src"))
        .ok_or_else(|| {
            VerifyError::InvalidCsp(
                "CSP must restrict connect-src (or default-src) to 'none' or 'self'".to_owned(),
            )
        })?;
    if connect_vals.as_slice() != ["'none'"] && connect_vals.as_slice() != ["'self'"] {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP effective connect-src must be strictly 'none' or 'self', got '{}'",
            connect_vals.join(" ")
        )));
    }

    // Navigation directives do NOT fall back to default-src in W3C CSP3; both must be explicit.
    let form_vals = directives.get("form-action").ok_or_else(|| {
        VerifyError::InvalidCsp("CSP must explicitly set form-action 'none' or 'self'".to_owned())
    })?;
    if form_vals.as_slice() != ["'none'"] && form_vals.as_slice() != ["'self'"] {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP form-action must be strictly 'none' or 'self', got '{}'",
            form_vals.join(" ")
        )));
    }

    let frame_vals = directives.get("frame-ancestors").ok_or_else(|| {
        VerifyError::InvalidCsp(
            "CSP must explicitly set frame-ancestors 'none' or 'self'".to_owned(),
        )
    })?;
    if !is_allowed_none_or_self(frame_vals) {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP frame-ancestors must be strictly 'none' or 'self', got '{}'",
            frame_vals.join(" ")
        )));
    }

    // Effective frame-src fallback chain per W3C CSP3: frame-src -> child-src -> default-src.
    let frame_src_vals = directives
        .get("frame-src")
        .or_else(|| directives.get("child-src"))
        .or_else(|| directives.get("default-src"));
    if frame_src_vals.map(Vec::as_slice) != Some(&["'none'".to_owned()]) {
        return Err(VerifyError::InvalidCsp(
            "CSP effective frame-src (via frame-src/child-src/default-src) must resolve to 'none'"
                .to_owned(),
        ));
    }

    // Effective style-src (and style-src-elem/style-src-attr if specified) must never allow
    // external origins, wildcards, or active URI schemes (CSS exfiltration defense).
    let style_vals = directives
        .get("style-src")
        .or_else(|| directives.get("default-src"))
        .ok_or_else(|| {
            VerifyError::InvalidCsp(
                "CSP must restrict style-src (or default-src) to same-origin/inline only"
                    .to_owned(),
            )
        })?;
    if !is_allowed_style_src(style_vals) {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP effective style-src must be strictly 'none', 'self', and/or 'unsafe-inline', got '{}'",
            style_vals.join(" ")
        )));
    }
    for sub in ["style-src-elem", "style-src-attr"] {
        if let Some(sub_vals) = directives.get(sub)
            && !is_allowed_style_src(sub_vals)
        {
            return Err(VerifyError::InvalidCsp(format!(
                "CSP {sub} must be strictly 'none', 'self', and/or 'unsafe-inline', got '{}'",
                sub_vals.join(" ")
            )));
        }
    }

    // Effective img-src, font-src, and media-src must block third-party telemetry/exfiltration hosts.
    let img_vals = directives
        .get("img-src")
        .or_else(|| directives.get("default-src"))
        .ok_or_else(|| {
            VerifyError::InvalidCsp(
                "CSP must restrict img-src (or default-src) to 'none' or 'self' [optional blob:]"
                    .to_owned(),
            )
        })?;
    if !is_allowed_same_origin_or_blob(img_vals) {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP effective img-src must be strictly 'none' or 'self' [optional blob:], got '{}'",
            img_vals.join(" ")
        )));
    }

    let font_vals = directives
        .get("font-src")
        .or_else(|| directives.get("default-src"))
        .ok_or_else(|| {
            VerifyError::InvalidCsp(
                "CSP must restrict font-src (or default-src) to 'none' or 'self'".to_owned(),
            )
        })?;
    if !is_allowed_none_or_self(font_vals) {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP effective font-src must be strictly 'none' or 'self', got '{}'",
            font_vals.join(" ")
        )));
    }

    let media_vals = directives
        .get("media-src")
        .or_else(|| directives.get("default-src"))
        .ok_or_else(|| {
            VerifyError::InvalidCsp(
                "CSP must restrict media-src (or default-src) to 'none' or 'self' [optional blob:]"
                    .to_owned(),
            )
        })?;
    if !is_allowed_same_origin_or_blob(media_vals) {
        return Err(VerifyError::InvalidCsp(format!(
            "CSP effective media-src must be strictly 'none' or 'self' [optional blob:], got '{}'",
            media_vals.join(" ")
        )));
    }

    Ok(())
}

/// Strictly audits one or more HTTP `Content-Security-Policy` headers against Sovret's
/// zero-install JS-Proof allowlist invariants.
///
/// Splits every header on `,` per W3C CSP3 §3.1, validates syntax and zero duplicate directives
/// on every policy, and requires at least one policy to satisfy ALL strict invariants
/// (in CSP3, multiple policies intersect so a strict policy cannot be weakened by another).
pub fn audit_csp_headers(headers: &[&str]) -> Result<(), VerifyError> {
    if headers.is_empty() {
        return Err(VerifyError::InvalidCsp(
            "missing Content-Security-Policy header".to_owned(),
        ));
    }
    let mut parsed_policies = Vec::new();
    for hdr in headers {
        if hdr.trim().is_empty() {
            return Err(VerifyError::InvalidCsp(
                "empty Content-Security-Policy header".to_owned(),
            ));
        }
        for policy_segment in hdr.split(',') {
            parsed_policies.push(parse_single_csp_policy(policy_segment)?);
        }
    }

    let mut last_err = VerifyError::InvalidCsp("no CSP policy satisfied JS-Proof rules".to_owned());
    for policy in &parsed_policies {
        match check_strict_csp_policy(policy) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Convenience wrapper auditing a single `Content-Security-Policy` header string.
pub fn audit_csp_header(csp: &str) -> Result<(), VerifyError> {
    audit_csp_headers(&[csp])
}

struct OpenScriptTag {
    src: Option<String>,
    integrity: Option<String>,
    script_type: Option<String>,
    body: String,
}

struct OpenRawElement {
    tag: &'static str,
    body_start: usize,
}

struct FormControlInfo {
    tag: String,
    input_type: Option<String>,
    name: Option<String>,
    has_sovret_field: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormRegion {
    Header,
    Footer,
    Other,
}

struct ObservedForm {
    region: FormRegion,
    has_workflow_form: bool,
    workflow_form_attr: Option<String>,
    has_id: bool,
    has_enctype_or_target: bool,
    newsletter_attr: Option<String>,
    role: Option<String>,
    action: Option<String>,
    method: Option<String>,
    controls: Vec<FormControlInfo>,
}

#[derive(Default)]
struct HtmlAuditState {
    html_tag_count: usize,
    in_select: bool,
    in_colgroup: bool,
    header_depth: usize,
    footer_depth: usize,
    main_depth: usize,
    has_private_e2ee_gate: bool,
    wasm_js_path: Option<String>,
    wasm_bin_path: Option<String>,
    wasm_js_integrity: Option<String>,
    wasm_bin_integrity: Option<String>,
    html_privacy_tier: Option<String>,
    html_privacy_tier_rank: u8,
    html_tenant_id_hex: Option<String>,
    html_store_slug: Option<String>,
    html_skl_checkpoint_json: Option<String>,
    open_script: Option<OpenScriptTag>,
    open_raw_elem: Option<OpenRawElement>,
    open_form: Option<ObservedForm>,
    observed_forms: Vec<ObservedForm>,
    wasm_form_violations: Vec<String>,
    stylesheets: Vec<String>,
    static_font_face_count: usize,
    static_font_paths: Vec<String>,
}

fn trim_ascii_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
}

fn is_forbidden_html_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
    )
}

fn parse_privacy_tier_exact(raw: &str) -> Option<(&'static str, u8)> {
    if raw.eq_ignore_ascii_case("legacy") {
        Some(("legacy", 1))
    } else if raw.eq_ignore_ascii_case("enhanced") {
        Some(("enhanced", 2))
    } else if raw.eq_ignore_ascii_case("strict") {
        Some(("strict", 3))
    } else {
        None
    }
}

fn is_valid_hex_32(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_store_slug(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_search_action(action: &str) -> bool {
    if action == "/search" {
        return true;
    }
    let Some(rest) = action.strip_prefix('/') else {
        return false;
    };
    let Some(locale) = rest.strip_suffix("/search") else {
        return false;
    };
    if locale.is_empty() || locale.len() > 24 {
        return false;
    }
    let mut segs = locale.split('-');
    let Some(first) = segs.next() else {
        return false;
    };
    if !(2..=3).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    segs.all(|seg| (2..=4).contains(&seg.len()) && seg.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn is_allowed_search_form(form: &ObservedForm, header_only: bool) -> bool {
    if (header_only && form.region != FormRegion::Header)
        || form.has_id
        || form.has_workflow_form
        || form.has_enctype_or_target
    {
        return false;
    }
    if form.role.as_deref() != Some("search") {
        return false;
    }
    if !form
        .method
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("get"))
    {
        return false;
    }
    if !form.action.as_deref().is_some_and(is_safe_search_action) {
        return false;
    }
    form.controls.iter().all(|ctrl| {
        if ctrl.has_sovret_field {
            return false;
        }
        match ctrl.tag.as_str() {
            "input" => match (ctrl.input_type.as_deref(), ctrl.name.as_deref()) {
                (Some(t), Some("q")) if t.eq_ignore_ascii_case("search") => true,
                (Some(t), Some(n))
                    if t.eq_ignore_ascii_case("hidden")
                        && matches!(n, "store" | "theme" | "theme_preview" | "currency") =>
                {
                    true
                }
                _ => false,
            },
            "button" => ctrl.name.is_none(),
            _ => false,
        }
    })
}

fn is_allowed_browsing_workflow_form(form: &ObservedForm, html_privacy_tier: Option<&str>) -> bool {
    if !matches!(html_privacy_tier, Some("enhanced" | "legacy")) {
        return false;
    }
    if !form.has_workflow_form || form.has_id || form.has_enctype_or_target {
        return false;
    }
    if !form
        .method
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("post"))
    {
        return false;
    }
    let Some(key) = form.workflow_form_attr.as_deref() else {
        return false;
    };
    if !(1..=64).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    let expected_action = format!("/api/v1/store/actions/{key}");
    form.action.as_deref() == Some(expected_action.as_str())
}

fn is_allowed_footer_newsletter_form(form: &ObservedForm, html_privacy_tier: Option<&str>) -> bool {
    // Never allow cleartext newsletter HTTP forms on Strict (or unspecified) privacy tier pages.
    if !matches!(html_privacy_tier, Some("enhanced" | "legacy")) {
        return false;
    }
    if form.region != FormRegion::Footer
        || form.has_id
        || form.has_workflow_form
        || form.newsletter_attr.as_deref() != Some("1")
        || form.has_enctype_or_target
    {
        return false;
    }
    if !form
        .method
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("post"))
    {
        return false;
    }
    if form.action.as_deref() != Some("/api/v1/store/newsletter/subscribe") {
        return false;
    }
    let mut email_inputs = 0_usize;
    for ctrl in &form.controls {
        if ctrl.has_sovret_field {
            return false;
        }
        match ctrl.tag.as_str() {
            "input" => {
                if ctrl
                    .input_type
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("email"))
                    && ctrl.name.as_deref() == Some("email")
                {
                    email_inputs += 1;
                } else {
                    return false;
                }
            }
            "button" => {
                if ctrl.name.is_some() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    email_inputs <= 1
}

fn check_html_parse_error(err: HtmlError) -> Result<(), VerifyError> {
    if matches!(
        err,
        HtmlError::DuplicateAttribute
            | HtmlError::EndTagWithAttributes
            | HtmlError::EndTagWithTrailingSolidus
            | HtmlError::AbruptClosingOfEmptyComment
            | HtmlError::IncorrectlyClosedComment
            | HtmlError::NestedComment
            | HtmlError::CdataInHtmlContent
            | HtmlError::EofInCdata
            | HtmlError::EofInTag
            | HtmlError::EofInComment
            | HtmlError::EofInScriptHtmlCommentLikeText
            | HtmlError::UnexpectedSolidusInTag
            | HtmlError::UnexpectedNullCharacter
            | HtmlError::ControlCharacterInInputStream
            | HtmlError::ControlCharacterReference
            | HtmlError::NullCharacterReference
    ) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden HTML5 tokenizer error (possible smuggling): {err:?}"
        )));
    }
    Ok(())
}

/// Validates that a checkout page's `Content-Type` header (or `<meta http-equiv="content-type">`)
/// is strictly canonical `text/html; charset=utf-8` (case-insensitive MIME/key/value, optional
/// ASCII spaces/tabs around `;` and `=`, NO quotes, NO extra/unknown parameters, NO duplicate
/// `charset` parameters), preventing browsers from falling back to `windows-1252` or stateful
/// encodings (`iso-2022-jp`/`utf-16`) via quoted-parameter `;` smuggling.
pub fn audit_page_content_type(content_type: Option<&str>) -> Result<(), VerifyError> {
    let ct = content_type.ok_or_else(|| {
        VerifyError::ServedAssetViolation(
            "checkout page missing required Content-Type header".to_owned(),
        )
    })?;
    let Some((raw_mime, raw_param)) = ct.split_once(';') else {
        return Err(VerifyError::ServedAssetViolation(
            "checkout page Content-Type must be strictly 'text/html; charset=utf-8'".to_owned(),
        ));
    };
    if raw_param.contains(';') {
        return Err(VerifyError::ServedAssetViolation(
            "checkout page Content-Type must not contain extra or duplicate parameters".to_owned(),
        ));
    }
    let mime = trim_ascii_ows(raw_mime);
    if !mime.eq_ignore_ascii_case("text/html") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "checkout page Content-Type MIME '{mime}' must be strictly 'text/html'"
        )));
    }
    let Some((raw_key, raw_val)) = raw_param.split_once('=') else {
        return Err(VerifyError::ServedAssetViolation(format!(
            "malformed Content-Type parameter '{}'",
            trim_ascii_ows(raw_param)
        )));
    };
    if !trim_ascii_ows(raw_key).eq_ignore_ascii_case("charset") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "unexpected Content-Type parameter '{}' (only charset=utf-8 is allowed)",
            trim_ascii_ows(raw_key)
        )));
    }
    let val = trim_ascii_ows(raw_val);
    if !val.eq_ignore_ascii_case("utf-8") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "checkout page charset '{val}' must be unquoted UTF-8"
        )));
    }
    Ok(())
}

fn finalize_script_tag(
    script: OpenScriptTag,
    manifest: &ReleaseManifestV1,
) -> Result<Option<VerifiedScriptTag>, VerifyError> {
    if let Some(src) = script.src {
        if !script
            .body
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C))
        {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "<script src=\"{src}\"> must not contain inline body content"
            )));
        }
        let artifact = manifest.find_artifact(&src).ok_or_else(|| {
            VerifyError::HtmlScriptViolation(format!(
                "unlisted <script src=\"{src}\"> not declared in release-manifest.json"
            ))
        })?;
        if !matches!(
            artifact.media_type.as_str(),
            "text/javascript" | "application/javascript"
        ) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "<script src=\"{src}\"> references non-JavaScript manifest artifact '{}'",
                artifact.media_type
            )));
        }
        let integrity = script.integrity.ok_or_else(|| {
            VerifyError::HtmlScriptViolation(format!(
                "<script src=\"{src}\"> missing required SRI integrity attribute"
            ))
        })?;
        if !bool::from(integrity.as_bytes().ct_eq(artifact.sri_sha384.as_bytes())) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "<script src=\"{src}\"> SRI integrity mismatch"
            )));
        }
        return Ok(Some(VerifiedScriptTag {
            src_path: src,
            integrity,
        }));
    }

    // Only inert, valid JSON / JSON-LD data blocks are permitted inline.
    let mime = script
        .script_type
        .as_deref()
        .map(|t| {
            t.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C'))
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if mime != "application/ld+json" && mime != "application/json" {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden inline executable <script> (type='{mime}')"
        )));
    }
    if script.body.as_bytes().contains(&b'<') || script.body.contains("-->") {
        return Err(VerifyError::HtmlScriptViolation(
            "inline JSON script block must not contain raw '<' or '-->' (use \\u003c escaping)"
                .to_owned(),
        ));
    }
    serde_json::from_str::<serde_json::Value>(&script.body).map_err(|_| {
        VerifyError::HtmlScriptViolation(format!(
            "inline <script type=\"{mime}\"> body is not valid JSON"
        ))
    })?;
    Ok(None)
}

fn verify_wasm_forms(
    state: &HtmlAuditState,
    is_checkout_or_portal_page: bool,
) -> Result<(), VerifyError> {
    if let Some(first) = state.wasm_form_violations.first() {
        return Err(VerifyError::HtmlScriptViolation(first.clone()));
    }
    let strict_e2ee_surface = is_checkout_or_portal_page || state.has_private_e2ee_gate;
    for form in &state.observed_forms {
        if form.has_enctype_or_target {
            return Err(VerifyError::HtmlScriptViolation(
                "forbidden enctype/target attribute on <form> on WASM/E2EE page".to_owned(),
            ));
        }
        if form.has_workflow_form {
            if !strict_e2ee_surface
                && is_allowed_browsing_workflow_form(form, state.html_privacy_tier.as_deref())
            {
                continue;
            }
            return Err(VerifyError::HtmlScriptViolation(
                "forbidden <form data-sovret-workflow-form> on WASM/E2EE page".to_owned(),
            ));
        }
        let is_js_or_dialog_only = form.action.is_none()
            && match form.method.as_deref() {
                None => true,
                Some(m) => m.eq_ignore_ascii_case("dialog"),
            };
        if is_js_or_dialog_only
            || is_allowed_search_form(form, strict_e2ee_surface)
            || is_allowed_footer_newsletter_form(form, state.html_privacy_tier.as_deref())
        {
            continue;
        }
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden HTTP-submitting <form> on WASM/E2EE page (action={:?}, method={:?})",
            form.action, form.method
        )));
    }
    Ok(())
}

fn verify_wasm_html_dataset(
    state: &HtmlAuditState,
    verified_scripts: &[VerifiedScriptTag],
    manifest: &ReleaseManifestV1,
) -> Result<(), VerifyError> {
    let requires_wasm_attrs = state.has_private_e2ee_gate
        || verified_scripts
            .iter()
            .any(|s| s.src_path.ends_with("/checkout.js") || s.src_path.ends_with("/portal.js"));
    let has_any_wasm_attr = state.wasm_js_path.is_some()
        || state.wasm_bin_path.is_some()
        || state.wasm_js_integrity.is_some()
        || state.wasm_bin_integrity.is_some();

    if !requires_wasm_attrs && !has_any_wasm_attr {
        return Ok(());
    }

    if state.html_tag_count != 1 {
        return Err(VerifyError::HtmlScriptViolation(
            "JS-Proof WASM page must contain exactly one <html> element".to_owned(),
        ));
    }

    let js_path = state
        .wasm_js_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VerifyError::HtmlScriptViolation(
                "missing required <html> data-wasm-js-path attribute".to_owned(),
            )
        })?;
    let bin_path = state
        .wasm_bin_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VerifyError::HtmlScriptViolation(
                "missing required <html> data-wasm-bin-path attribute".to_owned(),
            )
        })?;
    let js_integrity = state
        .wasm_js_integrity
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VerifyError::HtmlScriptViolation(
                "missing required <html> data-wasm-js-integrity SRI attribute".to_owned(),
            )
        })?;
    let bin_integrity = state
        .wasm_bin_integrity
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VerifyError::HtmlScriptViolation(
                "missing required <html> data-wasm-bin-integrity SRI attribute".to_owned(),
            )
        })?;

    let js_art = manifest.find_artifact(js_path).ok_or_else(|| {
        VerifyError::HtmlScriptViolation(format!(
            "unlisted data-wasm-js-path=\"{js_path}\" not declared in release-manifest.json"
        ))
    })?;
    if !matches!(
        js_art.media_type.as_str(),
        "text/javascript" | "application/javascript"
    ) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "data-wasm-js-path=\"{js_path}\" references non-JavaScript artifact '{}'",
            js_art.media_type
        )));
    }
    if !bool::from(js_integrity.as_bytes().ct_eq(js_art.sri_sha384.as_bytes())) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "data-wasm-js-integrity SRI mismatch for '{js_path}'"
        )));
    }

    let bin_art = manifest.find_artifact(bin_path).ok_or_else(|| {
        VerifyError::HtmlScriptViolation(format!(
            "unlisted data-wasm-bin-path=\"{bin_path}\" not declared in release-manifest.json"
        ))
    })?;
    if bin_art.media_type != "application/wasm" {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "data-wasm-bin-path=\"{bin_path}\" references non-WASM artifact '{}'",
            bin_art.media_type
        )));
    }
    if !bool::from(
        bin_integrity
            .as_bytes()
            .ct_eq(bin_art.sri_sha384.as_bytes()),
    ) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "data-wasm-bin-integrity SRI mismatch for '{bin_path}'"
        )));
    }

    verify_wasm_forms(state, requires_wasm_attrs)?;

    Ok(())
}

fn is_strict_same_origin_relative_path(raw: &str) -> bool {
    raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw
            .chars()
            .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
}

const MAX_STATIC_FONT_FACE_BLOCKS: usize = 16;
const MAX_STATIC_FONT_FACE_BODY_LEN: usize = 2048;
const MAX_STATIC_FONT_KW_WS_LEN: usize = 128;

/// Compile-time allowlist pinning `/assets/fonts/<filename>.woff2` to the exact bundled
/// storefront OFL WOFF2 font files and their canonical `font-family` names.
const ALLOWED_STATIC_FONTS: &[(&str, &str)] = &[
    (
        "barlow-condensed-latin-400-normal.woff2",
        "Barlow Condensed",
    ),
    (
        "barlow-condensed-latin-500-normal.woff2",
        "Barlow Condensed",
    ),
    (
        "barlow-condensed-latin-600-normal.woff2",
        "Barlow Condensed",
    ),
    (
        "barlow-condensed-latin-700-normal.woff2",
        "Barlow Condensed",
    ),
    (
        "barlow-condensed-latin-800-normal.woff2",
        "Barlow Condensed",
    ),
    (
        "big-shoulders-display-latin-wght-normal.woff2",
        "Big Shoulders Display",
    ),
    ("inter-latin-wght-normal.woff2", "Inter"),
    (
        "plus-jakarta-sans-latin-wght-normal.woff2",
        "Plus Jakarta Sans",
    ),
    ("jetbrains-mono-latin-wght-normal.woff2", "JetBrains Mono"),
    ("w95fa-latin-400-normal.woff2", "W95FA"),
    ("vt323-latin-400-normal.woff2", "VT323"),
    ("josefin-sans-latin-wght-normal.woff2", "Josefin Sans"),
    ("syne-greek-wght-normal.woff2", "Syne"),
];

fn parse_static_font_family_val(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    let inner = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))?;
    ((1..=64).contains(&inner.len())
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-')))
    .then_some(inner)
}

fn parse_static_font_src_val(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    let rest = trimmed.strip_prefix("url(")?;
    let (raw_url, after_url) = rest.split_once(')')?;
    let url_trimmed = raw_url.trim();
    let path = url_trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| {
            url_trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
        })?;
    let filename = path.strip_prefix("/assets/fonts/")?;
    let fmt = after_url.trim();
    if !(fmt.is_empty()
        || fmt.eq_ignore_ascii_case("format('woff2')")
        || fmt.eq_ignore_ascii_case("format(\"woff2\")"))
    {
        return None;
    }
    Some(filename)
}

fn is_valid_static_font_weight_val(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return false;
    }
    let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    let parse_w = |p: &str| -> Option<u16> {
        (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u16>().ok())
            .flatten()
            .filter(|n| (100..=1000).contains(n))
    };
    match parts.as_slice() {
        [single] => parse_w(single).is_some(),
        [low, high] => matches!((parse_w(low), parse_w(high)), (Some(a), Some(b)) if a <= b),
        _ => false,
    }
}

fn parse_valid_static_font_face_body(body: &str) -> Option<String> {
    if body.contains('{') || body.contains('}') || body.contains("/*") || body.contains("*/") {
        return None;
    }
    let mut font_family: Option<&str> = None;
    let mut src_filename: Option<&str> = None;
    let mut saw_weight = false;
    let mut saw_style = false;
    let mut saw_display = false;
    for raw_decl in body.split(';') {
        let decl = raw_decl.trim();
        if decl.is_empty() {
            continue;
        }
        let (raw_prop, raw_val) = decl.split_once(':')?;
        let prop = raw_prop.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match prop.as_str() {
            "font-family" => {
                if font_family.is_some() {
                    return None;
                }
                font_family = Some(parse_static_font_family_val(val)?);
            }
            "src" => {
                if src_filename.is_some() {
                    return None;
                }
                src_filename = Some(parse_static_font_src_val(val)?);
            }
            "font-weight" => {
                if saw_weight || !is_valid_static_font_weight_val(val) {
                    return None;
                }
                saw_weight = true;
            }
            "font-style" => {
                if saw_style || !matches!(val.to_ascii_lowercase().as_str(), "normal" | "italic") {
                    return None;
                }
                saw_style = true;
            }
            "font-display" => {
                if saw_display
                    || !matches!(
                        val.to_ascii_lowercase().as_str(),
                        "swap" | "optional" | "fallback" | "block" | "auto"
                    )
                {
                    return None;
                }
                saw_display = true;
            }
            // Rejects `unicode-range`, arbitrary descriptors, and any unknown property.
            _ => return None,
        }
    }
    let (family, filename) = (font_family?, src_filename?);
    ALLOWED_STATIC_FONTS
        .iter()
        .find(|&&(allowed_file, allowed_family)| {
            allowed_file == filename && allowed_family.eq_ignore_ascii_case(family)
        })
        .map(|&(allowed_file, _)| format!("/assets/fonts/{allowed_file}"))
}

fn scan_css_string_end(css: &str, start_idx: usize) -> Result<usize, VerifyError> {
    let bytes = css.as_bytes();
    let quote = bytes[start_idx];
    let mut j = start_idx + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            if j + 1 >= bytes.len() {
                return Err(VerifyError::HtmlScriptViolation(
                    "unterminated CSS string literal is forbidden on JS-Proof page".to_owned(),
                ));
            }
            if bytes[j + 1] == b'\r' && bytes.get(j + 2) == Some(&b'\n') {
                j += 3;
            } else {
                let next_len = css[j + 1..].chars().next().map_or(0, char::len_utf8);
                j += 1 + next_len;
            }
            continue;
        }
        if bytes[j] == quote {
            return Ok(j + 1);
        }
        if matches!(bytes[j], b'\n' | b'\r' | 0x0C) {
            return Err(VerifyError::HtmlScriptViolation(
                "unterminated or multiline CSS string literal is forbidden on JS-Proof page"
                    .to_owned(),
            ));
        }
        j += 1;
    }
    Err(VerifyError::HtmlScriptViolation(
        "unterminated CSS string literal is forbidden on JS-Proof page".to_owned(),
    ))
}

fn try_consume_valid_static_font_face(rest: &str) -> Option<(usize, String)> {
    if !rest
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("@font-face"))
    {
        return None;
    }
    let after_kw_raw = &rest[10..];
    let ws_after_kw = after_kw_raw
        .bytes()
        .take(MAX_STATIC_FONT_KW_WS_LEN)
        .take_while(u8::is_ascii_whitespace)
        .count();
    let after_kw = &after_kw_raw[ws_after_kw..];
    let after_open = after_kw.strip_prefix('{')?;
    let scan_len = after_open.len().min(MAX_STATIC_FONT_FACE_BODY_LEN);
    let close_idx = after_open.as_bytes()[..scan_len]
        .iter()
        .position(|&b| b == b'}')?;
    let body = &after_open[..close_idx];
    let font_path = parse_valid_static_font_face_body(body)?;
    let consumed = 10 + ws_after_kw + 1 + close_idx + 1;
    Some((consumed, font_path))
}

struct CssAuditScan {
    filtered_raw: String,
    stripped_no_comments: String,
}

/// Scans CSS in a single linear `O(N)` CSS-aware pass tracking comments (`/* ... */`), quoted
/// strings (`'...'`, `"..."`), brace depth outside comments/strings, and top-level rule
/// boundaries. Strips ONLY strictly validated top-level static `@font-face{...}` blocks pointing
/// to allowlisted `/assets/fonts/<filename>.woff2` files up to `MAX_STATIC_FONT_FACE_BLOCKS`.
fn scan_css_for_audit(
    css: &str,
    allow_static_font_faces: bool,
    cumulative_font_faces: &mut usize,
    out_font_paths: &mut Vec<String>,
) -> Result<CssAuditScan, VerifyError> {
    let bytes = css.as_bytes();
    let mut filtered_raw = String::with_capacity(css.len());
    let mut stripped_no_comments = String::with_capacity(css.len());
    let mut i = 0usize;
    let mut brace_depth: usize = 0;
    let mut at_rule_boundary = true;
    let mut in_at_rule_prelude = false;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"/*") {
            let after_open = &css[i + 2..];
            let Some(end) = after_open.find("*/") else {
                return Err(VerifyError::HtmlScriptViolation(
                    "unterminated CSS comment '/*' is forbidden on JS-Proof page".to_owned(),
                ));
            };
            let end_idx = i + 2 + end + 2;
            filtered_raw.push_str(&css[i..end_idx]);
            i = end_idx;
            continue;
        }

        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let end_idx = scan_css_string_end(css, i)?;
            filtered_raw.push_str(&css[i..end_idx]);
            stripped_no_comments.push_str(&css[i..end_idx]);
            at_rule_boundary = false;
            i = end_idx;
            continue;
        }

        if bytes[i].is_ascii_whitespace() {
            let mut ws_end = i + 1;
            while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                ws_end += 1;
            }
            filtered_raw.push_str(&css[i..ws_end]);
            stripped_no_comments.push_str(&css[i..ws_end]);
            i = ws_end;
            continue;
        }

        if allow_static_font_faces
            && brace_depth == 0
            && at_rule_boundary
            && *cumulative_font_faces < MAX_STATIC_FONT_FACE_BLOCKS
            && let Some((consumed, font_path)) = try_consume_valid_static_font_face(&css[i..])
        {
            i += consumed;
            *cumulative_font_faces += 1;
            out_font_paths.push(font_path);
            in_at_rule_prelude = false;
            continue;
        }

        match bytes[i] {
            b'{' => {
                filtered_raw.push('{');
                stripped_no_comments.push('{');
                brace_depth = brace_depth.saturating_add(1);
                at_rule_boundary = false;
                in_at_rule_prelude = false;
                i += 1;
            }
            b'}' => {
                filtered_raw.push('}');
                stripped_no_comments.push('}');
                match brace_depth {
                    1 => {
                        brace_depth = 0;
                        at_rule_boundary = true;
                    }
                    0 => {
                        at_rule_boundary = false;
                    }
                    _ => {
                        brace_depth -= 1;
                        at_rule_boundary = false;
                    }
                }
                in_at_rule_prelude = false;
                i += 1;
            }
            b';' => {
                filtered_raw.push(';');
                stripped_no_comments.push(';');
                at_rule_boundary = brace_depth == 0 && in_at_rule_prelude;
                in_at_rule_prelude = false;
                i += 1;
            }
            _ => {
                let Some(ch) = css[i..].chars().next() else {
                    break;
                };
                if brace_depth == 0 && at_rule_boundary && ch == '@' {
                    in_at_rule_prelude = true;
                }
                filtered_raw.push(ch);
                stripped_no_comments.push(ch);
                at_rule_boundary = false;
                i += ch.len_utf8();
            }
        }
    }

    Ok(CssAuditScan {
        filtered_raw,
        stripped_no_comments,
    })
}

fn audit_css_text_scoped(
    css: &str,
    context: &str,
    allow_static_font_faces: bool,
    cumulative_font_faces: &mut usize,
    out_font_paths: &mut Vec<String>,
) -> Result<(), VerifyError> {
    if css.contains('\\') {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden CSS backslash escape inside {context}"
        )));
    }
    let scanned = scan_css_for_audit(
        css,
        allow_static_font_faces,
        cumulative_font_faces,
        out_font_paths,
    )?;
    let lower_raw = scanned.filtered_raw.to_ascii_lowercase();
    let lower_stripped = scanned.stripped_no_comments.to_ascii_lowercase();
    for forbidden in [
        "@charset",
        "@font-face",
        "@import",
        "url(",
        "image-set(",
        "-webkit-image-set(",
        "image(",
        "cross-fade(",
        "src(",
        "expression(",
    ] {
        if lower_raw.contains(forbidden) || lower_stripped.contains(forbidden) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "forbidden CSS exfiltration primitive '{forbidden}' inside {context}"
            )));
        }
    }
    Ok(())
}

fn audit_css_text(
    css: &str,
    context: &str,
    allow_static_font_faces: bool,
) -> Result<(), VerifyError> {
    let mut local_count = 0usize;
    let mut local_fonts = Vec::new();
    audit_css_text_scoped(
        css,
        context,
        allow_static_font_faces,
        &mut local_count,
        &mut local_fonts,
    )
}

fn audit_stylesheet_response_internal(
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
    cumulative_font_faces: &mut usize,
    out_font_paths: &mut Vec<String>,
) -> Result<(), VerifyError> {
    let ct = content_type.ok_or_else(|| {
        VerifyError::ServedAssetViolation(format!(
            "stylesheet '{path}' missing required Content-Type header"
        ))
    })?;
    let (raw_mime, param_opt) = match ct.split_once(';') {
        Some((m, p)) => (m, Some(p)),
        None => (ct, None),
    };
    let mime = trim_ascii_ows(raw_mime);
    if !mime.eq_ignore_ascii_case("text/css") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "stylesheet '{path}' served with unexpected Content-Type '{ct}' (expected 'text/css')"
        )));
    }
    if let Some(raw_param) = param_opt {
        if raw_param.contains(';') {
            return Err(VerifyError::ServedAssetViolation(format!(
                "stylesheet '{path}' Content-Type must not contain extra or duplicate parameters"
            )));
        }
        let Some((raw_key, raw_val)) = raw_param.split_once('=') else {
            return Err(VerifyError::ServedAssetViolation(format!(
                "stylesheet '{path}' has malformed Content-Type parameter '{}'",
                trim_ascii_ows(raw_param)
            )));
        };
        if !trim_ascii_ows(raw_key).eq_ignore_ascii_case("charset")
            || !trim_ascii_ows(raw_val).eq_ignore_ascii_case("utf-8")
        {
            return Err(VerifyError::ServedAssetViolation(format!(
                "stylesheet '{path}' Content-Type parameter must be unquoted 'charset=utf-8'"
            )));
        }
    }
    if body.len() > MAX_AUDIT_BODY_LEN {
        return Err(VerifyError::InputTooLarge("stylesheet"));
    }
    if body.starts_with(&[0xFE, 0xFF]) || body.starts_with(&[0xFF, 0xFE]) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden UTF-16 BOM in stylesheet '{path}'"
        )));
    }
    let css = core::str::from_utf8(body).map_err(|_| {
        VerifyError::HtmlScriptViolation(format!("stylesheet '{path}' is not valid UTF-8"))
    })?;
    if let Some(bad_ch) = css.chars().find(|&c| is_forbidden_html_control(c)) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden control character U+{:04X} in stylesheet '{path}'",
            u32::from(bad_ch)
        )));
    }
    audit_css_text_scoped(
        css,
        &format!("stylesheet '{path}'"),
        true,
        cumulative_font_faces,
        out_font_paths,
    )
}

/// Validates a fetched external stylesheet's `Content-Type` header (`text/css` with optional
/// unquoted `charset=utf-8`), UTF-8 body integrity, and absence of CSS exfiltration primitives
/// (`url(`, `@import`, `@font-face`, `@charset`, `image-set(`, `image(`, `cross-fade(`, `src(`,
/// `expression(`, backslash escapes, or unterminated comments).
pub fn audit_stylesheet_response(
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(), VerifyError> {
    let mut local_count = 0usize;
    let mut local_fonts = Vec::new();
    audit_stylesheet_response_internal(path, content_type, body, &mut local_count, &mut local_fonts)
}

#[allow(clippy::too_many_lines)]
fn audit_link_tag(
    tag: &html5gum::StartTag<usize>,
    manifest: &ReleaseManifestV1,
    state: &mut HtmlAuditState,
) -> Result<(), VerifyError> {
    let rel_str = tag
        .attributes
        .get(b"rel".as_slice())
        .map(|v| String::from_utf8_lossy(&v.value.0).into_owned())
        .unwrap_or_default();
    let rel_tokens: Vec<String> = rel_str
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    if rel_tokens.is_empty() {
        return Err(VerifyError::HtmlScriptViolation(
            "<link> missing required rel attribute on JS-Proof page".to_owned(),
        ));
    }

    let mut has_metadata_rel = false;
    let mut has_fetch_rel = false;
    let mut has_icon = false;
    let mut has_shortcut = false;
    for tok in &rel_tokens {
        match tok.as_str() {
            "canonical" | "alternate" | "prev" | "next" => has_metadata_rel = true,
            "icon" => {
                has_fetch_rel = true;
                has_icon = true;
            }
            "shortcut" => {
                has_fetch_rel = true;
                has_shortcut = true;
            }
            "apple-touch-icon" | "stylesheet" | "preload" | "modulepreload" => {
                has_fetch_rel = true;
            }
            _ => {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "forbidden <link rel=\"{rel_str}\"> relation token '{tok}' on JS-Proof page"
                )));
            }
        }
    }
    if has_shortcut && !has_icon {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden <link rel=\"{rel_str}\"> ('shortcut' is only allowed paired with 'icon')"
        )));
    }
    if has_metadata_rel && has_fetch_rel {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden mixed metadata and fetch <link rel=\"{rel_str}\"> on JS-Proof page"
        )));
    }

    let href_opt = tag
        .attributes
        .get(b"href".as_slice())
        .map(|v| String::from_utf8_lossy(&v.value.0).into_owned())
        .filter(|s| !s.is_empty());

    if let Some(srcset_v) = tag.attributes.get(b"imagesrcset".as_slice()) {
        if !has_fetch_rel {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "forbidden imagesrcset attribute on metadata <link rel=\"{rel_str}\">"
            )));
        }
        let srcset = String::from_utf8_lossy(&srcset_v.value.0);
        let mut saw_candidate = false;
        for candidate in srcset.split(',') {
            let trimmed = candidate.trim_matches(|c: char| c.is_ascii_whitespace());
            if trimmed.is_empty() {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "malformed empty candidate in <link rel=\"{rel_str}\" imagesrcset>"
                )));
            }
            let Some(url_tok) = trimmed.split_ascii_whitespace().next() else {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "malformed candidate in <link rel=\"{rel_str}\" imagesrcset>"
                )));
            };
            if !is_strict_same_origin_relative_path(url_tok) {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "forbidden non-relative URL '{url_tok}' in <link rel=\"{rel_str}\" imagesrcset>"
                )));
            }
            saw_candidate = true;
        }
        if !saw_candidate {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "empty imagesrcset attribute on <link rel=\"{rel_str}\">"
            )));
        }
    }

    if has_fetch_rel {
        let Some(ref href) = href_opt else {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "<link rel=\"{rel_str}\"> missing required href attribute"
            )));
        };
        if !is_strict_same_origin_relative_path(href) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "forbidden non-relative <link rel=\"{rel_str}\" href=\"{href}\"> (must be same-origin '/...' path)"
            )));
        }
    }

    let as_raw = tag
        .attributes
        .get(b"as".as_slice())
        .map(|v| String::from_utf8_lossy(&v.value.0).into_owned());
    let as_val = as_raw
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_modulepreload = rel_tokens.iter().any(|r| r == "modulepreload");
    let is_preload = rel_tokens.iter().any(|r| r == "preload");
    let is_stylesheet =
        rel_tokens.iter().any(|r| r == "stylesheet") || (is_preload && as_val == "style");
    if is_stylesheet
        && let Some(ref href) = href_opt
        && !state.stylesheets.iter().any(|s| s == href)
    {
        if state.stylesheets.len() >= MAX_AUDIT_STYLESHEETS {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "page references more than {MAX_AUDIT_STYLESHEETS} distinct external stylesheets"
            )));
        }
        state.stylesheets.push(href.clone());
    }
    if (is_modulepreload || is_preload)
        && let Some(ref raw_as) = as_raw
        && raw_as.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden whitespace/control characters in <link rel=\"{rel_str}\" as=\"{raw_as}\">"
        )));
    }
    if (is_modulepreload || is_preload)
        && matches!(as_val.as_str(), "worker" | "sharedworker" | "serviceworker")
    {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden <link rel=\"{rel_str}\" as=\"{as_val}\"> on JS-Proof page"
        )));
    }
    if is_modulepreload && !as_val.is_empty() && as_val != "script" {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden <link rel=\"modulepreload\" as=\"{as_val}\"> on JS-Proof page"
        )));
    }
    if is_modulepreload || (is_preload && as_val == "script") {
        let href = href_opt.ok_or_else(|| {
            VerifyError::HtmlScriptViolation(format!(
                "<link rel=\"{rel_str}\"> missing required href attribute"
            ))
        })?;
        let artifact = manifest.find_artifact(&href).ok_or_else(|| {
            VerifyError::HtmlScriptViolation(format!(
                "unlisted <link rel=\"{rel_str}\" href=\"{href}\"> not declared in release-manifest.json"
            ))
        })?;
        if !matches!(
            artifact.media_type.as_str(),
            "text/javascript" | "application/javascript"
        ) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "<link rel=\"{rel_str}\" href=\"{href}\"> references non-JavaScript manifest artifact '{}'",
                artifact.media_type
            )));
        }
        let integrity = tag
            .attributes
            .get(b"integrity".as_slice())
            .map(|v| String::from_utf8_lossy(&v.value.0).into_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                VerifyError::HtmlScriptViolation(format!(
                    "<link rel=\"{rel_str}\" href=\"{href}\"> missing required SRI integrity attribute"
                ))
            })?;
        if !bool::from(integrity.as_bytes().ct_eq(artifact.sri_sha384.as_bytes())) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "<link rel=\"{rel_str}\" href=\"{href}\"> SRI integrity mismatch"
            )));
        }
    }
    Ok(())
}

fn record_form_or_control(
    tag_name: &str,
    tag: &html5gum::StartTag<usize>,
    state: &mut HtmlAuditState,
) {
    let get_attr = |name: &[u8]| -> Option<String> {
        tag.attributes
            .get(name)
            .map(|v| String::from_utf8_lossy(&v.value.0).into_owned())
    };
    if tag
        .attributes
        .contains_key(b"data-encrypted-envelope-hex".as_slice())
        || tag
            .attributes
            .contains_key(b"data-private-envelope-hex".as_slice())
        || tag.attributes.contains_key(b"data-envelope-hex".as_slice())
        || tag
            .attributes
            .contains_key(b"data-sovret-private-unlock".as_slice())
        || get_attr(b"id").as_deref().is_some_and(|id| {
            matches!(
                id,
                "sovret-private-product-gate" | "sovret-private-blog-gate"
            )
        })
    {
        state.has_private_e2ee_gate = true;
    }
    if tag_name == "form" {
        if state.open_form.is_some() {
            state
                .wasm_form_violations
                .push("nested <form> element is forbidden on WASM/E2EE page".to_owned());
            return;
        }
        let workflow_form_attr = get_attr(b"data-sovret-workflow-form");
        let has_workflow_form = workflow_form_attr.is_some();
        let has_id = tag.attributes.contains_key(b"id".as_slice());
        let newsletter_attr = get_attr(b"data-sovret-newsletter-form");
        let has_enctype_or_target = tag.attributes.contains_key(b"enctype".as_slice())
            || tag.attributes.contains_key(b"target".as_slice());
        let region = if state.main_depth == 0 && state.header_depth > 0 && state.footer_depth == 0 {
            FormRegion::Header
        } else if state.main_depth == 0 && state.footer_depth > 0 && state.header_depth == 0 {
            FormRegion::Footer
        } else {
            FormRegion::Other
        };
        let observed = ObservedForm {
            region,
            has_workflow_form,
            workflow_form_attr,
            has_id,
            has_enctype_or_target,
            newsletter_attr,
            role: get_attr(b"role"),
            action: get_attr(b"action"),
            method: get_attr(b"method"),
            controls: Vec::new(),
        };
        if tag.self_closing {
            state.observed_forms.push(observed);
        } else {
            state.open_form = Some(observed);
        }
        return;
    }

    if matches!(tag_name, "input" | "textarea" | "select" | "button") {
        let name = get_attr(b"name");
        if matches!(tag_name, "input" | "textarea" | "select")
            && let Some(ref field_name) = name
            && matches!(
                field_name.to_ascii_lowercase().as_str(),
                "strict_account_id" | "unlock_password" | "portal_token"
            )
        {
            state.wasm_form_violations.push(format!(
                "forbidden cleartext form field name '{field_name}' on <{tag_name}> on WASM/E2EE page"
            ));
        }
        if let Some(ref mut open_form) = state.open_form {
            open_form.controls.push(FormControlInfo {
                tag: tag_name.to_owned(),
                input_type: get_attr(b"type"),
                name,
                has_sovret_field: tag.attributes.contains_key(b"data-sovret-field".as_slice()),
            });
        }
    }
}

#[allow(clippy::too_many_lines)]
fn audit_start_tag(
    tag: &html5gum::StartTag<usize>,
    state: &mut HtmlAuditState,
    manifest: &ReleaseManifestV1,
) -> Result<Option<State>, VerifyError> {
    let tag_name = String::from_utf8_lossy(&tag.name.0).to_ascii_lowercase();
    if FORBIDDEN_ELEMENTS.contains(&tag_name.as_str()) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden active element <{tag_name}> on JS-Proof page"
        )));
    }

    if tag_name == "html" {
        state.html_tag_count += 1;
        if state.html_tag_count > 1 {
            return Err(VerifyError::HtmlScriptViolation(
                "duplicate <html> element is forbidden".to_owned(),
            ));
        }
    }

    if !tag.self_closing {
        match tag_name.as_str() {
            "header" => state.header_depth = state.header_depth.saturating_add(1),
            "footer" => state.footer_depth = state.footer_depth.saturating_add(1),
            "main" => state.main_depth = state.main_depth.saturating_add(1),
            _ => {}
        }
    }

    for (raw_k, raw_v) in &tag.attributes {
        let attr_name = String::from_utf8_lossy(&raw_k.0).to_ascii_lowercase();
        let attr_val = String::from_utf8_lossy(&raw_v.value.0);

        if (attr_name.starts_with("on") && attr_name.len() >= 3) || attr_name == "srcdoc" {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "forbidden inline handler/srcdoc attribute '{attr_name}' on <{tag_name}>"
            )));
        }
        if attr_name == "style" {
            audit_css_text(&attr_val, &format!("<{tag_name} style=...>"), false)?;
        }
        if attr_name == "data-sovret-dev-mode" {
            return Err(VerifyError::HtmlScriptViolation(
                "forbidden data-sovret-dev-mode attribute on JS-Proof page".to_owned(),
            ));
        }
        if matches!(
            attr_name.as_str(),
            "formaction" | "formmethod" | "formenctype" | "formtarget"
        ) {
            state.wasm_form_violations.push(format!(
                "forbidden '{attr_name}' attribute on <{tag_name}> on WASM/E2EE page"
            ));
        }
        if attr_name.starts_with("data-wasm-") {
            if tag_name != "html" {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "forbidden '{attr_name}' attribute on non-<html> element <{tag_name}>"
                )));
            }
            let exact_val = attr_val.into_owned();
            match attr_name.as_str() {
                "data-wasm-js-path" => state.wasm_js_path = Some(exact_val),
                "data-wasm-bin-path" => state.wasm_bin_path = Some(exact_val),
                "data-wasm-js-integrity" => state.wasm_js_integrity = Some(exact_val),
                "data-wasm-bin-integrity" => state.wasm_bin_integrity = Some(exact_val),
                _ => {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "unrecognized WASM dataset attribute '{attr_name}' on <html>"
                    )));
                }
            }
            continue;
        }
        match attr_name.as_str() {
            "data-privacy-tier" => {
                let Some((tier_norm, rank)) = parse_privacy_tier_exact(&attr_val) else {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "invalid data-privacy-tier=\"{attr_val}\" on <{tag_name}>"
                    )));
                };
                if tag_name == "html" {
                    state.html_privacy_tier = Some(tier_norm.to_owned());
                    state.html_privacy_tier_rank = rank;
                } else if state.html_privacy_tier_rank == 0 || rank < state.html_privacy_tier_rank {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "conflicting or downgraded data-privacy-tier=\"{attr_val}\" on <{tag_name}>"
                    )));
                }
            }
            "data-tenant-id-hex" => {
                if tag_name != "html" {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "forbidden 'data-tenant-id-hex' attribute on non-<html> element <{tag_name}>"
                    )));
                }
                if !is_valid_hex_32(&attr_val) {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "invalid <html> data-tenant-id-hex=\"{attr_val}\" (expected 32 hex chars)"
                    )));
                }
                state.html_tenant_id_hex = Some(attr_val.to_ascii_lowercase());
            }
            "data-store-slug" => {
                if tag_name != "html" {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "forbidden 'data-store-slug' attribute on non-<html> element <{tag_name}>"
                    )));
                }
                if !attr_val.is_empty() {
                    if !is_valid_store_slug(&attr_val) {
                        return Err(VerifyError::HtmlScriptViolation(format!(
                            "invalid <html> data-store-slug=\"{attr_val}\""
                        )));
                    }
                    state.html_store_slug = Some(attr_val.into_owned());
                }
                continue;
            }
            "data-skl-checkpoint-json" => {
                if tag_name != "html" {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "forbidden 'data-skl-checkpoint-json' attribute on non-<html> element <{tag_name}>"
                    )));
                }
                if !attr_val.is_empty() {
                    crate::skl_verify::parse_checkpoint_json(attr_val.as_bytes()).map_err(|e| {
                        VerifyError::HtmlScriptViolation(format!(
                            "invalid <html> data-skl-checkpoint-json: {e}"
                        ))
                    })?;
                    state.html_skl_checkpoint_json = Some(attr_val.into_owned());
                }
                continue;
            }
            _ => {}
        }
        if URI_ATTRS.contains(&attr_name.as_str()) {
            let norm: String = attr_val
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
                .collect();
            let lower_norm = norm.to_ascii_lowercase();
            if lower_norm.starts_with("javascript:")
                || lower_norm.starts_with("vbscript:")
                || lower_norm.starts_with("data:")
            {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "forbidden active URI scheme in <{tag_name} {attr_name}=...>"
                )));
            }
        }
    }

    record_form_or_control(&tag_name, tag, state);

    if tag_name == "base"
        && let Some(href_v) = tag.attributes.get(b"href".as_slice())
    {
        let href_str = String::from_utf8_lossy(&href_v.value.0);
        if href_str != "/" {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "forbidden <base href=\"{href_str}\"> tag"
            )));
        }
    }

    if tag_name == "link" {
        audit_link_tag(tag, manifest, state)?;
    }

    if tag_name == "meta" {
        if let Some(charset_v) = tag.attributes.get(b"charset".as_slice()) {
            let cs = String::from_utf8_lossy(&charset_v.value.0);
            if !cs.eq_ignore_ascii_case("utf-8") {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "forbidden non-UTF-8 <meta charset=\"{cs}\">"
                )));
            }
        }
        if let Some(equiv_v) = tag.attributes.get(b"http-equiv".as_slice()) {
            let equiv = String::from_utf8_lossy(&equiv_v.value.0);
            if equiv.trim().eq_ignore_ascii_case("refresh") {
                return Err(VerifyError::HtmlScriptViolation(
                    "forbidden <meta http-equiv=\"refresh\"> redirect tag".to_owned(),
                ));
            }
            if equiv.trim().eq_ignore_ascii_case("content-type") {
                let content_str = tag
                    .attributes
                    .get(b"content".as_slice())
                    .map(|v| String::from_utf8_lossy(&v.value.0).into_owned());
                audit_page_content_type(content_str.as_deref()).map_err(|e| {
                    VerifyError::HtmlScriptViolation(format!(
                        "forbidden <meta http-equiv=\"content-type\">: {e}"
                    ))
                })?;
            }
            if equiv.trim().eq_ignore_ascii_case("x-dns-prefetch-control") {
                let content_str = tag
                    .attributes
                    .get(b"content".as_slice())
                    .map(|v| String::from_utf8_lossy(&v.value.0).into_owned());
                if !content_str
                    .as_deref()
                    .is_some_and(|c| trim_ascii_ows(c).eq_ignore_ascii_case("off"))
                {
                    return Err(VerifyError::HtmlScriptViolation(format!(
                        "forbidden <meta http-equiv=\"x-dns-prefetch-control\" content={content_str:?}> (only 'off' is allowed)"
                    )));
                }
            }
        }
    }

    if tag_name == "select" {
        state.in_select = true;
    } else if tag_name == "colgroup" {
        state.in_colgroup = true;
    }

    match tag_name.as_str() {
        "title" | "textarea" | "style" => {
            if tag.self_closing {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "self-closing <{tag_name}/> syntax is forbidden (HTML5 parser differential)"
                )));
            }
            if state.in_select || state.in_colgroup {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "forbidden <{tag_name}> inside <select>/<colgroup> (HTML5 parser differential)"
                )));
            }
            if state.open_raw_elem.is_some() || state.open_script.is_some() {
                return Err(VerifyError::HtmlScriptViolation(format!(
                    "nested <{tag_name}> inside raw/script element is forbidden"
                )));
            }
            let (static_name, next_state) = match tag_name.as_str() {
                "title" => ("title", State::RcData),
                "textarea" => ("textarea", State::RcData),
                _ => ("style", State::RawText),
            };
            state.open_raw_elem = Some(OpenRawElement {
                tag: static_name,
                body_start: tag.span.end,
            });
            return Ok(Some(next_state));
        }
        "script" => {
            if tag.self_closing {
                return Err(VerifyError::HtmlScriptViolation(
                    "self-closing <script/> syntax is forbidden".to_owned(),
                ));
            }
            if state.open_raw_elem.is_some() || state.open_script.is_some() {
                return Err(VerifyError::HtmlScriptViolation(
                    "nested <script> inside raw/script element is forbidden".to_owned(),
                ));
            }
            let src = tag
                .attributes
                .get(b"src".as_slice())
                .map(|v| String::from_utf8_lossy(&v.value.0).into_owned());
            let integrity = tag
                .attributes
                .get(b"integrity".as_slice())
                .map(|v| String::from_utf8_lossy(&v.value.0).into_owned());
            let script_type = tag
                .attributes
                .get(b"type".as_slice())
                .map(|v| String::from_utf8_lossy(&v.value.0).into_owned());
            state.open_script = Some(OpenScriptTag {
                src,
                integrity,
                script_type,
                body: String::new(),
            });
            return Ok(Some(State::ScriptData));
        }
        _ => {}
    }
    Ok(None)
}

fn audit_end_tag(
    tag: &html5gum::EndTag<usize>,
    html: &str,
    state: &mut HtmlAuditState,
    manifest: &ReleaseManifestV1,
    verified_scripts: &mut Vec<VerifiedScriptTag>,
) -> Result<(), VerifyError> {
    let tag_name = String::from_utf8_lossy(&tag.name.0).to_ascii_lowercase();
    match tag_name.as_str() {
        "select" => state.in_select = false,
        "colgroup" => state.in_colgroup = false,
        "header" => state.header_depth = state.header_depth.saturating_sub(1),
        "footer" => state.footer_depth = state.footer_depth.saturating_sub(1),
        "main" => state.main_depth = state.main_depth.saturating_sub(1),
        "form" => {
            if let Some(form) = state.open_form.take() {
                state.observed_forms.push(form);
            }
        }
        _ => {}
    }
    if let Some(ref raw) = state.open_raw_elem
        && raw.tag == tag_name
    {
        let raw_slice = html
            .as_bytes()
            .get(raw.body_start..tag.span.start)
            .ok_or_else(|| {
                VerifyError::HtmlScriptViolation(format!("invalid span inside <{}>", raw.tag))
            })?;
        if raw_slice.contains(&b'<') {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "forbidden raw '<' character inside <{}> (HTML5 parser differential)",
                raw.tag
            )));
        }
        if raw.tag == "style" {
            let css_str = core::str::from_utf8(raw_slice).map_err(|_| {
                VerifyError::HtmlScriptViolation("non-UTF-8 content inside <style>".to_owned())
            })?;
            audit_css_text_scoped(
                css_str,
                "<style>",
                true,
                &mut state.static_font_face_count,
                &mut state.static_font_paths,
            )?;
        }
        state.open_raw_elem = None;
    }
    if tag_name == "script"
        && let Some(script) = state.open_script.take()
        && let Some(verified) = finalize_script_tag(script, manifest)?
    {
        verified_scripts.push(verified);
    }
    Ok(())
}

fn audit_html_page_internal(
    html: &str,
    manifest: &ReleaseManifestV1,
) -> Result<(HtmlAuditReport, usize, Vec<String>), VerifyError> {
    if html.len() > MAX_AUDIT_BODY_LEN {
        return Err(VerifyError::InputTooLarge("checkout HTML"));
    }
    if let Some(bad_ch) = html.chars().find(|&c| is_forbidden_html_control(c)) {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "forbidden control character U+{:04X} in HTML input (possible charset/parser desync)",
            u32::from(bad_ch)
        )));
    }
    manifest.validate()?;

    let emitter: DefaultEmitter<usize> = DefaultEmitter::new_with_span();
    let mut tokenizer = Tokenizer::new_with_emitter(html, emitter);

    let mut verified_scripts = Vec::new();
    let mut state = HtmlAuditState::default();

    while let Some(token_res) = tokenizer.next() {
        let token = token_res.map_err(|e| {
            VerifyError::HtmlScriptViolation(format!("HTML5 tokenization failed: {e}"))
        })?;

        match token {
            Token::Error(err) => check_html_parse_error(err.value)?,
            Token::String(text) => {
                if let Some(ref mut script) = state.open_script {
                    let chunk = core::str::from_utf8(&text.value.0).map_err(|_| {
                        VerifyError::HtmlScriptViolation(
                            "non-UTF-8 content inside <script>".to_owned(),
                        )
                    })?;
                    script.body.push_str(chunk);
                }
            }
            Token::StartTag(tag) => {
                if let Some(next_state) = audit_start_tag(&tag, &mut state, manifest)? {
                    tokenizer.set_state(next_state);
                }
            }
            Token::EndTag(tag) => {
                audit_end_tag(&tag, html, &mut state, manifest, &mut verified_scripts)?;
            }
            Token::Comment(_) | Token::Doctype(_) | Token::ProcessingInstruction(_) => {}
        }
    }

    if state.open_script.is_some() {
        return Err(VerifyError::HtmlScriptViolation(
            "unterminated <script> element at EOF".to_owned(),
        ));
    }
    if let Some(raw) = state.open_raw_elem {
        return Err(VerifyError::HtmlScriptViolation(format!(
            "unterminated <{}> element at EOF",
            raw.tag
        )));
    }
    if let Some(form) = state.open_form.take() {
        state.observed_forms.push(form);
    }

    verify_wasm_html_dataset(&state, &verified_scripts, manifest)?;

    let static_font_face_count = state.static_font_face_count;
    let static_font_paths = core::mem::take(&mut state.static_font_paths);
    let report = HtmlAuditReport {
        scripts_verified: verified_scripts,
        stylesheets: state.stylesheets,
        html_privacy_tier: state.html_privacy_tier,
        html_tenant_id_hex: state.html_tenant_id_hex,
        html_store_slug: state.html_store_slug,
        html_skl_checkpoint_json: state.html_skl_checkpoint_json,
    };
    Ok((report, static_font_face_count, static_font_paths))
}

/// Strictly audits checkout HTML against `manifest` using a context-aware WHATWG HTML5
/// tokenizer (`html5gum` with explicit context-gated RCDATA/RAWTEXT/ScriptData switching,
/// never `naively_switch_states(true)`), returning verified `<script>` tags plus audited `<html>`
/// cryptographic configuration (`data-privacy-tier`, `data-tenant-id-hex`, `data-store-slug`,
/// `data-skl-checkpoint-json`).
pub fn audit_html_page(
    html: &str,
    manifest: &ReleaseManifestV1,
) -> Result<HtmlAuditReport, VerifyError> {
    audit_html_page_internal(html, manifest).map(|(report, _, _)| report)
}

/// Convenience wrapper over [`audit_html_page`] returning the verified `<script>` tags.
pub fn audit_html_scripts(
    html: &str,
    manifest: &ReleaseManifestV1,
) -> Result<Vec<VerifiedScriptTag>, VerifyError> {
    audit_html_page(html, manifest).map(|r| r.scripts_verified)
}

/// Validates a served JS/WASM artifact's HTTP headers (`Content-Type`, `Cache-Control`) and
/// verifies its exact `size_bytes`, `sha256`, and `sri_sha384` in constant time.
pub fn verify_served_artifact(
    artifact: &ManifestArtifact,
    content_type: Option<&str>,
    cache_control: Option<&str>,
    body: &[u8],
    require_immutable_cache: bool,
) -> Result<(), VerifyError> {
    if let Some(ct) = content_type {
        let mime = ct
            .split(';')
            .next()
            .unwrap_or(ct)
            .trim()
            .to_ascii_lowercase();
        let expected_ok = match artifact.media_type.as_str() {
            "application/wasm" => mime == "application/wasm",
            "text/javascript" | "application/javascript" => {
                mime == "text/javascript" || mime == "application/javascript"
            }
            other => mime == other,
        };
        if !expected_ok {
            return Err(VerifyError::ServedAssetViolation(format!(
                "artifact '{}' served with unexpected Content-Type '{ct}' (expected '{}')",
                artifact.path, artifact.media_type
            )));
        }
    } else {
        return Err(VerifyError::ServedAssetViolation(format!(
            "artifact '{}' missing Content-Type header",
            artifact.path
        )));
    }

    if require_immutable_cache {
        let has_immutable = cache_control.is_some_and(|cc| {
            cc.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("immutable"))
        });
        if !has_immutable {
            return Err(VerifyError::ServedAssetViolation(format!(
                "artifact '{}' missing immutable Cache-Control directive",
                artifact.path
            )));
        }
    }

    ReleaseManifestV1::verify_artifact_bytes(artifact, body)
}

fn fetch_bounded_with_status(
    url: &str,
    allow_insecure_http: bool,
) -> Result<(u16, HeaderMap, Vec<u8>), VerifyError> {
    let _origin = extract_origin(url)?;
    if !(url.starts_with("https://") || allow_insecure_http && url.starts_with("http://")) {
        return Err(VerifyError::ServedAssetViolation(format!(
            "refusing non-HTTPS URL '{url}' (pass --allow-insecure-http only for localhost testing)"
        )));
    }

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(HTTP_GLOBAL_TIMEOUT))
        .timeout_connect(Some(HTTP_CONNECT_TIMEOUT))
        .build()
        .into();

    let resp = agent
        .get(url)
        .call()
        .map_err(|e| VerifyError::Io(format!("GET {url} failed: {e}")))?;

    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(VerifyError::ServedAssetViolation(format!(
            "GET {url} returned non-2xx HTTP status {status} (redirects are forbidden)"
        )));
    }

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        let is_security_critical = matches!(
            name.as_str(),
            "content-type"
                | "content-security-policy"
                | "content-security-policy-report-only"
                | "cache-control"
                | "location"
                | "refresh"
                | "link"
                | "speculation-rules"
                | "reporting-endpoints"
                | "x-content-type-options"
                | "x-dns-prefetch-control"
        );
        match v.to_str() {
            Ok(val_str) if val_str.is_ascii() => {
                headers.entry(name).or_default().push(val_str.to_owned());
            }
            _ if is_security_critical => {
                return Err(VerifyError::ServedAssetViolation(format!(
                    "response from {url} contained non-ASCII security header '{name}'"
                )));
            }
            _ => {}
        }
    }

    let mut reader = resp
        .into_body()
        .into_reader()
        .take((MAX_AUDIT_BODY_LEN as u64) + 1);
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|e| VerifyError::Io(format!("reading body from {url} failed: {e}")))?;
    if bytes.len() > MAX_AUDIT_BODY_LEN {
        return Err(VerifyError::InputTooLarge("HTTP response body"));
    }

    Ok((status, headers, bytes))
}

/// Fetches a bounded HTTP response (`<= MAX_AUDIT_BODY_LEN`) via pure-Rust `ureq` (`rustls`)
/// with redirects disabled (`max_redirects = 0`) and strict timeouts to prevent HTTPS->HTTP
/// downgrade, SSRF redirects, or cross-origin confusion.
pub fn fetch_bounded(
    url: &str,
    allow_insecure_http: bool,
) -> Result<(HeaderMap, Vec<u8>), VerifyError> {
    fetch_bounded_with_status(url, allow_insecure_http)
        .map(|(_status, headers, bytes)| (headers, bytes))
}

fn validate_authority(authority: &str) -> Result<(), VerifyError> {
    if authority.is_empty()
        || authority.len() > 255
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'@' | b'?' | b'#' | b'\\' | b'/')
        })
    {
        return Err(VerifyError::ServedAssetViolation(
            "invalid URL authority".to_owned(),
        ));
    }

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']').ok_or_else(|| {
            VerifyError::ServedAssetViolation("unclosed IPv6 literal in URL".to_owned())
        })?;
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(VerifyError::ServedAssetViolation(
                "invalid IPv6 literal in URL".to_owned(),
            ));
        }
        let port_opt = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err(VerifyError::ServedAssetViolation(
                "unexpected characters after IPv6 host".to_owned(),
            ));
        };
        (ipv6, port_opt)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(VerifyError::ServedAssetViolation(
            "invalid hostname in URL".to_owned(),
        ));
    }

    if let Some(port_str) = port_opt {
        let port: u16 = port_str
            .parse()
            .map_err(|_| VerifyError::ServedAssetViolation("invalid port in URL".to_owned()))?;
        if port == 0 {
            return Err(VerifyError::ServedAssetViolation(
                "port 0 is invalid in URL".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Strictly extracts `scheme://host[:port]` origin from an `https://` or `http://` URL.
pub fn extract_origin(url: &str) -> Result<String, VerifyError> {
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
    {
        return Err(VerifyError::ServedAssetViolation(
            "URL contains forbidden whitespace, control, or backslash characters".to_owned(),
        ));
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        VerifyError::ServedAssetViolation("invalid URL (missing scheme)".to_owned())
    })?;
    if scheme != "https" && scheme != "http" {
        return Err(VerifyError::ServedAssetViolation(format!(
            "unsupported URL scheme '{scheme}' (expected https or http)"
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    validate_authority(authority)?;
    Ok(format!("{scheme}://{authority}"))
}

fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
    context: &str,
) -> Result<Option<&'a str>, VerifyError> {
    match headers.get(name).map(Vec::as_slice) {
        None | Some([]) => Ok(None),
        Some([only]) => Ok(Some(only.as_str())),
        Some(_) => Err(VerifyError::ServedAssetViolation(format!(
            "{context} sent duplicate '{name}' HTTP headers"
        ))),
    }
}

/// Rejects dangerous navigation, preload, speculation, or report-only headers on `200 OK`
/// audited pages (`Refresh`, `Location`, `Link`, `Speculation-Rules`, `Reporting-Endpoints`,
/// `Content-Security-Policy-Report-Only`) and requires `X-Content-Type-Options: nosniff`.
pub fn audit_page_forbidden_headers(headers: &HeaderMap) -> Result<(), VerifyError> {
    const FORBIDDEN_PAGE_HEADERS: &[&str] = &[
        "refresh",
        "location",
        "link",
        "speculation-rules",
        "reporting-endpoints",
        "content-security-policy-report-only",
    ];
    for &forbidden in FORBIDDEN_PAGE_HEADERS {
        if headers.get(forbidden).is_some_and(|vals| !vals.is_empty()) {
            return Err(VerifyError::ServedAssetViolation(format!(
                "audited page sent forbidden HTTP header '{forbidden}'"
            )));
        }
    }
    let xcto =
        single_header(headers, "x-content-type-options", "checkout page")?.ok_or_else(|| {
            VerifyError::ServedAssetViolation(
                "checkout page missing required X-Content-Type-Options: nosniff header".to_owned(),
            )
        })?;
    if !trim_ascii_ows(xcto).eq_ignore_ascii_case("nosniff") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "checkout page X-Content-Type-Options '{xcto}' must be 'nosniff'"
        )));
    }
    if let Some(xdpc) = single_header(headers, "x-dns-prefetch-control", "checkout page")?
        && !trim_ascii_ows(xdpc).eq_ignore_ascii_case("off")
    {
        return Err(VerifyError::ServedAssetViolation(format!(
            "checkout page X-DNS-Prefetch-Control '{xdpc}' must be 'off'"
        )));
    }
    Ok(())
}

/// Validates audited `<html>` cryptographic dataset attributes (`data-privacy-tier`,
/// `data-tenant-id-hex`, `data-store-slug`) against auditor expectations and returns the exact
/// `/.well-known/sovret-skl.json[?store=<slug>]` URL that `checkout.js`/`portal.js` fetch.
pub fn validate_site_crypto_config(
    origin: &str,
    report: &SiteAuditReport,
    expected_tenant_id_hex: Option<&str>,
    expected_privacy_tier: Option<&str>,
) -> Result<String, VerifyError> {
    if let Some(exp_tier_raw) = expected_privacy_tier {
        let Some((exp_tier, _)) = parse_privacy_tier_exact(exp_tier_raw) else {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "invalid --expected-privacy-tier '{exp_tier_raw}' (expected strict, enhanced, or legacy)"
            )));
        };
        let actual_tier = report.html_privacy_tier.as_deref().ok_or_else(|| {
            VerifyError::HtmlScriptViolation(format!(
                "audited page missing <html> data-privacy-tier (expected '{exp_tier}')"
            ))
        })?;
        if !actual_tier.eq_ignore_ascii_case(exp_tier) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "audited page <html> data-privacy-tier='{actual_tier}' does not match expected '{exp_tier}'"
            )));
        }
    }

    if let Some(exp_tid_raw) = expected_tenant_id_hex {
        if !is_valid_hex_32(exp_tid_raw) {
            return Err(VerifyError::SklVerificationFailed(
                "expected tenant_id_hex must be 32 hex characters".to_owned(),
            ));
        }
        let exp_norm = exp_tid_raw.to_ascii_lowercase();
        let html_tid = report.html_tenant_id_hex.as_deref().ok_or_else(|| {
            VerifyError::HtmlScriptViolation(format!(
                "audited page missing <html> data-tenant-id-hex (expected --tenant-id='{exp_norm}')"
            ))
        })?;
        let actual_norm = html_tid.to_ascii_lowercase();
        if !bool::from(actual_norm.as_bytes().ct_eq(exp_norm.as_bytes())) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "audited page <html> data-tenant-id-hex='{actual_norm}' does not match --tenant-id='{exp_norm}'"
            )));
        }
    }

    if let Some(ref slug) = report.html_store_slug {
        if !is_valid_store_slug(slug) {
            return Err(VerifyError::HtmlScriptViolation(format!(
                "invalid <html> data-store-slug='{slug}'"
            )));
        }
        Ok(format!("{origin}/.well-known/sovret-skl.json?store={slug}"))
    } else {
        Ok(format!("{origin}/.well-known/sovret-skl.json"))
    }
}

fn verify_served_font_asset(
    font_path: &str,
    status: u16,
    headers: &HeaderMap,
    body: &[u8],
    require_immutable_cache: bool,
) -> Result<(), VerifyError> {
    if status != 200 {
        return Err(VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' returned HTTP {status} (expected 200 OK)"
        )));
    }
    if body.is_empty() {
        return Err(VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' returned empty body"
        )));
    }
    let ct = single_header(headers, "content-type", font_path)?.ok_or_else(|| {
        VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' missing required Content-Type header"
        ))
    })?;
    if !trim_ascii_ows(ct).eq_ignore_ascii_case("font/woff2") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' served with unexpected Content-Type '{ct}' (expected 'font/woff2')"
        )));
    }
    let xcto = single_header(headers, "x-content-type-options", font_path)?.ok_or_else(|| {
        VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' missing required X-Content-Type-Options: nosniff header"
        ))
    })?;
    if !trim_ascii_ows(xcto).eq_ignore_ascii_case("nosniff") {
        return Err(VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' X-Content-Type-Options '{xcto}' must be 'nosniff'"
        )));
    }
    let cc_values = headers
        .get("cache-control")
        .filter(|vals| !vals.is_empty())
        .ok_or_else(|| {
            VerifyError::ServedAssetViolation(format!(
                "font asset '{font_path}' missing required Cache-Control header"
            ))
        })?;
    let cc_joined = cc_values.join(", ");
    let mut has_immutable = false;
    for raw_dir in cc_joined.split(',') {
        let dir = trim_ascii_ows(raw_dir).to_ascii_lowercase();
        if dir.is_empty() {
            continue;
        }
        let is_zero_max_age = dir
            .strip_prefix("max-age=")
            .or_else(|| dir.strip_prefix("s-maxage="))
            .is_some_and(|v| v.trim().parse::<u64>().ok() == Some(0));
        if matches!(
            dir.as_str(),
            "no-store" | "no-cache" | "must-revalidate" | "proxy-revalidate" | "private"
        ) || is_zero_max_age
        {
            return Err(VerifyError::ServedAssetViolation(format!(
                "font asset '{font_path}' has non-cacheable Cache-Control directive '{dir}'"
            )));
        }
        if dir == "immutable" {
            has_immutable = true;
        }
    }
    if require_immutable_cache && !has_immutable {
        return Err(VerifyError::ServedAssetViolation(format!(
            "font asset '{font_path}' missing immutable Cache-Control directive"
        )));
    }
    Ok(())
}

/// Performs a live JS-Proof audit against `page_url` using an already Sigstore-verified
/// `manifest`: checks HTTP headers (CSP, strict UTF-8 `Content-Type`, forbidden redirect/preload
/// headers), checkout HTML `<script>` tags + SRI + DOM crypto configuration, fetches and audits
/// external stylesheets and referenced bundled static fonts, and downloads & hashes every declared
/// manifest artifact from the live origin.
pub fn audit_live_site(
    page_url: &str,
    manifest: &ReleaseManifestV1,
    allow_insecure_http: bool,
    require_immutable_cache: bool,
) -> Result<SiteAuditReport, VerifyError> {
    manifest.validate()?;
    let origin = extract_origin(page_url)?;
    let (page_headers, page_bytes) = fetch_bounded(page_url, allow_insecure_http)?;

    audit_page_forbidden_headers(&page_headers)?;

    let page_ct = single_header(&page_headers, "content-type", "checkout page")?;
    audit_page_content_type(page_ct)?;

    let csp_values: Vec<&str> = page_headers
        .get("content-security-policy")
        .map(|vals| vals.iter().map(String::as_str).collect())
        .unwrap_or_default();
    audit_csp_headers(&csp_values)?;

    let html = String::from_utf8(page_bytes).map_err(|_| {
        VerifyError::HtmlScriptViolation("checkout HTML response is not valid UTF-8".to_owned())
    })?;
    let (html_report, mut static_font_face_count, mut static_font_paths) =
        audit_html_page_internal(&html, manifest)?;

    for sheet_path in &html_report.stylesheets {
        let sheet_url = format!("{origin}{sheet_path}");
        let (sheet_headers, sheet_body) = fetch_bounded(&sheet_url, allow_insecure_http)?;
        if let Some(xcto) = single_header(&sheet_headers, "x-content-type-options", sheet_path)?
            && !trim_ascii_ows(xcto).eq_ignore_ascii_case("nosniff")
        {
            return Err(VerifyError::ServedAssetViolation(format!(
                "stylesheet '{sheet_path}' X-Content-Type-Options '{xcto}' must be 'nosniff'"
            )));
        }
        let sheet_ct = single_header(&sheet_headers, "content-type", sheet_path)?;
        audit_stylesheet_response_internal(
            sheet_path,
            sheet_ct,
            &sheet_body,
            &mut static_font_face_count,
            &mut static_font_paths,
        )?;
    }

    let unique_fonts: BTreeSet<String> = static_font_paths.into_iter().collect();
    for font_path in unique_fonts {
        let font_url = format!("{origin}{font_path}");
        let (status, font_headers, font_body) =
            fetch_bounded_with_status(&font_url, allow_insecure_http)?;
        verify_served_font_asset(
            &font_path,
            status,
            &font_headers,
            &font_body,
            require_immutable_cache,
        )?;
    }

    for artifact in &manifest.artifacts {
        let asset_url = format!("{origin}{}", artifact.path);
        let (headers, body) = fetch_bounded(&asset_url, allow_insecure_http)?;
        let ct = single_header(&headers, "content-type", &artifact.path)?;
        let cc_joined = headers.get("cache-control").map(|v| v.join(", "));
        verify_served_artifact(
            artifact,
            ct,
            cc_joined.as_deref(),
            &body,
            require_immutable_cache,
        )?;
    }

    Ok(SiteAuditReport {
        page_url: page_url.to_owned(),
        scripts_verified: html_report.scripts_verified,
        stylesheets_verified: html_report.stylesheets.len(),
        artifacts_verified: manifest.artifacts.len(),
        html_privacy_tier: html_report.html_privacy_tier,
        html_tenant_id_hex: html_report.html_tenant_id_hex,
        html_store_slug: html_report.html_store_slug,
        html_skl_checkpoint_json: html_report.html_skl_checkpoint_json,
    })
}

#[cfg(test)]
mod static_font_face_tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    use crate::manifest::{ToolchainVersions, compute_sha256_hex, compute_sri_sha384};

    use super::*;

    struct TestManifestFixture {
        manifest: ReleaseManifestV1,
        js_bytes: Vec<u8>,
        wasm_bytes: Vec<u8>,
        js_sri: String,
    }

    struct MockLiveFontResponse {
        status: &'static str,
        headers: &'static str,
        body: &'static [u8],
        expected_reqs: usize,
    }

    fn test_manifest() -> Result<TestManifestFixture, VerifyError> {
        let js_bytes = b"export async function init() { return true; }\n".to_vec();
        let wasm_bytes = b"\0asm\x01\0\0\0test".to_vec();
        let js_sri = compute_sri_sha384(&js_bytes);
        let js_art = ManifestArtifact {
            path: "/assets/v0.1.0/sovret_crypto_wasm.js".to_owned(),
            media_type: "text/javascript".to_owned(),
            size_bytes: js_bytes.len() as u64,
            sha256: compute_sha256_hex(&js_bytes),
            sri_sha384: js_sri.clone(),
        };
        let wasm_art = ManifestArtifact {
            path: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm".to_owned(),
            media_type: "application/wasm".to_owned(),
            size_bytes: wasm_bytes.len() as u64,
            sha256: compute_sha256_hex(&wasm_bytes),
            sri_sha384: compute_sri_sha384(&wasm_bytes),
        };
        let manifest = ReleaseManifestV1::build_from_artifacts(
            "0.1.0".to_owned(),
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
            1_795_400_000,
            "sha256:39f68a3e8e3ff425f8945ffa91128e60ff930d53e17fbb5214e95824bdd46f1b".to_owned(),
            ToolchainVersions {
                rustc: "1.97.1".to_owned(),
                wasm_bindgen_cli: "0.2.130".to_owned(),
                binaryen: "version_133".to_owned(),
            },
            vec![js_art, wasm_art],
        )?;
        Ok(TestManifestFixture {
            manifest,
            js_bytes,
            wasm_bytes,
            js_sri,
        })
    }

    #[test]
    fn allows_strict_static_assets_fonts_woff2_and_blocks_all_exfiltration_variants() {
        let valid = "@font-face{font-family:'Barlow Condensed';src:url('/assets/fonts/barlow-condensed-latin-700-normal.woff2') format('woff2');font-weight:700;font-style:normal;font-display:swap;}\n:root{color:#111;}";
        assert!(audit_css_text(valid, "<style>", true).is_ok());

        // All bundled static fonts must pass with their canonical family.
        for &(file, family) in ALLOWED_STATIC_FONTS {
            let css = format!(
                "@font-face{{font-family:'{family}';src:url('/assets/fonts/{file}') format('woff2');font-display:swap;}}"
            );
            assert!(
                audit_css_text(&css, "<style>", true).is_ok(),
                "expected bundled font {file} ({family}) to pass"
            );
        }

        // Inline style attributes must NEVER allow @font-face.
        assert!(audit_css_text(valid, "<div style=...>", false).is_err());

        // unicode-range keystroke exfiltration oracle must fail closed.
        let unicode_oracle = "@font-face{font-family:'Barlow Condensed';src:url('/assets/fonts/barlow-condensed-latin-700-normal.woff2') format('woff2');unicode-range:U+0061;}";
        assert!(audit_css_text(unicode_oracle, "<style>", true).is_err());

        // Query strings, fragments, path traversal, external origins, unallowlisted filenames, and
        // non-/assets/fonts/ paths must fail closed.
        for bad_src in [
            "/assets/fonts/barlow.woff2?leak=1",
            "/assets/fonts/barlow.woff2#frag",
            "/assets/fonts/../secret.woff2",
            "/assets/fonts/.hidden.woff2",
            "/assets/fonts/oracle-0.woff2",
            "/assets/fonts/Inter-Latin-Wght-Normal.woff2",
            "/media/custom.woff2",
            "/theme-assets/mountain/a.woff2",
            "https://evil.example/a.woff2",
        ] {
            let css = format!(
                "@font-face{{font-family:'Barlow Condensed';src:url('{bad_src}') format('woff2');font-weight:700;}}"
            );
            assert!(
                audit_css_text(&css, "<style>", true).is_err(),
                "expected rejection for src={bad_src}"
            );
        }

        // Family/file mismatch (e.g., alias oracle `'Leak0'` or cross-family mismatch) must fail closed.
        for (bad_family, file) in [
            ("Leak0", "inter-latin-wght-normal.woff2"),
            ("Inter", "barlow-condensed-latin-700-normal.woff2"),
        ] {
            let css = format!(
                "@font-face{{font-family:'{bad_family}';src:url('/assets/fonts/{file}') format('woff2');}}"
            );
            assert!(
                audit_css_text(&css, "<style>", true).is_err(),
                "expected rejection for family={bad_family} file={file}"
            );
        }

        // Nested @font-face inside a selector/media rule or trailing url() must fail closed.
        let nested = "@media screen{@font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}}";
        assert!(audit_css_text(nested, "<style>", true).is_err());
        let trailing_url = format!(
            "{valid}\ninput[value^='a']{{background:url('/assets/fonts/inter-latin-wght-normal.woff2');}}"
        );
        assert!(audit_css_text(&trailing_url, "<style>", true).is_err());
    }

    #[test]
    fn handles_massive_whitespace_in_linear_time_without_cpu_dos() {
        let padding = " ".repeat(MAX_AUDIT_BODY_LEN - 256);
        let css = format!(
            "{padding}\n@font-face{{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}}\n:root{{color:#111;}}"
        );
        let started = Instant::now();
        assert!(audit_css_text(&css, "<style>", true).is_ok());
        assert!(
            started.elapsed().as_secs() < 5,
            "CSS audit took {:?} on {} bytes",
            started.elapsed(),
            css.len()
        );

        let all_ws = " \t\n\r".repeat(MAX_AUDIT_BODY_LEN / 4);
        let started_ws = Instant::now();
        assert!(audit_css_text(&all_ws, "<style>", true).is_ok());
        assert!(
            started_ws.elapsed().as_secs() < 5,
            "whitespace CSS audit took {:?}",
            started_ws.elapsed()
        );
    }

    #[test]
    fn enforces_css_comments_strings_brace_depth_and_rule_boundaries() {
        // Comment or string containing unmatched '}' MUST NOT drop brace_depth to 0.
        for bypass in [
            "@media screen { /* } */ @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');} }",
            ".x { content: \"}\"; @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');} }",
            ".x { content: '}'; @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');} }",
            // Non-boundary token splice or non-at-rule prelude before @font-face MUST fail.
            "/@font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}*",
            "div @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
            "body; @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
            // @font-face inside comment or string MUST NOT be stripped (fails closed).
            "/* @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');} */",
            ".x { content: \"@font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}\"; }",
            // Unterminated / multiline strings MUST fail closed.
            ".x { content: \"unclosed; }",
            ".x { content: \"line1\n} @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
        ] {
            assert!(
                audit_css_text(bypass, "<style>", true).is_err(),
                "expected rejection for CSS bypass/malformed case: {bypass}"
            );
        }

        // Comment or string containing '{' or '/*' MUST NOT break legitimate top-level @font-face.
        for valid in [
            "/* { */ @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
            "/* don't desync { */ @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
            ".x { content: \"{\"; } @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
            ".x { content: \"/*\"; } @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
            "@layer base; @font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}",
        ] {
            assert!(
                audit_css_text(valid, "<style>", true).is_ok(),
                "expected valid CSS to pass: {valid}"
            );
        }
    }

    fn run_live_font_audit_server(
        fixture: &TestManifestFixture,
        html_doc: String,
        css_body: Vec<u8>,
        font_resp: &MockLiveFontResponse,
    ) -> Result<SiteAuditReport, VerifyError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| VerifyError::Io(format!("bind failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| VerifyError::Io(format!("local_addr failed: {e}")))?;
        let js_c = fixture.js_bytes.clone();
        let wasm_c = fixture.wasm_bytes.clone();
        let font_status = font_resp.status;
        let font_hdrs = font_resp.headers;
        let font_body = font_resp.body;
        let expected_reqs = font_resp.expected_reqs;
        let server = thread::spawn(move || {
            for _ in 0..expected_reqs {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0_u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status_line, hdrs, body): (&str, String, &[u8]) = match path {
                        "/checkout" => (
                            "200 OK",
                            "Content-Type: text/html; charset=utf-8\r\n\
                             Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'\r\n\
                             X-Content-Type-Options: nosniff\r\n"
                                .to_owned(),
                            html_doc.as_bytes(),
                        ),
                        "/assets/v0.1.0/store.css" => (
                            "200 OK",
                            "Content-Type: text/css; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n"
                                .to_owned(),
                            &css_body,
                        ),
                        "/assets/fonts/inter-latin-wght-normal.woff2" => {
                            (font_status, font_hdrs.to_owned(), font_body)
                        }
                        "/assets/v0.1.0/sovret_crypto_wasm.js" => (
                            "200 OK",
                            "Content-Type: text/javascript; charset=utf-8\r\nCache-Control: public, max-age=31536000, immutable\r\n"
                                .to_owned(),
                            &js_c,
                        ),
                        "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" => (
                            "200 OK",
                            "Content-Type: application/wasm\r\nCache-Control: public, max-age=31536000, immutable\r\n"
                                .to_owned(),
                            &wasm_c,
                        ),
                        _ => (
                            "404 Not Found",
                            "Content-Type: text/plain\r\n".to_owned(),
                            b"not found",
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                }
            }
        });
        let res = audit_live_site(
            &format!("http://{addr}/checkout"),
            &fixture.manifest,
            true,
            true,
        );
        let _ = server.join();
        res
    }

    #[test]
    fn enforces_cumulative_font_face_cap_across_style_tags_and_stylesheets()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = test_manifest()?;
        let one_face = "@font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}";

        // 16 <style> blocks with 1 @font-face each pass; 17th fails cumulatively.
        let ok_styles = format!("<style>{one_face}</style>").repeat(MAX_STATIC_FONT_FACE_BLOCKS);
        let ok_html = format!(
            "<!doctype html><html><head>{ok_styles}\
             <script type=\"module\" src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{}\"></script>\
             </head><body>ok</body></html>",
            fixture.js_sri
        );
        assert!(audit_html_page(&ok_html, &fixture.manifest).is_ok());

        let too_many_styles =
            format!("<style>{one_face}</style>").repeat(MAX_STATIC_FONT_FACE_BLOCKS + 1);
        let bad_html = format!(
            "<!doctype html><html><head>{too_many_styles}\
             <script type=\"module\" src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{}\"></script>\
             </head><body>ok</body></html>",
            fixture.js_sri
        );
        assert!(audit_html_page(&bad_html, &fixture.manifest).is_err());

        // Live audit: cumulative cap across <style> (10) + external stylesheet (7) MUST fail.
        let html_split_cap = format!(
            "<!doctype html><html><head>\
             <style>{}</style>\
             <link rel=\"stylesheet\" href=\"/assets/v0.1.0/store.css\">\
             <script type=\"module\" src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{}\"></script>\
             </head><body>ok</body></html>",
            one_face.repeat(10),
            fixture.js_sri
        );
        let cap_err = run_live_font_audit_server(
            &fixture,
            html_split_cap,
            one_face.repeat(7).into_bytes(),
            &MockLiveFontResponse {
                status: "200 OK",
                headers: "Content-Type: font/woff2\r\nX-Content-Type-Options: nosniff\r\nCache-Control: public, max-age=31536000, immutable\r\n",
                body: b"wOF2mockfont",
                expected_reqs: 2,
            },
        );
        assert!(matches!(cap_err, Err(VerifyError::HtmlScriptViolation(_))));
        Ok(())
    }

    #[test]
    fn verifies_live_font_asset_status_mime_nosniff_and_immutable_cache()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = test_manifest()?;
        let one_face = "@font-face{font-family:'Inter';src:url('/assets/fonts/inter-latin-wght-normal.woff2') format('woff2');}";
        let html_with_font = format!(
            "<!doctype html><html><head>\
             <style>{one_face}</style>\
             <link rel=\"stylesheet\" href=\"/assets/v0.1.0/store.css\">\
             <script type=\"module\" src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{}\"></script>\
             </head><body>ok</body></html>",
            fixture.js_sri
        );

        let ok_res = run_live_font_audit_server(
            &fixture,
            html_with_font.clone(),
            b"body{color:#111}".to_vec(),
            &MockLiveFontResponse {
                status: "200 OK",
                headers: "Content-Type: font/woff2\r\nX-Content-Type-Options: nosniff\r\nCache-Control: public, max-age=31536000, immutable\r\n",
                body: b"wOF2mockfont",
                expected_reqs: 5,
            },
        );
        assert!(
            ok_res.is_ok(),
            "expected valid live font audit to pass: {ok_res:?}"
        );

        for (status, headers, body) in [
            (
                "404 Not Found",
                "Content-Type: text/plain\r\n",
                b"missing".as_slice(),
            ),
            (
                "204 No Content",
                "Content-Type: font/woff2\r\nX-Content-Type-Options: nosniff\r\nCache-Control: public, max-age=31536000, immutable\r\n",
                b"".as_slice(),
            ),
            (
                "200 OK",
                "Content-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\nCache-Control: public, max-age=31536000, immutable\r\n",
                b"wOF2mockfont".as_slice(),
            ),
            (
                "200 OK",
                "Content-Type: font/woff2\r\nCache-Control: public, max-age=31536000, immutable\r\n",
                b"wOF2mockfont".as_slice(),
            ),
            (
                "200 OK",
                "Content-Type: font/woff2\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n",
                b"wOF2mockfont".as_slice(),
            ),
            (
                "200 OK",
                "Content-Type: font/woff2\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store, immutable\r\n",
                b"wOF2mockfont".as_slice(),
            ),
            (
                "200 OK",
                "Content-Type: font/woff2\r\nX-Content-Type-Options: nosniff\r\nCache-Control: public, max-age=300\r\n",
                b"wOF2mockfont".as_slice(),
            ),
        ] {
            let bad_res = run_live_font_audit_server(
                &fixture,
                html_with_font.clone(),
                b"body{color:#111}".to_vec(),
                &MockLiveFontResponse {
                    status,
                    headers,
                    body,
                    expected_reqs: 3,
                },
            );
            assert!(
                bad_res.is_err(),
                "expected live audit failure for font status={status} hdrs={headers:?}"
            );
        }

        Ok(())
    }
}
