#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sovret_crypto_core::VaultRole;
use sovret_verify::{
    DEFAULT_GITHUB_OIDC_ISSUER, DEFAULT_SOVRET_SAN_PREFIX, MAX_AUDIT_BODY_LEN,
    MAX_CHECKPOINT_JSON_LEN, MAX_MANIFEST_JSON_LEN, MAX_SKL_JSON_LEN, ReleaseManifestV1,
    SigstorePolicy, SigstoreTrustRoot, ToolchainVersions, VerifyError, audit_live_site,
    compute_sha256_hex, decrypt_merchant_with_recovery_offline, decrypt_private_password_offline,
    decrypt_private_vip_offline, decrypt_strict_offline, extract_origin, fetch_bounded,
    hash_manifest_artifact, parse_checkpoint_json, parse_envelope_kind, parse_privacy_tier,
    parse_vault_role, run_deterministic_rebuild, validate_site_crypto_config,
    verify_sigstore_bundle, verify_skl_document,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_BUNDLE_FILE_LEN: usize = 4 * 1024 * 1024;
const MAX_TRUST_ROOT_FILE_LEN: usize = 2 * 1024 * 1024;
const MAX_SECRET_INPUT_LEN: usize = 4096;

#[derive(Parser)]
#[command(
    name = "sovret-verify",
    version,
    about = "Independent JS-Proof, Sigstore Rekor v2, SKL, and deterministic WASM rebuild verifier"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Emit a canonical, validated `release-manifest.json` from deterministic build outputs.
    BuildManifest(BuildManifestArgs),
    /// Verify a `release-manifest.json` against a Sigstore Bundle (Fulcio + Rekor v2 + TSA).
    Manifest(ManifestArgs),
    /// Verify a store's append-only `/.well-known/sovret-skl.json` Ed25519 Signed Key List.
    Skl(SklArgs),
    /// Rebuild WASM artifacts from `git_commit` inside the pinned Docker builder and compare hashes.
    Rebuild(RebuildArgs),
    /// End-to-end live site audit: Sigstore Rekor v2 manifest + CSP + HTML scripts + WASM + SKL (+ optional --rebuild).
    Site(SiteArgs),
    /// Offline Strict buyer decryption of an `RCENC` order/message/license or `RCSTR` download (reads Account ID from --secret-file or stdin).
    DecryptStrict(DecryptStrictArgs),
    /// Offline merchant decryption of an `RCENC`/`RCSTR` order/archive using a 24-word BIP-39 Recovery Kit + `RCREC` backup (reads phrase from --secret-file or stdin).
    DecryptRecovery(DecryptRecoveryArgs),
    /// Offline decryption of a password-protected or `#k=...` VIP `RCENC` private product/blog envelope (reads password/fragment from --secret-file or stdin).
    DecryptPrivate(DecryptPrivateArgs),
}

#[derive(clap::Args)]
struct DecryptStrictArgs {
    /// Path to encrypted `.rcenc` or `.rcstr` file.
    #[arg(long)]
    input: PathBuf,
    /// Optional path to write raw decrypted bytes (defaults to sanitized UTF-8 stdout).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Optional file containing the 28-char Crockford Strict Account ID (defaults to stdin).
    #[arg(long)]
    secret_file: Option<PathBuf>,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    resource_id: String,
    #[arg(long, default_value = "order_fulfillment")]
    kind: String,
    #[arg(long, default_value = "strict")]
    privacy_tier: String,
    #[arg(long, default_value_t = 1)]
    schema_version: u16,
    #[arg(long, default_value_t = 1)]
    customer_key_version: u32,
}

#[derive(clap::Args)]
struct DecryptRecoveryArgs {
    /// Path to the store's `RCREC` v1 recovery backup `.rcenc` file.
    #[arg(long)]
    recovery_backup: PathBuf,
    /// Path to encrypted order/archive `.rcenc` or `.rcstr` file.
    #[arg(long)]
    input: PathBuf,
    /// Optional path to write raw decrypted bytes (defaults to sanitized UTF-8 stdout).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Optional file containing the 24-word BIP-39 recovery mnemonic (defaults to stdin).
    #[arg(long)]
    secret_file: Option<PathBuf>,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    resource_id: String,
    #[arg(long, default_value_t = 1)]
    recovery_version: u32,
    #[arg(long, default_value = "org_master")]
    vault_role: String,
    #[arg(long, default_value = "order_fulfillment")]
    kind: String,
    #[arg(long, default_value = "strict")]
    privacy_tier: String,
    #[arg(long, default_value_t = 1)]
    schema_version: u16,
}

#[derive(clap::Args)]
struct DecryptPrivateArgs {
    /// Path to encrypted private product/blog `.rcenc` file.
    #[arg(long)]
    input: PathBuf,
    /// Optional path to write raw decrypted bytes (defaults to sanitized UTF-8 stdout).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Optional file containing unlock password or `#k=...` VIP fragment (defaults to stdin).
    #[arg(long)]
    secret_file: Option<PathBuf>,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    resource_id: String,
    /// Set for VIP `#k=...` decryption; omit for password decryption.
    #[arg(long)]
    vip_group_id: Option<String>,
    #[arg(long, default_value = "enhanced")]
    privacy_tier: String,
    #[arg(long, default_value_t = 1)]
    schema_version: u16,
}

#[derive(clap::Args)]
struct BuildManifestArgs {
    #[arg(long)]
    version: String,
    #[arg(long)]
    git_commit: String,
    #[arg(long)]
    source_date_epoch: u64,
    #[arg(long)]
    builder_digest: String,
    #[arg(long)]
    rustc_version: String,
    #[arg(long)]
    wasm_bindgen_version: String,
    #[arg(long)]
    binaryen_version: String,
    /// Artifact specs formatted as `<url_path>=<media_type>=<local_file>` (repeatable).
    #[arg(long = "artifact", required = true)]
    artifacts: Vec<String>,
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
struct ManifestArgs {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    bundle: PathBuf,
    /// Override the embedded Sigstore Public Good trust root (REQUIRES --unsafe-custom-trust-root).
    #[arg(long)]
    trust_root: Option<PathBuf>,
    /// Explicitly acknowledge replacing the embedded Sigstore Public Good trust root.
    #[arg(long, default_value_t = false)]
    unsafe_custom_trust_root: bool,
    #[arg(long, default_value = DEFAULT_GITHUB_OIDC_ISSUER)]
    expected_issuer: String,
    #[arg(long, default_value = DEFAULT_SOVRET_SAN_PREFIX)]
    expected_san_prefix: String,
}

#[derive(clap::Args)]
struct SklArgs {
    /// Local JSON path or `https://...` URL for `sovret-skl.json`.
    #[arg(long)]
    skl: String,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    pinned_checkpoint: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
}

#[derive(clap::Args)]
struct RebuildArgs {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    repo_dir: PathBuf,
    #[arg(long)]
    builder_image: String,
    #[arg(long)]
    work_dir: PathBuf,
    #[arg(long, default_value_t = false)]
    allow_network: bool,
}

#[derive(clap::Args)]
#[allow(clippy::struct_excessive_bools)]
struct SiteArgs {
    #[arg(long)]
    url: String,
    #[arg(long)]
    tenant_id: Option<String>,
    /// Optional expected store privacy tier (`strict`, `enhanced`, or `legacy`) enforced against `<html>` `data-privacy-tier`.
    #[arg(long)]
    expected_privacy_tier: Option<String>,
    #[arg(long)]
    pinned_checkpoint: Option<PathBuf>,
    /// Override the embedded Sigstore Public Good trust root (REQUIRES --unsafe-custom-trust-root).
    #[arg(long)]
    trust_root: Option<PathBuf>,
    /// Explicitly acknowledge replacing the embedded Sigstore Public Good trust root.
    #[arg(long, default_value_t = false)]
    unsafe_custom_trust_root: bool,
    #[arg(long, default_value = DEFAULT_GITHUB_OIDC_ISSUER)]
    expected_issuer: String,
    #[arg(long, default_value = DEFAULT_SOVRET_SAN_PREFIX)]
    expected_san_prefix: String,
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,
    #[arg(long, default_value_t = false)]
    skip_immutable_cache_check: bool,
    /// Optional deterministic Docker `--rebuild` cross-check against local repo checkout.
    #[arg(long, default_value_t = false)]
    rebuild: bool,
    #[arg(long)]
    repo_dir: Option<PathBuf>,
    #[arg(long)]
    builder_image: Option<String>,
    #[arg(long)]
    work_dir: Option<PathBuf>,
}

/// Reads a local file with an explicit upper bound to prevent unbounded memory allocation.
fn read_file_bounded(
    path: &Path,
    max_len: usize,
    label: &'static str,
) -> Result<Vec<u8>, VerifyError> {
    let file = File::open(path).map_err(|e| VerifyError::Io(format!("{}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    file.take((max_len as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| VerifyError::Io(format!("{}: {e}", path.display())))?;
    if bytes.len() > max_len {
        return Err(VerifyError::InputTooLarge(label));
    }
    Ok(bytes)
}

/// Escapes ASCII control / ANSI escape sequences before printing untrusted remote strings to a terminal.
fn sanitize_terminal_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn load_trust_root(
    path: Option<&Path>,
    allow_unsafe_custom: bool,
) -> Result<SigstoreTrustRoot, VerifyError> {
    if let Some(p) = path {
        if !allow_unsafe_custom {
            return Err(VerifyError::InvalidTrustRoot(
                "--trust-root replaces the embedded Sigstore Public Good trust root and requires --unsafe-custom-trust-root"
                    .to_owned(),
            ));
        }
        let bytes = read_file_bounded(p, MAX_TRUST_ROOT_FILE_LEN, "trusted_root.json")?;
        let fingerprint = compute_sha256_hex(&bytes);
        eprintln!(
            "WARNING: using custom Sigstore trust root '{}' (sha256={fingerprint}) instead of embedded Public Good root",
            sanitize_terminal_str(&p.display().to_string())
        );
        SigstoreTrustRoot::from_json_bytes(&bytes)
    } else {
        if allow_unsafe_custom {
            return Err(VerifyError::InvalidTrustRoot(
                "--unsafe-custom-trust-root requires --trust-root <PATH>".to_owned(),
            ));
        }
        SigstoreTrustRoot::public_good()
    }
}

fn cmd_build_manifest(args: BuildManifestArgs) -> Result<(), VerifyError> {
    let mut parsed_artifacts = Vec::with_capacity(args.artifacts.len());
    for spec in args.artifacts {
        let mut parts = spec.splitn(3, '=');
        let (Some(url_path), Some(media_type), Some(file_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(VerifyError::InvalidManifest(format!(
                "invalid --artifact spec '{spec}' (expected path=media_type=file)"
            )));
        };
        let bytes = read_file_bounded(Path::new(file_path), MAX_AUDIT_BODY_LEN, "artifact file")?;
        parsed_artifacts.push(hash_manifest_artifact(
            url_path.to_owned(),
            media_type.to_owned(),
            &bytes,
        ));
    }
    let manifest = ReleaseManifestV1::build_from_artifacts(
        args.version,
        args.git_commit,
        args.source_date_epoch,
        args.builder_digest,
        ToolchainVersions {
            rustc: args.rustc_version,
            wasm_bindgen_cli: args.wasm_bindgen_version,
            binaryen: args.binaryen_version,
        },
        parsed_artifacts,
    )?;
    let json = manifest.to_canonical_json()?;
    fs::write(&args.out, json.as_bytes())
        .map_err(|e| VerifyError::Io(format!("writing {}: {e}", args.out.display())))?;
    println!(
        "OK: wrote canonical release-manifest.json ({} artifacts) to {}",
        manifest.artifacts.len(),
        args.out.display()
    );
    Ok(())
}

fn cmd_manifest(args: &ManifestArgs) -> Result<(), VerifyError> {
    let manifest_bytes = read_file_bounded(
        &args.manifest,
        MAX_MANIFEST_JSON_LEN,
        "release-manifest.json",
    )?;
    let parsed = ReleaseManifestV1::parse_and_validate(&manifest_bytes)?;
    let bundle_bytes = read_file_bounded(&args.bundle, MAX_BUNDLE_FILE_LEN, "sigstore bundle")?;
    let tr = load_trust_root(args.trust_root.as_deref(), args.unsafe_custom_trust_root)?;
    let policy = SigstorePolicy::for_manifest(
        args.expected_issuer.clone(),
        args.expected_san_prefix.clone(),
        &parsed,
    )?;
    let att = verify_sigstore_bundle(&manifest_bytes, &bundle_bytes, &tr, &policy)?;
    println!(
        "OK: manifest v{} ({}) verified via {} (log_index={}, tree_size={}, ts={}, san={})",
        sanitize_terminal_str(&parsed.release_version),
        sanitize_terminal_str(&parsed.git_commit),
        sanitize_terminal_str(&att.tlog_base_url),
        att.log_index,
        att.tree_size,
        att.verified_timestamp,
        sanitize_terminal_str(&att.san_uri)
    );
    Ok(())
}

fn cmd_skl(args: &SklArgs) -> Result<(), VerifyError> {
    let skl_bytes = if args.skl.starts_with("https://") || args.skl.starts_with("http://") {
        let (_headers, body) = fetch_bounded(&args.skl, args.allow_insecure_http)?;
        body
    } else {
        read_file_bounded(Path::new(&args.skl), MAX_SKL_JSON_LEN, "sovret-skl.json")?
    };
    let cp = match args.pinned_checkpoint {
        Some(ref p) => {
            let raw = read_file_bounded(p, MAX_CHECKPOINT_JSON_LEN, "SKL checkpoint")?;
            Some(parse_checkpoint_json(&raw)?)
        }
        None => None,
    };
    let verified = verify_skl_document(&args.tenant_id, &skl_bytes, cp.as_ref())?;
    println!(
        "OK: SKL verified (latest_seq={}, tip_hash={}, identity_pk={}, org_master_ver={:?})",
        verified.latest_seq(),
        hex::encode(verified.latest_entry_hash()),
        hex::encode(verified.current_identity_pk().to_bytes()),
        verified.active_key(VaultRole::OrgMaster).map(|(v, _)| v),
    );
    Ok(())
}

fn cmd_rebuild(args: &RebuildArgs) -> Result<(), VerifyError> {
    let manifest_bytes = read_file_bounded(
        &args.manifest,
        MAX_MANIFEST_JSON_LEN,
        "release-manifest.json",
    )?;
    let parsed = ReleaseManifestV1::parse_and_validate(&manifest_bytes)?;
    let report = run_deterministic_rebuild(
        &parsed,
        &args.repo_dir,
        &args.builder_image,
        &args.work_dir,
        args.allow_network,
    )?;
    println!(
        "OK: deterministic Docker rebuild of {} verified ({} artifacts match byte-for-byte)",
        sanitize_terminal_str(&report.git_commit),
        report.verified_artifacts
    );
    Ok(())
}

fn cmd_site(args: &SiteArgs) -> Result<(), VerifyError> {
    let origin = extract_origin(&args.url)?;
    let manifest_url = format!("{origin}/.well-known/sovret-manifest.json");
    let bundle_url = format!("{origin}/.well-known/sovret-manifest.sigstore.json");

    let (_m_hdrs, manifest_bytes) = fetch_bounded(&manifest_url, args.allow_insecure_http)?;
    let (_b_hdrs, bundle_bytes) = fetch_bounded(&bundle_url, args.allow_insecure_http)?;
    let manifest = ReleaseManifestV1::parse_and_validate(&manifest_bytes)?;

    let tr = load_trust_root(args.trust_root.as_deref(), args.unsafe_custom_trust_root)?;
    let policy = SigstorePolicy::for_manifest(
        args.expected_issuer.clone(),
        args.expected_san_prefix.clone(),
        &manifest,
    )?;
    let att = verify_sigstore_bundle(&manifest_bytes, &bundle_bytes, &tr, &policy)?;
    let site_report = audit_live_site(
        &args.url,
        &manifest,
        args.allow_insecure_http,
        !args.skip_immutable_cache_check,
    )?;

    let skl_url = validate_site_crypto_config(
        &origin,
        &site_report,
        args.tenant_id.as_deref(),
        args.expected_privacy_tier.as_deref(),
    )?;

    if let Some(ref tid) = args.tenant_id {
        let (_s_hdrs, skl_bytes) = fetch_bounded(&skl_url, args.allow_insecure_http)?;
        let cp = match args.pinned_checkpoint {
            Some(ref p) => {
                let raw = read_file_bounded(p, MAX_CHECKPOINT_JSON_LEN, "SKL checkpoint")?;
                Some(parse_checkpoint_json(&raw)?)
            }
            None => None,
        };
        let skl = verify_skl_document(tid, &skl_bytes, cp.as_ref())?;
        if let Some(ref dom_cp_json) = site_report.html_skl_checkpoint_json {
            let dom_cp = parse_checkpoint_json(dom_cp_json.as_bytes())?;
            let _ = verify_skl_document(tid, &skl_bytes, Some(&dom_cp))?;
        }
        println!(
            "OK: SKL chain verified (latest_seq={}, tip_hash={})",
            skl.latest_seq(),
            hex::encode(skl.latest_entry_hash())
        );
    }

    if args.rebuild {
        let repo = args.repo_dir.as_deref().ok_or_else(|| {
            VerifyError::RebuildVerificationFailed("--rebuild requires --repo-dir".to_owned())
        })?;
        let img = args.builder_image.as_deref().ok_or_else(|| {
            VerifyError::RebuildVerificationFailed("--rebuild requires --builder-image".to_owned())
        })?;
        let work = args.work_dir.as_deref().ok_or_else(|| {
            VerifyError::RebuildVerificationFailed("--rebuild requires --work-dir".to_owned())
        })?;
        let rep = run_deterministic_rebuild(&manifest, repo, img, work, false)?;
        println!(
            "OK: deterministic rebuild matched ({} artifacts)",
            rep.verified_artifacts
        );
    }

    println!(
        "OK: JS-Proof site audit PASSED for {} (manifest v{}, Rekor log_index={}, ts={}, scripts={}, stylesheets={}, assets={})",
        sanitize_terminal_str(&site_report.page_url),
        sanitize_terminal_str(&manifest.release_version),
        att.log_index,
        att.verified_timestamp,
        site_report.scripts_verified.len(),
        site_report.stylesheets_verified,
        site_report.artifacts_verified
    );
    Ok(())
}

fn read_secret_zeroizing(secret_file: Option<&Path>) -> Result<Zeroizing<String>, VerifyError> {
    let mut raw = Zeroizing::new(Vec::new());
    if let Some(p) = secret_file {
        let f = File::open(p).map_err(|e| VerifyError::Io(format!("{}: {e}", p.display())))?;
        f.take((MAX_SECRET_INPUT_LEN as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| VerifyError::Io(format!("{}: {e}", p.display())))?;
    } else {
        io::stdin()
            .take((MAX_SECRET_INPUT_LEN as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| VerifyError::Io(format!("reading secret from stdin: {e}")))?;
    }
    if raw.len() > MAX_SECRET_INPUT_LEN {
        return Err(VerifyError::InputTooLarge("secret input"));
    }
    let s = String::from_utf8(core::mem::take(&mut *raw)).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        VerifyError::DecryptionFailed("secret input must be valid UTF-8".to_owned())
    })?;
    Ok(Zeroizing::new(s))
}

fn write_private_file(path: &Path, plaintext: &[u8]) -> Result<(), VerifyError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| VerifyError::Io(format!("writing {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| VerifyError::Io(format!("chmod 0600 {}: {e}", path.display())))?;
    }
    file.write_all(plaintext)
        .map_err(|e| VerifyError::Io(format!("writing {}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| VerifyError::Io(format!("syncing {}: {e}", path.display())))?;
    Ok(())
}

fn emit_decrypted_output(plaintext: &[u8], out_path: Option<&Path>) -> Result<(), VerifyError> {
    if let Some(p) = out_path {
        write_private_file(p, plaintext)?;
        println!(
            "OK: decrypted {} bytes offline to {}",
            plaintext.len(),
            sanitize_terminal_str(&p.display().to_string())
        );
    } else {
        let text = core::str::from_utf8(plaintext).map_err(|_| {
            VerifyError::DecryptionFailed(
                "decrypted payload is binary; pass --out <FILE> to save safely".to_owned(),
            )
        })?;
        let sanitized = Zeroizing::new(sanitize_terminal_str(text));
        println!("{}", sanitized.as_str());
    }
    Ok(())
}

fn cmd_decrypt_strict(args: &DecryptStrictArgs) -> Result<(), VerifyError> {
    let ct = read_file_bounded(&args.input, MAX_AUDIT_BODY_LEN, "encrypted envelope")?;
    let secret = read_secret_zeroizing(args.secret_file.as_deref())?;
    let kind = parse_envelope_kind(&args.kind)?;
    let tier = parse_privacy_tier(&args.privacy_tier)?;
    let pt = decrypt_strict_offline(
        &ct,
        &secret,
        &args.tenant_id,
        &args.resource_id,
        kind,
        tier,
        args.schema_version,
        args.customer_key_version,
    )?;
    emit_decrypted_output(&pt, args.out.as_deref())
}

fn cmd_decrypt_recovery(args: &DecryptRecoveryArgs) -> Result<(), VerifyError> {
    let backup = read_file_bounded(
        &args.recovery_backup,
        MAX_BUNDLE_FILE_LEN,
        "recovery backup",
    )?;
    let ct = read_file_bounded(&args.input, MAX_AUDIT_BODY_LEN, "encrypted envelope")?;
    let phrase = read_secret_zeroizing(args.secret_file.as_deref())?;
    let role = parse_vault_role(&args.vault_role)?;
    let kind = parse_envelope_kind(&args.kind)?;
    let tier = parse_privacy_tier(&args.privacy_tier)?;
    let pt = decrypt_merchant_with_recovery_offline(
        &backup,
        &phrase,
        args.recovery_version,
        role,
        &ct,
        &args.tenant_id,
        &args.resource_id,
        kind,
        tier,
        args.schema_version,
    )?;
    emit_decrypted_output(&pt, args.out.as_deref())
}

fn cmd_decrypt_private(args: &DecryptPrivateArgs) -> Result<(), VerifyError> {
    let ct = read_file_bounded(&args.input, MAX_AUDIT_BODY_LEN, "encrypted envelope")?;
    let secret = read_secret_zeroizing(args.secret_file.as_deref())?;
    let tier = parse_privacy_tier(&args.privacy_tier)?;
    let pt = if let Some(ref vip_id) = args.vip_group_id {
        decrypt_private_vip_offline(
            &ct,
            vip_id,
            &secret,
            &args.tenant_id,
            &args.resource_id,
            tier,
            args.schema_version,
        )?
    } else {
        decrypt_private_password_offline(
            &ct,
            secret.trim_end_matches(['\r', '\n']),
            &args.tenant_id,
            &args.resource_id,
            tier,
            args.schema_version,
        )?
    };
    emit_decrypted_output(&pt, args.out.as_deref())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::BuildManifest(args) => cmd_build_manifest(args),
        Commands::Manifest(args) => cmd_manifest(&args),
        Commands::Skl(args) => cmd_skl(&args),
        Commands::Rebuild(args) => cmd_rebuild(&args),
        Commands::Site(args) => cmd_site(&args),
        Commands::DecryptStrict(args) => cmd_decrypt_strict(&args),
        Commands::DecryptRecovery(args) => cmd_decrypt_recovery(&args),
        Commands::DecryptPrivate(args) => cmd_decrypt_private(&args),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "VERIFICATION FAILED: {}",
                sanitize_terminal_str(&err.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{emit_decrypted_output, read_secret_zeroizing};
    use sovret_verify::VerifyError;

    #[test]
    fn invalid_utf8_secret_fails_cleanly_and_out_file_uses_mode_0600()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;

        // 1. Invalid UTF-8 secret fails cleanly without panicking.
        let bad_secret_path = tmp.path().join("bad-secret.bin");
        std::fs::write(&bad_secret_path, [0xFF_u8, 0xFE, 0xFD, 0x80])?;
        let err = read_secret_zeroizing(Some(&bad_secret_path));
        assert!(matches!(err, Err(VerifyError::DecryptionFailed(_))));

        // Valid UTF-8 secret succeeds.
        let good_secret_path = tmp.path().join("good-secret.txt");
        std::fs::write(&good_secret_path, b"strict-secret-line\n")?;
        let loaded = read_secret_zeroizing(Some(&good_secret_path))?;
        assert_eq!(loaded.as_str(), "strict-secret-line\n");

        // 2. Binary output without --out is rejected cleanly without cloning into String::from_utf8.
        assert!(matches!(
            emit_decrypted_output(&[0xFF_u8, 0x00, 0xFE], None),
            Err(VerifyError::DecryptionFailed(_))
        ));

        // 3. --out creates file with 0o600 permissions on Unix (and tightens pre-existing 0o644).
        let out_file = tmp.path().join("decrypted-order.json");
        emit_decrypted_output(b"{\"ok\":true}", Some(&out_file))?;
        assert_eq!(std::fs::read(&out_file)?, b"{\"ok\":true}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out_file)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected mode 0600 on --out, got {mode:o}");

            // Pre-existing permissive file must also be tightened to 0600 on overwrite.
            let preexisting = tmp.path().join("preexisting.json");
            std::fs::write(&preexisting, b"old")?;
            std::fs::set_permissions(&preexisting, std::fs::Permissions::from_mode(0o644))?;
            emit_decrypted_output(b"new-secret", Some(&preexisting))?;
            let tightened = std::fs::metadata(&preexisting)?.permissions().mode() & 0o777;
            assert_eq!(tightened, 0o600);
        }

        Ok(())
    }
}
