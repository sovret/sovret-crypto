//! Optional offline CLI decryptor for Strict buyer orders, `RCSTR` digital downloads,
//! private/VIP envelopes, and BIP-39 merchant disaster-recovery backups (`ADR-032`).
//!
//! All secret inputs and decrypted plaintexts stay in `Zeroizing` storage and never make network
//! calls.

use sovret_crypto_core::{
    AEAD_TAG_LEN, Argon2idBudget, EnvelopeContext, EnvelopeKind, MIN_CHUNK_SIZE, PrivacyTier,
    RcstrDecryptor, RecipientCredential, RecipientType, RecoveryMasterSecret, StrictAccountId,
    VaultRole, VipInviteFragment, decrypt, decrypt_private_product_password_with_budget,
    decrypt_private_product_vip_fragment, unwrap_recovery_backup,
};
use zeroize::Zeroizing;

use crate::VerifyError;

/// Upper bound on offline decrypted `RCSTR` plaintext output (`64 MiB`).
pub const MAX_OFFLINE_DECRYPT_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on raw `RCSTR` ciphertext stream length accepted before X-Wing decapsulation.
pub const MAX_OFFLINE_RCSTR_STREAM_BYTES: usize = MAX_OFFLINE_DECRYPT_BYTES
    + (MAX_OFFLINE_DECRYPT_BYTES / (MIN_CHUNK_SIZE as usize) + 1) * AEAD_TAG_LEN
    + 16_384;

fn decode_hex_16(input: &str, label: &str) -> Result<[u8; 16], VerifyError> {
    let trimmed = input.trim();
    if trimmed.len() > 64 {
        return Err(VerifyError::DecryptionFailed(format!(
            "invalid {label} UUID/hex length (expected 32 hex chars)"
        )));
    }
    let compact: String = trimmed.chars().filter(|&c| c != '-').collect();
    if compact.len() != 32 {
        return Err(VerifyError::DecryptionFailed(format!(
            "invalid {label} UUID/hex length (expected 32 hex chars)"
        )));
    }
    let mut out = [0_u8; 16];
    hex::decode_to_slice(&compact, &mut out)
        .map_err(|_| VerifyError::DecryptionFailed(format!("invalid {label} hex")))?;
    Ok(out)
}

/// Parses an `EnvelopeKind` from either integer byte (`1..=6`) or canonical `snake_case` name.
pub fn parse_envelope_kind(raw: &str) -> Result<EnvelopeKind, VerifyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "order_fulfillment" | "fulfillment" => Ok(EnvelopeKind::OrderFulfillment),
        "2" | "order_accounting" | "accounting" => Ok(EnvelopeKind::OrderAccounting),
        "3" | "portal_message" | "portal" | "license" | "digital" => {
            Ok(EnvelopeKind::PortalMessage)
        }
        "4" | "private_product" | "private" | "blog" => Ok(EnvelopeKind::PrivateProduct),
        "5" | "staff_key_wrap" => Ok(EnvelopeKind::StaffKeyWrap),
        "6" | "recovery_backup" => Ok(EnvelopeKind::RecoveryBackup),
        other => Err(VerifyError::DecryptionFailed(format!(
            "unknown envelope kind '{other}'"
        ))),
    }
}

/// Parses a `PrivacyTier` from either integer (`1..=3`) or canonical name (`legacy|enhanced|strict`).
pub fn parse_privacy_tier(raw: &str) -> Result<PrivacyTier, VerifyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "legacy" => Ok(PrivacyTier::Legacy),
        "2" | "enhanced" => Ok(PrivacyTier::Enhanced),
        "3" | "strict" => Ok(PrivacyTier::Strict),
        other => Err(VerifyError::DecryptionFailed(format!(
            "unknown privacy tier '{other}'"
        ))),
    }
}

/// Parses a `VaultRole` from integer (`1..=3`) or canonical name (`org_master|fulfillment|accounting`).
pub fn parse_vault_role(raw: &str) -> Result<VaultRole, VerifyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "org_master" | "master" => Ok(VaultRole::OrgMaster),
        "2" | "fulfillment" => Ok(VaultRole::Fulfillment),
        "3" | "accounting" => Ok(VaultRole::Accounting),
        other => Err(VerifyError::DecryptionFailed(format!(
            "unknown vault role '{other}'"
        ))),
    }
}

/// Decrypts an `RCSTR` v1 byte stream in memory with strict final-chunk authentication and upper
/// output size bound (`MAX_OFFLINE_DECRYPT_BYTES`).
pub fn decrypt_rcstr_bytes(
    stream_bytes: &[u8],
    ctx: &EnvelopeContext,
    credential: &RecipientCredential<'_>,
) -> Result<Zeroizing<Vec<u8>>, VerifyError> {
    if stream_bytes.len() > MAX_OFFLINE_RCSTR_STREAM_BYTES {
        return Err(VerifyError::InputTooLarge("RCSTR ciphertext stream"));
    }
    let (mut dec, header_len) = RcstrDecryptor::new(stream_bytes, ctx, credential)
        .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    let body = &stream_bytes[header_len..];
    if body.is_empty() {
        return Err(VerifyError::DecryptionFailed(
            "RCSTR stream missing encrypted chunks".to_owned(),
        ));
    }

    let ct_chunk_len = dec.ciphertext_chunk_len();
    let pt_chunk_len = ct_chunk_len
        .checked_sub(AEAD_TAG_LEN)
        .ok_or_else(|| VerifyError::DecryptionFailed("invalid RCSTR chunk size".to_owned()))?;
    let full_chunks = body.len() / ct_chunk_len;
    let rem = body.len() % ct_chunk_len;
    if rem != 0 && rem < AEAD_TAG_LEN {
        return Err(VerifyError::DecryptionFailed(
            "RCSTR final chunk shorter than AEAD tag".to_owned(),
        ));
    }
    let expected_pt_len = if rem == 0 {
        full_chunks.checked_mul(pt_chunk_len)
    } else {
        full_chunks
            .checked_mul(pt_chunk_len)
            .and_then(|v| v.checked_add(rem - AEAD_TAG_LEN))
    }
    .ok_or(VerifyError::InputTooLarge("decrypted RCSTR plaintext"))?;
    if expected_pt_len > MAX_OFFLINE_DECRYPT_BYTES {
        return Err(VerifyError::InputTooLarge("decrypted RCSTR plaintext"));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(expected_pt_len));
    let mut offset = 0_usize;

    while offset < body.len() {
        let remaining = body.len() - offset;
        let is_final = remaining <= ct_chunk_len;
        let take = if is_final { remaining } else { ct_chunk_len };
        let chunk_pt = dec
            .decrypt_chunk(&body[offset..offset + take], is_final)
            .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
        out.extend_from_slice(&chunk_pt);
        offset += take;
    }

    if !dec.is_finished() {
        return Err(VerifyError::DecryptionFailed(
            "RCSTR stream terminated without authenticated final chunk".to_owned(),
        ));
    }
    Ok(out)
}

/// Decrypts a Strict buyer `RCENC` or `RCSTR` envelope offline using their 28-char Crockford
/// Strict Account ID (auto-detects `RCSTR` vs `RCENC` magic).
#[allow(clippy::too_many_arguments)]
pub fn decrypt_strict_offline(
    ciphertext: &[u8],
    account_id: &str,
    tenant_id_hex: &str,
    resource_id_hex: &str,
    kind: EnvelopeKind,
    privacy_tier: PrivacyTier,
    schema_version: u16,
    customer_key_version: u32,
) -> Result<Zeroizing<Vec<u8>>, VerifyError> {
    let tenant_id = decode_hex_16(tenant_id_hex, "tenant_id")?;
    let resource_id = decode_hex_16(resource_id_hex, "resource_id")?;
    let id = StrictAccountId::parse(account_id.trim())
        .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    let vault = id
        .derive_vault(&tenant_id)
        .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    let ctx = EnvelopeContext {
        envelope_kind: kind,
        tenant_id,
        resource_id,
        privacy_tier,
        schema_version,
    };
    let cred = vault.recipient_credential(customer_key_version);
    if ciphertext.starts_with(b"RCSTR") {
        decrypt_rcstr_bytes(ciphertext, &ctx, &cred)
    } else {
        let dec = decrypt(ciphertext, &ctx, &cred)
            .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
        Ok(dec.plaintext)
    }
}

/// Offline merchant decryption of an `RCENC` or `RCSTR` order/archive using a 24-word BIP-39
/// Recovery Kit phrase and the store's `RCREC` v1 recovery backup envelope (zero Admin/cloud needed).
#[allow(clippy::too_many_arguments)]
pub fn decrypt_merchant_with_recovery_offline(
    recovery_backup_rcenc: &[u8],
    bip39_phrase: &str,
    recovery_version: u32,
    vault_role: VaultRole,
    ciphertext: &[u8],
    tenant_id_hex: &str,
    resource_id_hex: &str,
    kind: EnvelopeKind,
    privacy_tier: PrivacyTier,
    schema_version: u16,
) -> Result<Zeroizing<Vec<u8>>, VerifyError> {
    let tenant_id = decode_hex_16(tenant_id_hex, "tenant_id")?;
    let resource_id = decode_hex_16(resource_id_hex, "resource_id")?;
    let secret = RecoveryMasterSecret::from_mnemonic(bip39_phrase.trim())
        .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    let bundle = unwrap_recovery_backup(
        recovery_backup_rcenc,
        &secret,
        &tenant_id,
        privacy_tier,
        recovery_version,
    )
    .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    let role_key = bundle.org_key_for_role(vault_role).ok_or_else(|| {
        VerifyError::DecryptionFailed(format!(
            "recovery backup does not contain role {vault_role:?}"
        ))
    })?;
    let key_id = role_key.xwing_secret().public_key().key_id();
    let cred = RecipientCredential::XWing {
        recipient_type: RecipientType::XWingOrgKey,
        key_id,
        key_version: role_key.key_version(),
        secret_key: role_key.xwing_secret(),
    };
    let ctx = EnvelopeContext {
        envelope_kind: kind,
        tenant_id,
        resource_id,
        privacy_tier,
        schema_version,
    };
    if ciphertext.starts_with(b"RCSTR") {
        decrypt_rcstr_bytes(ciphertext, &ctx, &cred)
    } else {
        let dec = decrypt(ciphertext, &ctx, &cred)
            .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
        Ok(dec.plaintext)
    }
}

/// Offline decryption of a password-protected Private Product or Private Blog `RCENC` envelope.
pub fn decrypt_private_password_offline(
    ciphertext: &[u8],
    password: &str,
    tenant_id_hex: &str,
    resource_id_hex: &str,
    privacy_tier: PrivacyTier,
    schema_version: u16,
) -> Result<Zeroizing<Vec<u8>>, VerifyError> {
    let tenant_id = decode_hex_16(tenant_id_hex, "tenant_id")?;
    let resource_id = decode_hex_16(resource_id_hex, "resource_id")?;
    let ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::PrivateProduct,
        tenant_id,
        resource_id,
        privacy_tier,
        schema_version,
    };
    let dec = decrypt_private_product_password_with_budget(
        ciphertext,
        &ctx,
        password.as_bytes(),
        Argon2idBudget::PROTOCOL_MAX,
    )
    .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    Ok(dec.plaintext)
}

/// Offline decryption of a VIP `#k=...` Private Product or Private Blog `RCENC` envelope.
pub fn decrypt_private_vip_offline(
    ciphertext: &[u8],
    vip_group_id_hex: &str,
    url_fragment: &str,
    tenant_id_hex: &str,
    resource_id_hex: &str,
    privacy_tier: PrivacyTier,
    schema_version: u16,
) -> Result<Zeroizing<Vec<u8>>, VerifyError> {
    let tenant_id = decode_hex_16(tenant_id_hex, "tenant_id")?;
    let resource_id = decode_hex_16(resource_id_hex, "resource_id")?;
    let vip_group_id = decode_hex_16(vip_group_id_hex, "vip_group_id")?;
    let ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::PrivateProduct,
        tenant_id,
        resource_id,
        privacy_tier,
        schema_version,
    };
    let frag = VipInviteFragment::parse_url_fragment(url_fragment.trim())
        .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    let dec = decrypt_private_product_vip_fragment(ciphertext, &ctx, vip_group_id, &frag)
        .map_err(|e| VerifyError::DecryptionFailed(e.to_string()))?;
    Ok(dec.plaintext)
}
