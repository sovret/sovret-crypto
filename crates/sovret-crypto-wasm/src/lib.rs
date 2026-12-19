#![forbid(unsafe_code)]

//! Browser WASM cryptographic bridge for `sovret-crypto-core`.
//!
//! # Feature Split (Buyer Default vs `admin-tools`)
//! Default builds expose ONLY the minimal storefront buyer surface (Mullvad Strict Account IDs,
//! SKL verification, X-Wing/RCENC checkout & portal encryption/decryption, RCSTR digital file
//! decryption, Private Product/VIP unlock, and `wipe_bytes`). Merchant/admin-only WASM exports
//! (BIP-39 recovery mnemonics/wordlist, Shamir secret sharing, Ed25519 SKL signing, staff key
//! wrapping, and merchant encryption/org-key decryption helpers) are gated behind the opt-in
//! `admin-tools` Cargo feature so storefront shoppers never download unused admin code.
//!
//! # WASM/JS Memory Boundary Contract
//! All secret material inside Rust/WASM is held in `ZeroizeOnDrop` / `Zeroizing` storage and
//! wiped before deallocation. In addition, the built `sovret_crypto_wasm.js` glue zeroes every
//! WASM linear-memory return/argument slice via `zeroAndFreeWasm0` before `__wbindgen_free`
//! releases it back to `dlmalloc`. Once a return value crosses the `wasm-bindgen` FFI boundary
//! into JavaScript, Rust can no longer control its JS-heap lifetime:
//! - Prefer binary `Uint8Array`-returning functions (`derive_strict_auth_secret`,
//!   `generate_strict_account_id_bytes`, `generate_recovery_mnemonic_bytes`,
//!   `combine_shamir_shares_to_mnemonic_bytes`, and all `decrypt_*` functions) over immutable
//!   JS strings whenever possible.
//! - JavaScript callers **MUST** wipe every returned secret `Uint8Array` as soon as it is no
//!   longer needed by calling [`wipe_bytes`] (or `buf.fill(0)`).

use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

fn unwrap_zeroizing_string(mut z: zeroize::Zeroizing<String>) -> String {
    core::mem::take(&mut *z)
}

fn unwrap_zeroizing_vec(mut z: zeroize::Zeroizing<Vec<u8>>) -> Vec<u8> {
    core::mem::take(&mut *z)
}

pub use api::MAX_RCSTR_WASM_BYTES;

pub mod api {
    use std::collections::{BTreeMap, BTreeSet};
    use std::convert::Infallible;
    use std::sync::Mutex;

    use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
    use opaque_ke::rand::rand_core::{TryCryptoRng, TryRng};
    use opaque_ke::{
        CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
        TripleDh,
    };
    use serde::de::DeserializeSeed;
    use serde::{Deserialize, Serialize};
    use sovret_crypto_core::{
        AEAD_TAG_LEN, Argon2idBudget, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
        Ed25519VerifyingKey, EnvelopeContext, EnvelopeFlags, EnvelopeKind, MAX_RECIPIENTS,
        MAX_SKL_ENTRIES, MIN_CHUNK_SIZE, PrivacyTier, RCENC_FORMAT_VERSION_V1,
        RCSTR_FORMAT_VERSION_V1, RcstrDecryptor, RecipientCredential, RecipientSpec, RecipientType,
        SHAMIR_SHARE_VERSION_V1, SKL_ENTRY_VERSION_V1, STAFF_GRANT_VERSION_V1, SklCheckpoint,
        SklEntryV1, StrictAccountId, SymmetricKey, VIP_KEY_WRAP_MAGIC, VIP_KEY_WRAP_PAYLOAD_LEN,
        VIP_KEY_WRAP_VERSION_V1, VaultRole, VipInviteFragment, XWING_PUBLIC_KEY_LEN,
        XWING_SECRET_SEED_LEN, XWingPublicKey, XWingSecretKey,
        decrypt_private_product_password_with_budget, decrypt_private_product_vip,
        decrypt_private_product_vip_fragment, encrypt, is_reserved_key_wrap_domain,
        unwrap_vip_group_key_versioned, verify_skl_chain,
    };
    #[cfg(feature = "admin-tools")]
    use sovret_crypto_core::{
        Argon2idParams, DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST,
        DEFAULT_CHUNK_SIZE, ED25519_SECRET_SEED_LEN, Ed25519SigningKey, MAX_SHAMIR_SHARES,
        OrgKeyBackupEntry, ParsedRecipientSlot, RCSTR_FIXED_HEADER_LEN, RCSTR_MAGIC,
        RECOVERY_BACKUP_MAX_KEYS, RecoveryMasterSecret, STAFF_GRANT_WIRE_LEN, ShamirShare,
        StaffGrantV1, combine_recovery_shares, encrypt_private_product_password,
        encrypt_private_product_vip, encrypt_stream, parse_envelope, parse_envelope_prefix,
        split_recovery_secret, unwrap_recovery_backup, unwrap_staff_org_key, wrap_recovery_backup,
        wrap_staff_org_key, wrap_vip_group_key,
    };
    use subtle::ConstantTimeEq;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    /// Upper bound on small JSON control payloads (recipients, checkpoints, Shamir share arrays).
    const MAX_CONTROL_JSON_LEN: usize = 64 * 1024;
    /// Upper bound on `/.well-known/sovret-skl.json` payloads (`16 MiB` covers `4,096` entries).
    const MAX_SKL_JSON_LEN: usize = 16 * 1024 * 1024;
    /// Maximum JSON nesting depth accepted by the duplicate-key validator.
    const MAX_JSON_DEPTH: usize = 64;
    /// Upper bound on hex-encoded single-recipient `RCSKW` staff key wrap envelopes (`~2.6 KiB` hex).
    #[cfg(feature = "admin-tools")]
    const MAX_STAFF_WRAP_HEX_LEN: usize = 8 * 1024;
    /// Upper bound on hex-encoded `RCREC` recovery backup blobs (`<= 638` hex chars).
    #[cfg(feature = "admin-tools")]
    const MAX_RECOVERY_BLOB_HEX_LEN: usize = 2 * 1024;

    /// Rejects duplicate keys anywhere inside a JSON document (including Unicode-escaped duplicates
    /// such as `"\u0073eq"` vs `"seq"`) and trailing non-whitespace bytes.
    fn reject_duplicate_json_keys(raw: &str) -> Result<(), String> {
        struct NoDupValue {
            depth: usize,
        }

        impl<'de> DeserializeSeed<'de> for NoDupValue {
            type Value = ();

            fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                deserializer.deserialize_any(NoDupVisitor { depth: self.depth })
            }
        }

        struct NoDupVisitor {
            depth: usize,
        }

        impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
            type Value = ();

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, _: bool) -> Result<(), E> {
                Ok(())
            }
            fn visit_i64<E>(self, _: i64) -> Result<(), E> {
                Ok(())
            }
            fn visit_u64<E>(self, _: u64) -> Result<(), E> {
                Ok(())
            }
            fn visit_f64<E>(self, _: f64) -> Result<(), E> {
                Ok(())
            }
            fn visit_str<E>(self, _: &str) -> Result<(), E> {
                Ok(())
            }
            fn visit_unit<E>(self) -> Result<(), E> {
                Ok(())
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                if self.depth >= MAX_JSON_DEPTH {
                    return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
                }
                while seq
                    .next_element_seed(NoDupValue {
                        depth: self.depth + 1,
                    })?
                    .is_some()
                {}
                Ok(())
            }

            fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                if self.depth >= MAX_JSON_DEPTH {
                    return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
                }
                let mut seen = BTreeSet::<String>::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key) {
                        return Err(serde::de::Error::custom("duplicate JSON object key"));
                    }
                    map.next_value_seed(NoDupValue {
                        depth: self.depth + 1,
                    })?;
                }
                Ok(())
            }
        }

        let mut de = serde_json::Deserializer::from_str(raw);
        NoDupValue { depth: 0 }
            .deserialize(&mut de)
            .map_err(|e| format!("invalid JSON: {e}"))?;
        de.end().map_err(|e| format!("invalid JSON: {e}"))?;
        Ok(())
    }

    #[derive(Serialize)]
    #[allow(clippy::struct_field_names)]
    struct ProtocolInfo {
        rcenc_version: u8,
        rcstr_version: u8,
        skl_version: u8,
        staff_grant_version: u8,
        shamir_version: u8,
    }

    /// Public Strict session metadata (deliberately excludes OPAQUE `auth_secret`; callers must
    /// obtain the 32-byte secret separately via [`derive_strict_auth_secret`] as a wipeable buffer).
    #[derive(Serialize)]
    #[allow(clippy::struct_field_names)]
    struct StrictSessionInfo {
        auth_lookup_id_hex: String,
        xwing_public_key_hex: String,
        xwing_key_id_hex: String,
        ed25519_public_key_hex: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct XWingRecipientJson {
        recipient_type: u8,
        key_id_hex: String,
        key_version: u32,
        xwing_public_key_hex: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SklDocumentJson {
        entries: Vec<SklEntryJson>,
        #[serde(default)]
        latest_checkpoint: Option<SklCheckpointJson>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SklEntryJson {
        tenant_id_hex: String,
        seq: u64,
        vault_role: u8,
        key_version: u32,
        xwing_pk_hex: String,
        identity_ed25519_pk_hex: String,
        issued_at_unix: u64,
        prev_entry_hash_hex: String,
        signature_hex: String,
        #[serde(default)]
        rotation_cross_signature_hex: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SklCheckpointJson {
        seq: u64,
        entry_hash_hex: String,
        identity_ed25519_pk_hex: String,
    }

    #[derive(Serialize)]
    struct ActiveRoleKeyJson {
        key_version: u32,
        key_id_hex: String,
        xwing_pk_hex: String,
    }

    #[derive(Serialize)]
    struct VerifiedSklSummaryJson {
        tenant_id_hex: String,
        latest_seq: u64,
        latest_entry_hash_hex: String,
        current_identity_pk_hex: String,
        org_master: Option<ActiveRoleKeyJson>,
        fulfillment: Option<ActiveRoleKeyJson>,
        accounting: Option<ActiveRoleKeyJson>,
    }

    #[derive(Serialize)]
    struct VipFragmentInfoJson {
        key_version: u32,
        key_id_hex: String,
        xwing_public_key_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    struct ShamirShareOutputJson {
        share_index: u8,
        split_id_hex: String,
        commitment_sha256_hex: String,
        share_wire_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    #[allow(clippy::struct_field_names)]
    struct StaffKeypairJson {
        xwing_seed_hex: String,
        xwing_public_key_hex: String,
        xwing_key_id_hex: String,
        ed25519_seed_hex: String,
        ed25519_public_key_hex: String,
        ed25519_key_id_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExpectedContextJson {
        tenant_id_hex: String,
        resource_id_hex: String,
        envelope_kind: u8,
        privacy_tier: u8,
        schema_version: u16,
        #[serde(default)]
        key_version: Option<u32>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RcstrEncryptContextJson {
        tenant_id_hex: String,
        resource_id_hex: String,
        envelope_kind: u8,
        privacy_tier: u8,
        schema_version: u16,
        #[serde(default)]
        chunk_size: Option<u32>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PrivateProductPasswordContextJson {
        tenant_id_hex: String,
        resource_id_hex: String,
        privacy_tier: u8,
        schema_version: u16,
        #[serde(default)]
        envelope_kind: Option<u8>,
        #[serde(default)]
        password_version: Option<u32>,
        #[serde(default)]
        argon2_m_cost_kib: Option<u32>,
        #[serde(default)]
        argon2_t_cost: Option<u32>,
        #[serde(default)]
        argon2_p_cost: Option<u32>,
        #[serde(default)]
        additional_recipients: Vec<XWingRecipientJson>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PrivateProductVipContextJson {
        tenant_id_hex: String,
        resource_id_hex: String,
        privacy_tier: u8,
        schema_version: u16,
        #[serde(default)]
        envelope_kind: Option<u8>,
        #[serde(default)]
        additional_recipients: Vec<XWingRecipientJson>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct SignSklEntryRequestJson {
        tenant_id_hex: String,
        vault_role: u8,
        #[serde(default)]
        key_version: Option<u32>,
        xwing_pk_hex: String,
        identity_ed25519_seed_hex: String,
        issued_at_unix: u64,
        #[serde(default)]
        #[zeroize(skip)]
        prev_entry: Option<SklEntryJson>,
        #[serde(default)]
        prev_identity_ed25519_seed_hex: Option<String>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct WrapStaffOrgKeyRequestJson {
        tenant_id_hex: String,
        privacy_tier: u8,
        vault_role: u8,
        store_key_ver: u32,
        org_xwing_seed_hex: String,
        target_staff_id_hex: String,
        target_staff_key_version: u32,
        target_staff_xwing_pk_hex: String,
        issued_at_unix: u64,
        grantor_staff_id_hex: String,
        grantor_ed25519_seed_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize)]
    #[allow(clippy::struct_field_names)]
    struct WrapStaffOrgKeyResponseJson {
        grant_wire_hex: String,
        grant_signature_hex: String,
        target_staff_xwing_pk_hash_hex: String,
        wrapped_key_envelope_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct UnwrapStaffOrgKeyRequestJson {
        grant_wire_hex: String,
        wrapped_key_envelope_hex: String,
        grantor_ed25519_pk_hex: String,
        expected_grantor_staff_id_hex: String,
        expected_tenant_id_hex: String,
        privacy_tier: u8,
        expected_vault_role: u8,
        expected_store_key_ver: u32,
        expected_target_staff_id_hex: String,
        target_staff_key_version: u32,
        target_staff_xwing_seed_hex: String,
        expected_org_pk_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    struct UnwrapStaffOrgKeyResponseJson {
        org_xwing_seed_hex: String,
        org_xwing_public_key_hex: String,
        org_xwing_key_id_hex: String,
        vault_role: u8,
        store_key_ver: u32,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct WrapRecoveryBackupOrgKeyJson {
        vault_role: u8,
        key_version: u32,
        xwing_seed_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct WrapRecoveryBackupRequestJson {
        mnemonic: String,
        tenant_id_hex: String,
        privacy_tier: u8,
        recovery_version: u32,
        store_identity_ed25519_seed_hex: String,
        org_keys: Vec<WrapRecoveryBackupOrgKeyJson>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize)]
    struct WrapRecoveryBackupResponseJson {
        blob_hex: String,
        tenant_id_hex: String,
        recovery_version: u32,
        privacy_tier: u8,
        store_identity_ed25519_pk_hex: String,
        org_public_key_hex: String,
        org_key_id_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    struct RecoveredOrgKeyJson {
        vault_role: u8,
        key_version: u32,
        xwing_seed_hex: String,
        xwing_public_key_hex: String,
        xwing_key_id_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    struct UnwrapRecoveryBackupResponseJson {
        tenant_id_hex: String,
        recovery_version: u32,
        org_seed_hex: String,
        org_public_key_hex: String,
        org_key_id_hex: String,
        store_identity_ed25519_seed_hex: String,
        org_keys: Vec<RecoveredOrgKeyJson>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct WrapVipGroupKeyRequestJson {
        tenant_id_hex: String,
        vip_group_id_hex: String,
        group_key_version: u32,
        privacy_tier: u8,
        vip_group_seed_hex: String,
        #[zeroize(skip)]
        recipients: Vec<XWingRecipientJson>,
    }

    #[cfg(feature = "admin-tools")]
    #[derive(Serialize)]
    struct WrapVipGroupKeyResponseJson {
        wrapped_envelope_hex: String,
        vip_group_id_hex: String,
        group_key_version: u32,
        vip_group_public_key_hex: String,
        vip_group_key_id_hex: String,
    }

    #[cfg(feature = "admin-tools")]
    struct ZeroizingStringVec(Vec<String>);

    #[cfg(feature = "admin-tools")]
    impl Drop for ZeroizingStringVec {
        fn drop(&mut self) {
            for s in &mut self.0 {
                s.zeroize();
            }
        }
    }

    fn decode_hex_exact<const N: usize>(input: &str, label: &str) -> Result<[u8; N], String> {
        if input.len() != N * 2 {
            return Err(format!("invalid {label} hex length"));
        }
        let mut out = [0_u8; N];
        hex::decode_to_slice(input, &mut out).map_err(|_| format!("invalid {label} hex"))?;
        Ok(out)
    }

    #[cfg(feature = "admin-tools")]
    fn decode_hex_secret_exact<const N: usize>(
        input: &str,
        label: &str,
    ) -> Result<Zeroizing<[u8; N]>, String> {
        if input.len() != N * 2 {
            return Err(format!("invalid {label} hex length"));
        }
        let mut out = Zeroizing::new([0_u8; N]);
        hex::decode_to_slice(input, out.as_mut()).map_err(|_| format!("invalid {label} hex"))?;
        Ok(out)
    }

    fn is_all_zero_secret(bytes: &[u8]) -> bool {
        bytes.iter().fold(0_u8, |acc, &b| acc | b) == 0
    }

    fn decode_hex_vec(input: &str, expected_len: usize, label: &str) -> Result<Vec<u8>, String> {
        if input.len() != expected_len * 2 {
            return Err(format!("invalid {label} hex length"));
        }
        hex::decode(input).map_err(|_| format!("invalid {label} hex"))
    }

    #[cfg(feature = "admin-tools")]
    fn decode_bounded_hex(input: &str, max_hex_len: usize, label: &str) -> Result<Vec<u8>, String> {
        if input.is_empty() || input.len() > max_hex_len || !input.len().is_multiple_of(2) {
            return Err(format!("invalid {label} hex length"));
        }
        hex::decode(input).map_err(|_| format!("invalid {label} hex"))
    }

    fn parse_control_json<T: for<'de> Deserialize<'de>>(
        raw: &str,
        label: &str,
    ) -> Result<T, String> {
        if raw.len() > MAX_CONTROL_JSON_LEN {
            return Err(format!("{label} JSON exceeds size limit"));
        }
        reject_duplicate_json_keys(raw)?;
        serde_json::from_str(raw).map_err(|_| format!("invalid {label} JSON"))
    }

    fn parse_envelope_context(
        tenant_id_hex: &str,
        resource_id_hex: &str,
        envelope_kind: u8,
        privacy_tier: u8,
        schema_version: u16,
    ) -> Result<EnvelopeContext, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let resource_id = decode_hex_exact::<16>(resource_id_hex, "resource_id")?;
        let kind = EnvelopeKind::from_u8(envelope_kind).map_err(|e| e.to_string())?;
        let tier = PrivacyTier::from_u8(privacy_tier).map_err(|e| e.to_string())?;
        Ok(EnvelopeContext {
            envelope_kind: kind,
            tenant_id,
            resource_id,
            privacy_tier: tier,
            schema_version,
        })
    }

    type ParsedXWingRecipient = (RecipientType, [u8; 16], u32, XWingPublicKey);

    fn parse_xwing_recipient_items(
        raw_recipients: &[XWingRecipientJson],
        min_count: usize,
        max_count: usize,
    ) -> Result<Vec<ParsedXWingRecipient>, String> {
        if raw_recipients.len() < min_count || raw_recipients.len() > max_count {
            return Err(format!("recipient count must be {min_count}..={max_count}"));
        }
        let mut parsed_keys = Vec::with_capacity(raw_recipients.len());
        for item in raw_recipients {
            let rtype = RecipientType::from_u8(item.recipient_type).map_err(|e| e.to_string())?;
            if !rtype.is_xwing() {
                return Err(String::from(
                    "recipient_type must be an X-Wing type (1..=4)",
                ));
            }
            let key_id = decode_hex_exact::<16>(&item.key_id_hex, "key_id")?;
            let pk_bytes = decode_hex_vec(
                &item.xwing_public_key_hex,
                XWING_PUBLIC_KEY_LEN,
                "xwing_public_key",
            )?;
            let pk = XWingPublicKey::from_bytes(&pk_bytes).map_err(|e| e.to_string())?;
            parsed_keys.push((rtype, key_id, item.key_version, pk));
        }
        Ok(parsed_keys)
    }

    fn build_xwing_specs(parsed_keys: &[ParsedXWingRecipient]) -> Vec<RecipientSpec<'_>> {
        parsed_keys
            .iter()
            .map(|(rtype, key_id, ver, pk)| RecipientSpec::XWing {
                recipient_type: *rtype,
                key_id: *key_id,
                key_version: *ver,
                public_key: pk,
            })
            .collect()
    }

    #[cfg(feature = "admin-tools")]
    fn resolve_org_slot_key_version(
        slots: &[ParsedRecipientSlot<'_>],
        org_key_id: &[u8; 16],
        explicit_version: Option<u32>,
    ) -> Result<u32, String> {
        if let Some(ver) = explicit_version {
            if ver == 0 {
                return Err(String::from("invalid key_version: must be >= 1"));
            }
            return Ok(ver);
        }
        let mut matched: Option<u32> = None;
        for slot in slots {
            if slot.recipient_type == RecipientType::XWingOrgKey && slot.key_id == *org_key_id {
                if matched.is_some() {
                    return Err(String::from("ambiguous org recipient slot"));
                }
                matched = Some(slot.key_version);
            }
        }
        let ver = matched.ok_or_else(|| String::from("org recipient slot not found"))?;
        if ver == 0 {
            return Err(String::from("invalid key_version: must be >= 1"));
        }
        Ok(ver)
    }

    fn parse_skl_entry_json(raw: &SklEntryJson) -> Result<SklEntryV1, String> {
        let entry_tenant = decode_hex_exact::<16>(&raw.tenant_id_hex, "entry.tenant_id")?;
        let role = VaultRole::from_u8(raw.vault_role).map_err(|e| e.to_string())?;
        let xwing_bytes = decode_hex_vec(&raw.xwing_pk_hex, XWING_PUBLIC_KEY_LEN, "xwing_pk")?;
        let xwing_pk = XWingPublicKey::from_bytes(&xwing_bytes).map_err(|e| e.to_string())?;
        let ed_bytes =
            decode_hex_exact::<ED25519_PUBLIC_KEY_LEN>(&raw.identity_ed25519_pk_hex, "id_pk")?;
        let id_pk = Ed25519VerifyingKey::from_bytes(&ed_bytes).map_err(|e| e.to_string())?;
        let prev_hash = decode_hex_exact::<32>(&raw.prev_entry_hash_hex, "prev_entry_hash")?;
        let sig = decode_hex_exact::<ED25519_SIGNATURE_LEN>(&raw.signature_hex, "signature")?;
        let cross_sig = match raw.rotation_cross_signature_hex {
            Some(ref s) => Some(decode_hex_exact::<ED25519_SIGNATURE_LEN>(
                s,
                "rotation_cross_signature",
            )?),
            None => None,
        };
        SklEntryV1::from_parts(
            entry_tenant,
            raw.seq,
            role,
            raw.key_version,
            xwing_pk,
            id_pk,
            raw.issued_at_unix,
            prev_hash,
            sig,
            cross_sig,
        )
        .map_err(|e| e.to_string())
    }

    #[cfg(feature = "admin-tools")]
    fn skl_entry_to_json(entry: &SklEntryV1) -> SklEntryJson {
        SklEntryJson {
            tenant_id_hex: hex::encode(entry.tenant_id()),
            seq: entry.seq(),
            vault_role: entry.vault_role().as_u8(),
            key_version: entry.key_version(),
            xwing_pk_hex: hex::encode(entry.xwing_pk().to_bytes()),
            identity_ed25519_pk_hex: hex::encode(entry.identity_ed25519_pk().to_bytes()),
            issued_at_unix: entry.issued_at_unix(),
            prev_entry_hash_hex: hex::encode(entry.prev_entry_hash()),
            signature_hex: hex::encode(entry.signature()),
            rotation_cross_signature_hex: entry.rotation_cross_signature().map(hex::encode),
        }
    }

    /// Returns static protocol version metadata as JSON.
    #[must_use]
    pub fn protocol_info_json() -> String {
        let info = ProtocolInfo {
            rcenc_version: RCENC_FORMAT_VERSION_V1,
            rcstr_version: RCSTR_FORMAT_VERSION_V1,
            skl_version: SKL_ENTRY_VERSION_V1,
            staff_grant_version: STAFF_GRANT_VERSION_V1,
            shamir_version: SHAMIR_SHARE_VERSION_V1,
        };
        serde_json::to_string(&info).unwrap_or_else(|_| String::from("{}"))
    }

    /// Generates a new 128-bit Mullvad-style Strict Account ID (`XXXX-XXXX-...`).
    pub fn generate_strict_account_id() -> Result<Zeroizing<String>, String> {
        let id = StrictAccountId::generate().map_err(|e| e.to_string())?;
        Ok(id.to_formatted_string())
    }

    /// Generates a new 128-bit Strict Account ID as UTF-8 bytes so JS callers can hold and wipe
    /// it inside a mutable `Uint8Array`.
    pub fn generate_strict_account_id_bytes() -> Result<Zeroizing<Vec<u8>>, String> {
        let mut formatted = generate_strict_account_id()?;
        Ok(Zeroizing::new(
            core::mem::take(&mut *formatted).into_bytes(),
        ))
    }

    /// Validates, normalizes, and returns the canonical hyphenated Strict Account ID.
    pub fn validate_strict_account_id(input: &str) -> Result<Zeroizing<String>, String> {
        let id = StrictAccountId::parse(input).map_err(|e| e.to_string())?;
        Ok(id.to_formatted_string())
    }

    /// Derives tenant-scoped Strict **public** session metadata (`auth_lookup_id_hex`, public
    /// X-Wing/Ed25519 keys) without serializing `auth_secret` or vault seeds into JSON.
    pub fn derive_strict_session_json(
        account_id: &str,
        tenant_id_hex: &str,
    ) -> Result<String, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let id = StrictAccountId::parse(account_id).map_err(|e| e.to_string())?;
        let keys = id.derive_keys(&tenant_id).map_err(|e| e.to_string())?;
        let vault = keys.derive_vault().map_err(|e| e.to_string())?;

        let info = StrictSessionInfo {
            auth_lookup_id_hex: hex::encode(keys.auth_lookup_id()),
            xwing_public_key_hex: hex::encode(vault.xwing_public().to_bytes()),
            xwing_key_id_hex: hex::encode(vault.xwing_public().key_id()),
            ed25519_public_key_hex: hex::encode(vault.ed25519_verifying().to_bytes()),
        };
        serde_json::to_string(&info).map_err(|_| String::from("failed to encode session json"))
    }

    /// Derives the raw 32-byte tenant-scoped OPAQUE client secret (`auth_secret`) as binary bytes
    /// (JS `Uint8Array`), avoiding immutable JSON/hex secret strings. JS callers MUST wipe the
    /// returned buffer via `wipe_bytes(buf)` or `buf.fill(0)` immediately after OPAQUE use.
    pub fn derive_strict_auth_secret(
        account_id: &str,
        tenant_id_hex: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let id = StrictAccountId::parse(account_id).map_err(|e| e.to_string())?;
        let keys = id.derive_keys(&tenant_id).map_err(|e| e.to_string())?;
        Ok(Zeroizing::new(keys.auth_secret().as_bytes().to_vec()))
    }

    fn parse_skl_checkpoint_struct(cp: &SklCheckpointJson) -> Result<SklCheckpoint, String> {
        let entry_hash = decode_hex_exact::<32>(&cp.entry_hash_hex, "entry_hash")?;
        let id_bytes = decode_hex_exact::<ED25519_PUBLIC_KEY_LEN>(
            &cp.identity_ed25519_pk_hex,
            "identity_ed25519_pk",
        )?;
        let identity_ed25519_pk =
            Ed25519VerifyingKey::from_bytes(&id_bytes).map_err(|e| e.to_string())?;
        Ok(SklCheckpoint {
            seq: cp.seq,
            entry_hash,
            identity_ed25519_pk,
        })
    }

    /// Verifies a store's `/.well-known/sovret-skl.json` chain and optional pinned checkpoint.
    pub fn verify_skl_json(
        tenant_id_hex: &str,
        skl_json: &str,
        pinned_checkpoint_json: Option<&str>,
    ) -> Result<String, String> {
        if skl_json.len() > MAX_SKL_JSON_LEN {
            return Err(String::from("SKL JSON exceeds size limit"));
        }
        reject_duplicate_json_keys(skl_json)?;
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let doc: SklDocumentJson =
            serde_json::from_str(skl_json).map_err(|_| String::from("invalid SKL JSON"))?;
        if doc.entries.is_empty() || doc.entries.len() > MAX_SKL_ENTRIES {
            return Err(String::from("invalid SKL entry count"));
        }

        let advertised_checkpoint = match doc.latest_checkpoint {
            Some(ref raw_cp) => Some(parse_skl_checkpoint_struct(raw_cp)?),
            None => None,
        };

        let mut entries = Vec::with_capacity(doc.entries.len());
        for raw in &doc.entries {
            entries.push(parse_skl_entry_json(raw)?);
        }

        let checkpoint = match pinned_checkpoint_json {
            Some(raw_cp) => {
                if raw_cp.len() > MAX_CONTROL_JSON_LEN {
                    return Err(String::from("checkpoint JSON exceeds size limit"));
                }
                reject_duplicate_json_keys(raw_cp)?;
                let cp: SklCheckpointJson = serde_json::from_str(raw_cp)
                    .map_err(|_| String::from("invalid checkpoint JSON"))?;
                Some(parse_skl_checkpoint_struct(&cp)?)
            }
            None => None,
        };

        let verified = verify_skl_chain(&tenant_id, &entries, checkpoint.as_ref())
            .map_err(|e| e.to_string())?;

        if let Some(advertised) = advertised_checkpoint {
            let actual = verified.checkpoint();
            let matches = advertised
                .seq
                .to_be_bytes()
                .ct_eq(&actual.seq.to_be_bytes())
                & advertised.entry_hash.ct_eq(&actual.entry_hash)
                & advertised
                    .identity_ed25519_pk
                    .to_bytes()
                    .ct_eq(&actual.identity_ed25519_pk.to_bytes());
            if !bool::from(matches) {
                return Err(String::from(
                    "SKL latest_checkpoint does not match verified chain tip",
                ));
            }
        }

        let map_role = |role: VaultRole| -> Option<ActiveRoleKeyJson> {
            verified
                .active_key(role)
                .map(|(ver, pk)| ActiveRoleKeyJson {
                    key_version: ver,
                    key_id_hex: hex::encode(pk.key_id()),
                    xwing_pk_hex: hex::encode(pk.to_bytes()),
                })
        };

        let summary = VerifiedSklSummaryJson {
            tenant_id_hex: hex::encode(verified.tenant_id()),
            latest_seq: verified.latest_seq(),
            latest_entry_hash_hex: hex::encode(verified.latest_entry_hash()),
            current_identity_pk_hex: hex::encode(verified.current_identity_pk().to_bytes()),
            org_master: map_role(VaultRole::OrgMaster),
            fulfillment: map_role(VaultRole::Fulfillment),
            accounting: map_role(VaultRole::Accounting),
        };
        serde_json::to_string(&summary).map_err(|_| String::from("failed to encode SKL summary"))
    }

    /// Encrypts plaintext into an `RCENC` envelope for `1..=8` X-Wing recipients (checkout /
    /// dual-wrapped Strict orders / portal messages). Rejects reserved internal key-wrap domains.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_rcenc_xwing(
        plaintext: &[u8],
        tenant_id_hex: &str,
        resource_id_hex: &str,
        envelope_kind: u8,
        privacy_tier: u8,
        schema_version: u16,
        recipients_json: &str,
    ) -> Result<Vec<u8>, String> {
        let raw_recipients: Vec<XWingRecipientJson> =
            parse_control_json(recipients_json, "recipients")?;
        let ctx = parse_envelope_context(
            tenant_id_hex,
            resource_id_hex,
            envelope_kind,
            privacy_tier,
            schema_version,
        )?;
        if is_reserved_key_wrap_domain(ctx.envelope_kind, ctx.schema_version) {
            return Err(format!(
                "reserved internal key-wrap domain ({:?}, 0x{:04x}) is forbidden in encrypt_rcenc_xwing",
                ctx.envelope_kind, ctx.schema_version
            ));
        }
        let parsed_keys = parse_xwing_recipient_items(&raw_recipients, 1, MAX_RECIPIENTS)?;
        let specs = build_xwing_specs(&parsed_keys);
        encrypt(plaintext, &ctx, EnvelopeFlags::default(), &specs).map_err(|e| e.to_string())
    }

    /// Upper bound on in-browser `RCSTR` plaintext reassembly (`32 MiB`).
    const MAX_WASM_RCSTR_PLAINTEXT_LEN: usize = 32 * 1024 * 1024;
    /// Upper bound on raw `RCSTR` stream bytes accepted in browser WASM before X-Wing decapsulation.
    pub const MAX_RCSTR_WASM_BYTES: usize = MAX_WASM_RCSTR_PLAINTEXT_LEN
        + (MAX_WASM_RCSTR_PLAINTEXT_LEN / (MIN_CHUNK_SIZE as usize) + 1) * AEAD_TAG_LEN
        + 16_384;

    fn decrypt_rcstr_body(
        dec: &mut RcstrDecryptor,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if body.is_empty() {
            return Err(String::from("RCSTR stream missing chunks"));
        }
        let ct_chunk_len = dec.ciphertext_chunk_len();
        let pt_chunk_len = ct_chunk_len
            .checked_sub(AEAD_TAG_LEN)
            .ok_or_else(|| String::from("invalid RCSTR chunk size"))?;
        let full_chunks = body.len() / ct_chunk_len;
        let rem = body.len() % ct_chunk_len;
        if rem != 0 && rem < AEAD_TAG_LEN {
            return Err(String::from("RCSTR final chunk shorter than AEAD tag"));
        }
        let expected_pt_len = if rem == 0 {
            full_chunks.checked_mul(pt_chunk_len)
        } else {
            full_chunks
                .checked_mul(pt_chunk_len)
                .and_then(|v| v.checked_add(rem - AEAD_TAG_LEN))
        }
        .ok_or_else(|| String::from("RCSTR plaintext length overflow"))?;
        if expected_pt_len > MAX_WASM_RCSTR_PLAINTEXT_LEN {
            return Err(String::from("RCSTR plaintext exceeds 32 MiB browser cap"));
        }

        let mut out = Zeroizing::new(Vec::with_capacity(expected_pt_len));
        let mut offset = 0_usize;
        while offset < body.len() {
            let remaining = body.len() - offset;
            let is_final = remaining <= ct_chunk_len;
            let take = if is_final { remaining } else { ct_chunk_len };
            let pt_chunk = dec
                .decrypt_chunk(&body[offset..offset + take], is_final)
                .map_err(|e| e.to_string())?;
            out.extend_from_slice(&pt_chunk);
            offset += take;
        }
        if !dec.is_finished() {
            return Err(String::from(
                "RCSTR stream missing authenticated final chunk",
            ));
        }
        Ok(out)
    }

    fn decrypt_rcstr_with_credential(
        stream_bytes: &[u8],
        ctx: &EnvelopeContext,
        cred: &RecipientCredential<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if stream_bytes.len() > MAX_RCSTR_WASM_BYTES {
            return Err(String::from("RCSTR stream exceeds 32 MiB browser cap"));
        }
        let (mut dec, hdr_len) =
            RcstrDecryptor::new(stream_bytes, ctx, cred).map_err(|e| e.to_string())?;
        decrypt_rcstr_body(&mut dec, &stream_bytes[hdr_len..])
    }

    /// Decrypts an `RCSTR` v1 encrypted digital file stream strictly inside WASM using a
    /// pre-unwrapped 32-byte `file_dek` from a staff-approved buyer delivery grant (`portal.js`).
    pub fn decrypt_rcstr_with_file_dek(
        stream_bytes: &[u8],
        file_dek: &[u8],
        tenant_id_hex: &str,
        file_id_hex: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if stream_bytes.len() > MAX_RCSTR_WASM_BYTES {
            return Err(String::from("RCSTR stream exceeds 32 MiB browser cap"));
        }
        if file_dek.len() != 32 {
            return Err(String::from("file_dek must be exactly 32 bytes"));
        }
        if is_all_zero_secret(file_dek) {
            return Err(String::from("file_dek must not be all-zero"));
        }
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let file_id = decode_hex_exact::<16>(file_id_hex, "file_id")?;
        let dek = SymmetricKey::try_from_slice(file_dek).map_err(|e| e.to_string())?;
        let (mut dec, hdr_len) =
            RcstrDecryptor::new_with_file_dek(stream_bytes, tenant_id, file_id, &dek)
                .map_err(|e| e.to_string())?;
        decrypt_rcstr_body(&mut dec, &stream_bytes[hdr_len..])
    }

    /// Decrypts an `RCSTR` v1 E2EE digital download or encrypted media file strictly inside WASM
    /// for a Strict buyer account (`portal.js`).
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_rcstr_strict_customer(
        stream_bytes: &[u8],
        account_id: &str,
        tenant_id_hex: &str,
        file_id_hex: &str,
        envelope_kind: u8,
        privacy_tier: u8,
        schema_version: u16,
        customer_key_version: u32,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let file_id = decode_hex_exact::<16>(file_id_hex, "file_id")?;
        let kind = EnvelopeKind::from_u8(envelope_kind).map_err(|e| e.to_string())?;
        let tier = PrivacyTier::from_u8(privacy_tier).map_err(|e| e.to_string())?;
        let id = StrictAccountId::parse(account_id).map_err(|e| e.to_string())?;
        let vault = id.derive_vault(&tenant_id).map_err(|e| e.to_string())?;
        let ctx = EnvelopeContext {
            envelope_kind: kind,
            tenant_id,
            resource_id: file_id,
            privacy_tier: tier,
            schema_version,
        };
        let cred = vault.recipient_credential(customer_key_version);
        decrypt_rcstr_with_credential(stream_bytes, &ctx, &cred)
    }

    /// Decrypts a dual-wrapped Strict customer `RCENC` envelope strictly inside WASM memory.
    /// Rejects reserved internal key-wrap domains (`RCVIP`, `RCSKW`, `RCARC`, `RCREC`).
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_rcenc_strict_customer(
        envelope: &[u8],
        account_id: &str,
        tenant_id_hex: &str,
        resource_id_hex: &str,
        envelope_kind: u8,
        privacy_tier: u8,
        schema_version: u16,
        customer_key_version: u32,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let resource_id = decode_hex_exact::<16>(resource_id_hex, "resource_id")?;
        let kind = EnvelopeKind::from_u8(envelope_kind).map_err(|e| e.to_string())?;
        let tier = PrivacyTier::from_u8(privacy_tier).map_err(|e| e.to_string())?;
        if is_reserved_key_wrap_domain(kind, schema_version) {
            return Err(format!(
                "reserved internal key-wrap domain ({kind:?}, 0x{schema_version:04x}) is forbidden in decrypt_rcenc_strict_customer"
            ));
        }

        let id = StrictAccountId::parse(account_id).map_err(|e| e.to_string())?;
        let vault = id.derive_vault(&tenant_id).map_err(|e| e.to_string())?;
        let ctx = EnvelopeContext {
            envelope_kind: kind,
            tenant_id,
            resource_id,
            privacy_tier: tier,
            schema_version,
        };
        let cred = vault.recipient_credential(customer_key_version);
        let decrypted =
            sovret_crypto_core::decrypt(envelope, &ctx, &cred).map_err(|e| e.to_string())?;
        Ok(decrypted.plaintext)
    }

    /// Authenticates and unwraps a domain-separated `RCVIP` v1 VIP group key envelope strictly
    /// inside WASM memory for a Strict buyer account, verifying magic, version, `tenant_id`,
    /// `vip_group_id`, `expected_privacy_tier`, `flags == 0`, exact length, and valid X-Wing
    /// keypair derivation before returning the canonical 74-byte `RCVIP` payload as wipeable bytes.
    pub fn unwrap_vip_group_key_strict_customer(
        strict_account_id: &str,
        tenant_id_hex: &str,
        vip_group_id_hex: &str,
        expected_privacy_tier: u8,
        rcvip_envelope_bytes: &[u8],
        customer_key_version: u32,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if customer_key_version == 0 {
            return Err(String::from("invalid customer_key_version: must be >= 1"));
        }
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let vip_group_id = decode_hex_exact::<16>(vip_group_id_hex, "vip_group_id")?;
        let tier = PrivacyTier::from_u8(expected_privacy_tier).map_err(|e| e.to_string())?;
        let id = StrictAccountId::parse(strict_account_id).map_err(|e| e.to_string())?;
        let vault = id.derive_vault(&tenant_id).map_err(|e| e.to_string())?;
        let cred = vault.recipient_credential(customer_key_version);
        let (group_key_version, vip_sk, _vip_pk) = unwrap_vip_group_key_versioned(
            rcvip_envelope_bytes,
            tenant_id,
            vip_group_id,
            None,
            tier,
            &cred,
        )
        .map_err(|e| e.to_string())?;
        let seed = vip_sk.to_seed_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(VIP_KEY_WRAP_PAYLOAD_LEN));
        out.extend_from_slice(VIP_KEY_WRAP_MAGIC);
        out.push(VIP_KEY_WRAP_VERSION_V1);
        out.extend_from_slice(&tenant_id);
        out.extend_from_slice(&vip_group_id);
        out.extend_from_slice(&group_key_version.to_be_bytes());
        out.extend_from_slice(seed.as_ref());
        Ok(out)
    }

    /// Decrypts a password-protected Private Product `RCENC` envelope enforcing the stricter
    /// single-threaded browser WASM Argon2id budget ([`Argon2idBudget::WASM_CLIENT`]: `m <= 64 MiB`,
    /// `t <= 4`, `p <= 2`, `m * t <= 262,144 KiB-iters`) before executing KDF.
    pub fn decrypt_private_product_password_bytes(
        envelope: &[u8],
        tenant_id_hex: &str,
        product_id_hex: &str,
        privacy_tier: u8,
        schema_version: u16,
        password: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let product_id = decode_hex_exact::<16>(product_id_hex, "product_id")?;
        let tier = PrivacyTier::from_u8(privacy_tier).map_err(|e| e.to_string())?;
        let ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PrivateProduct,
            tenant_id,
            resource_id: product_id,
            privacy_tier: tier,
            schema_version,
        };
        let decrypted = decrypt_private_product_password_with_budget(
            envelope,
            &ctx,
            password.as_bytes(),
            Argon2idBudget::WASM_CLIENT,
        )
        .map_err(|e| e.to_string())?;
        Ok(decrypted.plaintext)
    }

    /// Decrypts a VIP Group Private Product `RCENC` envelope using a client-only `#k=...` fragment.
    pub fn decrypt_private_product_vip_fragment_bytes(
        envelope: &[u8],
        tenant_id_hex: &str,
        product_id_hex: &str,
        privacy_tier: u8,
        schema_version: u16,
        vip_group_id_hex: &str,
        url_fragment: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let product_id = decode_hex_exact::<16>(product_id_hex, "product_id")?;
        let vip_group_id = decode_hex_exact::<16>(vip_group_id_hex, "vip_group_id")?;
        let tier = PrivacyTier::from_u8(privacy_tier).map_err(|e| e.to_string())?;
        let ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PrivateProduct,
            tenant_id,
            resource_id: product_id,
            privacy_tier: tier,
            schema_version,
        };
        let fragment =
            VipInviteFragment::parse_url_fragment(url_fragment).map_err(|e| e.to_string())?;
        let decrypted =
            decrypt_private_product_vip_fragment(envelope, &ctx, vip_group_id, &fragment)
                .map_err(|e| e.to_string())?;
        Ok(decrypted.plaintext)
    }

    /// Decrypts a VIP Group Private Product `RCENC` envelope directly from an unwrapped 32-byte
    /// VIP group X-Wing seed (`RCVIP` flow in `checkout.js`), removing any need for pure-JS
    /// BLAKE3 checksum reconstruction.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_private_product_vip_seed_bytes(
        envelope: &[u8],
        tenant_id_hex: &str,
        product_id_hex: &str,
        privacy_tier: u8,
        schema_version: u16,
        vip_group_id_hex: &str,
        group_key_version: u32,
        vip_seed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if group_key_version == 0 {
            return Err(String::from("invalid group_key_version: must be >= 1"));
        }
        if vip_seed.len() != XWING_SECRET_SEED_LEN {
            return Err(String::from("vip_seed must be exactly 32 bytes"));
        }
        if is_all_zero_secret(vip_seed) {
            return Err(String::from("vip_seed must not be all-zero"));
        }
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let product_id = decode_hex_exact::<16>(product_id_hex, "product_id")?;
        let vip_group_id = decode_hex_exact::<16>(vip_group_id_hex, "vip_group_id")?;
        let tier = PrivacyTier::from_u8(privacy_tier).map_err(|e| e.to_string())?;
        let ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PrivateProduct,
            tenant_id,
            resource_id: product_id,
            privacy_tier: tier,
            schema_version,
        };
        let (vip_sk, _vip_pk) =
            XWingSecretKey::from_seed_slice(vip_seed).map_err(|e| e.to_string())?;
        let decrypted =
            decrypt_private_product_vip(envelope, &ctx, vip_group_id, group_key_version, &vip_sk)
                .map_err(|e| e.to_string())?;
        Ok(decrypted.plaintext)
    }

    /// Parses a `#k=...` VIP URL fragment and returns only its public metadata (never the seed).
    pub fn inspect_vip_fragment_json(url_fragment: &str) -> Result<String, String> {
        let fragment =
            VipInviteFragment::parse_url_fragment(url_fragment).map_err(|e| e.to_string())?;
        let (_sk, pk) = fragment.to_xwing_keypair();
        let info = VipFragmentInfoJson {
            key_version: fragment.key_version(),
            key_id_hex: hex::encode(pk.key_id()),
            xwing_public_key_hex: hex::encode(pk.to_bytes()),
        };
        serde_json::to_string(&info).map_err(|_| String::from("failed to encode fragment info"))
    }

    // ------------------------------------------------------------------------
    // Storefront Buyer OPAQUE Client (`Ristretto255` + `TripleDh` + `Argon2id`)
    // ------------------------------------------------------------------------

    const OPAQUE_DRBG_DOMAIN: &[u8] = b"sovret-v1-opaque-wasm-drbg";
    const OPAQUE_SERVER_IDENTITY: &[u8] = b"sovret-auth";
    const CUSTOMER_OPAQUE_CONTEXT: &[u8] = b"sovret-customer-opaque-v1";
    const OPAQUE_SLOT_REGISTER: u8 = 1;
    const OPAQUE_SLOT_LOGIN: u8 = 2;
    const MAX_OPAQUE_ACTIVE_SLOTS: usize = 16;
    const MAX_OPAQUE_PASSWORD_BYTES: usize = 1024;
    const MAX_OPAQUE_WIRE_HEX_LEN: usize = 8192;

    #[derive(Zeroize, ZeroizeOnDrop)]
    struct OpaqueClientStateSlot {
        kind: u8,
        state_bytes: Vec<u8>,
    }

    struct OpaqueSlotStore {
        next_handle: u32,
        slots: BTreeMap<u32, OpaqueClientStateSlot>,
    }

    impl OpaqueSlotStore {
        const fn new() -> Self {
            Self {
                next_handle: 1,
                slots: BTreeMap::new(),
            }
        }

        fn insert(&mut self, kind: u8, mut state_bytes: Zeroizing<Vec<u8>>) -> u32 {
            while self.slots.len() >= MAX_OPAQUE_ACTIVE_SLOTS {
                if let Some(oldest_key) = self.slots.keys().next().copied() {
                    self.slots.remove(&oldest_key);
                } else {
                    break;
                }
            }
            loop {
                let handle = self.next_handle;
                self.next_handle = self.next_handle.wrapping_add(1);
                if self.next_handle == 0 {
                    self.next_handle = 1;
                }
                if let std::collections::btree_map::Entry::Vacant(entry) = self.slots.entry(handle)
                {
                    entry.insert(OpaqueClientStateSlot {
                        kind,
                        state_bytes: core::mem::take(&mut *state_bytes),
                    });
                    return handle;
                }
            }
        }

        fn take(
            &mut self,
            handle: u32,
            expected_kind: u8,
        ) -> Result<OpaqueClientStateSlot, String> {
            let slot = self
                .slots
                .remove(&handle)
                .ok_or_else(|| String::from("missing or already consumed OPAQUE state handle"))?;
            if slot.kind != expected_kind {
                return Err(String::from("OPAQUE state handle kind mismatch"));
            }
            Ok(slot)
        }

        fn discard(&mut self, handle: u32) {
            self.slots.remove(&handle);
        }
    }

    static OPAQUE_CLIENT_SLOTS: Mutex<OpaqueSlotStore> = Mutex::new(OpaqueSlotStore::new());

    /// OPAQUE cipher suite matching `core-auth::SovretOpaqueSuite`.
    pub(crate) struct SovretOpaqueSuite;

    impl CipherSuite for SovretOpaqueSuite {
        type OprfCs = opaque_ke::Ristretto255;
        type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
        type Ksf = Argon2<'static>;
    }

    pub(crate) struct FallibleSeededRng {
        seed: Zeroizing<[u8; 32]>,
        counter: u64,
        buf: Zeroizing<[u8; 32]>,
        buf_pos: usize,
    }

    impl FallibleSeededRng {
        pub(crate) fn from_os() -> Result<Self, String> {
            let mut seed = Zeroizing::new([0_u8; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| String::from("OS CSPRNG unavailable"))?;
            Ok(Self {
                seed,
                counter: 0,
                buf: Zeroizing::new([0_u8; 32]),
                buf_pos: 32,
            })
        }

        fn refill(&mut self) {
            let mut hasher = blake3::Hasher::new_keyed(&self.seed);
            hasher.update(OPAQUE_DRBG_DOMAIN);
            hasher.update(&self.counter.to_be_bytes());
            self.counter = self.counter.wrapping_add(1);
            *self.buf = *hasher.finalize().as_bytes();
            self.buf_pos = 0;
        }

        fn fill(&mut self, mut dst: &mut [u8]) {
            while !dst.is_empty() {
                if self.buf_pos >= self.buf.len() {
                    self.refill();
                }
                let avail = self.buf.len() - self.buf_pos;
                let take = avail.min(dst.len());
                dst[..take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
                self.buf_pos += take;
                dst = &mut dst[take..];
            }
        }
    }

    impl TryRng for FallibleSeededRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut bytes = [0_u8; 4];
            self.fill(&mut bytes);
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut bytes = [0_u8; 8];
            self.fill(&mut bytes);
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.fill(dst);
            Ok(())
        }
    }

    impl TryCryptoRng for FallibleSeededRng {}

    fn default_opaque_argon2() -> Result<Argon2<'static>, String> {
        let params = Params::new(65_536, 3, 1, None)
            .map_err(|_| String::from("failed to initialize OPAQUE Argon2id params"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    fn format_uuid_hyphenated(bytes: &[u8; 16]) -> String {
        let h = hex::encode(bytes);
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    fn build_scoped_customer_identity(
        tenant_id_hex: &str,
        client_identity: &[u8],
    ) -> Result<Vec<u8>, String> {
        if client_identity.is_empty() || client_identity.len() > 384 {
            return Err(String::from("invalid customer OPAQUE client identity"));
        }
        let tid = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let tid_uuid = format_uuid_hyphenated(&tid);
        let mut out = Vec::with_capacity(tid_uuid.len() + 1 + client_identity.len());
        out.extend_from_slice(tid_uuid.as_bytes());
        out.push(b':');
        out.extend_from_slice(client_identity);
        Ok(out)
    }

    fn decode_opaque_hex(raw_hex: &str, label: &str) -> Result<Vec<u8>, String> {
        let trimmed = raw_hex.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_OPAQUE_WIRE_HEX_LEN {
            return Err(format!("invalid {label} length"));
        }
        hex::decode(trimmed).map_err(|_| format!("invalid {label} hex"))
    }

    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    struct OpaqueRegisterStartJson {
        registration_request_hex: String,
        state_handle: u32,
    }

    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    struct OpaqueLoginStartJson {
        credential_request_hex: String,
        state_handle: u32,
    }

    /// Discards and zeroizes an unused WASM-internal OPAQUE client state slot.
    pub fn opaque_discard_state(state_handle: u32) {
        if let Ok(mut guard) = OPAQUE_CLIENT_SLOTS.lock() {
            guard.discard(state_handle);
        }
    }

    /// Starts storefront buyer OPAQUE registration (`portal.js`), retaining the sensitive
    /// client registration state inside WASM linear memory (`ZeroizeOnDrop` slot) rather than
    /// returning plaintext secrets or blinded scalars to JS strings.
    pub fn opaque_register_start(password: &[u8]) -> Result<String, String> {
        if password.is_empty() || password.len() > MAX_OPAQUE_PASSWORD_BYTES {
            return Err(String::from(
                "OPAQUE password/secret must be between 1 and 1024 bytes",
            ));
        }
        let mut rng = FallibleSeededRng::from_os()?;
        let started = ClientRegistration::<SovretOpaqueSuite>::start(&mut rng, password)
            .map_err(|_| String::from("OPAQUE registration start failed"))?;
        let state_raw = Zeroizing::new(started.state.serialize().to_vec());
        let state_handle = {
            let mut guard = OPAQUE_CLIENT_SLOTS
                .lock()
                .map_err(|_| String::from("OPAQUE state store lock poisoned"))?;
            guard.insert(OPAQUE_SLOT_REGISTER, state_raw)
        };
        let resp = OpaqueRegisterStartJson {
            registration_request_hex: hex::encode(started.message.serialize()),
            state_handle,
        };
        serde_json::to_string(&resp)
            .map_err(|_| String::from("failed to encode OPAQUE register start json"))
    }

    pub(crate) fn opaque_register_finish_with_ksf(
        state_handle: u32,
        password: &[u8],
        registration_response_hex: &str,
        tenant_id_hex: &str,
        client_identity: &[u8],
        ksf: &Argon2<'static>,
    ) -> Result<String, String> {
        let slot = {
            let mut guard = OPAQUE_CLIENT_SLOTS
                .lock()
                .map_err(|_| String::from("OPAQUE state store lock poisoned"))?;
            guard.take(state_handle, OPAQUE_SLOT_REGISTER)?
        };
        if password.is_empty() || password.len() > MAX_OPAQUE_PASSWORD_BYTES {
            return Err(String::from(
                "OPAQUE password/secret must be between 1 and 1024 bytes",
            ));
        }
        let state = ClientRegistration::<SovretOpaqueSuite>::deserialize(&slot.state_bytes)
            .map_err(|_| String::from("malformed OPAQUE registration client state"))?;
        let resp_bytes = decode_opaque_hex(registration_response_hex, "registration_response_hex")?;
        let response = RegistrationResponse::<SovretOpaqueSuite>::deserialize(&resp_bytes)
            .map_err(|_| String::from("malformed OPAQUE registration response"))?;
        let scoped_id = build_scoped_customer_identity(tenant_id_hex, client_identity)?;
        let params = ClientRegistrationFinishParameters::new(
            Identifiers {
                client: Some(&scoped_id),
                server: Some(OPAQUE_SERVER_IDENTITY),
            },
            Some(ksf),
        );
        let mut rng = FallibleSeededRng::from_os()?;
        let finished = state
            .finish(&mut rng, password, response, params)
            .map_err(|_| String::from("OPAQUE registration finish failed"))?;
        Ok(hex::encode(finished.message.serialize()))
    }

    /// Finishes storefront buyer OPAQUE registration (`portal.js`), returning the hex-encoded
    /// `RegistrationUpload`.
    pub fn opaque_register_finish(
        state_handle: u32,
        password: &[u8],
        registration_response_hex: &str,
        tenant_id_hex: &str,
        client_identity: &[u8],
    ) -> Result<String, String> {
        let ksf = default_opaque_argon2()?;
        opaque_register_finish_with_ksf(
            state_handle,
            password,
            registration_response_hex,
            tenant_id_hex,
            client_identity,
            &ksf,
        )
    }

    /// Starts storefront buyer OPAQUE login (`portal.js`), retaining the sensitive client login
    /// state inside WASM linear memory (`ZeroizeOnDrop` slot) rather than returning secrets to JS.
    pub fn opaque_login_start(password: &[u8]) -> Result<String, String> {
        if password.is_empty() || password.len() > MAX_OPAQUE_PASSWORD_BYTES {
            return Err(String::from(
                "OPAQUE password/secret must be between 1 and 1024 bytes",
            ));
        }
        let mut rng = FallibleSeededRng::from_os()?;
        let started = ClientLogin::<SovretOpaqueSuite>::start(&mut rng, password)
            .map_err(|_| String::from("OPAQUE login start failed"))?;
        let state_raw = Zeroizing::new(started.state.serialize().to_vec());
        let state_handle = {
            let mut guard = OPAQUE_CLIENT_SLOTS
                .lock()
                .map_err(|_| String::from("OPAQUE state store lock poisoned"))?;
            guard.insert(OPAQUE_SLOT_LOGIN, state_raw)
        };
        let resp = OpaqueLoginStartJson {
            credential_request_hex: hex::encode(started.message.serialize()),
            state_handle,
        };
        serde_json::to_string(&resp)
            .map_err(|_| String::from("failed to encode OPAQUE login start json"))
    }

    pub(crate) fn opaque_login_finish_with_ksf(
        state_handle: u32,
        password: &[u8],
        credential_response_hex: &str,
        tenant_id_hex: &str,
        client_identity: &[u8],
        ksf: &Argon2<'static>,
    ) -> Result<String, String> {
        let slot = {
            let mut guard = OPAQUE_CLIENT_SLOTS
                .lock()
                .map_err(|_| String::from("OPAQUE state store lock poisoned"))?;
            guard.take(state_handle, OPAQUE_SLOT_LOGIN)?
        };
        if password.is_empty() || password.len() > MAX_OPAQUE_PASSWORD_BYTES {
            return Err(String::from(
                "OPAQUE password/secret must be between 1 and 1024 bytes",
            ));
        }
        let state = ClientLogin::<SovretOpaqueSuite>::deserialize(&slot.state_bytes)
            .map_err(|_| String::from("malformed OPAQUE login client state"))?;
        let resp_bytes = decode_opaque_hex(credential_response_hex, "credential_response_hex")?;
        let response = CredentialResponse::<SovretOpaqueSuite>::deserialize(&resp_bytes)
            .map_err(|_| String::from("malformed OPAQUE credential response"))?;
        let scoped_id = build_scoped_customer_identity(tenant_id_hex, client_identity)?;
        let params = ClientLoginFinishParameters::new(
            Some(CUSTOMER_OPAQUE_CONTEXT),
            Identifiers {
                client: Some(&scoped_id),
                server: Some(OPAQUE_SERVER_IDENTITY),
            },
            Some(ksf),
        );
        let mut rng = FallibleSeededRng::from_os()?;
        let finished = state
            .finish(&mut rng, password, response, params)
            .map_err(|_| String::from("OPAQUE login finish failed"))?;
        Ok(hex::encode(finished.message.serialize()))
    }

    /// Finishes storefront buyer OPAQUE login (`portal.js`), returning the hex-encoded
    /// `CredentialFinalization`.
    pub fn opaque_login_finish(
        state_handle: u32,
        password: &[u8],
        credential_response_hex: &str,
        tenant_id_hex: &str,
        client_identity: &[u8],
    ) -> Result<String, String> {
        let ksf = default_opaque_argon2()?;
        opaque_login_finish_with_ksf(
            state_handle,
            password,
            credential_response_hex,
            tenant_id_hex,
            client_identity,
            &ksf,
        )
    }

    /// Generates a fresh 256-bit BIP-39 24-word English Recovery Kit phrase.
    #[cfg(feature = "admin-tools")]
    pub fn generate_recovery_mnemonic() -> Result<Zeroizing<String>, String> {
        let secret = RecoveryMasterSecret::generate().map_err(|e| e.to_string())?;
        Ok(secret.to_mnemonic())
    }

    /// Generates a fresh 256-bit BIP-39 24-word Recovery Kit phrase as UTF-8 bytes so JS callers
    /// can hold and wipe it inside a mutable `Uint8Array`.
    #[cfg(feature = "admin-tools")]
    pub fn generate_recovery_mnemonic_bytes() -> Result<Zeroizing<Vec<u8>>, String> {
        let mut phrase = generate_recovery_mnemonic()?;
        Ok(Zeroizing::new(core::mem::take(&mut *phrase).into_bytes()))
    }

    /// Validates a 24-word BIP-39 Recovery Kit phrase and its 8-bit SHA-256 checksum.
    #[cfg(feature = "admin-tools")]
    pub fn validate_recovery_mnemonic(phrase: &str) -> Result<bool, String> {
        let _secret = RecoveryMasterSecret::from_mnemonic(phrase).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Splits a BIP-39 24-word recovery phrase into `N` `GF(256)` Shamir shares (`M`-of-`N`).
    #[cfg(feature = "admin-tools")]
    pub fn split_recovery_mnemonic_shamir_json(
        phrase: &str,
        tenant_id_hex: &str,
        threshold: u8,
        total_shares: u8,
    ) -> Result<Zeroizing<String>, String> {
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let secret = RecoveryMasterSecret::from_mnemonic(phrase).map_err(|e| e.to_string())?;
        let shares = split_recovery_secret(&secret, tenant_id, threshold, total_shares)
            .map_err(|e| e.to_string())?;

        let mut out = Vec::with_capacity(shares.len());
        for share in &shares {
            let wire = share.to_bytes();
            let mut wire_hex = Zeroizing::new(hex::encode(wire.as_slice()));
            out.push(ShamirShareOutputJson {
                share_index: share.share_index(),
                split_id_hex: hex::encode(share.split_id()),
                commitment_sha256_hex: hex::encode(share.commitment_sha256()),
                share_wire_hex: core::mem::take(&mut *wire_hex),
            });
        }
        serde_json::to_string(&out)
            .map(Zeroizing::new)
            .map_err(|_| String::from("failed to encode Shamir shares"))
    }

    /// Reconstructs a 24-word BIP-39 recovery phrase from a JSON array of hex `RCSHR` v1 shares.
    #[cfg(feature = "admin-tools")]
    pub fn combine_shamir_shares_to_mnemonic(
        tenant_id_hex: &str,
        share_wires_json: &str,
    ) -> Result<Zeroizing<String>, String> {
        if share_wires_json.len() > MAX_CONTROL_JSON_LEN {
            return Err(String::from("shares JSON exceeds size limit"));
        }
        reject_duplicate_json_keys(share_wires_json)?;
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let raw_hex_list = ZeroizingStringVec(
            serde_json::from_str(share_wires_json)
                .map_err(|_| String::from("invalid shares JSON array"))?,
        );
        if raw_hex_list.0.is_empty() || raw_hex_list.0.len() > usize::from(MAX_SHAMIR_SHARES) {
            return Err(String::from("invalid Shamir share count"));
        }

        let mut shares = Vec::with_capacity(raw_hex_list.0.len());
        for raw_hex in &raw_hex_list.0 {
            let bytes = Zeroizing::new(
                hex::decode(raw_hex).map_err(|_| String::from("invalid share wire hex"))?,
            );
            let share = ShamirShare::from_bytes(bytes.as_slice()).map_err(|e| e.to_string())?;
            shares.push(share);
        }
        let secret = combine_recovery_shares(&tenant_id, &shares).map_err(|e| e.to_string())?;
        Ok(secret.to_mnemonic())
    }

    /// Reconstructs a 24-word BIP-39 recovery phrase as UTF-8 bytes so JS callers can wipe it
    /// inside a mutable `Uint8Array`.
    #[cfg(feature = "admin-tools")]
    pub fn combine_shamir_shares_to_mnemonic_bytes(
        tenant_id_hex: &str,
        share_wires_json: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut phrase = combine_shamir_shares_to_mnemonic(tenant_id_hex, share_wires_json)?;
        Ok(Zeroizing::new(core::mem::take(&mut *phrase).into_bytes()))
    }

    /// Generates fresh X-Wing + Ed25519 staff keypair material (seeds, public keys, and key IDs
    /// in hex) using the platform CSPRNG (`getrandom`).
    #[cfg(feature = "admin-tools")]
    pub fn generate_staff_keypair_json() -> Result<Zeroizing<String>, String> {
        let (xwing_secret, xwing_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (ed_signing, ed_verifying) =
            Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let xwing_seed = xwing_secret.to_seed_bytes();
        let ed_seed = ed_signing.to_seed_bytes();
        let mut xwing_seed_hex = Zeroizing::new(hex::encode(xwing_seed.as_ref()));
        let mut ed_seed_hex = Zeroizing::new(hex::encode(ed_seed.as_ref()));

        let out = StaffKeypairJson {
            xwing_seed_hex: core::mem::take(&mut *xwing_seed_hex),
            xwing_public_key_hex: hex::encode(xwing_public.to_bytes()),
            xwing_key_id_hex: hex::encode(xwing_public.key_id()),
            ed25519_seed_hex: core::mem::take(&mut *ed_seed_hex),
            ed25519_public_key_hex: hex::encode(ed_verifying.to_bytes()),
            ed25519_key_id_hex: hex::encode(ed_verifying.key_id()),
        };
        serde_json::to_string(&out)
            .map(Zeroizing::new)
            .map_err(|_| String::from("failed to encode staff keypair json"))
    }

    /// Decrypts a standalone `RCENC` envelope strictly inside WASM using the store org X-Wing
    /// private seed (`32 B` hex) and trusted `expected_context_json`. Rejects reserved internal
    /// key-wrap domains (`RCVIP`, `RCSKW`, `RCARC`, `RCREC`).
    #[cfg(feature = "admin-tools")]
    pub fn decrypt_rcenc_org_key(
        envelope_bytes: &[u8],
        org_seed_hex: &str,
        expected_context_json: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let raw_ctx: ExpectedContextJson = parse_control_json(expected_context_json, "context")?;
        let ctx = parse_envelope_context(
            &raw_ctx.tenant_id_hex,
            &raw_ctx.resource_id_hex,
            raw_ctx.envelope_kind,
            raw_ctx.privacy_tier,
            raw_ctx.schema_version,
        )?;
        if is_reserved_key_wrap_domain(ctx.envelope_kind, ctx.schema_version) {
            return Err(format!(
                "reserved internal key-wrap domain ({:?}, 0x{:04x}) is forbidden in decrypt_rcenc_org_key",
                ctx.envelope_kind, ctx.schema_version
            ));
        }
        let org_seed = decode_hex_secret_exact::<XWING_SECRET_SEED_LEN>(org_seed_hex, "org_seed")?;
        let (org_secret, org_public) =
            XWingSecretKey::from_seed_slice(org_seed.as_ref()).map_err(|e| e.to_string())?;
        let org_key_id = org_public.key_id();

        let key_version = if let Some(ver) = raw_ctx.key_version {
            if ver == 0 {
                return Err(String::from("invalid key_version: must be >= 1"));
            }
            ver
        } else {
            let parsed = parse_envelope(envelope_bytes).map_err(|e| e.to_string())?;
            if parsed.header.flags.is_rcstr_header() {
                return Err(String::from(
                    "RCSTR header envelope rejected by RCENC decrypt",
                ));
            }
            resolve_org_slot_key_version(&parsed.slots, &org_key_id, None)?
        };

        let cred = RecipientCredential::XWing {
            recipient_type: RecipientType::XWingOrgKey,
            key_id: org_key_id,
            key_version,
            secret_key: &org_secret,
        };
        let decrypted =
            sovret_crypto_core::decrypt(envelope_bytes, &ctx, &cred).map_err(|e| e.to_string())?;
        Ok(decrypted.plaintext)
    }

    /// Decrypts an `RCSTR` v1 encrypted media/file stream strictly inside WASM using the store
    /// org X-Wing private seed, bounded by [`MAX_RCSTR_WASM_BYTES`].
    #[cfg(feature = "admin-tools")]
    pub fn decrypt_rcstr_org_key(
        stream_bytes: &[u8],
        org_seed_hex: &str,
        expected_context_json: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if stream_bytes.len() > MAX_RCSTR_WASM_BYTES {
            return Err(String::from("RCSTR stream exceeds 32 MiB browser cap"));
        }
        let raw_ctx: ExpectedContextJson = parse_control_json(expected_context_json, "context")?;
        let ctx = parse_envelope_context(
            &raw_ctx.tenant_id_hex,
            &raw_ctx.resource_id_hex,
            raw_ctx.envelope_kind,
            raw_ctx.privacy_tier,
            raw_ctx.schema_version,
        )?;
        let org_seed = decode_hex_secret_exact::<XWING_SECRET_SEED_LEN>(org_seed_hex, "org_seed")?;
        let (org_secret, org_public) =
            XWingSecretKey::from_seed_slice(org_seed.as_ref()).map_err(|e| e.to_string())?;
        let org_key_id = org_public.key_id();

        let key_version = if let Some(ver) = raw_ctx.key_version {
            if ver == 0 {
                return Err(String::from("invalid key_version: must be >= 1"));
            }
            ver
        } else {
            let fixed_hdr = stream_bytes
                .get(..RCSTR_FIXED_HEADER_LEN)
                .ok_or_else(|| String::from("truncated RCSTR header"))?;
            if &fixed_hdr[0..5] != RCSTR_MAGIC {
                return Err(String::from("invalid RCSTR magic"));
            }
            if fixed_hdr[5] != RCSTR_FORMAT_VERSION_V1 {
                return Err(String::from("unsupported RCSTR format version"));
            }
            let (parsed_hdr, _) = parse_envelope_prefix(&stream_bytes[RCSTR_FIXED_HEADER_LEN..])
                .map_err(|e| e.to_string())?;
            if !parsed_hdr.header.flags.is_rcstr_header() {
                return Err(String::from("RCSTR embedded header missing rcstr flag"));
            }
            resolve_org_slot_key_version(&parsed_hdr.slots, &org_key_id, None)?
        };

        let cred = RecipientCredential::XWing {
            recipient_type: RecipientType::XWingOrgKey,
            key_id: org_key_id,
            key_version,
            secret_key: &org_secret,
        };
        decrypt_rcstr_with_credential(stream_bytes, &ctx, &cred)
    }

    /// Encrypts merchant private media or digital file bytes into a canonical `RCSTR` v1 stream
    /// for `1..=8` X-Wing recipients (bounded to `32 MiB` plaintext in browser WASM).
    #[cfg(feature = "admin-tools")]
    pub fn encrypt_rcstr_private_media(
        plaintext: &[u8],
        recipients_json: &str,
        context_json: &str,
    ) -> Result<Vec<u8>, String> {
        if plaintext.len() > MAX_WASM_RCSTR_PLAINTEXT_LEN {
            return Err(String::from("RCSTR plaintext exceeds 32 MiB browser cap"));
        }
        let raw_ctx: RcstrEncryptContextJson = parse_control_json(context_json, "context")?;
        let ctx = parse_envelope_context(
            &raw_ctx.tenant_id_hex,
            &raw_ctx.resource_id_hex,
            raw_ctx.envelope_kind,
            raw_ctx.privacy_tier,
            raw_ctx.schema_version,
        )?;
        let raw_recipients: Vec<XWingRecipientJson> =
            parse_control_json(recipients_json, "recipients")?;
        let parsed_keys = parse_xwing_recipient_items(&raw_recipients, 1, MAX_RECIPIENTS)?;
        let specs = build_xwing_specs(&parsed_keys);
        let chunk_size = raw_ctx.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        encrypt_stream(plaintext, &ctx, chunk_size, &specs).map_err(|e| e.to_string())
    }

    /// Encrypts Private Product plaintext into an `RCENC(kind = PrivateProduct)` envelope using
    /// Argon2id password protection (bounded by [`Argon2idBudget::WASM_CLIENT`]) plus optional
    /// X-Wing `additional_recipients` (e.g. `StoreOrgKey`).
    #[cfg(feature = "admin-tools")]
    pub fn encrypt_private_product_password_js(
        plaintext: &[u8],
        password: &str,
        context_json: &str,
    ) -> Result<Vec<u8>, String> {
        let raw_ctx: PrivateProductPasswordContextJson =
            parse_control_json(context_json, "context")?;
        if let Some(kind_u8) = raw_ctx.envelope_kind {
            let kind = EnvelopeKind::from_u8(kind_u8).map_err(|e| e.to_string())?;
            if kind != EnvelopeKind::PrivateProduct {
                return Err(String::from("envelope_kind must be PrivateProduct (4)"));
            }
        }
        let ctx = parse_envelope_context(
            &raw_ctx.tenant_id_hex,
            &raw_ctx.resource_id_hex,
            EnvelopeKind::PrivateProduct.as_u8(),
            raw_ctx.privacy_tier,
            raw_ctx.schema_version,
        )?;
        let password_version = raw_ctx.password_version.unwrap_or(1);
        let params = Argon2idParams::new(
            raw_ctx
                .argon2_m_cost_kib
                .unwrap_or(DEFAULT_ARGON2_M_COST_KIB),
            raw_ctx.argon2_t_cost.unwrap_or(DEFAULT_ARGON2_T_COST),
            raw_ctx.argon2_p_cost.unwrap_or(DEFAULT_ARGON2_P_COST),
        )
        .map_err(|e| e.to_string())?;
        params
            .check_budget(Argon2idBudget::WASM_CLIENT)
            .map_err(|e| e.to_string())?;

        let parsed_extra = parse_xwing_recipient_items(
            &raw_ctx.additional_recipients,
            0,
            MAX_RECIPIENTS.saturating_sub(1),
        )?;
        let extra_specs = build_xwing_specs(&parsed_extra);
        encrypt_private_product_password(
            plaintext,
            &ctx,
            EnvelopeFlags::default(),
            password.as_bytes(),
            password_version,
            params,
            &extra_specs,
        )
        .map_err(|e| e.to_string())
    }

    /// Encrypts Private Product plaintext into an `RCENC(kind = PrivateProduct)` envelope
    /// addressed to a VIP group X-Wing public key (`RecipientType::XWingVipGroup`) plus optional
    /// `additional_recipients` in `context_json`.
    #[cfg(feature = "admin-tools")]
    pub fn encrypt_private_product_vip_js(
        plaintext: &[u8],
        vip_group_pk_hex: &str,
        vip_group_id_hex: &str,
        key_version: u32,
        context_json: &str,
    ) -> Result<Vec<u8>, String> {
        let raw_ctx: PrivateProductVipContextJson = parse_control_json(context_json, "context")?;
        if let Some(kind_u8) = raw_ctx.envelope_kind {
            let kind = EnvelopeKind::from_u8(kind_u8).map_err(|e| e.to_string())?;
            if kind != EnvelopeKind::PrivateProduct {
                return Err(String::from("envelope_kind must be PrivateProduct (4)"));
            }
        }
        let ctx = parse_envelope_context(
            &raw_ctx.tenant_id_hex,
            &raw_ctx.resource_id_hex,
            EnvelopeKind::PrivateProduct.as_u8(),
            raw_ctx.privacy_tier,
            raw_ctx.schema_version,
        )?;
        let vip_group_id = decode_hex_exact::<16>(vip_group_id_hex, "vip_group_id")?;
        let vip_pk_bytes = decode_hex_vec(vip_group_pk_hex, XWING_PUBLIC_KEY_LEN, "vip_group_pk")?;
        let vip_pk = XWingPublicKey::from_bytes(&vip_pk_bytes).map_err(|e| e.to_string())?;

        let parsed_extra = parse_xwing_recipient_items(
            &raw_ctx.additional_recipients,
            0,
            MAX_RECIPIENTS.saturating_sub(1),
        )?;
        let extra_specs = build_xwing_specs(&parsed_extra);
        encrypt_private_product_vip(
            plaintext,
            &ctx,
            EnvelopeFlags::default(),
            vip_group_id,
            key_version,
            &vip_pk,
            &extra_specs,
        )
        .map_err(|e| e.to_string())
    }

    /// Signs a genesis (`seq = 0`), appended, or identity-rotated `SklEntryV1` with the store's
    /// Ed25519 identity signing key and returns the canonical `SklEntryJson` payload.
    #[cfg(feature = "admin-tools")]
    pub fn sign_skl_entry_json(req_json: &str) -> Result<String, String> {
        let req: SignSklEntryRequestJson = parse_control_json(req_json, "SKL sign request")?;
        let tenant_id = decode_hex_exact::<16>(&req.tenant_id_hex, "tenant_id")?;
        let role = VaultRole::from_u8(req.vault_role).map_err(|e| e.to_string())?;
        let xwing_bytes = decode_hex_vec(&req.xwing_pk_hex, XWING_PUBLIC_KEY_LEN, "xwing_pk")?;
        let xwing_pk = XWingPublicKey::from_bytes(&xwing_bytes).map_err(|e| e.to_string())?;
        let id_seed = decode_hex_secret_exact::<ED25519_SECRET_SEED_LEN>(
            &req.identity_ed25519_seed_hex,
            "identity_ed25519_seed",
        )?;
        if is_all_zero_secret(id_seed.as_ref()) {
            return Err(String::from("all-zero identity_ed25519_seed is forbidden"));
        }
        let (identity_sk, _) =
            Ed25519SigningKey::from_seed_slice(id_seed.as_ref()).map_err(|e| e.to_string())?;

        let entry = match (&req.prev_entry, &req.prev_identity_ed25519_seed_hex) {
            (None, Some(_)) => {
                return Err(String::from(
                    "prev_identity_ed25519_seed_hex is not allowed on genesis SKL entry",
                ));
            }
            (None, None) => {
                if let Some(ver) = req.key_version
                    && ver != 1
                {
                    return Err(String::from("genesis SKL entry must have key_version 1"));
                }
                SklEntryV1::sign_genesis(
                    tenant_id,
                    role,
                    xwing_pk,
                    &identity_sk,
                    req.issued_at_unix,
                )
                .map_err(|e| e.to_string())?
            }
            (Some(prev_raw), prev_id_seed_opt) => {
                let key_version = req.key_version.ok_or_else(|| {
                    String::from("key_version is required for non-genesis SKL entry")
                })?;
                let prev = parse_skl_entry_json(prev_raw)?;
                if prev.tenant_id() != &tenant_id {
                    return Err(String::from("prev_entry tenant_id mismatch"));
                }
                prev.identity_ed25519_pk()
                    .verify_strict(&prev.canonical_body_bytes(), prev.signature())
                    .map_err(|e| e.to_string())?;
                if let Some(prev_id_seed_hex) = prev_id_seed_opt {
                    let prev_id_seed = decode_hex_secret_exact::<ED25519_SECRET_SEED_LEN>(
                        prev_id_seed_hex,
                        "prev_identity_ed25519_seed",
                    )?;
                    if is_all_zero_secret(prev_id_seed.as_ref()) {
                        return Err(String::from(
                            "all-zero prev_identity_ed25519_seed is forbidden",
                        ));
                    }
                    let (prev_identity_sk, _) =
                        Ed25519SigningKey::from_seed_slice(prev_id_seed.as_ref())
                            .map_err(|e| e.to_string())?;
                    SklEntryV1::sign_next_with_identity_rotation(
                        &prev,
                        role,
                        key_version,
                        xwing_pk,
                        &prev_identity_sk,
                        &identity_sk,
                        req.issued_at_unix,
                    )
                    .map_err(|e| e.to_string())?
                } else {
                    SklEntryV1::sign_next(
                        &prev,
                        role,
                        key_version,
                        xwing_pk,
                        &identity_sk,
                        req.issued_at_unix,
                    )
                    .map_err(|e| e.to_string())?
                }
            }
        };

        let out = skl_entry_to_json(&entry);
        serde_json::to_string(&out).map_err(|_| String::from("failed to encode SKL entry json"))
    }

    /// Signs a `StaffGrantV1` and wraps the store organization X-Wing secret into an `RCSKW` v1
    /// envelope addressed to `target_staff_xwing_pk_hex`.
    #[cfg(feature = "admin-tools")]
    pub fn wrap_staff_org_key_json(req_json: &str) -> Result<String, String> {
        let req: WrapStaffOrgKeyRequestJson =
            parse_control_json(req_json, "wrap staff key request")?;
        let tenant_id = decode_hex_exact::<16>(&req.tenant_id_hex, "tenant_id")?;
        let privacy_tier = PrivacyTier::from_u8(req.privacy_tier).map_err(|e| e.to_string())?;
        let vault_role = VaultRole::from_u8(req.vault_role).map_err(|e| e.to_string())?;
        let org_seed = decode_hex_secret_exact::<XWING_SECRET_SEED_LEN>(
            &req.org_xwing_seed_hex,
            "org_xwing_seed",
        )?;
        let (org_sk, _) =
            XWingSecretKey::from_seed_slice(org_seed.as_ref()).map_err(|e| e.to_string())?;
        let target_staff_id = decode_hex_exact::<16>(&req.target_staff_id_hex, "target_staff_id")?;
        let target_pk_bytes = decode_hex_vec(
            &req.target_staff_xwing_pk_hex,
            XWING_PUBLIC_KEY_LEN,
            "target_staff_xwing_pk",
        )?;
        let target_pk = XWingPublicKey::from_bytes(&target_pk_bytes).map_err(|e| e.to_string())?;
        let grantor_staff_id =
            decode_hex_exact::<16>(&req.grantor_staff_id_hex, "grantor_staff_id")?;
        let grantor_seed = decode_hex_secret_exact::<ED25519_SECRET_SEED_LEN>(
            &req.grantor_ed25519_seed_hex,
            "grantor_ed25519_seed",
        )?;
        if is_all_zero_secret(grantor_seed.as_ref()) {
            return Err(String::from("all-zero grantor_ed25519_seed is forbidden"));
        }
        let (grantor_sk, _) =
            Ed25519SigningKey::from_seed_slice(grantor_seed.as_ref()).map_err(|e| e.to_string())?;

        let (grant, envelope) = wrap_staff_org_key(
            tenant_id,
            privacy_tier,
            vault_role,
            req.store_key_ver,
            &org_sk,
            target_staff_id,
            req.target_staff_key_version,
            &target_pk,
            req.issued_at_unix,
            grantor_staff_id,
            &grantor_sk,
        )
        .map_err(|e| e.to_string())?;

        let resp = WrapStaffOrgKeyResponseJson {
            grant_wire_hex: hex::encode(grant.to_bytes()),
            grant_signature_hex: hex::encode(grant.signature()),
            target_staff_xwing_pk_hash_hex: hex::encode(grant.target_staff_xwing_pk_hash()),
            wrapped_key_envelope_hex: hex::encode(envelope),
        };
        serde_json::to_string(&resp)
            .map_err(|_| String::from("failed to encode wrapped staff key json"))
    }

    /// Strictly verifies a `StaffGrantV1` signature and context bindings, decrypts the `RCSKW` v1
    /// wrapped organization key, and confirms it matches the SKL-anchored `expected_org_pk_hex`.
    #[cfg(feature = "admin-tools")]
    pub fn unwrap_staff_org_key_json(req_json: &str) -> Result<Zeroizing<String>, String> {
        let req: UnwrapStaffOrgKeyRequestJson =
            parse_control_json(req_json, "unwrap staff key request")?;
        let grant_bytes = decode_hex_exact::<STAFF_GRANT_WIRE_LEN>(&req.grant_wire_hex, "grant")?;
        let grant = StaffGrantV1::from_bytes(&grant_bytes).map_err(|e| e.to_string())?;
        let wrapped_envelope = decode_bounded_hex(
            &req.wrapped_key_envelope_hex,
            MAX_STAFF_WRAP_HEX_LEN,
            "wrapped_key_envelope",
        )?;
        let grantor_pk_bytes = decode_hex_exact::<ED25519_PUBLIC_KEY_LEN>(
            &req.grantor_ed25519_pk_hex,
            "grantor_ed25519_pk",
        )?;
        let grantor_vk =
            Ed25519VerifyingKey::from_bytes(&grantor_pk_bytes).map_err(|e| e.to_string())?;
        let expected_grantor_staff_id = decode_hex_exact::<16>(
            &req.expected_grantor_staff_id_hex,
            "expected_grantor_staff_id",
        )?;
        let expected_tenant_id =
            decode_hex_exact::<16>(&req.expected_tenant_id_hex, "expected_tenant_id")?;
        let privacy_tier = PrivacyTier::from_u8(req.privacy_tier).map_err(|e| e.to_string())?;
        let expected_vault_role =
            VaultRole::from_u8(req.expected_vault_role).map_err(|e| e.to_string())?;
        let expected_target_staff_id = decode_hex_exact::<16>(
            &req.expected_target_staff_id_hex,
            "expected_target_staff_id",
        )?;
        let target_staff_seed = decode_hex_secret_exact::<XWING_SECRET_SEED_LEN>(
            &req.target_staff_xwing_seed_hex,
            "target_staff_xwing_seed",
        )?;
        let (target_staff_sk, _) = XWingSecretKey::from_seed_slice(target_staff_seed.as_ref())
            .map_err(|e| e.to_string())?;
        let expected_org_pk_bytes = decode_hex_vec(
            &req.expected_org_pk_hex,
            XWING_PUBLIC_KEY_LEN,
            "expected_org_pk",
        )?;
        let expected_org_pk =
            XWingPublicKey::from_bytes(&expected_org_pk_bytes).map_err(|e| e.to_string())?;

        let org_secret = unwrap_staff_org_key(
            &grant,
            &wrapped_envelope,
            &grantor_vk,
            &expected_grantor_staff_id,
            &expected_tenant_id,
            privacy_tier,
            expected_vault_role,
            req.expected_store_key_ver,
            &expected_target_staff_id,
            req.target_staff_key_version,
            &target_staff_sk,
            &expected_org_pk,
        )
        .map_err(|e| e.to_string())?;

        let org_seed = org_secret.to_seed_bytes();
        let org_public = org_secret.public_key();
        let mut org_seed_hex = Zeroizing::new(hex::encode(org_seed.as_ref()));
        let resp = UnwrapStaffOrgKeyResponseJson {
            org_xwing_seed_hex: core::mem::take(&mut *org_seed_hex),
            org_xwing_public_key_hex: hex::encode(org_public.to_bytes()),
            org_xwing_key_id_hex: hex::encode(org_public.key_id()),
            vault_role: expected_vault_role.as_u8(),
            store_key_ver: req.expected_store_key_ver,
        };
        serde_json::to_string(&resp)
            .map(Zeroizing::new)
            .map_err(|_| String::from("failed to encode unwrapped staff key json"))
    }

    /// Wraps the store's `StoreIdentity_Ed25519` signing key and active role-split `X-Wing`
    /// organization keys into a BIP-39 authenticated `RCREC` v1 recovery backup blob bound to
    /// explicit `tenant_id_hex`, `privacy_tier`, and `recovery_version`.
    ///
    /// Rejects all-zero Ed25519 identity seeds, invalid privacy tiers, and `recovery_version == 0`.
    #[cfg(feature = "admin-tools")]
    pub fn wrap_recovery_backup_json(req_json: &str) -> Result<String, String> {
        let req: WrapRecoveryBackupRequestJson =
            parse_control_json(req_json, "wrap recovery backup request")?;
        if req.recovery_version == 0 {
            return Err(String::from("invalid recovery_version: must be >= 1"));
        }
        if req.org_keys.is_empty() || req.org_keys.len() > RECOVERY_BACKUP_MAX_KEYS {
            return Err(format!(
                "org_keys count must be 1..={RECOVERY_BACKUP_MAX_KEYS}"
            ));
        }

        let tenant_id = decode_hex_exact::<16>(&req.tenant_id_hex, "tenant_id")?;
        let privacy_tier = PrivacyTier::from_u8(req.privacy_tier).map_err(|e| e.to_string())?;
        let recovery_secret =
            RecoveryMasterSecret::from_mnemonic(&req.mnemonic).map_err(|e| e.to_string())?;

        let id_seed = decode_hex_secret_exact::<ED25519_SECRET_SEED_LEN>(
            &req.store_identity_ed25519_seed_hex,
            "store_identity_ed25519_seed",
        )?;
        if is_all_zero_secret(id_seed.as_ref()) {
            return Err(String::from(
                "all-zero store_identity_ed25519_seed is forbidden",
            ));
        }
        let (store_identity_secret, store_identity_public) =
            Ed25519SigningKey::from_seed_slice(id_seed.as_ref()).map_err(|e| e.to_string())?;

        let mut parsed_org_keys: Vec<(VaultRole, u32, XWingSecretKey, XWingPublicKey)> =
            Vec::with_capacity(req.org_keys.len());
        for entry in &req.org_keys {
            let role = VaultRole::from_u8(entry.vault_role).map_err(|e| e.to_string())?;
            if entry.key_version == 0 {
                return Err(String::from("invalid org key_version: must be >= 1"));
            }
            let org_seed = decode_hex_secret_exact::<XWING_SECRET_SEED_LEN>(
                &entry.xwing_seed_hex,
                "org_xwing_seed",
            )?;
            let (org_secret, org_public) =
                XWingSecretKey::from_seed_slice(org_seed.as_ref()).map_err(|e| e.to_string())?;
            parsed_org_keys.push((role, entry.key_version, org_secret, org_public));
        }

        let backup_entries: Vec<OrgKeyBackupEntry<'_>> = parsed_org_keys
            .iter()
            .map(|(role, ver, sk, _)| OrgKeyBackupEntry {
                vault_role: *role,
                key_version: *ver,
                xwing_secret: sk,
            })
            .collect();

        let blob = wrap_recovery_backup(
            &recovery_secret,
            tenant_id,
            privacy_tier,
            req.recovery_version,
            &store_identity_secret,
            &backup_entries,
        )
        .map_err(|e| e.to_string())?;

        let primary_pk = parsed_org_keys
            .iter()
            .find(|(role, _, _, _)| *role == VaultRole::OrgMaster)
            .or_else(|| parsed_org_keys.first())
            .map(|(_, _, _, pk)| pk)
            .ok_or_else(|| String::from("recovery backup missing org keys"))?;

        let resp = WrapRecoveryBackupResponseJson {
            blob_hex: hex::encode(blob),
            tenant_id_hex: hex::encode(tenant_id),
            recovery_version: req.recovery_version,
            privacy_tier: privacy_tier.as_u8(),
            store_identity_ed25519_pk_hex: hex::encode(store_identity_public.to_bytes()),
            org_public_key_hex: hex::encode(primary_pk.to_bytes()),
            org_key_id_hex: hex::encode(primary_pk.key_id()),
        };
        serde_json::to_string(&resp)
            .map_err(|_| String::from("failed to encode recovery backup json"))
    }

    /// Unwraps a BIP-39 authenticated `RCREC` v1 recovery backup blob strictly verifying
    /// caller-supplied `tenant_id_hex`, `expected_privacy_tier`, and `expected_recovery_version`
    /// (preventing version rollback and tier downgrade attacks) and rejecting all-zero Ed25519
    /// identity seeds.
    #[cfg(feature = "admin-tools")]
    pub fn unwrap_recovery_backup_json(
        mnemonic: &str,
        blob_hex: &str,
        tenant_id_hex: &str,
        expected_privacy_tier: u8,
        expected_recovery_version: u32,
    ) -> Result<Zeroizing<String>, String> {
        if expected_recovery_version == 0 {
            return Err(String::from(
                "invalid expected_recovery_version: must be >= 1",
            ));
        }
        let tenant_id = decode_hex_exact::<16>(tenant_id_hex, "tenant_id")?;
        let privacy_tier =
            PrivacyTier::from_u8(expected_privacy_tier).map_err(|e| e.to_string())?;
        let recovery_secret =
            RecoveryMasterSecret::from_mnemonic(mnemonic).map_err(|e| e.to_string())?;
        let blob = decode_bounded_hex(blob_hex, MAX_RECOVERY_BLOB_HEX_LEN, "recovery blob")?;

        let bundle = unwrap_recovery_backup(
            &blob,
            &recovery_secret,
            &tenant_id,
            privacy_tier,
            expected_recovery_version,
        )
        .map_err(|e| e.to_string())?;

        let primary = bundle
            .org_key_for_role(VaultRole::OrgMaster)
            .or_else(|| bundle.org_keys().first())
            .ok_or_else(|| String::from("recovery bundle missing org keys"))?;
        let primary_seed = primary.xwing_secret().to_seed_bytes();
        let primary_pk = primary.xwing_secret().public_key();
        let mut primary_seed_hex = Zeroizing::new(hex::encode(primary_seed.as_ref()));

        let id_seed = bundle.store_identity_sk().to_seed_bytes();
        if is_all_zero_secret(id_seed.as_ref()) {
            return Err(String::from(
                "recovery bundle contains forbidden all-zero Ed25519 identity seed",
            ));
        }
        let mut id_seed_hex = Zeroizing::new(hex::encode(id_seed.as_ref()));

        let mut org_keys = Vec::with_capacity(bundle.org_keys().len());
        for entry in bundle.org_keys() {
            let seed = entry.xwing_secret().to_seed_bytes();
            let pk = entry.xwing_secret().public_key();
            let mut seed_hex = Zeroizing::new(hex::encode(seed.as_ref()));
            org_keys.push(RecoveredOrgKeyJson {
                vault_role: entry.vault_role().as_u8(),
                key_version: entry.key_version(),
                xwing_seed_hex: core::mem::take(&mut *seed_hex),
                xwing_public_key_hex: hex::encode(pk.to_bytes()),
                xwing_key_id_hex: hex::encode(pk.key_id()),
            });
        }

        let resp = UnwrapRecoveryBackupResponseJson {
            tenant_id_hex: hex::encode(bundle.tenant_id()),
            recovery_version: bundle.recovery_version(),
            org_seed_hex: core::mem::take(&mut *primary_seed_hex),
            org_public_key_hex: hex::encode(primary_pk.to_bytes()),
            org_key_id_hex: hex::encode(primary_pk.key_id()),
            store_identity_ed25519_seed_hex: core::mem::take(&mut *id_seed_hex),
            org_keys,
        };
        serde_json::to_string(&resp)
            .map(Zeroizing::new)
            .map_err(|_| String::from("failed to encode unwrapped recovery json"))
    }

    /// Wraps a VIP group's 32-byte X-Wing secret seed inside a domain-separated `RCVIP` v1
    /// envelope for `1..=8` recipients (e.g. a VIP member's `XWingCustomerVault` or merchant
    /// `XWingOrgKey`).
    #[cfg(feature = "admin-tools")]
    pub fn wrap_vip_group_key_json(req_json: &str) -> Result<String, String> {
        let req: WrapVipGroupKeyRequestJson =
            parse_control_json(req_json, "wrap VIP group key request")?;
        let tenant_id = decode_hex_exact::<16>(&req.tenant_id_hex, "tenant_id")?;
        let vip_group_id = decode_hex_exact::<16>(&req.vip_group_id_hex, "vip_group_id")?;
        let privacy_tier = PrivacyTier::from_u8(req.privacy_tier).map_err(|e| e.to_string())?;
        let vip_seed = decode_hex_secret_exact::<XWING_SECRET_SEED_LEN>(
            &req.vip_group_seed_hex,
            "vip_group_seed",
        )?;
        let (vip_secret, vip_public) =
            XWingSecretKey::from_seed_slice(vip_seed.as_ref()).map_err(|e| e.to_string())?;

        let parsed_recipients = parse_xwing_recipient_items(&req.recipients, 1, MAX_RECIPIENTS)?;
        let specs = build_xwing_specs(&parsed_recipients);
        let wrapped = wrap_vip_group_key(
            tenant_id,
            vip_group_id,
            req.group_key_version,
            privacy_tier,
            &vip_secret,
            &specs,
        )
        .map_err(|e| e.to_string())?;

        let resp = WrapVipGroupKeyResponseJson {
            wrapped_envelope_hex: hex::encode(wrapped),
            vip_group_id_hex: hex::encode(vip_group_id),
            group_key_version: req.group_key_version,
            vip_group_public_key_hex: hex::encode(vip_public.to_bytes()),
            vip_group_key_id_hex: hex::encode(vip_public.key_id()),
        };
        serde_json::to_string(&resp)
            .map_err(|_| String::from("failed to encode wrapped VIP group key json"))
    }
}

/// Overwrites `buf` with zeroes in place via `zeroize`.
///
/// JavaScript callers MUST call `wipe_bytes(buf)` (or `buf.fill(0)`) on every secret `Uint8Array`
/// returned across the WASM boundary once processing finishes.
#[wasm_bindgen]
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

#[wasm_bindgen]
#[must_use]
pub fn protocol_info() -> String {
    api::protocol_info_json()
}

/// Generates a Strict Account ID string.
///
/// **JS boundary note:** JavaScript strings are immutable and GC-managed; prefer
/// [`generate_strict_account_id_bytes`] when holding the secret in JS memory before display.
#[wasm_bindgen]
pub fn generate_strict_account_id() -> Result<String, JsValue> {
    api::generate_strict_account_id()
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Generates a Strict Account ID as a wipeable UTF-8 `Uint8Array`.
/// Callers MUST wipe the returned buffer via [`wipe_bytes`] / `buf.fill(0)`.
#[wasm_bindgen]
pub fn generate_strict_account_id_bytes() -> Result<Vec<u8>, JsValue> {
    api::generate_strict_account_id_bytes()
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn validate_strict_account_id(input: String) -> Result<String, JsValue> {
    let input = zeroize::Zeroizing::new(input);
    api::validate_strict_account_id(&input)
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Derives public Strict session metadata JSON (`auth_lookup_id_hex` + public keys, zero secrets).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn derive_strict_session_json(
    account_id: String,
    tenant_id_hex: &str,
) -> Result<String, JsValue> {
    let account_id = zeroize::Zeroizing::new(account_id);
    api::derive_strict_session_json(&account_id, tenant_id_hex).map_err(|e| JsValue::from_str(&e))
}

/// Derives the raw 32-byte OPAQUE `auth_secret` as a wipeable `Uint8Array`.
/// Callers MUST wipe the returned buffer via [`wipe_bytes`] / `buf.fill(0)` after OPAQUE login.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn derive_strict_auth_secret(
    account_id: String,
    tenant_id_hex: &str,
) -> Result<Vec<u8>, JsValue> {
    let account_id = zeroize::Zeroizing::new(account_id);
    api::derive_strict_auth_secret(&account_id, tenant_id_hex)
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn verify_skl_json(
    tenant_id_hex: &str,
    skl_json: &str,
    pinned_checkpoint_json: Option<String>,
) -> Result<String, JsValue> {
    api::verify_skl_json(tenant_id_hex, skl_json, pinned_checkpoint_json.as_deref())
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn encrypt_rcenc_xwing(
    plaintext: Vec<u8>,
    tenant_id_hex: &str,
    resource_id_hex: &str,
    envelope_kind: u8,
    privacy_tier: u8,
    schema_version: u16,
    recipients_json: &str,
) -> Result<Vec<u8>, JsValue> {
    let plaintext = zeroize::Zeroizing::new(plaintext);
    api::encrypt_rcenc_xwing(
        &plaintext,
        tenant_id_hex,
        resource_id_hex,
        envelope_kind,
        privacy_tier,
        schema_version,
        recipients_json,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts an `RCSTR` v1 encrypted digital file stream for a Strict customer inside WASM.
/// Callers MUST wipe the returned `Uint8Array` via [`wipe_bytes`] / `buf.fill(0)` once saved.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn decrypt_rcstr_strict_customer(
    stream_bytes: &[u8],
    account_id: String,
    tenant_id_hex: &str,
    file_id_hex: &str,
    envelope_kind: u8,
    privacy_tier: u8,
    schema_version: u16,
    customer_key_version: u32,
) -> Result<Vec<u8>, JsValue> {
    let account_id = zeroize::Zeroizing::new(account_id);
    api::decrypt_rcstr_strict_customer(
        stream_bytes,
        &account_id,
        tenant_id_hex,
        file_id_hex,
        envelope_kind,
        privacy_tier,
        schema_version,
        customer_key_version,
    )
    .map(unwrap_zeroizing_vec)
    .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts a Strict customer `RCENC` envelope and returns plaintext as a wipeable `Uint8Array`.
/// Callers MUST wipe the returned buffer via [`wipe_bytes`] / `buf.fill(0)` once rendered.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn decrypt_rcenc_strict_customer(
    envelope: &[u8],
    account_id: String,
    tenant_id_hex: &str,
    resource_id_hex: &str,
    envelope_kind: u8,
    privacy_tier: u8,
    schema_version: u16,
    customer_key_version: u32,
) -> Result<Vec<u8>, JsValue> {
    let account_id = zeroize::Zeroizing::new(account_id);
    api::decrypt_rcenc_strict_customer(
        envelope,
        &account_id,
        tenant_id_hex,
        resource_id_hex,
        envelope_kind,
        privacy_tier,
        schema_version,
        customer_key_version,
    )
    .map(unwrap_zeroizing_vec)
    .map_err(|e| JsValue::from_str(&e))
}

/// Unwraps a domain-separated `RCVIP` v1 VIP group key envelope for a Strict buyer account,
/// returning the validated 74-byte `RCVIP` frame as a wipeable `Uint8Array`.
/// Callers MUST wipe the returned buffer via [`wipe_bytes`] / `buf.fill(0)` immediately after use.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn unwrap_vip_group_key_strict_customer(
    strict_account_id: String,
    tenant_id_hex: &str,
    vip_group_id_hex: &str,
    expected_privacy_tier: u8,
    rcvip_envelope_bytes: &[u8],
    customer_key_version: u32,
) -> Result<Vec<u8>, JsValue> {
    let strict_account_id = zeroize::Zeroizing::new(strict_account_id);
    api::unwrap_vip_group_key_strict_customer(
        &strict_account_id,
        tenant_id_hex,
        vip_group_id_hex,
        expected_privacy_tier,
        rcvip_envelope_bytes,
        customer_key_version,
    )
    .map(unwrap_zeroizing_vec)
    .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts a password-protected Private Product `RCENC` envelope under `Argon2idBudget::WASM_CLIENT`.
/// Callers MUST wipe the returned plaintext `Uint8Array` via [`wipe_bytes`] / `buf.fill(0)`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_private_product_password(
    envelope: &[u8],
    tenant_id_hex: &str,
    product_id_hex: &str,
    privacy_tier: u8,
    schema_version: u16,
    password: String,
) -> Result<Vec<u8>, JsValue> {
    let password = zeroize::Zeroizing::new(password);
    api::decrypt_private_product_password_bytes(
        envelope,
        tenant_id_hex,
        product_id_hex,
        privacy_tier,
        schema_version,
        &password,
    )
    .map(unwrap_zeroizing_vec)
    .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts a VIP Group Private Product `RCENC` envelope via `#k=...` fragment.
/// Callers MUST wipe the returned plaintext `Uint8Array` via [`wipe_bytes`] / `buf.fill(0)`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_private_product_vip_fragment(
    envelope: &[u8],
    tenant_id_hex: &str,
    product_id_hex: &str,
    privacy_tier: u8,
    schema_version: u16,
    vip_group_id_hex: &str,
    url_fragment: String,
) -> Result<Vec<u8>, JsValue> {
    let url_fragment = zeroize::Zeroizing::new(url_fragment);
    api::decrypt_private_product_vip_fragment_bytes(
        envelope,
        tenant_id_hex,
        product_id_hex,
        privacy_tier,
        schema_version,
        vip_group_id_hex,
        &url_fragment,
    )
    .map(unwrap_zeroizing_vec)
    .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts an `RCSTR` v1 encrypted digital file stream inside WASM using a pre-unwrapped
/// 32-byte `file_dek` from a staff-approved delivery grant.
/// Callers MUST wipe both `file_dek` and the returned `Uint8Array` via [`wipe_bytes`].
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_rcstr_with_file_dek(
    stream_bytes: &[u8],
    file_dek: Vec<u8>,
    tenant_id_hex: &str,
    file_id_hex: &str,
) -> Result<Vec<u8>, JsValue> {
    let file_dek = zeroize::Zeroizing::new(file_dek);
    api::decrypt_rcstr_with_file_dek(stream_bytes, &file_dek, tenant_id_hex, file_id_hex)
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts a VIP Group Private Product `RCENC` envelope using an unwrapped 32-byte VIP group
/// X-Wing seed (`RCVIP` flow).
/// Callers MUST wipe both `vip_seed` and the returned plaintext `Uint8Array` via [`wipe_bytes`].
#[wasm_bindgen]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn decrypt_private_product_vip_seed(
    envelope: &[u8],
    tenant_id_hex: &str,
    product_id_hex: &str,
    privacy_tier: u8,
    schema_version: u16,
    vip_group_id_hex: &str,
    group_key_version: u32,
    vip_seed: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let vip_seed = zeroize::Zeroizing::new(vip_seed);
    api::decrypt_private_product_vip_seed_bytes(
        envelope,
        tenant_id_hex,
        product_id_hex,
        privacy_tier,
        schema_version,
        vip_group_id_hex,
        group_key_version,
        &vip_seed,
    )
    .map(unwrap_zeroizing_vec)
    .map_err(|e| JsValue::from_str(&e))
}

/// Starts storefront buyer OPAQUE registration (`Ristretto255` + `TripleDh` + `Argon2id`).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn opaque_register_start(password: Vec<u8>) -> Result<String, JsValue> {
    let password = zeroize::Zeroizing::new(password);
    api::opaque_register_start(&password).map_err(|e| JsValue::from_str(&e))
}

/// Finishes storefront buyer OPAQUE registration, returning the hex-encoded `RegistrationUpload`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn opaque_register_finish(
    state_handle: u32,
    password: Vec<u8>,
    registration_response_hex: &str,
    tenant_id_hex: &str,
    client_identity: &[u8],
) -> Result<String, JsValue> {
    let password = zeroize::Zeroizing::new(password);
    api::opaque_register_finish(
        state_handle,
        &password,
        registration_response_hex,
        tenant_id_hex,
        client_identity,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Starts storefront buyer OPAQUE login (`Ristretto255` + `TripleDh` + `Argon2id`).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn opaque_login_start(password: Vec<u8>) -> Result<String, JsValue> {
    let password = zeroize::Zeroizing::new(password);
    api::opaque_login_start(&password).map_err(|e| JsValue::from_str(&e))
}

/// Finishes storefront buyer OPAQUE login, returning the hex-encoded `CredentialFinalization`.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn opaque_login_finish(
    state_handle: u32,
    password: Vec<u8>,
    credential_response_hex: &str,
    tenant_id_hex: &str,
    client_identity: &[u8],
) -> Result<String, JsValue> {
    let password = zeroize::Zeroizing::new(password);
    api::opaque_login_finish(
        state_handle,
        &password,
        credential_response_hex,
        tenant_id_hex,
        client_identity,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Discards and zeroizes an unused WASM-internal OPAQUE client state handle.
#[wasm_bindgen]
pub fn opaque_discard_state(state_handle: u32) {
    api::opaque_discard_state(state_handle);
}

#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn inspect_vip_fragment_json(url_fragment: String) -> Result<String, JsValue> {
    let url_fragment = zeroize::Zeroizing::new(url_fragment);
    api::inspect_vip_fragment_json(&url_fragment).map_err(|e| JsValue::from_str(&e))
}

/// Generates a 24-word BIP-39 recovery phrase string.
/// Prefer [`generate_recovery_mnemonic_bytes`] for wipeable JS `Uint8Array` storage.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
pub fn generate_recovery_mnemonic() -> Result<String, JsValue> {
    api::generate_recovery_mnemonic()
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Generates a 24-word BIP-39 recovery phrase as a wipeable UTF-8 `Uint8Array`.
/// Callers MUST wipe the returned buffer via [`wipe_bytes`] / `buf.fill(0)`.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
pub fn generate_recovery_mnemonic_bytes() -> Result<Vec<u8>, JsValue> {
    api::generate_recovery_mnemonic_bytes()
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn validate_recovery_mnemonic(phrase: String) -> Result<bool, JsValue> {
    let phrase = zeroize::Zeroizing::new(phrase);
    api::validate_recovery_mnemonic(&phrase).map_err(|e| JsValue::from_str(&e))
}

/// Splits a recovery mnemonic into Shamir shares JSON.
/// **JS boundary note:** Contains share secrets in JSON; discard immediately after export/print.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn split_recovery_mnemonic_shamir_json(
    phrase: String,
    tenant_id_hex: &str,
    threshold: u8,
    total_shares: u8,
) -> Result<String, JsValue> {
    let phrase = zeroize::Zeroizing::new(phrase);
    api::split_recovery_mnemonic_shamir_json(&phrase, tenant_id_hex, threshold, total_shares)
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Reconstructs a 24-word BIP-39 recovery phrase string.
/// Prefer [`combine_shamir_shares_to_mnemonic_bytes`] for wipeable JS `Uint8Array` storage.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn combine_shamir_shares_to_mnemonic(
    tenant_id_hex: &str,
    share_wires_json: String,
) -> Result<String, JsValue> {
    let share_wires_json = zeroize::Zeroizing::new(share_wires_json);
    api::combine_shamir_shares_to_mnemonic(tenant_id_hex, &share_wires_json)
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Reconstructs a 24-word BIP-39 recovery phrase as a wipeable UTF-8 `Uint8Array`.
/// Callers MUST wipe the returned buffer via [`wipe_bytes`] / `buf.fill(0)`.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn combine_shamir_shares_to_mnemonic_bytes(
    tenant_id_hex: &str,
    share_wires_json: String,
) -> Result<Vec<u8>, JsValue> {
    let share_wires_json = zeroize::Zeroizing::new(share_wires_json);
    api::combine_shamir_shares_to_mnemonic_bytes(tenant_id_hex, &share_wires_json)
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

/// Generates a fresh post-quantum X-Wing + Ed25519 staff keypair using platform CSPRNG (`getrandom`).
///
/// **JS boundary note:** Contains raw secret seeds in hex JSON; immediately wrap under the
/// staff member's personal Vault KEK and discard the returned string.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
pub fn generate_staff_keypair_json() -> Result<String, JsValue> {
    api::generate_staff_keypair_json()
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts an `RCENC` v1 envelope strictly inside WASM using the store org X-Wing private seed.
/// Callers MUST wipe the returned plaintext `Uint8Array` via [`wipe_bytes`] / `buf.fill(0)`.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_rcenc_org_key(
    envelope_bytes: &[u8],
    org_seed_hex: String,
    expected_context_json: &str,
) -> Result<Vec<u8>, JsValue> {
    let org_seed_hex = zeroize::Zeroizing::new(org_seed_hex);
    api::decrypt_rcenc_org_key(envelope_bytes, &org_seed_hex, expected_context_json)
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

/// Decrypts an `RCSTR` v1 stream (bounded by [`MAX_RCSTR_WASM_BYTES`]) strictly inside WASM using
/// the store org X-Wing private seed.
/// Callers MUST wipe the returned plaintext `Uint8Array` via [`wipe_bytes`] / `buf.fill(0)`.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_rcstr_org_key(
    stream_bytes: &[u8],
    org_seed_hex: String,
    expected_context_json: &str,
) -> Result<Vec<u8>, JsValue> {
    let org_seed_hex = zeroize::Zeroizing::new(org_seed_hex);
    api::decrypt_rcstr_org_key(stream_bytes, &org_seed_hex, expected_context_json)
        .map(unwrap_zeroizing_vec)
        .map_err(|e| JsValue::from_str(&e))
}

/// Encrypts merchant private media or digital file bytes into a canonical `RCSTR` v1 stream.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn encrypt_rcstr_private_media(
    plaintext: Vec<u8>,
    recipients_json: &str,
    context_json: &str,
) -> Result<Vec<u8>, JsValue> {
    let plaintext = zeroize::Zeroizing::new(plaintext);
    api::encrypt_rcstr_private_media(&plaintext, recipients_json, context_json)
        .map_err(|e| JsValue::from_str(&e))
}

/// Encrypts Private Product metadata into a password-protected `RCENC` v1 envelope under
/// `Argon2idBudget::WASM_CLIENT`.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn encrypt_private_product_password_js(
    plaintext: Vec<u8>,
    password: String,
    context_json: &str,
) -> Result<Vec<u8>, JsValue> {
    let plaintext = zeroize::Zeroizing::new(plaintext);
    let password = zeroize::Zeroizing::new(password);
    api::encrypt_private_product_password_js(&plaintext, &password, context_json)
        .map_err(|e| JsValue::from_str(&e))
}

/// Encrypts Private Product metadata into a VIP Group `RCENC` v1 envelope.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn encrypt_private_product_vip_js(
    plaintext: Vec<u8>,
    vip_group_pk_hex: &str,
    vip_group_id_hex: &str,
    key_version: u32,
    context_json: &str,
) -> Result<Vec<u8>, JsValue> {
    let plaintext = zeroize::Zeroizing::new(plaintext);
    api::encrypt_private_product_vip_js(
        &plaintext,
        vip_group_pk_hex,
        vip_group_id_hex,
        key_version,
        context_json,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Signs a genesis, appended, or identity-rotated `SklEntryV1` with an Ed25519 identity key.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn sign_skl_entry_json(req_json: String) -> Result<String, JsValue> {
    let req_json = zeroize::Zeroizing::new(req_json);
    api::sign_skl_entry_json(&req_json).map_err(|e| JsValue::from_str(&e))
}

/// Creates a signed `StaffGrantV1` + `RCSKW` v1 wrapped store organization key for a staff member.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn wrap_staff_org_key_json(req_json: String) -> Result<String, JsValue> {
    let req_json = zeroize::Zeroizing::new(req_json);
    api::wrap_staff_org_key_json(&req_json).map_err(|e| JsValue::from_str(&e))
}

/// Verifies a `StaffGrantV1` and unwraps an `RCSKW` v1 store organization key.
///
/// **JS boundary note:** Contains the unwrapped `org_xwing_seed_hex` in JSON; store strictly in
/// client memory and wipe/discard immediately on vault lock.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn unwrap_staff_org_key_json(req_json: String) -> Result<String, JsValue> {
    let req_json = zeroize::Zeroizing::new(req_json);
    api::unwrap_staff_org_key_json(&req_json)
        .map(unwrap_zeroizing_string)
        .map_err(|e| JsValue::from_str(&e))
}

/// Wraps the store's Ed25519 identity signing key and role-split X-Wing organization keys into a
/// BIP-39 authenticated `RCREC` v1 recovery blob bound to explicit `tenant_id_hex`,
/// `privacy_tier`, and `recovery_version`.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn wrap_recovery_backup_json(req_json: String) -> Result<String, JsValue> {
    let req_json = zeroize::Zeroizing::new(req_json);
    api::wrap_recovery_backup_json(&req_json).map_err(|e| JsValue::from_str(&e))
}

/// Unwraps a BIP-39 authenticated `RCREC` v1 recovery blob, strictly enforcing caller-supplied
/// `tenant_id_hex`, `expected_privacy_tier`, and `expected_recovery_version`.
///
/// **JS boundary note:** Contains recovered secret seeds in JSON; immediately re-wrap into the
/// staff vault and discard the returned string.
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn unwrap_recovery_backup_json(
    mnemonic: String,
    blob_hex: &str,
    tenant_id_hex: &str,
    expected_privacy_tier: u8,
    expected_recovery_version: u32,
) -> Result<String, JsValue> {
    let mnemonic = zeroize::Zeroizing::new(mnemonic);
    api::unwrap_recovery_backup_json(
        &mnemonic,
        blob_hex,
        tenant_id_hex,
        expected_privacy_tier,
        expected_recovery_version,
    )
    .map(unwrap_zeroizing_string)
    .map_err(|e| JsValue::from_str(&e))
}

/// Wraps a VIP group secret seed for `1..=8` recipients (`RCVIP` v1).
#[cfg(feature = "admin-tools")]
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)]
pub fn wrap_vip_group_key_json(req_json: String) -> Result<String, JsValue> {
    let req_json = zeroize::Zeroizing::new(req_json);
    api::wrap_vip_group_key_json(&req_json).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::api;
    use sovret_crypto_core::{
        Argon2idParams, DEFAULT_CHUNK_SIZE, Ed25519SigningKey, EnvelopeContext, EnvelopeFlags,
        EnvelopeKind, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST, PrivacyTier,
        RcstrEncryptor, RecipientSpec, RecipientType, SklEntryV1, StrictAccountId, VaultRole,
        VipInviteFragment, XWingSecretKey, encrypt_private_product_password,
        encrypt_private_product_vip,
    };

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wasm_api_end_to_end_checkout_skl_private_product_and_shamir() -> Result<(), String> {
        let info: serde_json::Value =
            serde_json::from_str(&api::protocol_info_json()).map_err(|e| e.to_string())?;
        assert_eq!(info["rcenc_version"], 1);
        assert_eq!(info["rcstr_version"], 1);

        let tenant_id = [0x11_u8; 16];
        let tenant_hex = hex::encode(tenant_id);
        let order_id = [0x22_u8; 16];
        let order_hex = hex::encode(order_id);

        // 1. Strict Account ID + public session JSON (zero secrets) + binary auth_secret.
        let account_id = api::generate_strict_account_id()?;
        let normalized = api::validate_strict_account_id(&account_id.to_lowercase())?;
        assert_eq!(normalized.as_str(), account_id.as_str());
        let id_bytes = api::generate_strict_account_id_bytes()?;
        assert_eq!(id_bytes.len(), 34);
        let session_str = api::derive_strict_session_json(&account_id, &tenant_hex)?;
        let session: serde_json::Value =
            serde_json::from_str(&session_str).map_err(|e| e.to_string())?;
        assert!(session.get("auth_secret_hex").is_none());
        let mut auth_secret = api::derive_strict_auth_secret(&account_id, &tenant_hex)?;
        assert_eq!(auth_secret.len(), 32);
        super::wipe_bytes(&mut auth_secret);
        assert!(auth_secret.iter().all(|&b| b == 0));
        let cust_pk_hex = session["xwing_public_key_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing cust pk"))?;
        let cust_key_id_hex = session["xwing_key_id_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing cust key id"))?;

        // 2. SKL JSON verification.
        let (store_id_sk, _store_id_vk) =
            Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let (_org_sk, org_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let e0 = SklEntryV1::sign_genesis(
            tenant_id,
            VaultRole::OrgMaster,
            org_pk.clone(),
            &store_id_sk,
            1_795_400_000,
        )
        .map_err(|e| e.to_string())?;
        let skl_json = serde_json::json!({
            "entries": [{
                "tenant_id_hex": tenant_hex,
                "seq": e0.seq(),
                "vault_role": e0.vault_role().as_u8(),
                "key_version": e0.key_version(),
                "xwing_pk_hex": hex::encode(e0.xwing_pk().to_bytes()),
                "identity_ed25519_pk_hex": hex::encode(e0.identity_ed25519_pk().to_bytes()),
                "issued_at_unix": e0.issued_at_unix(),
                "prev_entry_hash_hex": hex::encode(e0.prev_entry_hash()),
                "signature_hex": hex::encode(e0.signature()),
                "rotation_cross_signature_hex": null
            }]
        })
        .to_string();
        let verified_str = api::verify_skl_json(&tenant_hex, &skl_json, None)?;
        // Duplicate JSON keys (including Unicode-escaped duplicates) rejected.
        let dup_skl = format!(
            r#"{{"entries":[],"\u0065ntries":{}}}"#,
            &skl_json[11..skl_json.len() - 1]
        );
        assert!(api::verify_skl_json(&tenant_hex, &dup_skl, None).is_err());
        let verified: serde_json::Value =
            serde_json::from_str(&verified_str).map_err(|e| e.to_string())?;
        let verified_org_pk_hex = verified["org_master"]["xwing_pk_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing org pk"))?;
        let verified_org_key_id_hex = verified["org_master"]["key_id_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing org key id"))?;

        // 3. Dual-wrapped Strict order encrypt -> customer decrypt inside WASM.
        let recipients_json = serde_json::json!([
            {
                "recipient_type": 1,
                "key_id_hex": verified_org_key_id_hex,
                "key_version": 1,
                "xwing_public_key_hex": verified_org_pk_hex
            },
            {
                "recipient_type": 2,
                "key_id_hex": cust_key_id_hex,
                "key_version": 1,
                "xwing_public_key_hex": cust_pk_hex
            }
        ])
        .to_string();
        let order_pt = b"{\"ship_to\":\"Strict Vault Buyer\"}";
        let envelope = api::encrypt_rcenc_xwing(
            order_pt,
            &tenant_hex,
            &order_hex,
            EnvelopeKind::OrderFulfillment.as_u8(),
            PrivacyTier::Strict.as_u8(),
            1,
            &recipients_json,
        )?;
        let decrypted = api::decrypt_rcenc_strict_customer(
            &envelope,
            &account_id,
            &tenant_hex,
            &order_hex,
            EnvelopeKind::OrderFulfillment.as_u8(),
            PrivacyTier::Strict.as_u8(),
            1,
            1,
        )?;
        assert_eq!(decrypted.as_slice(), order_pt);

        // 4. Private Product password & VIP `#k=` decrypt (plus WASM Argon2id DoS cap check).
        let prod_id = [0x33_u8; 16];
        let prod_hex = hex::encode(prod_id);
        let prod_ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PrivateProduct,
            tenant_id,
            resource_id: prod_id,
            privacy_tier: PrivacyTier::Strict,
            schema_version: 1,
        };
        let params =
            Argon2idParams::new(MIN_ARGON2_M_COST_KIB, MIN_ARGON2_T_COST, MIN_ARGON2_P_COST)
                .map_err(|e| e.to_string())?;
        let pw_ct = encrypt_private_product_password(
            b"secret-drop",
            &prod_ctx,
            EnvelopeFlags::default(),
            b"drop-pass-2026",
            1,
            params,
            &[],
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            api::decrypt_private_product_password_bytes(
                &pw_ct,
                &tenant_hex,
                &prod_hex,
                PrivacyTier::Strict.as_u8(),
                1,
                "drop-pass-2026"
            )?
            .as_slice(),
            b"secret-drop"
        );
        // Hostile 128 MiB / t=8 envelope rejected by WASM_CLIENT Argon2id budget before KDF.
        let mut hostile_pw_ct = pw_ct.clone();
        let kem_offset = sovret_crypto_core::RCENC_HEADER_LEN + 1 + 16 + 4 + 2;
        hostile_pw_ct[kem_offset + 32..kem_offset + 36]
            .copy_from_slice(&sovret_crypto_core::MAX_ARGON2_M_COST_KIB.to_be_bytes());
        hostile_pw_ct[kem_offset + 36..kem_offset + 40]
            .copy_from_slice(&sovret_crypto_core::MAX_ARGON2_T_COST.to_be_bytes());
        assert!(
            api::decrypt_private_product_password_bytes(
                &hostile_pw_ct,
                &tenant_hex,
                &prod_hex,
                PrivacyTier::Strict.as_u8(),
                1,
                "drop-pass-2026"
            )
            .is_err()
        );

        let vip_group_id = [0x44_u8; 16];
        let vip_hex = hex::encode(vip_group_id);
        let (vip_secret, vip_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let frag = VipInviteFragment::from_secret_key(1, &vip_secret).map_err(|e| e.to_string())?;
        let frag_str = frag.to_url_fragment();
        let frag_info: serde_json::Value =
            serde_json::from_str(&api::inspect_vip_fragment_json(&frag_str)?)
                .map_err(|e| e.to_string())?;
        assert_eq!(frag_info["key_version"], 1);
        let vip_ct = encrypt_private_product_vip(
            b"vip-secret",
            &prod_ctx,
            EnvelopeFlags::default(),
            vip_group_id,
            1,
            &vip_public,
            &[],
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            api::decrypt_private_product_vip_fragment_bytes(
                &vip_ct,
                &tenant_hex,
                &prod_hex,
                PrivacyTier::Strict.as_u8(),
                1,
                &vip_hex,
                &frag_str
            )?
            .as_slice(),
            b"vip-secret"
        );

        // 5. BIP-39 Recovery + Shamir 2-of-3 split & combine (admin-tools feature).
        #[cfg(feature = "admin-tools")]
        {
            let phrase = api::generate_recovery_mnemonic()?;
            assert!(api::validate_recovery_mnemonic(&phrase)?);
            let phrase_bytes = api::generate_recovery_mnemonic_bytes()?;
            assert!(!phrase_bytes.is_empty());
            let shares_str = api::split_recovery_mnemonic_shamir_json(&phrase, &tenant_hex, 2, 3)?;
            let shares: Vec<serde_json::Value> =
                serde_json::from_str(&shares_str).map_err(|e| e.to_string())?;
            assert_eq!(shares.len(), 3);
            let subset_json =
                serde_json::json!([shares[0]["share_wire_hex"], shares[2]["share_wire_hex"]])
                    .to_string();
            let recovered_phrase =
                api::combine_shamir_shares_to_mnemonic(&tenant_hex, &subset_json)?;
            assert_eq!(recovered_phrase.as_str(), phrase.as_str());
            let recovered_bytes =
                api::combine_shamir_shares_to_mnemonic_bytes(&tenant_hex, &subset_json)?;
            assert_eq!(recovered_bytes.as_slice(), phrase.as_bytes());
        }

        // 6. RCSTR E2EE digital download decrypt inside WASM for Strict buyer.
        let file_id = [0x55_u8; 16];
        let file_hex = hex::encode(file_id);
        let parsed_strict = StrictAccountId::parse(&account_id).map_err(|e| e.to_string())?;
        let vault = parsed_strict
            .derive_vault(&tenant_id)
            .map_err(|e| e.to_string())?;
        let file_ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PortalMessage,
            tenant_id,
            resource_id: file_id,
            privacy_tier: PrivacyTier::Strict,
            schema_version: 1,
        };
        let (mut rcstr_enc, mut stream) = RcstrEncryptor::new(
            &file_ctx,
            DEFAULT_CHUNK_SIZE,
            &[RecipientSpec::XWing {
                recipient_type: RecipientType::XWingCustomerVault,
                key_id: vault.xwing_public().key_id(),
                key_version: 1,
                public_key: vault.xwing_public(),
            }],
        )
        .map_err(|e| e.to_string())?;
        stream.extend_from_slice(
            &rcstr_enc
                .encrypt_chunk(b"e2ee-digital-pdf-payload", true)
                .map_err(|e| e.to_string())?,
        );
        let stream_pt = api::decrypt_rcstr_strict_customer(
            &stream,
            &account_id,
            &tenant_hex,
            &file_hex,
            EnvelopeKind::PortalMessage.as_u8(),
            PrivacyTier::Strict.as_u8(),
            1,
            1,
        )?;
        assert_eq!(stream_pt.as_slice(), b"e2ee-digital-pdf-payload");

        // 7. SKL checkpoint anti-rollback and input validation checks:
        //    a) SKL checkpoint pinning rejects forged seq=0 chain signed by a different identity key.
        let (attacker_id_sk, _attacker_id_vk) =
            Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let (_attacker_org_sk, attacker_org_pk) =
            XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let forged_e0 = SklEntryV1::sign_genesis(
            tenant_id,
            VaultRole::OrgMaster,
            attacker_org_pk,
            &attacker_id_sk,
            1_795_400_100,
        )
        .map_err(|e| e.to_string())?;
        let forged_skl_json = serde_json::json!({
            "entries": [{
                "tenant_id_hex": tenant_hex,
                "seq": forged_e0.seq(),
                "vault_role": forged_e0.vault_role().as_u8(),
                "key_version": forged_e0.key_version(),
                "xwing_pk_hex": hex::encode(forged_e0.xwing_pk().to_bytes()),
                "identity_ed25519_pk_hex": hex::encode(forged_e0.identity_ed25519_pk().to_bytes()),
                "issued_at_unix": forged_e0.issued_at_unix(),
                "prev_entry_hash_hex": hex::encode(forged_e0.prev_entry_hash()),
                "signature_hex": hex::encode(forged_e0.signature()),
                "rotation_cross_signature_hex": null
            }]
        })
        .to_string();
        let pinned_cp_json = serde_json::json!({
            "seq": verified["latest_seq"],
            "entry_hash_hex": verified["latest_entry_hash_hex"],
            "identity_ed25519_pk_hex": verified["current_identity_pk_hex"],
        })
        .to_string();
        assert!(api::verify_skl_json(&tenant_hex, &skl_json, Some(&pinned_cp_json)).is_ok());
        assert!(
            api::verify_skl_json(&tenant_hex, &forged_skl_json, Some(&pinned_cp_json)).is_err()
        );

        //    b) Exact-chunk-multiple RCSTR streams (both without and with 0-byte final chunk)
        //       decrypt cleanly with exact pre-allocated capacity, and >32 MiB streams fail fast.
        let min_chunk = sovret_crypto_core::MIN_CHUNK_SIZE;
        let min_chunk_usize = usize::try_from(min_chunk).map_err(|e| e.to_string())?;
        let exact_block = vec![0xAB_u8; min_chunk_usize];

        // Exact chunk multiple WITHOUT 0-byte final chunk (rem == 0).
        let (mut enc_exact, mut stream_exact) = RcstrEncryptor::new(
            &file_ctx,
            min_chunk,
            &[RecipientSpec::XWing {
                recipient_type: RecipientType::XWingCustomerVault,
                key_id: vault.xwing_public().key_id(),
                key_version: 1,
                public_key: vault.xwing_public(),
            }],
        )
        .map_err(|e| e.to_string())?;
        stream_exact.extend_from_slice(
            &enc_exact
                .encrypt_chunk(&exact_block, false)
                .map_err(|e| e.to_string())?,
        );
        stream_exact.extend_from_slice(
            &enc_exact
                .encrypt_chunk(&exact_block, true)
                .map_err(|e| e.to_string())?,
        );
        let dec_exact = api::decrypt_rcstr_strict_customer(
            &stream_exact,
            &account_id,
            &tenant_hex,
            &file_hex,
            EnvelopeKind::PortalMessage.as_u8(),
            PrivacyTier::Strict.as_u8(),
            1,
            1,
        )?;
        assert_eq!(dec_exact.len(), min_chunk_usize * 2);
        assert_eq!(dec_exact.capacity(), dec_exact.len());

        // Exact chunk multiple WITH 0-byte final chunk (rem == AEAD_TAG_LEN).
        let (mut enc_zero_tail, mut stream_zero_tail) = RcstrEncryptor::new(
            &file_ctx,
            min_chunk,
            &[RecipientSpec::XWing {
                recipient_type: RecipientType::XWingCustomerVault,
                key_id: vault.xwing_public().key_id(),
                key_version: 1,
                public_key: vault.xwing_public(),
            }],
        )
        .map_err(|e| e.to_string())?;
        stream_zero_tail.extend_from_slice(
            &enc_zero_tail
                .encrypt_chunk(&exact_block, false)
                .map_err(|e| e.to_string())?,
        );
        stream_zero_tail.extend_from_slice(
            &enc_zero_tail
                .encrypt_chunk(b"", true)
                .map_err(|e| e.to_string())?,
        );
        let dec_zero_tail = api::decrypt_rcstr_strict_customer(
            &stream_zero_tail,
            &account_id,
            &tenant_hex,
            &file_hex,
            EnvelopeKind::PortalMessage.as_u8(),
            PrivacyTier::Strict.as_u8(),
            1,
            1,
        )?;
        assert_eq!(dec_zero_tail.as_slice(), exact_block.as_slice());
        assert_eq!(dec_zero_tail.capacity(), dec_zero_tail.len());

        // Oversized (>32 MiB) stream rejected before X-Wing decapsulation.
        let oversized_len = 33 * 1024 * 1024;
        let oversized_stream = vec![0_u8; oversized_len];
        let oversized_err = api::decrypt_rcstr_strict_customer(
            &oversized_stream,
            &account_id,
            &tenant_hex,
            &file_hex,
            EnvelopeKind::PortalMessage.as_u8(),
            PrivacyTier::Strict.as_u8(),
            1,
            1,
        )
        .err()
        .unwrap_or_default();
        assert!(oversized_err.contains("32 MiB"));

        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_generate_staff_keypair_json_roundtrip() -> Result<(), String> {
        let kp1_str = api::generate_staff_keypair_json()?;
        let kp2_str = api::generate_staff_keypair_json()?;
        let kp1: serde_json::Value = serde_json::from_str(&kp1_str).map_err(|e| e.to_string())?;
        let kp2: serde_json::Value = serde_json::from_str(&kp2_str).map_err(|e| e.to_string())?;

        let xw_seed_hex = kp1["xwing_seed_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing xwing_seed_hex"))?;
        let xw_pk_hex = kp1["xwing_public_key_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing xwing_public_key_hex"))?;
        let xw_kid_hex = kp1["xwing_key_id_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing xwing_key_id_hex"))?;
        let ed_seed_hex = kp1["ed25519_seed_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing ed25519_seed_hex"))?;
        let ed_pk_hex = kp1["ed25519_public_key_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing ed25519_public_key_hex"))?;
        let ed_kid_hex = kp1["ed25519_key_id_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing ed25519_key_id_hex"))?;

        assert_eq!(xw_seed_hex.len(), 64);
        assert_eq!(
            xw_pk_hex.len(),
            sovret_crypto_core::XWING_PUBLIC_KEY_LEN * 2
        );
        assert_eq!(xw_kid_hex.len(), 32);
        assert_eq!(ed_seed_hex.len(), 64);
        assert_eq!(ed_pk_hex.len(), 64);
        assert_eq!(ed_kid_hex.len(), 32);
        assert_ne!(kp1["xwing_seed_hex"], kp2["xwing_seed_hex"]);
        assert_ne!(kp1["ed25519_seed_hex"], kp2["ed25519_seed_hex"]);

        let xw_seed = hex::decode(xw_seed_hex).map_err(|e| e.to_string())?;
        let (_sk, derived_xw_pk) =
            XWingSecretKey::from_seed_slice(&xw_seed).map_err(|e| e.to_string())?;
        assert_eq!(hex::encode(derived_xw_pk.to_bytes()), xw_pk_hex);
        assert_eq!(hex::encode(derived_xw_pk.key_id()), xw_kid_hex);

        let ed_seed = hex::decode(ed_seed_hex).map_err(|e| e.to_string())?;
        let (_ed_sk, derived_ed_vk) =
            Ed25519SigningKey::from_seed_slice(&ed_seed).map_err(|e| e.to_string())?;
        assert_eq!(hex::encode(derived_ed_vk.to_bytes()), ed_pk_hex);
        assert_eq!(hex::encode(derived_ed_vk.key_id()), ed_kid_hex);
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_decrypt_rcenc_org_key_and_fail_closed_checks() -> Result<(), String> {
        let tenant_hex = hex::encode([0xA1_u8; 16]);
        let other_tenant_hex = hex::encode([0xA2_u8; 16]);
        let order_hex = hex::encode([0xB1_u8; 16]);
        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (other_secret, _) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let org_seed = org_secret.to_seed_bytes();
        let org_seed_hex = hex::encode(org_seed.as_ref());
        let other_seed = other_secret.to_seed_bytes();
        let other_seed_hex = hex::encode(other_seed.as_ref());

        let recipients = serde_json::json!([{
            "recipient_type": RecipientType::XWingOrgKey.as_u8(),
            "key_id_hex": hex::encode(org_public.key_id()),
            "key_version": 2,
            "xwing_public_key_hex": hex::encode(org_public.to_bytes()),
        }])
        .to_string();
        let plaintext = b"{\"customer\":\"Alice\",\"vat\":\"DE123\"}";
        let envelope = api::encrypt_rcenc_xwing(
            plaintext,
            &tenant_hex,
            &order_hex,
            EnvelopeKind::OrderFulfillment.as_u8(),
            PrivacyTier::Enhanced.as_u8(),
            1,
            &recipients,
        )?;

        // Auto-resolve slot key_version.
        let ctx_auto = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": order_hex,
            "envelope_kind": EnvelopeKind::OrderFulfillment.as_u8(),
            "privacy_tier": PrivacyTier::Enhanced.as_u8(),
            "schema_version": 1,
        })
        .to_string();
        let pt_auto = api::decrypt_rcenc_org_key(&envelope, &org_seed_hex, &ctx_auto)?;
        assert_eq!(pt_auto.as_slice(), plaintext);

        // Explicit key_version match.
        let ctx_explicit = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": order_hex,
            "envelope_kind": EnvelopeKind::OrderFulfillment.as_u8(),
            "privacy_tier": PrivacyTier::Enhanced.as_u8(),
            "schema_version": 1,
            "key_version": 2,
        })
        .to_string();
        let pt_explicit = api::decrypt_rcenc_org_key(&envelope, &org_seed_hex, &ctx_explicit)?;
        assert_eq!(pt_explicit.as_slice(), plaintext);

        // Fail closed on wrong org seed, wrong key_version, key_version=0, wrong tenant, duplicate JSON key.
        assert!(api::decrypt_rcenc_org_key(&envelope, &other_seed_hex, &ctx_auto).is_err());
        let ctx_wrong_ver = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": order_hex,
            "envelope_kind": EnvelopeKind::OrderFulfillment.as_u8(),
            "privacy_tier": PrivacyTier::Enhanced.as_u8(),
            "schema_version": 1,
            "key_version": 1,
        })
        .to_string();
        assert!(api::decrypt_rcenc_org_key(&envelope, &org_seed_hex, &ctx_wrong_ver).is_err());
        let ctx_zero_ver = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": order_hex,
            "envelope_kind": EnvelopeKind::OrderFulfillment.as_u8(),
            "privacy_tier": PrivacyTier::Enhanced.as_u8(),
            "schema_version": 1,
            "key_version": 0,
        })
        .to_string();
        assert!(api::decrypt_rcenc_org_key(&envelope, &org_seed_hex, &ctx_zero_ver).is_err());
        let ctx_wrong_tenant = serde_json::json!({
            "tenant_id_hex": other_tenant_hex,
            "resource_id_hex": order_hex,
            "envelope_kind": EnvelopeKind::OrderFulfillment.as_u8(),
            "privacy_tier": PrivacyTier::Enhanced.as_u8(),
            "schema_version": 1,
        })
        .to_string();
        assert!(api::decrypt_rcenc_org_key(&envelope, &org_seed_hex, &ctx_wrong_tenant).is_err());
        let dup_ctx = format!(
            r#"{{"tenant_id_hex":"{tenant_hex}","tenant_id_hex":"{tenant_hex}","resource_id_hex":"{order_hex}","envelope_kind":1,"privacy_tier":2,"schema_version":1}}"#
        );
        assert!(api::decrypt_rcenc_org_key(&envelope, &org_seed_hex, &dup_ctx).is_err());
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_encrypt_and_decrypt_rcstr_private_media_and_caps() -> Result<(), String> {
        let tenant_hex = hex::encode([0xC1_u8; 16]);
        let file_hex = hex::encode([0xD1_u8; 16]);
        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (other_secret, _) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let org_seed = org_secret.to_seed_bytes();
        let org_seed_hex = hex::encode(org_seed.as_ref());
        let other_seed = other_secret.to_seed_bytes();
        let other_seed_hex = hex::encode(other_seed.as_ref());

        let recipients = serde_json::json!([{
            "recipient_type": RecipientType::XWingOrgKey.as_u8(),
            "key_id_hex": hex::encode(org_public.key_id()),
            "key_version": 3,
            "xwing_public_key_hex": hex::encode(org_public.to_bytes()),
        }])
        .to_string();
        let enc_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": file_hex,
            "envelope_kind": EnvelopeKind::PrivateProduct.as_u8(),
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
            "chunk_size": sovret_crypto_core::MIN_CHUNK_SIZE,
        })
        .to_string();

        // Multi-chunk media payload.
        let min_chunk_usize =
            usize::try_from(sovret_crypto_core::MIN_CHUNK_SIZE).map_err(|e| e.to_string())?;
        let media_bytes = vec![0x5E_u8; min_chunk_usize * 2 + 137];
        let stream = api::encrypt_rcstr_private_media(&media_bytes, &recipients, &enc_ctx)?;

        let dec_ctx_auto = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": file_hex,
            "envelope_kind": EnvelopeKind::PrivateProduct.as_u8(),
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
        })
        .to_string();
        let dec_pt = api::decrypt_rcstr_org_key(&stream, &org_seed_hex, &dec_ctx_auto)?;
        assert_eq!(dec_pt.as_slice(), media_bytes.as_slice());

        // Explicit key_version match + wrong seed / wrong key_version rejected.
        let dec_ctx_explicit = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": file_hex,
            "envelope_kind": EnvelopeKind::PrivateProduct.as_u8(),
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
            "key_version": 3,
        })
        .to_string();
        assert_eq!(
            api::decrypt_rcstr_org_key(&stream, &org_seed_hex, &dec_ctx_explicit)?.as_slice(),
            media_bytes.as_slice()
        );
        assert!(api::decrypt_rcstr_org_key(&stream, &other_seed_hex, &dec_ctx_auto).is_err());

        // Empty file round-trip.
        let empty_stream = api::encrypt_rcstr_private_media(b"", &recipients, &enc_ctx)?;
        let empty_pt = api::decrypt_rcstr_org_key(&empty_stream, &org_seed_hex, &dec_ctx_auto)?;
        assert!(empty_pt.is_empty());

        // Cross-protocol defense: RCSTR embedded RCENC prefix rejected by RCENC decrypt.
        assert!(
            api::decrypt_rcenc_org_key(
                &stream[sovret_crypto_core::RCSTR_FIXED_HEADER_LEN..],
                &org_seed_hex,
                &dec_ctx_auto,
            )
            .is_err()
        );

        // Oversized stream rejected by MAX_RCSTR_WASM_BYTES cap before decapsulation.
        let oversized = vec![0_u8; api::MAX_RCSTR_WASM_BYTES + 1];
        let err = api::decrypt_rcstr_org_key(&oversized, &org_seed_hex, &dec_ctx_auto)
            .err()
            .unwrap_or_default();
        assert!(err.contains("32 MiB"));
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_encrypt_private_product_password_js_roundtrip() -> Result<(), String> {
        let tenant_hex = hex::encode([0xE1_u8; 16]);
        let product_hex = hex::encode([0xE2_u8; 16]);
        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let org_seed = org_secret.to_seed_bytes();
        let org_seed_hex = hex::encode(org_seed.as_ref());

        let pw_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": product_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
            "password_version": 2,
            "argon2_m_cost_kib": MIN_ARGON2_M_COST_KIB,
            "argon2_t_cost": MIN_ARGON2_T_COST,
            "argon2_p_cost": MIN_ARGON2_P_COST,
            "additional_recipients": [{
                "recipient_type": RecipientType::XWingOrgKey.as_u8(),
                "key_id_hex": hex::encode(org_public.key_id()),
                "key_version": 1,
                "xwing_public_key_hex": hex::encode(org_public.to_bytes()),
            }],
        })
        .to_string();
        let pw_envelope = api::encrypt_private_product_password_js(
            b"vip-password-drop",
            "secret-pw-99",
            &pw_ctx,
        )?;

        // Buyer decrypts with password; merchant admin decrypts with org seed.
        assert_eq!(
            api::decrypt_private_product_password_bytes(
                &pw_envelope,
                &tenant_hex,
                &product_hex,
                PrivacyTier::Strict.as_u8(),
                1,
                "secret-pw-99",
            )?
            .as_slice(),
            b"vip-password-drop"
        );
        let org_dec_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": product_hex,
            "envelope_kind": EnvelopeKind::PrivateProduct.as_u8(),
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
        })
        .to_string();
        assert_eq!(
            api::decrypt_rcenc_org_key(&pw_envelope, &org_seed_hex, &org_dec_ctx)?.as_slice(),
            b"vip-password-drop"
        );

        // Exceeding WASM_CLIENT Argon2id budget or passing reserved schema_version fails closed.
        let hostile_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": product_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
            "argon2_m_cost_kib": sovret_crypto_core::MAX_ARGON2_M_COST_KIB,
            "argon2_t_cost": sovret_crypto_core::MAX_ARGON2_T_COST,
            "argon2_p_cost": 1,
        })
        .to_string();
        assert!(
            api::encrypt_private_product_password_js(b"x", "secret-pw-99", &hostile_ctx).is_err()
        );
        let reserved_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": product_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": sovret_crypto_core::VIP_GROUP_KEY_WRAP_SCHEMA_VERSION,
        })
        .to_string();
        assert!(
            api::encrypt_private_product_password_js(b"x", "secret-pw-99", &reserved_ctx).is_err()
        );
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_encrypt_private_product_vip_js_roundtrip() -> Result<(), String> {
        let tenant_hex = hex::encode([0xE1_u8; 16]);
        let product_hex = hex::encode([0xE2_u8; 16]);
        let vip_group_id_hex = hex::encode([0xE3_u8; 16]);
        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let org_seed = org_secret.to_seed_bytes();
        let org_seed_hex = hex::encode(org_seed.as_ref());

        let (vip_secret, vip_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let vip_frag =
            VipInviteFragment::from_secret_key(4, &vip_secret).map_err(|e| e.to_string())?;
        let vip_frag_str = vip_frag.to_url_fragment();
        let vip_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": product_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
            "envelope_kind": EnvelopeKind::PrivateProduct.as_u8(),
            "additional_recipients": [{
                "recipient_type": RecipientType::XWingOrgKey.as_u8(),
                "key_id_hex": hex::encode(org_public.key_id()),
                "key_version": 1,
                "xwing_public_key_hex": hex::encode(org_public.to_bytes()),
            }],
        })
        .to_string();
        let vip_envelope = api::encrypt_private_product_vip_js(
            b"vip-group-drop",
            &hex::encode(vip_public.to_bytes()),
            &vip_group_id_hex,
            4,
            &vip_ctx,
        )?;
        assert_eq!(
            api::decrypt_private_product_vip_fragment_bytes(
                &vip_envelope,
                &tenant_hex,
                &product_hex,
                PrivacyTier::Strict.as_u8(),
                1,
                &vip_group_id_hex,
                &vip_frag_str,
            )?
            .as_slice(),
            b"vip-group-drop"
        );
        let org_dec_ctx = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "resource_id_hex": product_hex,
            "envelope_kind": EnvelopeKind::PrivateProduct.as_u8(),
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "schema_version": 1,
        })
        .to_string();
        assert_eq!(
            api::decrypt_rcenc_org_key(&vip_envelope, &org_seed_hex, &org_dec_ctx)?.as_slice(),
            b"vip-group-drop"
        );
        assert!(
            api::encrypt_private_product_vip_js(
                b"x",
                &hex::encode(vip_public.to_bytes()),
                &vip_group_id_hex,
                0,
                &vip_ctx,
            )
            .is_err()
        );
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_sign_skl_entry_json_genesis_append_and_rotation() -> Result<(), String> {
        let tenant_hex = hex::encode([0xF1_u8; 16]);
        let (first_id_signing, _) = Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let (next_id_signing, next_id_verifying) =
            Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let first_id_seed = first_id_signing.to_seed_bytes();
        let next_id_seed = next_id_signing.to_seed_bytes();
        let first_id_seed_hex = hex::encode(first_id_seed.as_ref());
        let next_id_seed_hex = hex::encode(next_id_seed.as_ref());

        let (_org1_sk, org1_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (_ful1_sk, ful1_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (_org2_sk, org2_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;

        // Genesis (seq=0, OrgMaster v1).
        let req0 = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vault_role": VaultRole::OrgMaster.as_u8(),
            "xwing_pk_hex": hex::encode(org1_pk.to_bytes()),
            "identity_ed25519_seed_hex": first_id_seed_hex,
            "issued_at_unix": 1_800_000_000_u64,
        })
        .to_string();
        let e0_str = api::sign_skl_entry_json(&req0)?;
        let e0_val: serde_json::Value = serde_json::from_str(&e0_str).map_err(|e| e.to_string())?;
        assert_eq!(e0_val["seq"], 0);
        assert_eq!(e0_val["key_version"], 1);
        assert!(e0_val["rotation_cross_signature_hex"].is_null());

        // Append (seq=1, Fulfillment v1, same identity key).
        let req1 = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vault_role": VaultRole::Fulfillment.as_u8(),
            "key_version": 1,
            "xwing_pk_hex": hex::encode(ful1_pk.to_bytes()),
            "identity_ed25519_seed_hex": first_id_seed_hex,
            "issued_at_unix": 1_800_000_100_u64,
            "prev_entry": e0_val,
        })
        .to_string();
        let e1_str = api::sign_skl_entry_json(&req1)?;
        let e1_val: serde_json::Value = serde_json::from_str(&e1_str).map_err(|e| e.to_string())?;
        assert_eq!(e1_val["seq"], 1);

        // Rotate identity key + OrgMaster v2 (seq=2).
        let req2 = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vault_role": VaultRole::OrgMaster.as_u8(),
            "key_version": 2,
            "xwing_pk_hex": hex::encode(org2_pk.to_bytes()),
            "identity_ed25519_seed_hex": next_id_seed_hex,
            "issued_at_unix": 1_800_000_200_u64,
            "prev_entry": e1_val,
            "prev_identity_ed25519_seed_hex": first_id_seed_hex,
        })
        .to_string();
        let e2_str = api::sign_skl_entry_json(&req2)?;
        let e2_val: serde_json::Value = serde_json::from_str(&e2_str).map_err(|e| e.to_string())?;
        assert_eq!(e2_val["seq"], 2);
        assert!(e2_val["rotation_cross_signature_hex"].is_string());

        // Full 3-entry chain verifies cleanly through verify_skl_json.
        let doc_json = serde_json::json!({
            "entries": [e0_val, e1_val, e2_val],
        })
        .to_string();
        let summary_str = api::verify_skl_json(&tenant_hex, &doc_json, None)?;
        let summary: serde_json::Value =
            serde_json::from_str(&summary_str).map_err(|e| e.to_string())?;
        assert_eq!(summary["latest_seq"], 2);
        assert_eq!(
            summary["current_identity_pk_hex"],
            hex::encode(next_id_verifying.to_bytes())
        );
        assert_eq!(summary["org_master"]["key_version"], 2);
        assert_eq!(summary["fulfillment"]["key_version"], 1);

        // Negative cases: genesis with key_version=2 and tampered prev_entry signature.
        let bad_genesis_ver = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vault_role": VaultRole::OrgMaster.as_u8(),
            "key_version": 2,
            "xwing_pk_hex": hex::encode(org1_pk.to_bytes()),
            "identity_ed25519_seed_hex": first_id_seed_hex,
            "issued_at_unix": 1_800_000_000_u64,
        })
        .to_string();
        assert!(api::sign_skl_entry_json(&bad_genesis_ver).is_err());

        let mut tampered_e0 =
            serde_json::from_str::<serde_json::Value>(&e0_str).map_err(|e| e.to_string())?;
        tampered_e0["signature_hex"] = serde_json::Value::String(hex::encode([0xFF_u8; 64]));
        let req_bad_prev = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vault_role": VaultRole::Fulfillment.as_u8(),
            "key_version": 1,
            "xwing_pk_hex": hex::encode(ful1_pk.to_bytes()),
            "identity_ed25519_seed_hex": first_id_seed_hex,
            "issued_at_unix": 1_800_000_100_u64,
            "prev_entry": tampered_e0,
        })
        .to_string();
        assert!(api::sign_skl_entry_json(&req_bad_prev).is_err());
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_wrap_and_unwrap_staff_org_key_json_roundtrip() -> Result<(), String> {
        let tenant_hex = hex::encode([0x71_u8; 16]);
        let grantor_id_hex = hex::encode([0x72_u8; 16]);
        let target_id_hex = hex::encode([0x73_u8; 16]);

        let grantor_kp: serde_json::Value =
            serde_json::from_str(&api::generate_staff_keypair_json()?)
                .map_err(|e| e.to_string())?;
        let target_kp: serde_json::Value =
            serde_json::from_str(&api::generate_staff_keypair_json()?)
                .map_err(|e| e.to_string())?;
        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (_wrong_org_sk, wrong_org_pk) =
            XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let org_seed = org_secret.to_seed_bytes();
        let org_seed_hex = hex::encode(org_seed.as_ref());

        let wrap_req = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "vault_role": VaultRole::Fulfillment.as_u8(),
            "store_key_ver": 2,
            "org_xwing_seed_hex": org_seed_hex,
            "target_staff_id_hex": target_id_hex,
            "target_staff_key_version": 1,
            "target_staff_xwing_pk_hex": target_kp["xwing_public_key_hex"],
            "issued_at_unix": 1_800_000_500_u64,
            "grantor_staff_id_hex": grantor_id_hex,
            "grantor_ed25519_seed_hex": grantor_kp["ed25519_seed_hex"],
        })
        .to_string();
        let wrap_resp_str = api::wrap_staff_org_key_json(&wrap_req)?;
        let wrap_resp: serde_json::Value =
            serde_json::from_str(&wrap_resp_str).map_err(|e| e.to_string())?;

        let unwrap_req = serde_json::json!({
            "grant_wire_hex": wrap_resp["grant_wire_hex"],
            "wrapped_key_envelope_hex": wrap_resp["wrapped_key_envelope_hex"],
            "grantor_ed25519_pk_hex": grantor_kp["ed25519_public_key_hex"],
            "expected_grantor_staff_id_hex": grantor_id_hex,
            "expected_tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "expected_vault_role": VaultRole::Fulfillment.as_u8(),
            "expected_store_key_ver": 2,
            "expected_target_staff_id_hex": target_id_hex,
            "target_staff_key_version": 1,
            "target_staff_xwing_seed_hex": target_kp["xwing_seed_hex"],
            "expected_org_pk_hex": hex::encode(org_public.to_bytes()),
        })
        .to_string();
        let unwrapped_str = api::unwrap_staff_org_key_json(&unwrap_req)?;
        let unwrapped: serde_json::Value =
            serde_json::from_str(&unwrapped_str).map_err(|e| e.to_string())?;
        assert_eq!(unwrapped["org_xwing_seed_hex"], org_seed_hex);
        assert_eq!(
            unwrapped["org_xwing_public_key_hex"],
            hex::encode(org_public.to_bytes())
        );
        assert_eq!(
            unwrapped["org_xwing_key_id_hex"],
            hex::encode(org_public.key_id())
        );
        assert_eq!(unwrapped["vault_role"], VaultRole::Fulfillment.as_u8());
        assert_eq!(unwrapped["store_key_ver"], 2);

        // Fail closed on wrong expected_org_pk (SKL mismatch) and wrong grantor verifying key.
        let bad_skl_req = serde_json::json!({
            "grant_wire_hex": wrap_resp["grant_wire_hex"],
            "wrapped_key_envelope_hex": wrap_resp["wrapped_key_envelope_hex"],
            "grantor_ed25519_pk_hex": grantor_kp["ed25519_public_key_hex"],
            "expected_grantor_staff_id_hex": grantor_id_hex,
            "expected_tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "expected_vault_role": VaultRole::Fulfillment.as_u8(),
            "expected_store_key_ver": 2,
            "expected_target_staff_id_hex": target_id_hex,
            "target_staff_key_version": 1,
            "target_staff_xwing_seed_hex": target_kp["xwing_seed_hex"],
            "expected_org_pk_hex": hex::encode(wrong_org_pk.to_bytes()),
        })
        .to_string();
        assert!(api::unwrap_staff_org_key_json(&bad_skl_req).is_err());

        let bad_grantor_req = serde_json::json!({
            "grant_wire_hex": wrap_resp["grant_wire_hex"],
            "wrapped_key_envelope_hex": wrap_resp["wrapped_key_envelope_hex"],
            "grantor_ed25519_pk_hex": target_kp["ed25519_public_key_hex"],
            "expected_grantor_staff_id_hex": grantor_id_hex,
            "expected_tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "expected_vault_role": VaultRole::Fulfillment.as_u8(),
            "expected_store_key_ver": 2,
            "expected_target_staff_id_hex": target_id_hex,
            "target_staff_key_version": 1,
            "target_staff_xwing_seed_hex": target_kp["xwing_seed_hex"],
            "expected_org_pk_hex": hex::encode(org_public.to_bytes()),
        })
        .to_string();
        assert!(api::unwrap_staff_org_key_json(&bad_grantor_req).is_err());
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn admin_wrap_and_unwrap_recovery_backup_json_roundtrip() -> Result<(), String> {
        let tenant_id = [0x81_u8; 16];
        let tenant_hex = hex::encode(tenant_id);
        let other_tenant_hex = hex::encode([0x82_u8; 16]);
        let mnemonic = api::generate_recovery_mnemonic()?;
        let wrong_mnemonic = api::generate_recovery_mnemonic()?;
        let (store_id_secret, store_id_public) =
            Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let store_id_seed_hex = hex::encode(store_id_secret.to_seed_bytes().as_ref());
        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let org_seed = org_secret.to_seed_bytes();
        let org_seed_hex = hex::encode(org_seed.as_ref());

        let wrap_req = serde_json::json!({
            "mnemonic": mnemonic.as_str(),
            "tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "recovery_version": 1,
            "store_identity_ed25519_seed_hex": store_id_seed_hex,
            "org_keys": [{
                "vault_role": VaultRole::OrgMaster.as_u8(),
                "key_version": 1,
                "xwing_seed_hex": org_seed_hex,
            }],
        })
        .to_string();
        let wrapped_str = api::wrap_recovery_backup_json(&wrap_req)?;
        let wrapped: serde_json::Value =
            serde_json::from_str(&wrapped_str).map_err(|e| e.to_string())?;
        let blob_hex = wrapped["blob_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing blob_hex"))?;
        assert_eq!(wrapped["recovery_version"], 1);
        assert_eq!(wrapped["privacy_tier"], PrivacyTier::Strict.as_u8());
        assert_eq!(
            wrapped["store_identity_ed25519_pk_hex"],
            hex::encode(store_id_public.to_bytes())
        );
        assert_eq!(wrapped["org_key_id_hex"], hex::encode(org_public.key_id()));

        let unwrapped_str = api::unwrap_recovery_backup_json(
            &mnemonic,
            blob_hex,
            &tenant_hex,
            PrivacyTier::Strict.as_u8(),
            1,
        )?;
        let unwrapped: serde_json::Value =
            serde_json::from_str(&unwrapped_str).map_err(|e| e.to_string())?;
        assert_eq!(unwrapped["recovery_version"], 1);
        assert_eq!(unwrapped["org_seed_hex"], org_seed_hex);
        assert_eq!(
            unwrapped["org_public_key_hex"],
            hex::encode(org_public.to_bytes())
        );
        assert_eq!(
            unwrapped["store_identity_ed25519_seed_hex"],
            store_id_seed_hex
        );
        assert_eq!(unwrapped["org_keys"][0]["vault_role"], 1);
        assert_eq!(unwrapped["org_keys"][0]["xwing_seed_hex"], org_seed_hex);

        // Reject all-zero Ed25519 identity seed, version 0, and invalid tier on wrap.
        let zero_seed_req = serde_json::json!({
            "mnemonic": mnemonic.as_str(),
            "tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "recovery_version": 1,
            "store_identity_ed25519_seed_hex": hex::encode([0_u8; 32]),
            "org_keys": [{
                "vault_role": VaultRole::OrgMaster.as_u8(),
                "key_version": 1,
                "xwing_seed_hex": org_seed_hex,
            }],
        })
        .to_string();
        assert!(api::wrap_recovery_backup_json(&zero_seed_req).is_err());

        let zero_ver_req = serde_json::json!({
            "mnemonic": mnemonic.as_str(),
            "tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "recovery_version": 0,
            "store_identity_ed25519_seed_hex": store_id_seed_hex,
            "org_keys": [{
                "vault_role": VaultRole::OrgMaster.as_u8(),
                "key_version": 1,
                "xwing_seed_hex": org_seed_hex,
            }],
        })
        .to_string();
        assert!(api::wrap_recovery_backup_json(&zero_ver_req).is_err());

        let invalid_tier_req = serde_json::json!({
            "mnemonic": mnemonic.as_str(),
            "tenant_id_hex": tenant_hex,
            "privacy_tier": 99,
            "recovery_version": 1,
            "store_identity_ed25519_seed_hex": store_id_seed_hex,
            "org_keys": [{
                "vault_role": VaultRole::OrgMaster.as_u8(),
                "key_version": 1,
                "xwing_seed_hex": org_seed_hex,
            }],
        })
        .to_string();
        assert!(api::wrap_recovery_backup_json(&invalid_tier_req).is_err());

        // Anti-rollback and privacy-tier binding on unwrap.
        // Replaying v1 blob when caller expects v2 MUST fail closed.
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                blob_hex,
                &tenant_hex,
                PrivacyTier::Strict.as_u8(),
                2,
            )
            .is_err()
        );
        // Zero expected_recovery_version MUST fail closed.
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                blob_hex,
                &tenant_hex,
                PrivacyTier::Strict.as_u8(),
                0,
            )
            .is_err()
        );
        // Privacy tier mismatch (Enhanced vs Strict) and unknown tier (0, 99) MUST fail closed.
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                blob_hex,
                &tenant_hex,
                PrivacyTier::Enhanced.as_u8(),
                1,
            )
            .is_err()
        );
        assert!(api::unwrap_recovery_backup_json(&mnemonic, blob_hex, &tenant_hex, 0, 1).is_err());
        assert!(api::unwrap_recovery_backup_json(&mnemonic, blob_hex, &tenant_hex, 99, 1).is_err());

        // Fail closed on wrong mnemonic, wrong tenant, and tampered/oversized blob.
        assert!(
            api::unwrap_recovery_backup_json(
                &wrong_mnemonic,
                blob_hex,
                &tenant_hex,
                PrivacyTier::Strict.as_u8(),
                1,
            )
            .is_err()
        );
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                blob_hex,
                &other_tenant_hex,
                PrivacyTier::Strict.as_u8(),
                1,
            )
            .is_err()
        );
        let mut tampered_blob = hex::decode(blob_hex).map_err(|e| e.to_string())?;
        let last_idx = tampered_blob.len().saturating_sub(1);
        tampered_blob[last_idx] ^= 0x01;
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                &hex::encode(tampered_blob),
                &tenant_hex,
                PrivacyTier::Strict.as_u8(),
                1,
            )
            .is_err()
        );
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                &"aa".repeat(1025),
                &tenant_hex,
                PrivacyTier::Strict.as_u8(),
                1,
            )
            .is_err()
        );

        // Multi-role (OrgMaster + Fulfillment + Accounting) v2 wrap & unwrap via WASM JSON API.
        let (ful_sk, _) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let (acc_sk, _) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let full_wrap_req = serde_json::json!({
            "mnemonic": mnemonic.as_str(),
            "tenant_id_hex": tenant_hex,
            "privacy_tier": PrivacyTier::Enhanced.as_u8(),
            "recovery_version": 2,
            "store_identity_ed25519_seed_hex": store_id_seed_hex,
            "org_keys": [
                {
                    "vault_role": VaultRole::OrgMaster.as_u8(),
                    "key_version": 3,
                    "xwing_seed_hex": org_seed_hex,
                },
                {
                    "vault_role": VaultRole::Fulfillment.as_u8(),
                    "key_version": 2,
                    "xwing_seed_hex": hex::encode(ful_sk.to_seed_bytes().as_ref()),
                },
                {
                    "vault_role": VaultRole::Accounting.as_u8(),
                    "key_version": 1,
                    "xwing_seed_hex": hex::encode(acc_sk.to_seed_bytes().as_ref()),
                }
            ]
        })
        .to_string();
        let full_wrapped: serde_json::Value =
            serde_json::from_str(&api::wrap_recovery_backup_json(&full_wrap_req)?)
                .map_err(|e| e.to_string())?;
        let full_blob_hex = full_wrapped["blob_hex"]
            .as_str()
            .ok_or_else(|| String::from("missing full blob_hex"))?;
        assert_eq!(full_wrapped["recovery_version"], 2);
        assert_eq!(full_wrapped["privacy_tier"], PrivacyTier::Enhanced.as_u8());

        // Expecting Strict or v1 on an Enhanced v2 blob MUST fail closed.
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                full_blob_hex,
                &tenant_hex,
                PrivacyTier::Strict.as_u8(),
                2,
            )
            .is_err()
        );
        assert!(
            api::unwrap_recovery_backup_json(
                &mnemonic,
                full_blob_hex,
                &tenant_hex,
                PrivacyTier::Enhanced.as_u8(),
                1,
            )
            .is_err()
        );

        let full_unwrapped_str = api::unwrap_recovery_backup_json(
            &mnemonic,
            full_blob_hex,
            &tenant_hex,
            PrivacyTier::Enhanced.as_u8(),
            2,
        )?;
        let full_unwrapped: serde_json::Value =
            serde_json::from_str(&full_unwrapped_str).map_err(|e| e.to_string())?;
        assert_eq!(full_unwrapped["recovery_version"], 2);
        assert_eq!(full_unwrapped["org_seed_hex"], org_seed_hex);
        assert_eq!(
            full_unwrapped["store_identity_ed25519_seed_hex"],
            store_id_seed_hex
        );
        assert_eq!(full_unwrapped["org_keys"].as_array().map(Vec::len), Some(3));
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_wrap_vip_group_key_json_roundtrip_and_guards() -> Result<(), String> {
        let tenant_id = [0x91_u8; 16];
        let vip_group_id = [0x92_u8; 16];
        let tenant_hex = hex::encode(tenant_id);
        let vip_group_hex = hex::encode(vip_group_id);

        let (vip_secret, vip_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let vip_seed = vip_secret.to_seed_bytes();
        let vip_seed_hex = hex::encode(vip_seed.as_ref());

        let (org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let strict_id = StrictAccountId::generate().map_err(|e| e.to_string())?;
        let member_vault = strict_id
            .derive_vault(&tenant_id)
            .map_err(|e| e.to_string())?;

        let req = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vip_group_id_hex": vip_group_hex,
            "group_key_version": 2,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "vip_group_seed_hex": vip_seed_hex,
            "recipients": [
                {
                    "recipient_type": RecipientType::XWingCustomerVault.as_u8(),
                    "key_id_hex": hex::encode(member_vault.xwing_public().key_id()),
                    "key_version": 1,
                    "xwing_public_key_hex": hex::encode(member_vault.xwing_public().to_bytes()),
                },
                {
                    "recipient_type": RecipientType::XWingOrgKey.as_u8(),
                    "key_id_hex": hex::encode(org_public.key_id()),
                    "key_version": 1,
                    "xwing_public_key_hex": hex::encode(org_public.to_bytes()),
                }
            ]
        })
        .to_string();
        let resp: serde_json::Value = serde_json::from_str(&api::wrap_vip_group_key_json(&req)?)
            .map_err(|e| e.to_string())?;
        assert_eq!(resp["group_key_version"], 2);
        assert_eq!(
            resp["vip_group_public_key_hex"],
            hex::encode(vip_public.to_bytes())
        );
        let envelope_bytes = hex::decode(
            resp["wrapped_envelope_hex"]
                .as_str()
                .ok_or_else(|| String::from("missing wrapped_envelope_hex"))?,
        )
        .map_err(|e| e.to_string())?;

        // Both VIP member and store org can unwrap RCVIP and recover exact VIP group keypair.
        let (member_recovered_secret, member_recovered_public) =
            sovret_crypto_core::unwrap_vip_group_key(
                &envelope_bytes,
                tenant_id,
                vip_group_id,
                2,
                PrivacyTier::Strict,
                &member_vault.recipient_credential(1),
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(
            member_recovered_secret.to_seed_bytes().as_slice(),
            vip_seed.as_slice()
        );
        assert_eq!(member_recovered_public, vip_public);

        let (org_recovered_secret, org_recovered_public) =
            sovret_crypto_core::unwrap_vip_group_key(
                &envelope_bytes,
                tenant_id,
                vip_group_id,
                2,
                PrivacyTier::Strict,
                &sovret_crypto_core::RecipientCredential::XWing {
                    recipient_type: RecipientType::XWingOrgKey,
                    key_id: org_public.key_id(),
                    key_version: 1,
                    secret_key: &org_secret,
                },
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(
            org_recovered_secret.to_seed_bytes().as_slice(),
            vip_seed.as_slice()
        );
        assert_eq!(org_recovered_public, vip_public);
        Ok(())
    }

    #[cfg(feature = "admin-tools")]
    #[test]
    fn admin_wrap_vip_group_key_json_rejects_invalid_targets_and_versions() -> Result<(), String> {
        let tenant_hex = hex::encode([0x93_u8; 16]);
        let vip_group_hex = hex::encode([0x94_u8; 16]);
        let (vip_secret, vip_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let vip_seed = vip_secret.to_seed_bytes();
        let vip_seed_hex = hex::encode(vip_seed.as_ref());
        let (_org_secret, org_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;

        // Rejects self-wrapping to XWingVipGroup (4) and key_version == 0.
        let bad_self_wrap = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vip_group_id_hex": vip_group_hex,
            "group_key_version": 1,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "vip_group_seed_hex": vip_seed_hex,
            "recipients": [{
                "recipient_type": RecipientType::XWingVipGroup.as_u8(),
                "key_id_hex": vip_group_hex,
                "key_version": 1,
                "xwing_public_key_hex": hex::encode(vip_public.to_bytes()),
            }]
        })
        .to_string();
        assert!(api::wrap_vip_group_key_json(&bad_self_wrap).is_err());

        let bad_zero_ver = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "vip_group_id_hex": vip_group_hex,
            "group_key_version": 0,
            "privacy_tier": PrivacyTier::Strict.as_u8(),
            "vip_group_seed_hex": vip_seed_hex,
            "recipients": [{
                "recipient_type": RecipientType::XWingOrgKey.as_u8(),
                "key_id_hex": hex::encode(org_public.key_id()),
                "key_version": 1,
                "xwing_public_key_hex": hex::encode(org_public.to_bytes()),
            }]
        })
        .to_string();
        assert!(api::wrap_vip_group_key_json(&bad_zero_ver).is_err());
        Ok(())
    }

    #[test]
    fn verify_skl_json_latest_checkpoint_matching_and_spoof_rejection() -> Result<(), String> {
        let tenant_id = [0x95_u8; 16];
        let tenant_hex = hex::encode(tenant_id);
        let (signing_key, verifying_key) =
            Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let (_, other_verifying_key) = Ed25519SigningKey::generate().map_err(|e| e.to_string())?;
        let (_, org_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let e0 = SklEntryV1::sign_genesis(
            tenant_id,
            VaultRole::OrgMaster,
            org_pk,
            &signing_key,
            1_795_400_000,
        )
        .map_err(|e| e.to_string())?;
        let entry_val = serde_json::json!({
            "tenant_id_hex": tenant_hex,
            "seq": e0.seq(),
            "vault_role": e0.vault_role().as_u8(),
            "key_version": e0.key_version(),
            "xwing_pk_hex": hex::encode(e0.xwing_pk().to_bytes()),
            "identity_ed25519_pk_hex": hex::encode(e0.identity_ed25519_pk().to_bytes()),
            "issued_at_unix": e0.issued_at_unix(),
            "prev_entry_hash_hex": hex::encode(e0.prev_entry_hash()),
            "signature_hex": hex::encode(e0.signature()),
            "rotation_cross_signature_hex": null
        });
        let tip_hash_hex = hex::encode(e0.entry_hash());
        let id_pk_hex = hex::encode(verifying_key.to_bytes());

        // (a) Valid SKL document without latest_checkpoint passes.
        let without_cp = serde_json::json!({ "entries": [&entry_val] }).to_string();
        assert!(api::verify_skl_json(&tenant_hex, &without_cp, None).is_ok());

        // (b) Valid SKL document with matching latest_checkpoint passes.
        let with_matching_cp = serde_json::json!({
            "entries": [&entry_val],
            "latest_checkpoint": {
                "seq": 0,
                "entry_hash_hex": &tip_hash_hex,
                "identity_ed25519_pk_hex": &id_pk_hex,
            }
        })
        .to_string();
        assert!(api::verify_skl_json(&tenant_hex, &with_matching_cp, None).is_ok());

        // (c) Spoofed seq, entry_hash_hex, or identity_ed25519_pk_hex in latest_checkpoint MUST FAIL.
        let mut wrong_hash = e0.entry_hash();
        wrong_hash[0] ^= 0x01;
        for spoofed in [
            serde_json::json!({
                "entries": [&entry_val],
                "latest_checkpoint": {
                    "seq": 1,
                    "entry_hash_hex": &tip_hash_hex,
                    "identity_ed25519_pk_hex": &id_pk_hex,
                }
            }),
            serde_json::json!({
                "entries": [&entry_val],
                "latest_checkpoint": {
                    "seq": 0,
                    "entry_hash_hex": hex::encode(wrong_hash),
                    "identity_ed25519_pk_hex": &id_pk_hex,
                }
            }),
            serde_json::json!({
                "entries": [&entry_val],
                "latest_checkpoint": {
                    "seq": 0,
                    "entry_hash_hex": &tip_hash_hex,
                    "identity_ed25519_pk_hex": hex::encode(other_verifying_key.to_bytes()),
                }
            }),
            serde_json::json!({
                "entries": [&entry_val],
                "unexpected_field": true
            }),
        ] {
            assert!(
                api::verify_skl_json(&tenant_hex, &spoofed.to_string(), None).is_err(),
                "expected reject for spoofed/invalid SKL JSON: {spoofed}"
            );
        }

        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn f18_wasm_rejects_reserved_key_wrap_domains_and_unwraps_rcvip_strict_customer()
    -> Result<(), String> {
        let tenant_id = [0xA1_u8; 16];
        let tenant_hex = hex::encode(tenant_id);
        let vip_group_id = [0xA2_u8; 16];
        let vip_group_hex = hex::encode(vip_group_id);

        let account_id = api::generate_strict_account_id()?;
        let parsed_id = StrictAccountId::parse(&account_id).map_err(|e| e.to_string())?;
        let vault = parsed_id
            .derive_vault(&tenant_id)
            .map_err(|e| e.to_string())?;
        let customer_recipients_json = serde_json::json!([{
            "recipient_type": RecipientType::XWingCustomerVault.as_u8(),
            "key_id_hex": hex::encode(vault.xwing_public().key_id()),
            "key_version": 1,
            "xwing_public_key_hex": hex::encode(vault.xwing_public().to_bytes()),
        }])
        .to_string();

        // 1. Generic encrypt_rcenc_xwing and decrypt_rcenc_strict_customer reject all reserved
        //    key-wrap domains: (PrivateProduct, 0x8001), (StaffKeyWrap, 1|2), (RecoveryBackup, 1).
        for (kind, sv) in [
            (EnvelopeKind::PrivateProduct, 0x8001_u16),
            (EnvelopeKind::StaffKeyWrap, 1_u16),
            (EnvelopeKind::StaffKeyWrap, 2_u16),
            (EnvelopeKind::RecoveryBackup, 1_u16),
        ] {
            assert!(
                api::encrypt_rcenc_xwing(
                    b"secret",
                    &tenant_hex,
                    &vip_group_hex,
                    kind.as_u8(),
                    PrivacyTier::Strict.as_u8(),
                    sv,
                    &customer_recipients_json,
                )
                .is_err(),
                "encrypt_rcenc_xwing must reject reserved ({kind:?}, 0x{sv:04x})"
            );
            assert!(
                api::decrypt_rcenc_strict_customer(
                    b"not-even-parsed",
                    &account_id,
                    &tenant_hex,
                    &vip_group_hex,
                    kind.as_u8(),
                    PrivacyTier::Strict.as_u8(),
                    sv,
                    1,
                )
                .is_err(),
                "decrypt_rcenc_strict_customer must reject reserved ({kind:?}, 0x{sv:04x})"
            );
        }

        // 2. (StaffKeyWrap, 3) MUST remain allowed (used for personal staff vault wraps).
        let personal_ct = api::encrypt_rcenc_xwing(
            b"personal-staff-wrap-v3",
            &tenant_hex,
            &vip_group_hex,
            EnvelopeKind::StaffKeyWrap.as_u8(),
            PrivacyTier::Strict.as_u8(),
            3,
            &customer_recipients_json,
        )?;
        let personal_decrypted = api::decrypt_rcenc_strict_customer(
            &personal_ct,
            &account_id,
            &tenant_hex,
            &vip_group_hex,
            EnvelopeKind::StaffKeyWrap.as_u8(),
            PrivacyTier::Strict.as_u8(),
            3,
            1,
        )?;
        assert_eq!(personal_decrypted.as_slice(), b"personal-staff-wrap-v3");

        // 3. Dedicated buyer-surface unwrap_vip_group_key_strict_customer unwraps real RCVIP
        //    envelopes and enforces tier, tenant, group, and version bindings.
        let (vip_sk, _vip_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let rcvip_wire = sovret_crypto_core::wrap_vip_group_key(
            tenant_id,
            vip_group_id,
            5,
            PrivacyTier::Strict,
            &vip_sk,
            &[vault.recipient_spec(1)],
        )
        .map_err(|e| e.to_string())?;

        // Generic decrypt_rcenc_strict_customer refuses (PrivateProduct, 0x8001) on real RCVIP.
        assert!(
            api::decrypt_rcenc_strict_customer(
                &rcvip_wire,
                &account_id,
                &tenant_hex,
                &vip_group_hex,
                EnvelopeKind::PrivateProduct.as_u8(),
                PrivacyTier::Strict.as_u8(),
                0x8001,
                1,
            )
            .is_err()
        );

        let unwrapped = api::unwrap_vip_group_key_strict_customer(
            &account_id,
            &tenant_hex,
            &vip_group_hex,
            PrivacyTier::Strict.as_u8(),
            &rcvip_wire,
            1,
        )?;
        assert_eq!(
            unwrapped.len(),
            sovret_crypto_core::VIP_KEY_WRAP_PAYLOAD_LEN
        );
        assert_eq!(&unwrapped[0..5], sovret_crypto_core::VIP_KEY_WRAP_MAGIC);
        assert_eq!(unwrapped[5], sovret_crypto_core::VIP_KEY_WRAP_VERSION_V1);
        assert_eq!(&unwrapped[6..22], &tenant_id);
        assert_eq!(&unwrapped[22..38], &vip_group_id);
        assert_eq!(&unwrapped[38..42], &5_u32.to_be_bytes());
        assert_eq!(&unwrapped[42..74], vip_sk.to_seed_bytes().as_ref());

        // Wrong privacy tier, wrong vip_group_id, or zero customer_key_version MUST fail.
        assert!(
            api::unwrap_vip_group_key_strict_customer(
                &account_id,
                &tenant_hex,
                &vip_group_hex,
                PrivacyTier::Enhanced.as_u8(),
                &rcvip_wire,
                1,
            )
            .is_err()
        );
        assert!(
            api::unwrap_vip_group_key_strict_customer(
                &account_id,
                &tenant_hex,
                &hex::encode([0xFF_u8; 16]),
                PrivacyTier::Strict.as_u8(),
                &rcvip_wire,
                1,
            )
            .is_err()
        );
        assert!(
            api::unwrap_vip_group_key_strict_customer(
                &account_id,
                &tenant_hex,
                &vip_group_hex,
                PrivacyTier::Strict.as_u8(),
                &rcvip_wire,
                0,
            )
            .is_err()
        );

        #[cfg(feature = "admin-tools")]
        {
            let (org_sk, org_pk) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
            let org_seed_hex = hex::encode(org_sk.to_seed_bytes().as_ref());
            for (kind, sv) in [
                (EnvelopeKind::PrivateProduct, 0x8001_u16),
                (EnvelopeKind::StaffKeyWrap, 1_u16),
                (EnvelopeKind::StaffKeyWrap, 2_u16),
                (EnvelopeKind::RecoveryBackup, 1_u16),
            ] {
                let ctx_json = serde_json::json!({
                    "tenant_id_hex": tenant_hex,
                    "resource_id_hex": vip_group_hex,
                    "envelope_kind": kind.as_u8(),
                    "privacy_tier": PrivacyTier::Strict.as_u8(),
                    "schema_version": sv,
                    "key_version": 1,
                })
                .to_string();
                assert!(
                    api::decrypt_rcenc_org_key(&rcvip_wire, &org_seed_hex, &ctx_json).is_err(),
                    "decrypt_rcenc_org_key must reject reserved ({kind:?}, 0x{sv:04x})"
                );
            }

            // (StaffKeyWrap, 3) still decrypts cleanly with decrypt_rcenc_org_key.
            let org_recipients_json = serde_json::json!([{
                "recipient_type": RecipientType::XWingOrgKey.as_u8(),
                "key_id_hex": hex::encode(org_pk.key_id()),
                "key_version": 1,
                "xwing_public_key_hex": hex::encode(org_pk.to_bytes()),
            }])
            .to_string();
            let staff_v3_ct = api::encrypt_rcenc_xwing(
                b"org-staff-v3",
                &tenant_hex,
                &vip_group_hex,
                EnvelopeKind::StaffKeyWrap.as_u8(),
                PrivacyTier::Strict.as_u8(),
                3,
                &org_recipients_json,
            )?;
            let v3_ctx_json = serde_json::json!({
                "tenant_id_hex": tenant_hex,
                "resource_id_hex": vip_group_hex,
                "envelope_kind": EnvelopeKind::StaffKeyWrap.as_u8(),
                "privacy_tier": PrivacyTier::Strict.as_u8(),
                "schema_version": 3,
                "key_version": 1,
            })
            .to_string();
            let staff_v3_pt =
                api::decrypt_rcenc_org_key(&staff_v3_ct, &org_seed_hex, &v3_ctx_json)?;
            assert_eq!(staff_v3_pt.as_slice(), b"org-staff-v3");
        }

        Ok(())
    }

    #[test]
    fn s8_3_buyer_decrypt_rcstr_with_file_dek_and_vip_seed_roundtrip() -> Result<(), String> {
        use sovret_crypto_core::{
            EnvelopeContext, EnvelopeFlags, EnvelopeKind, PrivacyTier, RecipientSpec,
            RecipientType, SymmetricKey, XWingSecretKey, encrypt_private_product_vip,
            encrypt_stream,
        };

        let tenant_id = [0x44_u8; 16];
        let resource_id = [0x55_u8; 16];
        let vip_group_id = [0x66_u8; 16];
        let tenant_hex = hex::encode(tenant_id);
        let resource_hex = hex::encode(resource_id);
        let vip_group_hex = hex::encode(vip_group_id);

        // 1. decrypt_rcstr_with_file_dek
        let kek = SymmetricKey::from_bytes([0xAB_u8; 32]);
        let ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PortalMessage,
            tenant_id,
            resource_id,
            privacy_tier: PrivacyTier::Strict,
            schema_version: 1,
        };
        let recipients = [RecipientSpec::SymmetricKek {
            recipient_type: RecipientType::RecoveryBip39,
            key_id: [0x01_u8; 16],
            key_version: 1,
            kem_data: &[],
            kek: &kek,
        }];
        let stream = encrypt_stream(b"hello digital download", &ctx, 4096, &recipients)
            .map_err(|e| e.to_string())?;
        let cred = sovret_crypto_core::RecipientCredential::SymmetricKek {
            recipient_type: RecipientType::RecoveryBip39,
            key_id: [0x01_u8; 16],
            key_version: 1,
            kek: &kek,
        };
        let (dec_hdr, _) = sovret_crypto_core::RcstrDecryptor::new(&stream, &ctx, &cred)
            .map_err(|e| e.to_string())?;
        let file_dek = dec_hdr.file_dek().as_bytes();
        let pt = api::decrypt_rcstr_with_file_dek(&stream, file_dek, &tenant_hex, &resource_hex)?;
        assert_eq!(pt.as_slice(), b"hello digital download");
        assert!(
            api::decrypt_rcstr_with_file_dek(&stream, &[0_u8; 32], &tenant_hex, &resource_hex)
                .is_err()
        );

        // 2. decrypt_private_product_vip_seed_bytes
        let (vip_secret, vip_public) = XWingSecretKey::generate().map_err(|e| e.to_string())?;
        let vip_ctx = EnvelopeContext {
            envelope_kind: EnvelopeKind::PrivateProduct,
            tenant_id,
            resource_id,
            privacy_tier: PrivacyTier::Strict,
            schema_version: 1,
        };
        let ct = encrypt_private_product_vip(
            b"secret-vip-article",
            &vip_ctx,
            EnvelopeFlags::new(false),
            vip_group_id,
            2,
            &vip_public,
            &[],
        )
        .map_err(|e| e.to_string())?;
        let vip_pt = api::decrypt_private_product_vip_seed_bytes(
            &ct,
            &tenant_hex,
            &resource_hex,
            PrivacyTier::Strict.as_u8(),
            1,
            &vip_group_hex,
            2,
            vip_secret.to_seed_bytes().as_ref(),
        )?;
        assert_eq!(vip_pt.as_slice(), b"secret-vip-article");
        assert!(
            api::decrypt_private_product_vip_seed_bytes(
                &ct,
                &tenant_hex,
                &resource_hex,
                PrivacyTier::Strict.as_u8(),
                1,
                &vip_group_hex,
                2,
                &[0_u8; 32],
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn s8_3_buyer_opaque_register_and_login_roundtrip_matches_server_protocol() -> Result<(), String>
    {
        use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
        use opaque_ke::{
            CredentialFinalization, CredentialRequest, Identifiers, RegistrationRequest,
            RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration,
            ServerSetup,
        };

        let fast_params = Params::new(4_096, 1, 1, None).map_err(|_| String::from("params"))?;
        let fast_ksf = Argon2::new(Algorithm::Argon2id, Version::V0x13, fast_params);

        let mut rng = api::FallibleSeededRng::from_os()?;
        let setup = ServerSetup::<api::SovretOpaqueSuite>::new(&mut rng);
        let tenant_hex = "11223344556677889900aabbccddeeff";
        let email = b"buyer@example.com";
        let scoped = b"11223344-5566-7788-9900-aabbccddeeff:buyer@example.com";
        let password = b"correct-horse-battery-staple";

        // Register
        let reg_start_json = api::opaque_register_start(password)?;
        assert!(
            !reg_start_json.contains("client_state_hex"),
            "opaque_register_start must never emit client_state_hex to JS"
        );
        assert!(
            !reg_start_json.contains(&hex::encode(password)),
            "opaque_register_start must never embed password hex in JSON"
        );
        let reg_start: serde_json::Value =
            serde_json::from_str(&reg_start_json).map_err(|e| e.to_string())?;
        let reg_req_hex = reg_start
            .get("registration_request_hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| String::from("missing registration_request_hex"))?;
        let reg_handle = u32::try_from(
            reg_start
                .get("state_handle")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| String::from("missing state_handle"))?,
        )
        .map_err(|_| String::from("state_handle overflow"))?;

        let reg_req_bytes = hex::decode(reg_req_hex).map_err(|e| e.to_string())?;
        let reg_req = RegistrationRequest::<api::SovretOpaqueSuite>::deserialize(&reg_req_bytes)
            .map_err(|_| String::from("bad reg_req"))?;
        let srv_reg = ServerRegistration::<api::SovretOpaqueSuite>::start(&setup, reg_req, scoped)
            .map_err(|_| String::from("srv_reg start"))?;
        let reg_resp_hex = hex::encode(srv_reg.message.serialize());

        // Cross-mode handle misuse (register handle passed to login finish) fails closed without consuming reg_handle? Wait: take consumes handle!
        let cross_start_json = api::opaque_register_start(password)?;
        let cross_start: serde_json::Value =
            serde_json::from_str(&cross_start_json).map_err(|e| e.to_string())?;
        let cross_handle = u32::try_from(
            cross_start
                .get("state_handle")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| String::from("missing cross_handle"))?,
        )
        .map_err(|_| String::from("cross_handle overflow"))?;
        assert!(
            api::opaque_login_finish_with_ksf(
                cross_handle,
                password,
                &reg_resp_hex,
                tenant_hex,
                email,
                &fast_ksf,
            )
            .is_err()
        );

        // Mandatory tenant_id_hex & client_identity fail closed on empty values.
        let empty_id_start_json = api::opaque_register_start(password)?;
        let empty_id_start: serde_json::Value =
            serde_json::from_str(&empty_id_start_json).map_err(|e| e.to_string())?;
        let empty_id_handle = u32::try_from(
            empty_id_start
                .get("state_handle")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| String::from("missing empty_id_handle"))?,
        )
        .map_err(|_| String::from("empty_id_handle overflow"))?;
        assert!(
            api::opaque_register_finish_with_ksf(
                empty_id_handle,
                password,
                &reg_resp_hex,
                "",
                b"",
                &fast_ksf,
            )
            .is_err()
        );

        let reg_upload_hex = api::opaque_register_finish_with_ksf(
            reg_handle,
            password,
            &reg_resp_hex,
            tenant_hex,
            email,
            &fast_ksf,
        )?;
        // Handle is single-use: replay must fail closed.
        assert!(
            api::opaque_register_finish_with_ksf(
                reg_handle,
                password,
                &reg_resp_hex,
                tenant_hex,
                email,
                &fast_ksf,
            )
            .is_err()
        );
        let reg_upload_bytes = hex::decode(&reg_upload_hex).map_err(|e| e.to_string())?;
        let reg_upload =
            RegistrationUpload::<api::SovretOpaqueSuite>::deserialize(&reg_upload_bytes)
                .map_err(|_| String::from("bad reg_upload"))?;
        let pw_file = ServerRegistration::<api::SovretOpaqueSuite>::finish(reg_upload);

        // Login with correct password succeeds
        let login_start_json = api::opaque_login_start(password)?;
        assert!(
            !login_start_json.contains("client_state_hex"),
            "opaque_login_start must never emit client_state_hex to JS"
        );
        assert!(
            !login_start_json.contains(&hex::encode(password)),
            "opaque_login_start must never embed password hex in JSON"
        );
        let login_start: serde_json::Value =
            serde_json::from_str(&login_start_json).map_err(|e| e.to_string())?;
        let cred_req_hex = login_start
            .get("credential_request_hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| String::from("missing credential_request_hex"))?;
        let login_handle = u32::try_from(
            login_start
                .get("state_handle")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| String::from("missing login state_handle"))?,
        )
        .map_err(|_| String::from("login_handle overflow"))?;

        let cred_req = CredentialRequest::<api::SovretOpaqueSuite>::deserialize(
            &hex::decode(cred_req_hex).map_err(|e| e.to_string())?,
        )
        .map_err(|_| String::from("bad cred_req"))?;
        let srv_params = ServerLoginParameters {
            context: Some(b"sovret-customer-opaque-v1"),
            identifiers: Identifiers {
                client: Some(scoped),
                server: Some(b"sovret-auth"),
            },
        };
        let srv_login = ServerLogin::<api::SovretOpaqueSuite>::start(
            &mut rng,
            &setup,
            Some(pw_file.clone()),
            cred_req,
            scoped,
            srv_params.clone(),
        )
        .map_err(|_| String::from("srv_login start"))?;
        let cred_resp_hex = hex::encode(srv_login.message.serialize());

        let finalization_hex = api::opaque_login_finish_with_ksf(
            login_handle,
            password,
            &cred_resp_hex,
            tenant_hex,
            email,
            &fast_ksf,
        )?;
        // Single-use login handle replay must fail closed.
        assert!(
            api::opaque_login_finish_with_ksf(
                login_handle,
                password,
                &cred_resp_hex,
                tenant_hex,
                email,
                &fast_ksf,
            )
            .is_err()
        );
        let finalization = CredentialFinalization::<api::SovretOpaqueSuite>::deserialize(
            &hex::decode(&finalization_hex).map_err(|e| e.to_string())?,
        )
        .map_err(|_| String::from("bad finalization"))?;
        assert!(srv_login.state.finish(finalization, srv_params).is_ok());

        // Wrong password fails client finish
        let bad_start_json = api::opaque_login_start(b"wrong-password")?;
        let bad_start: serde_json::Value =
            serde_json::from_str(&bad_start_json).map_err(|e| e.to_string())?;
        let bad_req_hex = bad_start
            .get("credential_request_hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| String::from("missing bad credential_request_hex"))?;
        let bad_handle = u32::try_from(
            bad_start
                .get("state_handle")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| String::from("missing bad state_handle"))?,
        )
        .map_err(|_| String::from("bad_handle overflow"))?;
        let bad_req = CredentialRequest::<api::SovretOpaqueSuite>::deserialize(
            &hex::decode(bad_req_hex).map_err(|e| e.to_string())?,
        )
        .map_err(|_| String::from("bad req"))?;
        let srv_bad = ServerLogin::<api::SovretOpaqueSuite>::start(
            &mut rng,
            &setup,
            Some(pw_file),
            bad_req,
            scoped,
            ServerLoginParameters {
                context: Some(b"sovret-customer-opaque-v1"),
                identifiers: Identifiers {
                    client: Some(scoped),
                    server: Some(b"sovret-auth"),
                },
            },
        )
        .map_err(|_| String::from("srv_bad start"))?;
        let bad_resp_hex = hex::encode(srv_bad.message.serialize());
        assert!(
            api::opaque_login_finish_with_ksf(
                bad_handle,
                b"wrong-password",
                &bad_resp_hex,
                tenant_hex,
                email,
                &fast_ksf,
            )
            .is_err()
        );

        // Discarding a handle clears and invalidates it immediately.
        let discard_start_json = api::opaque_login_start(password)?;
        let discard_start: serde_json::Value =
            serde_json::from_str(&discard_start_json).map_err(|e| e.to_string())?;
        let discard_handle = u32::try_from(
            discard_start
                .get("state_handle")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| String::from("missing discard state_handle"))?,
        )
        .map_err(|_| String::from("discard_handle overflow"))?;
        api::opaque_discard_state(discard_handle);
        assert!(
            api::opaque_login_finish_with_ksf(
                discard_handle,
                password,
                &cred_resp_hex,
                tenant_hex,
                email,
                &fast_ksf,
            )
            .is_err()
        );
        Ok(())
    }
}
