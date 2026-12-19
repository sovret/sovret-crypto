#![forbid(unsafe_code)]
#![allow(clippy::similar_names, clippy::too_many_lines)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use base64ct::{Base64, Encoding};
use der::asn1::{BitString, GeneralizedTime, Int, OctetString, SetOfVec, Utf8StringRef};
use der::{Any, Decode, Encode, Header, Length, Sequence, Tag};
use p256::ecdsa::signature::{Signer as _, hazmat::PrehashSigner as _};
use p256::ecdsa::{DerSignature as P256DerSig, SigningKey as P256SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use p384::ecdsa::{DerSignature as P384DerSig, SigningKey as P384SigningKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sovret_crypto_core::{Ed25519SigningKey, SklEntryV1, VaultRole, XWingSecretKey};
use sovret_verify::{
    DEFAULT_GITHUB_OIDC_ISSUER, DEFAULT_SOVRET_SAN_PREFIX, HeaderMap, ReleaseManifestV1,
    SigstorePolicy, SigstoreTrustRoot, SklCheckpointJson, SklDocumentJson, ToolchainVersions,
    VerifyError, audit_csp_header, audit_csp_headers, audit_html_page, audit_html_scripts,
    audit_live_site, audit_page_content_type, audit_page_forbidden_headers,
    audit_stylesheet_response, build_docker_rebuild_args, compute_sha256_hex, compute_sri_sha384,
    extract_origin, hash_manifest_artifact, parse_checkpoint_json, parse_rfc3339_utc_unix,
    skl_entry_to_json, validate_site_crypto_config, verify_merkle_inclusion_proof,
    verify_rebuilt_directory, verify_served_artifact, verify_sigstore_bundle, verify_skl_document,
};
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const OID_CT_PRECERT_SCTS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.4.2");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_KP_CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
const OID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const OID_FULCIO_ISSUER_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
const OID_FULCIO_SOURCE_REPO_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.13");
const OID_CMS_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_CMS_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_CMS_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_ID_CT_TST_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_TST_POLICY_TEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.1");

#[derive(Sequence)]
struct RawTbsCertificate {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

#[derive(Sequence)]
struct RawX509Certificate {
    tbs_certificate: RawTbsCertificate,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

#[derive(Sequence)]
struct TestMessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
}

#[derive(Sequence)]
struct TestTstInfo {
    version: u8,
    policy: ObjectIdentifier,
    message_imprint: TestMessageImprint,
    serial_number: Int,
    gen_time: GeneralizedTime,
}

#[derive(Sequence)]
struct TestCmsAttr {
    attr_type: ObjectIdentifier,
    attr_values: SetOfVec<Any>,
}

#[derive(Sequence)]
struct TestIssuerAndSerial {
    issuer: Name,
    serial_number: SerialNumber,
}

#[derive(Sequence)]
struct TestEncapContentInfo {
    e_content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    e_content: OctetString,
}

#[derive(Sequence)]
struct TestContentInfo {
    content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    content: Any,
}

fn unix_time(secs: u64) -> Result<Time, Box<dyn std::error::Error>> {
    Ok(Time::from(der::DateTime::from_unix_duration(
        std::time::Duration::from_secs(secs),
    )?))
}

fn build_test_ca_cert(
    ca_sk: &P384SigningKey,
    cn: &str,
    not_before: u64,
    not_after: u64,
) -> Result<(Certificate, Vec<u8>), Box<dyn std::error::Error>> {
    let spki_der = ca_sk.verifying_key().to_public_key_der()?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;
    let name: Name = format!("CN={cn}").parse()?;
    let bc = BasicConstraints {
        ca: true,
        path_len_constraint: Some(1),
    };
    let ku = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
    let exts = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc.to_der()?)?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku.to_der()?)?,
        },
    ];
    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_SHA384,
        parameters: None,
    };
    let tbs = RawTbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[1])?,
        signature: sig_alg.clone(),
        issuer: name.clone(),
        validity: Validity::new(unix_time(not_before)?, unix_time(not_after)?),
        subject: name,
        subject_public_key_info: spki,
        extensions: Some(exts),
    };
    let tbs_der = tbs.to_der()?;
    let sig: P384DerSig = ca_sk.sign(&tbs_der);
    let raw_cert = RawX509Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig.as_bytes())?,
    };
    let der = raw_cert.to_der()?;
    let cert = Certificate::from_der(&der)?;
    Ok((cert, der))
}

fn build_test_tsa_leaf(
    tsa_ca_sk: &P384SigningKey,
    tsa_ca_cert: &Certificate,
    tsa_leaf_sk: &P256SigningKey,
    not_before: u64,
    not_after: u64,
) -> Result<(Certificate, Vec<u8>), Box<dyn std::error::Error>> {
    let spki_der = tsa_leaf_sk.verifying_key().to_public_key_der()?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;
    let subject: Name = "CN=test-sigstore-tsa".parse()?;
    let exts = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()?,
            )?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(KeyUsage(KeyUsages::DigitalSignature.into()).to_der()?)?,
        },
        Extension {
            extn_id: OID_EXT_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ExtendedKeyUsage(vec![OID_KP_TIME_STAMPING]).to_der()?)?,
        },
    ];
    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_SHA384,
        parameters: None,
    };
    let tbs = RawTbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[7])?,
        signature: sig_alg.clone(),
        issuer: tsa_ca_cert.tbs_certificate().subject().clone(),
        validity: Validity::new(unix_time(not_before)?, unix_time(not_after)?),
        subject,
        subject_public_key_info: spki,
        extensions: Some(exts),
    };
    let tbs_der = tbs.to_der()?;
    let sig: P384DerSig = tsa_ca_sk.sign(&tbs_der);
    let raw = RawX509Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig.as_bytes())?,
    };
    let der = raw.to_der()?;
    let cert = Certificate::from_der(&der)?;
    Ok((cert, der))
}

fn build_test_tsa_leaf_p384(
    tsa_ca_sk: &P384SigningKey,
    tsa_ca_cert: &Certificate,
    tsa_leaf_sk: &P384SigningKey,
    not_before: u64,
    not_after: u64,
) -> Result<(Certificate, Vec<u8>), Box<dyn std::error::Error>> {
    let spki_der = tsa_leaf_sk.verifying_key().to_public_key_der()?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;
    let subject: Name = "CN=test-sigstore-tsa-p384".parse()?;
    let exts = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()?,
            )?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(KeyUsage(KeyUsages::DigitalSignature.into()).to_der()?)?,
        },
        Extension {
            extn_id: OID_EXT_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ExtendedKeyUsage(vec![OID_KP_TIME_STAMPING]).to_der()?)?,
        },
    ];
    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_SHA384,
        parameters: None,
    };
    let tbs = RawTbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[8])?,
        signature: sig_alg.clone(),
        issuer: tsa_ca_cert.tbs_certificate().subject().clone(),
        validity: Validity::new(unix_time(not_before)?, unix_time(not_after)?),
        subject,
        subject_public_key_info: spki,
        extensions: Some(exts),
    };
    let tbs_der = tbs.to_der()?;
    let sig: P384DerSig = tsa_ca_sk.sign(&tbs_der);
    let raw = RawX509Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig.as_bytes())?,
    };
    let der = raw.to_der()?;
    let cert = Certificate::from_der(&der)?;
    Ok((cert, der))
}

fn hash_test_bytes(alg_oid: ObjectIdentifier, data: &[u8]) -> Vec<u8> {
    if alg_oid == OID_SHA256 {
        Sha256::digest(data).to_vec()
    } else if alg_oid == OID_SHA384 {
        Sha384::digest(data).to_vec()
    } else {
        Sha512::digest(data).to_vec()
    }
}

/// Builds a real DER RFC 3161 `TimeStampToken` signed by a P-384 TSA key using explicit CMS
/// `digest_alg_oid` (SHA-256 / SHA-384 / SHA-512) and `sig_alg_oid` (e.g. `id-ecPublicKey` or
/// `ecdsa-with-SHA*`).
fn build_real_rfc3161_token_p384_with_algs(
    tsa_leaf_sk: &P384SigningKey,
    tsa_leaf_cert: &Certificate,
    artifact_signature: &[u8],
    gen_time_unix: u64,
    digest_alg_oid: ObjectIdentifier,
    sig_alg_oid: ObjectIdentifier,
    sign_with_digest_oid: ObjectIdentifier,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sig_hash = Sha256::digest(artifact_signature);
    let tst = TestTstInfo {
        version: 1,
        policy: OID_TST_POLICY_TEST,
        message_imprint: TestMessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: OID_SHA256,
                parameters: None,
            },
            hashed_message: OctetString::new(sig_hash.as_slice())?,
        },
        serial_number: Int::new(&[2])?,
        gen_time: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
            gen_time_unix,
        ))?,
    };
    let tst_der = tst.to_der()?;
    let tst_hash = hash_test_bytes(digest_alg_oid, &tst_der);

    let mut ct_vals = SetOfVec::new();
    ct_vals.insert(Any::from_der(&OID_ID_CT_TST_INFO.to_der()?)?)?;
    let attr_ct = TestCmsAttr {
        attr_type: OID_CMS_CONTENT_TYPE,
        attr_values: ct_vals,
    };

    let mut md_vals = SetOfVec::new();
    md_vals.insert(Any::from_der(&OctetString::new(tst_hash)?.to_der()?)?)?;
    let attr_md = TestCmsAttr {
        attr_type: OID_CMS_MESSAGE_DIGEST,
        attr_values: md_vals,
    };

    let mut signed_attrs_set = SetOfVec::new();
    signed_attrs_set.insert(Any::from_der(&attr_ct.to_der()?)?)?;
    signed_attrs_set.insert(Any::from_der(&attr_md.to_der()?)?)?;
    let signed_attrs_set_der = signed_attrs_set.to_der()?;
    let prehash = hash_test_bytes(sign_with_digest_oid, &signed_attrs_set_der);
    let tsa_sig: P384DerSig = tsa_leaf_sk.sign_prehash(&prehash)?;

    let signed_attrs_inner = Any::from_der(&signed_attrs_set_der)?;
    let mut implicit_attrs = Vec::new();
    implicit_attrs.push(0xA0_u8);
    Length::try_from(signed_attrs_inner.value().len())?.encode_to_vec(&mut implicit_attrs)?;
    implicit_attrs.extend_from_slice(signed_attrs_inner.value());

    let sid = TestIssuerAndSerial {
        issuer: tsa_leaf_cert.tbs_certificate().issuer().clone(),
        serial_number: tsa_leaf_cert.tbs_certificate().serial_number().clone(),
    };
    let digest_alg = AlgorithmIdentifierOwned {
        oid: digest_alg_oid,
        parameters: None,
    };
    let sig_alg = AlgorithmIdentifierOwned {
        oid: sig_alg_oid,
        parameters: None,
    };

    let mut si_body = Vec::new();
    1_u8.encode_to_vec(&mut si_body)?;
    sid.encode_to_vec(&mut si_body)?;
    digest_alg.encode_to_vec(&mut si_body)?;
    si_body.extend_from_slice(&implicit_attrs);
    sig_alg.encode_to_vec(&mut si_body)?;
    OctetString::new(tsa_sig.as_bytes())?.encode_to_vec(&mut si_body)?;

    let mut si_seq = Vec::new();
    Header::new(Tag::Sequence, Length::try_from(si_body.len())?).encode_to_vec(&mut si_seq)?;
    si_seq.extend_from_slice(&si_body);

    let mut si_set = Vec::new();
    Header::new(Tag::Set, Length::try_from(si_seq.len())?).encode_to_vec(&mut si_set)?;
    si_set.extend_from_slice(&si_seq);

    let mut digest_algs = SetOfVec::new();
    digest_algs.insert(digest_alg)?;
    let encap = TestEncapContentInfo {
        e_content_type: OID_ID_CT_TST_INFO,
        e_content: OctetString::new(tst_der)?,
    };

    let mut sd_body = Vec::new();
    3_u8.encode_to_vec(&mut sd_body)?;
    digest_algs.encode_to_vec(&mut sd_body)?;
    encap.encode_to_vec(&mut sd_body)?;
    sd_body.extend_from_slice(&si_set);

    let mut sd_seq = Vec::new();
    Header::new(Tag::Sequence, Length::try_from(sd_body.len())?).encode_to_vec(&mut sd_seq)?;
    sd_seq.extend_from_slice(&sd_body);

    let ci = TestContentInfo {
        content_type: OID_CMS_SIGNED_DATA,
        content: Any::from_der(&sd_seq)?,
    };
    Ok(ci.to_der()?)
}

/// Builds a real DER RFC 3161 `TimeStampToken` (CMS `ContentInfo` `SignedData` encapsulating
/// `TSTInfo` over `SHA-256(artifact_signature)`) signed by `tsa_leaf_sk`.
fn build_real_rfc3161_token(
    tsa_leaf_sk: &P256SigningKey,
    tsa_leaf_cert: &Certificate,
    artifact_signature: &[u8],
    gen_time_unix: u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sig_hash = Sha256::digest(artifact_signature);
    let tst = TestTstInfo {
        version: 1,
        policy: OID_TST_POLICY_TEST,
        message_imprint: TestMessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: OID_SHA256,
                parameters: None,
            },
            hashed_message: OctetString::new(sig_hash.as_slice())?,
        },
        serial_number: Int::new(&[1])?,
        gen_time: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
            gen_time_unix,
        ))?,
    };
    let tst_der = tst.to_der()?;
    let tst_hash = Sha256::digest(&tst_der);

    let mut ct_vals = SetOfVec::new();
    ct_vals.insert(Any::from_der(&OID_ID_CT_TST_INFO.to_der()?)?)?;
    let attr_ct = TestCmsAttr {
        attr_type: OID_CMS_CONTENT_TYPE,
        attr_values: ct_vals,
    };

    let mut md_vals = SetOfVec::new();
    md_vals.insert(Any::from_der(
        &OctetString::new(tst_hash.as_slice())?.to_der()?,
    )?)?;
    let attr_md = TestCmsAttr {
        attr_type: OID_CMS_MESSAGE_DIGEST,
        attr_values: md_vals,
    };

    let mut signed_attrs_set = SetOfVec::new();
    signed_attrs_set.insert(Any::from_der(&attr_ct.to_der()?)?)?;
    signed_attrs_set.insert(Any::from_der(&attr_md.to_der()?)?)?;
    let signed_attrs_set_der = signed_attrs_set.to_der()?;
    let tsa_sig: P256DerSig = tsa_leaf_sk.sign(&signed_attrs_set_der);

    // Build `[0] IMPLICIT signedAttrs` from the inner bytes of the DER SET.
    let signed_attrs_inner = Any::from_der(&signed_attrs_set_der)?;
    let mut implicit_attrs = Vec::new();
    // Context-specific constructed tag 0 = 0xA0.
    implicit_attrs.push(0xA0_u8);
    Length::try_from(signed_attrs_inner.value().len())?.encode_to_vec(&mut implicit_attrs)?;
    implicit_attrs.extend_from_slice(signed_attrs_inner.value());

    let sid = TestIssuerAndSerial {
        issuer: tsa_leaf_cert.tbs_certificate().issuer().clone(),
        serial_number: tsa_leaf_cert.tbs_certificate().serial_number().clone(),
    };
    let sha256_alg = AlgorithmIdentifierOwned {
        oid: OID_SHA256,
        parameters: None,
    };
    let ecdsa_sha256_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_SHA256,
        parameters: None,
    };

    // Assemble SignerInfo SEQUENCE manually so `[0] IMPLICIT` is exact.
    let mut si_body = Vec::new();
    1_u8.encode_to_vec(&mut si_body)?;
    sid.encode_to_vec(&mut si_body)?;
    sha256_alg.encode_to_vec(&mut si_body)?;
    si_body.extend_from_slice(&implicit_attrs);
    ecdsa_sha256_alg.encode_to_vec(&mut si_body)?;
    OctetString::new(tsa_sig.as_bytes())?.encode_to_vec(&mut si_body)?;

    let mut si_seq = Vec::new();
    Header::new(Tag::Sequence, Length::try_from(si_body.len())?).encode_to_vec(&mut si_seq)?;
    si_seq.extend_from_slice(&si_body);

    let mut si_set = Vec::new();
    Header::new(Tag::Set, Length::try_from(si_seq.len())?).encode_to_vec(&mut si_set)?;
    si_set.extend_from_slice(&si_seq);

    let mut digest_algs = SetOfVec::new();
    digest_algs.insert(sha256_alg)?;
    let encap = TestEncapContentInfo {
        e_content_type: OID_ID_CT_TST_INFO,
        e_content: OctetString::new(tst_der)?,
    };

    let mut sd_body = Vec::new();
    3_u8.encode_to_vec(&mut sd_body)?;
    digest_algs.encode_to_vec(&mut sd_body)?;
    encap.encode_to_vec(&mut sd_body)?;
    sd_body.extend_from_slice(&si_set);

    let mut sd_seq = Vec::new();
    Header::new(Tag::Sequence, Length::try_from(sd_body.len())?).encode_to_vec(&mut sd_seq)?;
    sd_seq.extend_from_slice(&sd_body);

    let ci = TestContentInfo {
        content_type: OID_CMS_SIGNED_DATA,
        content: Any::from_der(&sd_seq)?,
    };
    Ok(ci.to_der()?)
}

fn build_embedded_sct_ext(
    precert_tbs_der: &[u8],
    issuer_ca: &Certificate,
    ctlog_sk: &P256SigningKey,
    sct_timestamp_ms: u64,
    tamper_sig: bool,
) -> Result<Extension, Box<dyn std::error::Error>> {
    let ct_spki = ctlog_sk.verifying_key().to_public_key_der()?;
    let log_id: [u8; 32] = Sha256::digest(ct_spki.as_bytes()).into();
    let issuer_spki_der = issuer_ca
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let issuer_key_hash: [u8; 32] = Sha256::digest(&issuer_spki_der).into();
    let tbs_len_be = u32::try_from(precert_tbs_der.len())?.to_be_bytes();

    let mut signed_data = Vec::new();
    signed_data.push(0x00_u8); // v1
    signed_data.push(0x00_u8); // certificate_timestamp
    signed_data.extend_from_slice(&sct_timestamp_ms.to_be_bytes());
    signed_data.extend_from_slice(&[0x00_u8, 0x01_u8]); // precert_entry
    signed_data.extend_from_slice(&issuer_key_hash);
    signed_data.extend_from_slice(&tbs_len_be[1..4]);
    signed_data.extend_from_slice(precert_tbs_der);
    signed_data.extend_from_slice(&0_u16.to_be_bytes()); // empty extensions

    let sct_sig: P256DerSig = ctlog_sk.sign(&signed_data);
    let mut sig_bytes = sct_sig.as_bytes().to_vec();
    if tamper_sig && let Some(last) = sig_bytes.last_mut() {
        *last ^= 0x01;
    }

    let mut sct = Vec::new();
    sct.push(0x00_u8); // v1
    sct.extend_from_slice(&log_id);
    sct.extend_from_slice(&sct_timestamp_ms.to_be_bytes());
    sct.extend_from_slice(&0_u16.to_be_bytes()); // empty extensions
    sct.push(4_u8); // SHA-256
    sct.push(3_u8); // ECDSA
    sct.extend_from_slice(&u16::try_from(sig_bytes.len())?.to_be_bytes());
    sct.extend_from_slice(&sig_bytes);

    let mut sct_entry = Vec::new();
    sct_entry.extend_from_slice(&u16::try_from(sct.len())?.to_be_bytes());
    sct_entry.extend_from_slice(&sct);

    let mut sct_list = Vec::new();
    sct_list.extend_from_slice(&u16::try_from(sct_entry.len())?.to_be_bytes());
    sct_list.extend_from_slice(&sct_entry);

    let ext_der = OctetString::new(sct_list)?.to_der()?;
    Ok(Extension {
        extn_id: OID_CT_PRECERT_SCTS,
        critical: false,
        extn_value: OctetString::new(ext_der)?,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_test_fulcio_leaf(
    ca_sk: &P384SigningKey,
    ca_cert: &Certificate,
    leaf_sk: &P256SigningKey,
    not_before: u64,
    not_after: u64,
    oidc_issuer: &str,
    san_uri: &str,
    git_commit: Option<&str>,
    include_code_signing_eku: bool,
    mark_as_ca: bool,
    extra_unknown_critical_ext: bool,
    ct_sct: Option<(&P256SigningKey, u64, bool)>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spki_der = leaf_sk.verifying_key().to_public_key_der()?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())?;
    let subject: Name = "CN=sovret-ephemeral".parse()?;

    let mut exts = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: mark_as_ca,
                    path_len_constraint: None,
                }
                .to_der()?,
            )?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(KeyUsage(KeyUsages::DigitalSignature.into()).to_der()?)?,
        },
    ];

    if include_code_signing_eku {
        exts.push(Extension {
            extn_id: OID_EXT_KEY_USAGE,
            critical: false,
            extn_value: OctetString::new(ExtendedKeyUsage(vec![OID_KP_CODE_SIGNING]).to_der()?)?,
        });
    }

    let san = SubjectAltName(vec![GeneralName::UniformResourceIdentifier(
        der::asn1::Ia5String::new(san_uri)?,
    )]);
    exts.push(Extension {
        extn_id: OID_SUBJECT_ALT_NAME,
        critical: false,
        extn_value: OctetString::new(san.to_der()?)?,
    });

    let issuer_utf8 = Utf8StringRef::new(oidc_issuer)?.to_der()?;
    exts.push(Extension {
        extn_id: OID_FULCIO_ISSUER_V2,
        critical: false,
        extn_value: OctetString::new(issuer_utf8)?,
    });

    if let Some(commit) = git_commit {
        exts.push(Extension {
            extn_id: OID_FULCIO_SOURCE_REPO_DIGEST,
            critical: false,
            extn_value: OctetString::new(Utf8StringRef::new(commit)?.to_der()?)?,
        });
    }

    if extra_unknown_critical_ext {
        exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.2.3.4.5.6.7.8.9"),
            critical: true,
            extn_value: OctetString::new(vec![0x05, 0x00])?,
        });
    }

    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_SHA384,
        parameters: None,
    };
    let mut tbs = RawTbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[2])?,
        signature: sig_alg.clone(),
        issuer: ca_cert.tbs_certificate().subject().clone(),
        validity: Validity::new(unix_time(not_before)?, unix_time(not_after)?),
        subject,
        subject_public_key_info: spki,
        extensions: Some(exts),
    };
    if let Some((ctlog_sk, sct_ts_ms, tamper_sct)) = ct_sct {
        let precert_tbs_der = tbs.to_der()?;
        let sct_ext =
            build_embedded_sct_ext(&precert_tbs_der, ca_cert, ctlog_sk, sct_ts_ms, tamper_sct)?;
        if let Some(ref mut ext_list) = tbs.extensions {
            ext_list.push(sct_ext);
        }
    }
    let tbs_der = tbs.to_der()?;
    let sig: P384DerSig = ca_sk.sign(&tbs_der);
    let raw_cert = RawX509Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig.as_bytes())?,
    };
    Ok(raw_cert.to_der()?)
}

fn ed25519_spki_der(vk_bytes: &[u8; 32]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_ED25519,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(vk_bytes)?,
    };
    Ok(spki.to_der()?)
}

fn build_rfc6962_merkle_proof(leaves: &[&[u8]], leaf_idx: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    fn hash_leaf(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x00_u8]);
        h.update(data);
        h.finalize().into()
    }
    fn hash_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x01_u8]);
        h.update(l);
        h.update(r);
        h.finalize().into()
    }
    fn tree_hash(hashes: &[[u8; 32]]) -> [u8; 32] {
        match hashes.len() {
            1 => hashes[0],
            n => {
                let k = n.next_power_of_two() >> 1;
                hash_node(&tree_hash(&hashes[..k]), &tree_hash(&hashes[k..]))
            }
        }
    }
    fn proof(hashes: &[[u8; 32]], idx: usize, out: &mut Vec<[u8; 32]>) {
        let n = hashes.len();
        if n <= 1 {
            return;
        }
        let k = n.next_power_of_two() >> 1;
        if idx < k {
            proof(&hashes[..k], idx, out);
            out.push(tree_hash(&hashes[k..]));
        } else {
            proof(&hashes[k..], idx - k, out);
            out.push(tree_hash(&hashes[..k]));
        }
    }

    let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|d| hash_leaf(d)).collect();
    let root = tree_hash(&leaf_hashes);
    let mut p = Vec::new();
    proof(&leaf_hashes, leaf_idx, &mut p);
    (root, p)
}

type SampleManifestBundle = (ReleaseManifestV1, Vec<u8>, Vec<u8>);

fn sample_manifest() -> Result<SampleManifestBundle, Box<dyn std::error::Error>> {
    let js_bytes = b"export async function init() { return true; }\n".to_vec();
    let wasm_bytes = b"\0asm\x01\0\0\0sovret-test-wasm-payload".to_vec();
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
        vec![
            hash_manifest_artifact(
                "/assets/v0.1.0/sovret_crypto_wasm.js".to_owned(),
                "text/javascript".to_owned(),
                &js_bytes,
            ),
            hash_manifest_artifact(
                "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm".to_owned(),
                "application/wasm".to_owned(),
                &wasm_bytes,
            ),
        ],
    )?;
    Ok((manifest, js_bytes, wasm_bytes))
}

#[test]
fn embedded_sigstore_public_good_trust_root_and_strict_rfc3339_dates()
-> Result<(), Box<dyn std::error::Error>> {
    let tr = SigstoreTrustRoot::public_good()?;
    assert!(tr.tlog_count() >= 2, "expected Rekor v1 + Rekor v2 tlogs");
    assert!(tr.ctlog_count() >= 2, "expected Fulcio CT logs (ctlogs)");
    assert!(tr.ca_count() >= 2, "expected Fulcio CA chains");
    assert!(tr.tsa_count() >= 1, "expected Sigstore TSA chain");

    // Cosign v3 workflow check: deprecated v2 flags MUST NOT be present in release-wasm.yml.
    let workflow_yml = include_str!("../../../.github/workflows/release-wasm.yml");
    assert!(
        !workflow_yml.contains("--new-bundle-format"),
        "release-wasm.yml must not pass deprecated Cosign v2 flag --new-bundle-format"
    );
    assert!(
        !workflow_yml.contains("--use-signing-config"),
        "release-wasm.yml must not pass deprecated Cosign v2 flag --use-signing-config"
    );

    assert_eq!(parse_rfc3339_utc_unix("1970-01-01T00:00:00Z")?, 0);
    assert_eq!(
        parse_rfc3339_utc_unix("2024-02-29T12:00:00Z")?,
        1_709_208_000
    );
    assert_eq!(
        parse_rfc3339_utc_unix("2025-09-23T00:00:00Z")?,
        1_758_585_600
    );
    assert_eq!(
        parse_rfc3339_utc_unix("2022-12-31T23:59:59.999Z")?,
        1_672_531_199
    );

    // Impossible dates, non-leap Feb 29, garbage fractions, and overflow years rejected.
    for bad in [
        "2026-02-29T00:00:00Z",
        "2026-02-31T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-01-01T00:00:00.garbageZ",
        "99999999999999999-01-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
    ] {
        assert!(
            parse_rfc3339_utc_unix(bad).is_err(),
            "expected reject: {bad}"
        );
    }
    Ok(())
}

#[test]
fn rfc6962_merkle_inclusion_proof_exhaustive_sizes_1_to_25()
-> Result<(), Box<dyn std::error::Error>> {
    let raw_items: Vec<Vec<u8>> = (0..25_u8)
        .map(|i| format!("rekor-v2-entry-{i}").into_bytes())
        .collect();
    for tree_size in 1..=25_usize {
        let slice_refs: Vec<&[u8]> = raw_items[..tree_size].iter().map(Vec::as_slice).collect();
        for leaf_idx in 0..tree_size {
            let (root, proof) = build_rfc6962_merkle_proof(&slice_refs, leaf_idx);
            verify_merkle_inclusion_proof(
                slice_refs[leaf_idx],
                u64::try_from(leaf_idx)?,
                u64::try_from(tree_size)?,
                &proof,
                &root,
            )?;

            let mut tampered = slice_refs[leaf_idx].to_vec();
            tampered[0] ^= 0x01;
            assert!(
                verify_merkle_inclusion_proof(
                    &tampered,
                    u64::try_from(leaf_idx)?,
                    u64::try_from(tree_size)?,
                    &proof,
                    &root
                )
                .is_err()
            );

            let mut with_extra = proof.clone();
            with_extra.push([0xAA_u8; 32]);
            assert!(
                verify_merkle_inclusion_proof(
                    slice_refs[leaf_idx],
                    u64::try_from(leaf_idx)?,
                    u64::try_from(tree_size)?,
                    &with_extra,
                    &root
                )
                .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn sigstore_rekor_v2_tsa_and_rekor_v1_set_verification_and_attacks()
-> Result<(), Box<dyn std::error::Error>> {
    let (manifest, _js, _wasm) = sample_manifest()?;
    let manifest_bytes = manifest.to_canonical_json()?.into_bytes();
    let manifest_sha256: [u8; 32] = Sha256::digest(&manifest_bytes).into();

    // Real Fulcio Root CA + CT log key + P-256 ephemeral leaf cert (with OID .13 + embedded CT SCT).
    let ca_sk = P384SigningKey::from_slice(&[0x42_u8; 48])?;
    let (ca_cert, ca_der) =
        build_test_ca_cert(&ca_sk, "Test Fulcio Root CA", 1_700_000_000, 1_900_000_000)?;
    let ctlog_sk = P256SigningKey::from_slice(&[0x99_u8; 32])?;
    let ctlog_spki = ctlog_sk.verifying_key().to_public_key_der()?;
    let ctlog_id: [u8; 32] = Sha256::digest(ctlog_spki.as_bytes()).into();
    let retired_ctlog_sk = P256SigningKey::from_slice(&[0x9A_u8; 32])?;
    let retired_ctlog_spki = retired_ctlog_sk.verifying_key().to_public_key_der()?;
    let retired_ctlog_id: [u8; 32] = Sha256::digest(retired_ctlog_spki.as_bytes()).into();
    let mid_retired_ctlog_sk = P256SigningKey::from_slice(&[0x9B_u8; 32])?;
    let mid_retired_ctlog_spki = mid_retired_ctlog_sk.verifying_key().to_public_key_der()?;
    let mid_retired_ctlog_id: [u8; 32] = Sha256::digest(mid_retired_ctlog_spki.as_bytes()).into();
    let leaf_sk = P256SigningKey::from_slice(&[0x24_u8; 32])?;
    let san_uri = format!("{DEFAULT_SOVRET_SAN_PREFIX}v{}", manifest.release_version);
    let signing_ts = 1_795_400_300_u64;
    let leaf_der = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&ctlog_sk, signing_ts * 1_000, false)),
    )?;
    let blob_sig: P256DerSig = leaf_sk.sign(&manifest_bytes);

    // Real RFC 3161 TSA CA + P-256 & P-384 TSA signer certs + real CMS SignedData TimeStampToken.
    let tsa_ca_sk = P384SigningKey::from_slice(&[0x53_u8; 48])?;
    let (tsa_ca_cert, tsa_ca_der) = build_test_ca_cert(
        &tsa_ca_sk,
        "Test Sigstore TSA Root",
        1_700_000_000,
        1_900_000_000,
    )?;
    let tsa_leaf_sk = P256SigningKey::from_slice(&[0x64_u8; 32])?;
    let (tsa_leaf_cert, tsa_leaf_der) = build_test_tsa_leaf(
        &tsa_ca_sk,
        &tsa_ca_cert,
        &tsa_leaf_sk,
        1_700_000_000,
        1_900_000_000,
    )?;
    let tsa_p384_sk = P384SigningKey::from_slice(&[0x65_u8; 48])?;
    let (tsa_p384_cert, tsa_p384_der) = build_test_tsa_leaf_p384(
        &tsa_ca_sk,
        &tsa_ca_cert,
        &tsa_p384_sk,
        1_700_000_000,
        1_900_000_000,
    )?;
    let rfc3161_der = build_real_rfc3161_token(
        &tsa_leaf_sk,
        &tsa_leaf_cert,
        blob_sig.as_bytes(),
        signing_ts,
    )?;

    // Real Rekor v2 Ed25519 log key (C2SP keyId = SHA-256(origin || "\n" || 0x01 || raw32)).
    let (rekor_ed_sk, rekor_ed_vk) = Ed25519SigningKey::from_seed_slice(&[0x77_u8; 32])?;
    let rekor_spki_der = ed25519_spki_der(&rekor_ed_vk.to_bytes())?;
    let mut c2sp_hasher = Sha256::new();
    c2sp_hasher.update(b"log2025-1.rekor.sigstore.dev\n\x01");
    c2sp_hasher.update(rekor_ed_vk.to_bytes());
    let rekor_log_id: [u8; 32] = c2sp_hasher.finalize().into();

    // Real Rekor v1 P-256 log key.
    let rekor_v1_sk = P256SigningKey::from_slice(&[0x88_u8; 32])?;
    let rekor_v1_spki = rekor_v1_sk.verifying_key().to_public_key_der()?;
    let rekor_v1_log_id: [u8; 32] = Sha256::digest(rekor_v1_spki.as_bytes()).into();

    let trust_root_json = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "tlogs": [
            {
                "baseUrl": "https://log2025-1.rekor.sigstore.dev",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": Base64::encode_string(&rekor_spki_der),
                    "keyDetails": "PKIX_ED25519",
                    "validFor": { "start": "2025-09-23T00:00:00Z" }
                },
                "logId": { "keyId": Base64::encode_string(&rekor_log_id) }
            },
            {
                "baseUrl": "https://rekor.sigstore.dev",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": Base64::encode_string(rekor_v1_spki.as_bytes()),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": { "start": "2021-01-12T11:53:27Z" }
                },
                "logId": { "keyId": Base64::encode_string(&rekor_v1_log_id) }
            }
        ],
        "ctlogs": [
            {
                "baseUrl": "https://ctfe.sigstore.dev/2022",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": Base64::encode_string(ctlog_spki.as_bytes()),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": {
                        "start": "2022-10-20T00:00:00Z",
                        "end": "2028-01-01T00:00:00Z"
                    }
                },
                "logId": { "keyId": Base64::encode_string(&ctlog_id) }
            },
            {
                "baseUrl": "https://ctfe.sigstore.dev/test",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": Base64::encode_string(retired_ctlog_spki.as_bytes()),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": {
                        "start": "2021-01-01T00:00:00Z",
                        "end": "2022-10-31T23:59:59Z"
                    }
                },
                "logId": { "keyId": Base64::encode_string(&retired_ctlog_id) }
            },
            {
                "baseUrl": "https://ctfe.sigstore.dev/mid-retired",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": Base64::encode_string(mid_retired_ctlog_spki.as_bytes()),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": {
                        "start": "2022-10-20T00:00:00Z",
                        "end": "2026-11-23T02:15:00Z"
                    }
                },
                "logId": { "keyId": Base64::encode_string(&mid_retired_ctlog_id) }
            }
        ],
        "certificateAuthorities": [{
            "uri": "https://fulcio.sigstore.dev",
            "certChain": { "certificates": [{ "rawBytes": Base64::encode_string(&ca_der) }] },
            "validFor": { "start": "2024-01-01T00:00:00Z" }
        }],
        "timestampAuthorities": [
            {
                "uri": "https://timestamp.sigstore.dev/api/v1/timestamp",
                "certChain": {
                    "certificates": [
                        { "rawBytes": Base64::encode_string(&tsa_leaf_der) },
                        { "rawBytes": Base64::encode_string(&tsa_ca_der) }
                    ]
                },
                "validFor": { "start": "2025-07-04T00:00:00Z" }
            },
            {
                "uri": "https://timestamp-p384.sigstore.dev/api/v1/timestamp",
                "certChain": {
                    "certificates": [
                        { "rawBytes": Base64::encode_string(&tsa_p384_der) },
                        { "rawBytes": Base64::encode_string(&tsa_ca_der) }
                    ]
                },
                "validFor": { "start": "2025-07-04T00:00:00Z" }
            }
        ]
    });
    let trust_root = SigstoreTrustRoot::from_json_bytes(trust_root_json.to_string().as_bytes())?;

    // 1. Rekor v2 bundle (`integratedTime` omitted, authenticated via real RFC 3161 TSA token!).
    let v2_body = serde_json::json!({
        "apiVersion": "0.0.2",
        "kind": "hashedrekord",
        "spec": {
            "hashedRekordV002": {
                "data": {
                    "algorithm": "SHA2_256",
                    "digest": Base64::encode_string(&manifest_sha256)
                },
                "signature": {
                    "content": Base64::encode_string(blob_sig.as_bytes()),
                    "verifier": {
                        "x509Certificate": { "rawBytes": Base64::encode_string(&leaf_der) }
                    }
                }
            }
        }
    })
    .to_string()
    .into_bytes();

    let leaves: [&[u8]; 7] = [
        b"other-0", b"other-1", b"other-2", b"other-3", &v2_body, b"other-5", b"other-6",
    ];
    let (root_hash, proof_hashes) = build_rfc6962_merkle_proof(&leaves, 4);

    let note_body = format!(
        "log2025-1.rekor.sigstore.dev\n7\n{}",
        Base64::encode_string(&root_hash)
    );
    let ckpt_sig = rekor_ed_sk.sign(format!("{note_body}\n").as_bytes());
    let mut ckpt_payload = Vec::with_capacity(68);
    ckpt_payload.extend_from_slice(&rekor_log_id[..4]);
    ckpt_payload.extend_from_slice(&ckpt_sig);
    let checkpoint_envelope = format!(
        "{note_body}\n\n\u{2014} log2025-1.rekor.sigstore.dev {}\n",
        Base64::encode_string(&ckpt_payload)
    );

    let bundle_v3 = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": { "rawBytes": Base64::encode_string(&leaf_der) },
            "timestampVerificationData": {
                "rfc3161Timestamps": [{ "signedTimestamp": Base64::encode_string(&rfc3161_der) }]
            },
            "tlogEntries": [{
                "logIndex": "4",
                "logId": { "keyId": Base64::encode_string(&rekor_log_id) },
                "kindVersion": { "kind": "hashedrekord", "version": "0.0.2" },
                "canonicalizedBody": Base64::encode_string(&v2_body),
                "inclusionProof": {
                    "logIndex": "4",
                    "rootHash": Base64::encode_string(&root_hash),
                    "treeSize": "7",
                    "hashes": proof_hashes.iter().map(|h| Base64::encode_string(h)).collect::<Vec<_>>(),
                    "checkpoint": { "envelope": checkpoint_envelope }
                }
            }]
        },
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": Base64::encode_string(&manifest_sha256)
            },
            "signature": Base64::encode_string(blob_sig.as_bytes())
        }
    });
    let bundle_bytes = bundle_v3.to_string().into_bytes();

    // Strict manifest-bound policy binds BOTH exact SAN tag AND git_commit OID .13!
    let policy = SigstorePolicy::for_manifest(
        DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        DEFAULT_SOVRET_SAN_PREFIX.to_owned(),
        &manifest,
    )?;
    let att = verify_sigstore_bundle(&manifest_bytes, &bundle_bytes, &trust_root, &policy)?;
    assert_eq!(att.log_index, 4);
    assert_eq!(att.tree_size, 7);
    assert_eq!(att.verified_timestamp, i64::try_from(signing_ts)?);
    assert_eq!(att.san_uri, san_uri);
    assert_eq!(
        att.source_repo_digest.as_deref(),
        Some(manifest.git_commit.as_str())
    );

    // 2. Rekor v1 bundle authenticated via real `inclusionPromise.signedEntryTimestamp` (SET).
    let leaf_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        Base64::encode_string(&leaf_der)
    );
    let v1_body = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": { "hash": { "algorithm": "sha256", "value": hex::encode(manifest_sha256) } },
            "signature": {
                "content": Base64::encode_string(blob_sig.as_bytes()),
                "publicKey": { "content": Base64::encode_string(leaf_pem.as_bytes()) }
            }
        }
    })
    .to_string()
    .into_bytes();
    let v1_body_b64 = Base64::encode_string(&v1_body);
    let set_canonical = format!(
        r#"{{"body":"{v1_body_b64}","integratedTime":{signing_ts},"logID":"{}","logIndex":0}}"#,
        hex::encode(rekor_v1_log_id)
    );
    let set_sig: P256DerSig = rekor_v1_sk.sign(set_canonical.as_bytes());
    let (v1_root, v1_proof) = build_rfc6962_merkle_proof(&[&v1_body], 0);
    let v1_note = format!(
        "rekor.sigstore.dev - 1193050959916656506\n1\n{}",
        Base64::encode_string(&v1_root)
    );
    let v1_ckpt_sig: P256DerSig = rekor_v1_sk.sign(format!("{v1_note}\n").as_bytes());
    let mut v1_ckpt_payload = Vec::new();
    v1_ckpt_payload.extend_from_slice(&rekor_v1_log_id[..4]);
    v1_ckpt_payload.extend_from_slice(v1_ckpt_sig.as_bytes());
    let v1_bundle = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "verificationMaterial": {
            "x509CertificateChain": {
                "certificates": [{ "rawBytes": Base64::encode_string(&leaf_der) }]
            },
            "tlogEntries": [{
                "logIndex": 0,
                "logId": { "keyId": Base64::encode_string(&rekor_v1_log_id) },
                "kindVersion": { "kind": "hashedrekord", "version": "0.0.1" },
                "integratedTime": signing_ts,
                "canonicalizedBody": v1_body_b64,
                "inclusionPromise": {
                    "signedEntryTimestamp": Base64::encode_string(set_sig.as_bytes())
                },
                "inclusionProof": {
                    "logIndex": 0,
                    "rootHash": Base64::encode_string(&v1_root),
                    "treeSize": 1,
                    "hashes": v1_proof.iter().map(|h| Base64::encode_string(h)).collect::<Vec<_>>(),
                    "checkpoint": {
                        "envelope": format!(
                            "{v1_note}\n\n\u{2014} rekor.sigstore.dev {}\n",
                            Base64::encode_string(&v1_ckpt_payload)
                        )
                    }
                }
            }]
        },
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": Base64::encode_string(&manifest_sha256)
            },
            "signature": Base64::encode_string(blob_sig.as_bytes())
        }
    });
    let att_v1 = verify_sigstore_bundle(
        &manifest_bytes,
        v1_bundle.to_string().as_bytes(),
        &trust_root,
        &policy,
    )?;
    assert_eq!(att_v1.tlog_base_url, "https://rekor.sigstore.dev");

    // Attack 1: Unsigned `integratedTime` with NO TSA and NO SET MUST FAIL.
    let mut unsigned_ts_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    unsigned_ts_bundle["verificationMaterial"]["timestampVerificationData"] = serde_json::json!({});
    unsigned_ts_bundle["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
        serde_json::json!(signing_ts);
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            unsigned_ts_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        )
        .is_err()
    );

    // Attack 2: Rewriting Rekor v1 `integratedTime` breaks SET verification.
    let mut forged_set_ts = v1_bundle.clone();
    forged_set_ts["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
        serde_json::json!(signing_ts + 1);
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            forged_set_ts.to_string().as_bytes(),
            &trust_root,
            &policy
        )
        .is_err()
    );

    // Attack 3: Valid TSA timestamp outside Fulcio leaf cert validity fails.
    let expired_tsa = build_real_rfc3161_token(
        &tsa_leaf_sk,
        &tsa_leaf_cert,
        blob_sig.as_bytes(),
        1_795_499_999,
    )?;
    let mut expired_tsa_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    expired_tsa_bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"]
        [0]["signedTimestamp"] = serde_json::json!(Base64::encode_string(&expired_tsa));
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            expired_tsa_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        )
        .is_err()
    );

    // Attack 4: Unknown critical X.509 extension on leaf cert rejected.
    let crit_ext_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        true,
        Some((&ctlog_sk, signing_ts * 1_000, false)),
    )?;
    let mut crit_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    crit_bundle["verificationMaterial"]["certificate"]["rawBytes"] =
        serde_json::json!(Base64::encode_string(&crit_ext_leaf));
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            crit_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        )
        .is_err()
    );

    // Helper to build a completely valid Rekor v2 bundle for an arbitrary leaf cert & TSA token,
    // isolating Fulcio CT/SCT and RFC 3161 CMS ECDSA algorithm verification tests.
    let build_v3_bundle_for = |alt_leaf_der: &[u8], alt_tsa_der: &[u8]| -> Vec<u8> {
        let alt_body = serde_json::json!({
            "apiVersion": "0.0.2",
            "kind": "hashedrekord",
            "spec": {
                "hashedRekordV002": {
                    "data": {
                        "algorithm": "SHA2_256",
                        "digest": Base64::encode_string(&manifest_sha256)
                    },
                    "signature": {
                        "content": Base64::encode_string(blob_sig.as_bytes()),
                        "verifier": {
                            "x509Certificate": { "rawBytes": Base64::encode_string(alt_leaf_der) }
                        }
                    }
                }
            }
        })
        .to_string()
        .into_bytes();
        let (alt_root, alt_proof) = build_rfc6962_merkle_proof(&[&alt_body], 0);
        let alt_note = format!(
            "log2025-1.rekor.sigstore.dev\n1\n{}",
            Base64::encode_string(&alt_root)
        );
        let alt_sig = rekor_ed_sk.sign(format!("{alt_note}\n").as_bytes());
        let mut alt_payload = Vec::with_capacity(68);
        alt_payload.extend_from_slice(&rekor_log_id[..4]);
        alt_payload.extend_from_slice(&alt_sig);
        let alt_ckpt = format!(
            "{alt_note}\n\n\u{2014} log2025-1.rekor.sigstore.dev {}\n",
            Base64::encode_string(&alt_payload)
        );
        serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": { "rawBytes": Base64::encode_string(alt_leaf_der) },
                "timestampVerificationData": {
                    "rfc3161Timestamps": [{ "signedTimestamp": Base64::encode_string(alt_tsa_der) }]
                },
                "tlogEntries": [{
                    "logIndex": "0",
                    "logId": { "keyId": Base64::encode_string(&rekor_log_id) },
                    "kindVersion": { "kind": "hashedrekord", "version": "0.0.2" },
                    "canonicalizedBody": Base64::encode_string(&alt_body),
                    "inclusionProof": {
                        "logIndex": "0",
                        "rootHash": Base64::encode_string(&alt_root),
                        "treeSize": "1",
                        "hashes": alt_proof.iter().map(|h| Base64::encode_string(h)).collect::<Vec<_>>(),
                        "checkpoint": { "envelope": alt_ckpt }
                    }
                }]
            },
            "messageSignature": {
                "messageDigest": {
                    "algorithm": "SHA2_256",
                    "digest": Base64::encode_string(&manifest_sha256)
                },
                "signature": Base64::encode_string(blob_sig.as_bytes())
            }
        })
        .to_string()
        .into_bytes()
    };

    // Attack 4b (CT/SCT checks): Missing SCT, tampered SCT sig, untrusted CT log,
    // and out-of-window SCT timestamp MUST ALL FAIL CLOSED.
    let no_sct_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        None,
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&no_sct_leaf, &rfc3161_der),
            &trust_root,
            &policy
        )
        .is_err(),
        "Fulcio leaf without embedded CT SCT must fail closed"
    );

    let tampered_sct_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&ctlog_sk, signing_ts * 1_000, true)),
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&tampered_sct_leaf, &rfc3161_der),
            &trust_root,
            &policy
        )
        .is_err(),
        "Fulcio leaf with 1-bit flipped CT SCT signature must fail closed"
    );

    let rogue_ctlog_sk = P256SigningKey::from_slice(&[0xAB_u8; 32])?;
    let untrusted_sct_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&rogue_ctlog_sk, signing_ts * 1_000, false)),
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&untrusted_sct_leaf, &rfc3161_der),
            &trust_root,
            &policy
        )
        .is_err(),
        "Fulcio leaf with SCT signed by untrusted CT log must fail closed"
    );

    // SCT timestamp after ctlog.valid_for.end (2028-01-01T00:00:00Z = 1_830_297_600) MUST FAIL!
    let expired_ctlog_sct_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&ctlog_sk, 1_850_000_000_u64 * 1_000, false)),
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&expired_ctlog_sct_leaf, &rfc3161_der),
            &trust_root,
            &policy
        )
        .is_err(),
        "Fulcio leaf with SCT outside ctlog validFor window must fail closed"
    );

    // Retired 2022 CT log signing a backdated 2022 SCT inside a 2026 leaf MUST FAIL.
    let retired_backdated_sct_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&retired_ctlog_sk, 1_651_363_200_u64 * 1_000, false)),
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&retired_backdated_sct_leaf, &rfc3161_der),
            &trust_root,
            &policy
        )
        .is_err(),
        "backdated SCT from retired CT log must fail closed"
    );

    // SCT inside both leaf & CT log window, but verified_timestamp exceeds ctlog.valid_end MUST FAIL.
    let retired_at_signing_sct_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&mid_retired_ctlog_sk, 1_795_400_050_u64 * 1_000, false)),
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&retired_at_signing_sct_leaf, &rfc3161_der),
            &trust_root,
            &policy
        )
        .is_err(),
        "SCT from CT log retired before verified_timestamp must fail closed"
    );

    // Active CT log SCT outside Fulcio leaf validity window (-120s before notBefore, +10s after notAfter) MUST FAIL.
    for (label, bad_sct_secs) in [
        ("120s before leaf notBefore", 1_795_400_000_u64 - 120),
        ("10s after leaf notAfter", 1_795_400_600_u64 + 10),
    ] {
        let out_of_life_leaf = build_test_fulcio_leaf(
            &ca_sk,
            &ca_cert,
            &leaf_sk,
            1_795_400_000,
            1_795_400_600,
            DEFAULT_GITHUB_OIDC_ISSUER,
            &san_uri,
            Some(&manifest.git_commit),
            true,
            false,
            false,
            Some((&ctlog_sk, bad_sct_secs * 1_000, false)),
        )?;
        assert!(
            verify_sigstore_bundle(
                &manifest_bytes,
                &build_v3_bundle_for(&out_of_life_leaf, &rfc3161_der),
                &trust_root,
                &policy
            )
            .is_err(),
            "SCT {label} must fail closed"
        );
    }

    // Positive clock-skew boundary: SCT 30s before leaf notBefore (within 60s precert clock skew) MUST PASS.
    let skew_ok_leaf = build_test_fulcio_leaf(
        &ca_sk,
        &ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &san_uri,
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&ctlog_sk, (1_795_400_000_u64 - 30) * 1_000, false)),
    )?;
    verify_sigstore_bundle(
        &manifest_bytes,
        &build_v3_bundle_for(&skew_ok_leaf, &rfc3161_der),
        &trust_root,
        &policy,
    )?;

    // RFC 3161 CMS ECDSA `id-ecPublicKey` dispatch on `si.digest_alg`:
    // P-384 TSA signing with `sig_alg = id-ecPublicKey` + `digest_alg = SHA-256` MUST PASS!
    let p384_sha256_tsa = build_real_rfc3161_token_p384_with_algs(
        &tsa_p384_sk,
        &tsa_p384_cert,
        blob_sig.as_bytes(),
        signing_ts,
        OID_SHA256,
        OID_EC_PUBLIC_KEY,
        OID_SHA256,
    )?;
    verify_sigstore_bundle(
        &manifest_bytes,
        &build_v3_bundle_for(&leaf_der, &p384_sha256_tsa),
        &trust_root,
        &policy,
    )?;

    // P-384 TSA signing with `sig_alg = id-ecPublicKey` + `digest_alg = SHA-512` MUST PASS!
    let p384_sha512_tsa = build_real_rfc3161_token_p384_with_algs(
        &tsa_p384_sk,
        &tsa_p384_cert,
        blob_sig.as_bytes(),
        signing_ts,
        OID_SHA512,
        OID_EC_PUBLIC_KEY,
        OID_SHA512,
    )?;
    verify_sigstore_bundle(
        &manifest_bytes,
        &build_v3_bundle_for(&leaf_der, &p384_sha512_tsa),
        &trust_root,
        &policy,
    )?;

    // Mismatched explicit `sig_alg = ecdsa-with-SHA256` paired with `digest_alg = SHA-384` MUST FAIL!
    let mismatched_cms_alg_tsa = build_real_rfc3161_token_p384_with_algs(
        &tsa_p384_sk,
        &tsa_p384_cert,
        blob_sig.as_bytes(),
        signing_ts,
        OID_SHA384,
        OID_ECDSA_SHA256,
        OID_SHA256,
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&leaf_der, &mismatched_cms_alg_tsa),
            &trust_root,
            &policy
        )
        .is_err(),
        "CMS SignerInfo with ecdsa-with-SHA256 and SHA-384 digestAlgorithm must fail closed"
    );

    // Attack 5: Wrong git commit OR wrong SAN tag fails manifest policy,
    // and SigstorePolicy::new_exact rejects loose/invalid prefixes or issuers.
    let bad_commit_policy = SigstorePolicy::new_exact(
        DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        DEFAULT_SOVRET_SAN_PREFIX.to_owned(),
        san_uri.clone(),
        "ffffffffffffffffffffffffffffffffffffffff".to_owned(),
    )?;
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &bundle_bytes,
            &trust_root,
            &bad_commit_policy
        )
        .is_err()
    );
    // Delimiter-free SAN prefix, non-HTTPS issuer, and non-40-hex commit fail at construction.
    assert!(
        SigstorePolicy::new_exact(
            DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
            "https://github.com/sovret/sovret-crypto".to_owned(),
            san_uri.clone(),
            manifest.git_commit.clone(),
        )
        .is_err()
    );
    assert!(
        SigstorePolicy::new_exact(
            "http://token.actions.githubusercontent.com".to_owned(),
            DEFAULT_SOVRET_SAN_PREFIX.to_owned(),
            san_uri.clone(),
            manifest.git_commit.clone(),
        )
        .is_err()
    );
    assert!(
        SigstorePolicy::new_exact(
            DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
            DEFAULT_SOVRET_SAN_PREFIX.to_owned(),
            san_uri,
            "not-a-commit".to_owned(),
        )
        .is_err()
    );

    // Duplicate JSON key smuggling in Sigstore bundle rejected.
    let bundle_str = String::from_utf8(bundle_bytes.clone())?;
    let dup_bundle = format!(
        r#"{{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",{}"#,
        &bundle_str[1..]
    );
    assert!(
        verify_sigstore_bundle(&manifest_bytes, dup_bundle.as_bytes(), &trust_root, &policy)
            .is_err()
    );

    // Attack 6: Wrong C2SP checkpoint origin or wrong 4-byte key hint fails.
    let wrong_origin_note = format!(
        "evil.rekor.example\n7\n{}",
        Base64::encode_string(&root_hash)
    );
    let wrong_origin_sig = rekor_ed_sk.sign(format!("{wrong_origin_note}\n").as_bytes());
    let mut wrong_origin_payload = Vec::with_capacity(68);
    wrong_origin_payload.extend_from_slice(&rekor_log_id[..4]);
    wrong_origin_payload.extend_from_slice(&wrong_origin_sig);
    let mut bad_origin_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    bad_origin_bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
        serde_json::json!(format!(
            "{wrong_origin_note}\n\n\u{2014} evil.rekor.example {}\n",
            Base64::encode_string(&wrong_origin_payload)
        ));
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            bad_origin_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        )
        .is_err()
    );

    let mut wrong_hint_payload = ckpt_payload.clone();
    wrong_hint_payload[0] ^= 0xFF;
    let mut bad_hint_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    bad_hint_bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
        serde_json::json!(format!(
            "{note_body}\n\n\u{2014} log2025-1.rekor.sigstore.dev {}\n",
            Base64::encode_string(&wrong_hint_payload)
        ));
    assert!(
        verify_sigstore_bundle(
            &manifest_bytes,
            bad_hint_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        )
        .is_err()
    );

    // =========================================================================
    // F-53: Pre-auth cryptographic CPU DoS bounds & early Fulcio CA pre-validation
    // =========================================================================
    // 1. Forged self-signed leaf cert with valid policy claims MUST fail Fulcio CA pre-validation
    //    BEFORE touching rfc3161Timestamps (proven by malformed base64 not being reached) or tlogEntries!
    let rogue_ca_sk = P384SigningKey::from_slice(&[0xEE_u8; 32])?;
    let (rogue_ca_cert, _) =
        build_test_ca_cert(&rogue_ca_sk, "rogue-fulcio", 1_700_000_000, 1_900_000_000)?;
    let rogue_leaf_der = build_test_fulcio_leaf(
        &rogue_ca_sk,
        &rogue_ca_cert,
        &leaf_sk,
        1_795_400_000,
        1_795_400_600,
        DEFAULT_GITHUB_OIDC_ISSUER,
        &format!("{DEFAULT_SOVRET_SAN_PREFIX}v{}", manifest.release_version),
        Some(&manifest.git_commit),
        true,
        false,
        false,
        Some((&ctlog_sk, signing_ts * 1_000, false)),
    )?;
    let mut rogue_leaf_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    rogue_leaf_bundle["verificationMaterial"]["certificate"]["rawBytes"] =
        serde_json::json!(Base64::encode_string(&rogue_leaf_der));
    rogue_leaf_bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"] =
        serde_json::json!([{ "signedTimestamp": "!!!not-valid-base64!!!" }]);
    let rogue_res = verify_sigstore_bundle(
        &manifest_bytes,
        rogue_leaf_bundle.to_string().as_bytes(),
        &trust_root,
        &policy,
    );
    assert!(
        matches!(rogue_res, Err(VerifyError::SigstoreVerificationFailed(ref msg)) if !msg.contains("base64")),
        "expected CA pre-validation failure before TSA parsing, got: {rogue_res:?}"
    );

    // 2. Excess `rfc3161Timestamps` (> 8) and `tlogEntries` (> 8) rejected immediately with InputTooLarge.
    let mut many_ts_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    many_ts_bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"] =
        serde_json::json!(vec![
            serde_json::json!({ "signedTimestamp": Base64::encode_string(&rfc3161_der) });
            9
        ]);
    assert!(matches!(
        verify_sigstore_bundle(
            &manifest_bytes,
            many_ts_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        ),
        Err(VerifyError::InputTooLarge("Sigstore rfc3161Timestamps"))
    ));

    let mut many_tlog_bundle: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
    let one_tlog = many_tlog_bundle["verificationMaterial"]["tlogEntries"][0].clone();
    many_tlog_bundle["verificationMaterial"]["tlogEntries"] = serde_json::json!(vec![one_tlog; 9]);
    assert!(matches!(
        verify_sigstore_bundle(
            &manifest_bytes,
            many_tlog_bundle.to_string().as_bytes(),
            &trust_root,
            &policy
        ),
        Err(VerifyError::InputTooLarge("Sigstore tlogEntries"))
    ));

    // 3. Oversized C2SP checkpoint envelope (>16 KiB), oversized C2SP body (>4 KiB), and >16 sig lines rejected.
    let valid_sig_line = format!(
        "\u{2014} log2025-1.rekor.sigstore.dev {}",
        Base64::encode_string(&ckpt_payload)
    );
    let oversized_c2sp_cases: &[(&str, String, &str)] = &[
        (
            "C2SP envelope > 16 KiB",
            format!("{note_body}\n{}\n\n{valid_sig_line}\n", "x".repeat(17_000)),
            "C2SP checkpoint envelope",
        ),
        (
            "C2SP body > 4 KiB",
            format!("{note_body}\n{}\n\n{valid_sig_line}\n", "y".repeat(4_500)),
            "C2SP checkpoint body",
        ),
        (
            "C2SP > 16 signature lines",
            format!(
                "{note_body}\n\n{}\n",
                vec![valid_sig_line.as_str(); 17].join("\n")
            ),
            "C2SP checkpoint signature lines",
        ),
        (
            "C2SP > 18 total signature block lines",
            format!("{note_body}\n\n{}{valid_sig_line}\n", "\n".repeat(19)),
            "C2SP checkpoint signature block",
        ),
    ];
    for (label, bad_env, expected_tag) in oversized_c2sp_cases {
        let mut b: serde_json::Value = serde_json::from_slice(&bundle_bytes)?;
        b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
            serde_json::json!(bad_env);
        let res = verify_sigstore_bundle(
            &manifest_bytes,
            b.to_string().as_bytes(),
            &trust_root,
            &policy,
        );
        assert!(
            matches!(res, Err(VerifyError::InputTooLarge(tag)) if tag == *expected_tag),
            "{label}: expected InputTooLarge({expected_tag:?}), got {res:?}"
        );
    }

    // 4. Excessive CMS embedded certs (> 16) and excessive CMS SignerInfo entries (> 8) in RFC 3161 token rejected.
    let build_bloated_cms = |cert_count: usize,
                             signer_count: usize|
     -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let sig_hash = Sha256::digest(blob_sig.as_bytes());
        let tst = TestTstInfo {
            version: 1,
            policy: OID_TST_POLICY_TEST,
            message_imprint: TestMessageImprint {
                hash_algorithm: AlgorithmIdentifierOwned {
                    oid: OID_SHA256,
                    parameters: None,
                },
                hashed_message: OctetString::new(sig_hash.as_slice())?,
            },
            serial_number: Int::new(&[9])?,
            gen_time: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
                signing_ts,
            ))?,
        };
        let tst_der = tst.to_der()?;
        let tst_hash = Sha256::digest(&tst_der);

        let mut ct_vals = SetOfVec::new();
        ct_vals.insert(Any::from_der(&OID_ID_CT_TST_INFO.to_der()?)?)?;
        let attr_ct = TestCmsAttr {
            attr_type: OID_CMS_CONTENT_TYPE,
            attr_values: ct_vals,
        };
        let mut md_vals = SetOfVec::new();
        md_vals.insert(Any::from_der(
            &OctetString::new(tst_hash.as_slice())?.to_der()?,
        )?)?;
        let attr_md = TestCmsAttr {
            attr_type: OID_CMS_MESSAGE_DIGEST,
            attr_values: md_vals,
        };
        let mut signed_attrs_set = SetOfVec::new();
        signed_attrs_set.insert(Any::from_der(&attr_ct.to_der()?)?)?;
        signed_attrs_set.insert(Any::from_der(&attr_md.to_der()?)?)?;
        let signed_attrs_inner = Any::from_der(&signed_attrs_set.to_der()?)?;
        let mut implicit_attrs = vec![0xA0_u8];
        Length::try_from(signed_attrs_inner.value().len())?.encode_to_vec(&mut implicit_attrs)?;
        implicit_attrs.extend_from_slice(signed_attrs_inner.value());

        let sid = TestIssuerAndSerial {
            issuer: tsa_p384_cert.tbs_certificate().issuer().clone(),
            serial_number: tsa_p384_cert.tbs_certificate().serial_number().clone(),
        };
        let digest_alg = AlgorithmIdentifierOwned {
            oid: OID_SHA256,
            parameters: None,
        };
        let sig_alg = AlgorithmIdentifierOwned {
            oid: OID_ECDSA_SHA256,
            parameters: None,
        };
        let mut one_si_body = Vec::new();
        1_u8.encode_to_vec(&mut one_si_body)?;
        sid.encode_to_vec(&mut one_si_body)?;
        digest_alg.encode_to_vec(&mut one_si_body)?;
        one_si_body.extend_from_slice(&implicit_attrs);
        sig_alg.encode_to_vec(&mut one_si_body)?;
        OctetString::new(&[0x30_u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01][..])?
            .encode_to_vec(&mut one_si_body)?;
        let mut one_si_seq = Vec::new();
        Header::new(Tag::Sequence, Length::try_from(one_si_body.len())?)
            .encode_to_vec(&mut one_si_seq)?;
        one_si_seq.extend_from_slice(&one_si_body);

        let mut all_si = Vec::new();
        for _ in 0..signer_count {
            all_si.extend_from_slice(&one_si_seq);
        }
        let mut si_set = Vec::new();
        Header::new(Tag::Set, Length::try_from(all_si.len())?).encode_to_vec(&mut si_set)?;
        si_set.extend_from_slice(&all_si);

        let mut digest_algs = SetOfVec::new();
        digest_algs.insert(digest_alg)?;
        let encap = TestEncapContentInfo {
            e_content_type: OID_ID_CT_TST_INFO,
            e_content: OctetString::new(tst_der)?,
        };

        let mut sd_body = Vec::new();
        3_u8.encode_to_vec(&mut sd_body)?;
        digest_algs.encode_to_vec(&mut sd_body)?;
        encap.encode_to_vec(&mut sd_body)?;
        if cert_count > 0 {
            let mut certs_inner = Vec::new();
            for _ in 0..cert_count {
                certs_inner.extend_from_slice(&tsa_p384_der);
            }
            sd_body.push(0xA0_u8);
            Length::try_from(certs_inner.len())?.encode_to_vec(&mut sd_body)?;
            sd_body.extend_from_slice(&certs_inner);
        }
        sd_body.extend_from_slice(&si_set);

        let mut sd_seq = Vec::new();
        Header::new(Tag::Sequence, Length::try_from(sd_body.len())?).encode_to_vec(&mut sd_seq)?;
        sd_seq.extend_from_slice(&sd_body);

        let ci = TestContentInfo {
            content_type: OID_CMS_SIGNED_DATA,
            content: Any::from_der(&sd_seq)?,
        };
        Ok(ci.to_der()?)
    };

    let cms_too_many_certs = build_bloated_cms(17, 1)?;
    assert!(matches!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&leaf_der, &cms_too_many_certs),
            &trust_root,
            &policy
        ),
        Err(VerifyError::InputTooLarge("CMS embedded certificates"))
    ));

    let cms_too_many_signers = build_bloated_cms(1, 9)?;
    assert!(matches!(
        verify_sigstore_bundle(
            &manifest_bytes,
            &build_v3_bundle_for(&leaf_der, &cms_too_many_signers),
            &trust_root,
            &policy
        ),
        Err(VerifyError::InputTooLarge("CMS SignerInfo entries"))
    ));

    Ok(())
}

#[test]
fn csp_allowlist_and_html5_smuggling_defenses() -> Result<(), Box<dyn std::error::Error>> {
    let (manifest, js_bytes, wasm_bytes) = sample_manifest()?;
    let js_sri = compute_sri_sha384(&js_bytes);

    // Strict allowlist CSP passes (including `'wasm-unsafe-eval'`, browsing/WASM CSPs & multi-header intersection).
    audit_csp_header(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; script-src-elem 'self'; script-src-attr 'none'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
    )?;
    audit_csp_header(
        "default-src 'none'; script-src 'self'; script-src-elem 'self'; script-src-attr 'none'; style-src 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'none'",
    )?;
    audit_csp_header(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; script-src-elem 'self'; script-src-attr 'none'; style-src 'unsafe-inline'; img-src 'self' blob:; font-src 'self'; media-src 'self' blob:; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-src 'none'; frame-ancestors 'none'",
    )?;
    audit_csp_headers(&[
        "default-src 'self'",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'none'; frame-ancestors 'self'",
    ])?;

    // CSP attacks: comma-splitting, script-src-elem/attr overrides,
    // external HTTPS hosts, nonces, hashes, missing worker-src fallback, missing/external form-action & frame-ancestors,
    // and permissive frame-src / style-src / img-src / font-src / media-src directives.
    for bad_csp in [
        "",
        "default-src 'none'; script-src 'self' https://evil.example; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self' 'nonce-abc123'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self' 'sha256-abcdef'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self'; script-src-elem 'unsafe-inline'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self'; script-src-attr 'unsafe-inline'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
        // Missing worker-src falls back to script-src 'self' -> MUST FAIL!
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        // Missing form-action, external form-action, missing frame-ancestors, external frame-ancestors -> MUST FAIL!
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action https://evil.example; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors https://evil.example",
        // Permissive frame-src, style-src, img-src, font-src, media-src (external/wildcard/missing default-src) -> MUST FAIL!
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; frame-src 'self'",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; frame-src https://evil.example",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; style-src 'self' https://evil.example",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; style-src *",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; style-src-elem https://evil.example",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; img-src 'self' https://tracker.example",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; img-src *",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; img-src data:",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; font-src https://fonts.example",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; media-src https://cdn.example",
        "script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
        // Comma-smuggled multi-policy with permissive second policy and weak first policy -> MUST FAIL!
        "x foo, script-src 'unsafe-inline' https://evil.example; default-src 'none'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
        // blob: MUST remain forbidden in script-src and script-src-elem!
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval' blob:; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; script-src-elem 'self' blob:; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
        // Duplicate directive -> MUST FAIL!
        "default-src 'none'; script-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'",
    ] {
        assert!(
            audit_csp_header(bad_csp).is_err(),
            "expected CSP reject: {bad_csp}"
        );
    }

    // Valid checkout HTML passes (including escaped `&lt;` in <title>, `>` combinator in <style>,
    // <select>/<option>, <textarea>, and verified `data-wasm-*` SRI attributes).
    let wasm_sri = compute_sri_sha384(&wasm_bytes);
    let good_html = format!(
        r#"<!doctype html>
<html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}">
<head>
  <title>Sovret &lt; Checkout</title>
  <style>.sv-btn > span {{ color: #111; }}</style>
  <!-- <script>inert inside comment</script> -->
  <script type="application/ld+json">{{"@type":"Product","name":"Widget"}}</script>
  <script type="module" src="/assets/v0.1.0/sovret_crypto_wasm.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</head>
<body><main><select name="country"><option value="DE">DE</option></select><textarea name="note"></textarea>Checkout</main></body>
</html>"#
    );
    let scripts = audit_html_scripts(&good_html, &manifest)?;
    assert_eq!(scripts.len(), 1);
    assert_eq!(scripts[0].src_path, "/assets/v0.1.0/sovret_crypto_wasm.js");

    // `checkout.js` / `portal.js` require verified `data-wasm-*-path` + `data-wasm-*-integrity` on `<html>`.
    let checkout_js_bytes = b"/* checkout */\n".to_vec();
    let checkout_sri = compute_sri_sha384(&checkout_js_bytes);
    let mut checkout_artifacts = manifest.artifacts.clone();
    checkout_artifacts.push(hash_manifest_artifact(
        "/assets/v0.1.0/checkout.js".to_owned(),
        "text/javascript".to_owned(),
        &checkout_js_bytes,
    ));
    let checkout_manifest = ReleaseManifestV1::build_from_artifacts(
        manifest.release_version.clone(),
        manifest.git_commit.clone(),
        manifest.source_date_epoch,
        manifest.builder_image_digest.clone(),
        manifest.toolchain.clone(),
        checkout_artifacts,
    )?;
    let valid_checkout_page = format!(
        r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="stylesheet" href="/assets/v0.1.0/store.css"><link rel="modulepreload" href="/assets/v0.1.0/sovret_crypto_wasm.js" integrity="{js_sri}" crossorigin="anonymous"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}" defer></script></head><body></body></html>"#
    );
    assert!(audit_html_scripts(&valid_checkout_page, &checkout_manifest).is_ok());
    for bad_wasm_html in [
        // Defense-in-depth: unverified/mismatched/unlisted modulepreload or script preload (Module Map pre-poisoning)
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="modulepreload" href="/assets/v0.1.0/sovret_crypto_wasm.js"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="modulepreload" href="/assets/v0.1.0/sovret_crypto_wasm.js" integrity="{wasm_sri}"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="modulepreload" href="/assets/v0.1.0/unlisted.js" integrity="{js_sri}"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="preload" as="script" href="/assets/v0.1.0/sovret_crypto_wasm.js"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="preload" as="worker" href="/assets/v0.1.0/sovret_crypto_wasm.js" integrity="{js_sri}"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><link rel="import" href="/assets/v0.1.0/sovret_crypto_wasm.js"><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        // Missing data-wasm-* when checkout.js is loaded
        format!(
            r#"<!doctype html><html><head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        // Unlisted backdoor data-wasm-js-path
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/backdoor.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        // Missing data-wasm-js-integrity / data-wasm-bin-integrity
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm"><head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        // Mismatched data-wasm-bin-integrity
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{js_sri}"><head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body></body></html>"#
        ),
        // Forbidden data-sovret-dev-mode on audited page
        format!(
            r#"<!doctype html><html data-sovret-dev-mode="true" data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head></head><body></body></html>"#
        ),
        // Duplicate <html> attribute-merging attack
        format!(
            r#"<!doctype html><html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><body></body></html>"#
        ),
        // data-wasm-js-path smuggled on non-<html> element
        r#"<!doctype html><html><body><div data-wasm-js-path="/assets/v0.1.0/evil.js"></div></body></html>"#
            .to_owned(),
    ] {
        assert!(
            audit_html_scripts(&bad_wasm_html, &checkout_manifest).is_err(),
            "expected WASM dataset reject: {bad_wasm_html}"
        );
    }

    // HTML5 smuggling & parser-differential vectors MUST FAIL:
    let bad_htmls = [
        // Singular <noframe> RAWTEXT differential & <select><title> RCDATA differential payloads:
        "<noframe><script src=\"/evil.js\"></script></noframe>".to_owned(),
        "<select><title></select><script src=\"/evil.js\"></script></title>".to_owned(),
        "<select><style></select><script src=\"/evil.js\"></script></style>".to_owned(),
        "<select><textarea></select><script src=\"/evil.js\"></script></textarea>".to_owned(),
        "<colgroup><title></colgroup><script src=\"/evil.js\"></script></title>".to_owned(),
        "<title><script src=\"/evil.js\"></script></title>".to_owned(),
        "<textarea><script src=\"/evil.js\"></script></textarea>".to_owned(),
        "<style><script src=\"/evil.js\"></script></style>".to_owned(),
        "<title/><script src=\"/evil.js\"></script></title>".to_owned(),
        "<style/><script src=\"/evil.js\"></script></style>".to_owned(),
        "<noframes><script src=\"/evil.js\"></script></noframes>".to_owned(),
        "<noembed><script src=\"/evil.js\"></script></noembed>".to_owned(),
        // 1. Abruptly / bang-closed comments (`<!-->` and `--!>`).
        "<!--><script>alert(1)</script><!-- -->".to_owned(),
        "<!-- comment --!><script>alert(1)</script><!-- -->".to_owned(),
        // 2. RCDATA/RAWTEXT state switch attacks (`<title>`, `<style>`).
        "<title><!--</title><script>alert(1)</script><!-- -->".to_owned(),
        "<style>a[x=\"</style><script>alert(1)</script>".to_owned(),
        // 3. Non-minimal `</script/>` and `</script foo=bar>` end tags.
        "<script type=\"application/json\">{\"a\":1}</script/><script>alert(1)</script>".to_owned(),
        "<script type=\"application/json\">{\"a\":1}</script foo=1><script>alert(1)</script>"
            .to_owned(),
        // Invalid JSON inside application/json script block.
        "<script type=\"application/json\">alert(1)</script>".to_owned(),
        // 4. Forbidden active / differential elements (`<iframe>`, `<svg>`, `<object>`, `<noscript>`, `<xmp>`, `<plaintext>`).
        "<iframe srcdoc=\"<script>alert(1)</script>\"></iframe>".to_owned(),
        "<svg onload=\"alert(1)\"></svg>".to_owned(),
        "<object data=\"https://evil.example/a.swf\"></object>".to_owned(),
        "<noscript><!--</noscript><script>alert(1)</script><!-- -->".to_owned(),
        "<noscript><a title=\"</noscript><script>alert(1)</script>\">".to_owned(),
        "<xmp></xmp><script>alert(1)</script>".to_owned(),
        "<plaintext><script>alert(1)</script>".to_owned(),
        // 4b. Non-UTF-8 meta charset / content-type overrides.
        "<meta charset=\"iso-2022-jp\">".to_owned(),
        "<meta http-equiv=\"content-type\" content=\"text/html; charset=utf-16\">".to_owned(),
        "<meta http-equiv=\"content-type\" content=\"application/xhtml+xml\">".to_owned(),
        // 5. HTML entity-encoded `javascript:` URI & entity-encoded `<meta http-equiv="refresh">`.
        "<a href=\"&#106;avascript:alert(1)\">click</a>".to_owned(),
        "<meta http-equiv=\"&#114;efresh\" content=\"0;url=https://evil.example\">".to_owned(),
        // 6. Standard script/SRI/handler/base checks.
        "<script>alert(1)</script>".to_owned(),
        format!("<script src=\"/assets/v0.1.0/unlisted.js\" integrity=\"{js_sri}\"></script>"),
        "<script src=\"/assets/v0.1.0/sovret_crypto_wasm.js\"></script>".to_owned(),
        format!(
            "<script src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{js_sri}\">smuggled()</script>"
        ),
        format!(
            "<script src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" src=\"/evil.js\" integrity=\"{js_sri}\"></script>"
        ),
        "<button OnClIcK=\"steal()\">Pay</button>".to_owned(),
        "<base href=\"https://evil.example/\">".to_owned(),
    ];
    for bad_html in &bad_htmls {
        assert!(
            audit_html_scripts(bad_html, &manifest).is_err(),
            "expected HTML5 smuggling reject: {bad_html}"
        );
    }

    // Checkout page Content-Type / charset parser-differential checks (strict unquoted UTF-8 required).
    audit_page_content_type(Some("text/html; charset=utf-8"))?;
    audit_page_content_type(Some("TEXT/HTML; CHARSET=UTF-8"))?;
    audit_page_content_type(Some("text/html ;\tcharset = utf-8"))?;
    for bad_ct in [
        None,
        Some("text/html"),
        Some("text/html;"),
        Some("TEXT/HTML; CHARSET=\"UTF-8\""),
        Some("text/html; charset='utf-8'"),
        Some("text/html; a=\"x; charset=utf-8; b=y\""),
        Some("text/html; charset=utf-8; extra=1"),
        Some("text/html; charset=utf-8;"),
        Some("text/html; charset=\u{00A0}utf-8"),
        Some("application/xhtml+xml"),
        Some("text/html; charset=iso-2022-jp"),
        Some("text/html; charset=utf-16"),
        Some("text/html; charset=utf-8; charset=utf-8"),
    ] {
        assert!(
            audit_page_content_type(bad_ct).is_err(),
            "expected page Content-Type reject: {bad_ct:?}"
        );
    }

    // Duplicate JSON key smuggling (literal and Unicode-escaped) rejected in manifests.
    let canonical_manifest = manifest.to_canonical_json()?;
    assert!(ReleaseManifestV1::parse_and_validate(canonical_manifest.as_bytes()).is_ok());
    let dup_literal = canonical_manifest.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    assert!(ReleaseManifestV1::parse_and_validate(dup_literal.as_bytes()).is_err());
    let dup_escaped = canonical_manifest.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"\\u0073chema_version\": 1,",
        1,
    );
    assert!(ReleaseManifestV1::parse_and_validate(dup_escaped.as_bytes()).is_err());

    // Served artifact checks.
    let wasm_art = manifest
        .find_artifact("/assets/v0.1.0/sovret_crypto_wasm_bg.wasm")
        .ok_or("missing wasm artifact")?;
    verify_served_artifact(
        wasm_art,
        Some("application/wasm"),
        Some("public, max-age=31536000, immutable"),
        &wasm_bytes,
        true,
    )?;

    // Manifest path & semver validation checks.
    assert!(
        ReleaseManifestV1::build_from_artifacts(
            "0.1.0-..".to_owned(),
            manifest.git_commit.clone(),
            manifest.source_date_epoch,
            manifest.builder_image_digest.clone(),
            manifest.toolchain.clone(),
            manifest.artifacts.clone(),
        )
        .is_err()
    );
    assert!(
        ReleaseManifestV1::build_from_artifacts(
            "0.1.0".to_owned(),
            manifest.git_commit.clone(),
            manifest.source_date_epoch,
            manifest.builder_image_digest.clone(),
            manifest.toolchain.clone(),
            vec![hash_manifest_artifact(
                "/assets/v0.1.0/./sovret_crypto_wasm.js".to_owned(),
                "text/javascript".to_owned(),
                &js_bytes,
            )],
        )
        .is_err()
    );
    assert!(
        ReleaseManifestV1::build_from_artifacts(
            "0.1.0".to_owned(),
            manifest.git_commit,
            manifest.source_date_epoch,
            manifest.builder_image_digest,
            manifest.toolchain,
            vec![hash_manifest_artifact(
                "/assets/v0.1.0/.hidden.js".to_owned(),
                "text/javascript".to_owned(),
                &js_bytes,
            )],
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn live_http_no_redirects_skl_and_hardened_rebuild_checks() -> Result<(), Box<dyn std::error::Error>>
{
    let (manifest, js_bytes, wasm_bytes) = sample_manifest()?;
    let js_sri = compute_sri_sha384(&js_bytes);
    let checkout_html = format!(
        "<!doctype html><html><head><script src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{js_sri}\"></script></head><body>OK</body></html>"
    );

    // 1. Live local HTTP server returning 200 OK passes.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let js_clone = js_bytes.clone();
    let wasm_clone = wasm_bytes.clone();
    let html_clone = checkout_html.into_bytes();

    let server = thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0_u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, extra_hdr, body): (&str, &str, &[u8]) = match path {
                    "/checkout" => (
                        "text/html; charset=utf-8",
                        "Content-Security-Policy: default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n",
                        &html_clone,
                    ),
                    "/assets/v0.1.0/sovret_crypto_wasm.js" => (
                        "text/javascript; charset=utf-8",
                        "Cache-Control: public, max-age=31536000, immutable\r\n",
                        &js_clone,
                    ),
                    "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" => (
                        "application/wasm",
                        "Cache-Control: public, max-age=31536000, immutable\r\n",
                        &wasm_clone,
                    ),
                    _ => ("text/plain", "", b"not found"),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
            }
        }
    });

    let page_url = format!("http://{addr}/checkout");
    assert!(audit_live_site(&page_url, &manifest, false, true).is_err());
    let report = audit_live_site(&page_url, &manifest, true, true)?;
    assert_eq!(report.scripts_verified.len(), 1);
    assert_eq!(report.artifacts_verified, 2);
    let _ = server.join();

    // 2. HTTP 302 redirect MUST be rejected (max_redirects = 0).
    let redir_listener = TcpListener::bind("127.0.0.1:0")?;
    let redir_addr = redir_listener.local_addr()?;
    let redir_server = thread::spawn(move || {
        if let Ok((mut stream, _)) = redir_listener.accept() {
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    assert!(
        audit_live_site(
            &format!("http://{redir_addr}/checkout"),
            &manifest,
            true,
            true
        )
        .is_err()
    );
    let _ = redir_server.join();

    // 2b. Non-ASCII security headers (Content-Type / Content-Security-Policy) MUST fail fetch_bounded.
    for raw_bad_hdr in [
        &b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Type: text/plain\xff\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'\xfe\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"[..],
    ] {
        let hdr_listener = TcpListener::bind("127.0.0.1:0")?;
        let hdr_addr = hdr_listener.local_addr()?;
        let payload = raw_bad_hdr.to_vec();
        let hdr_server = thread::spawn(move || {
            if let Ok((mut stream, _)) = hdr_listener.accept() {
                let mut buf = [0_u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&payload);
            }
        });
        assert!(matches!(
            sovret_verify::fetch_bounded(&format!("http://{hdr_addr}/checkout"), true),
            Err(VerifyError::ServedAssetViolation(_))
        ));
        let _ = hdr_server.join();
    }

    // Strict origin validation rejects non-http(s), credentials, backslashes, port 0.
    for bad_url in [
        "file:///etc/passwd",
        "https://user@example.com/checkout",
        "https://example.com\\evil/checkout",
        "https://example.com:0/checkout",
    ] {
        assert!(
            extract_origin(bad_url).is_err(),
            "expected origin reject: {bad_url}"
        );
    }

    // 3. SKL JSON + pinned checkpoint.
    let tenant_id = [0x5A_u8; 16];
    let tenant_hex = hex::encode(tenant_id);
    let (id_sk, id_vk) = Ed25519SigningKey::generate()?;
    let (_, org_pk) = XWingSecretKey::generate()?;
    let e0 = SklEntryV1::sign_genesis(
        tenant_id,
        VaultRole::OrgMaster,
        org_pk,
        &id_sk,
        1_795_400_000,
    )?;
    let skl_bytes = serde_json::to_vec(&SklDocumentJson {
        entries: vec![skl_entry_to_json(&e0)],
        latest_checkpoint: None,
    })?;
    let cp_json = serde_json::to_vec(&SklCheckpointJson {
        seq: 0,
        entry_hash_hex: hex::encode(e0.entry_hash()),
        identity_ed25519_pk_hex: hex::encode(id_vk.to_bytes()),
    })?;
    let cp = parse_checkpoint_json(&cp_json)?;
    assert_eq!(
        verify_skl_document(&tenant_hex, &skl_bytes, Some(&cp))?.latest_seq(),
        0
    );
    // Duplicate JSON keys rejected in SKL and checkpoint parsers.
    let dup_skl = format!(
        r#"{{"entries":[],"\u0065ntries":{}}}"#,
        &String::from_utf8(skl_bytes)?[11..]
    );
    assert!(verify_skl_document(&tenant_hex, dup_skl.as_bytes(), Some(&cp)).is_err());
    let cp_str = String::from_utf8(cp_json)?;
    let dup_cp = cp_str.replacen(r#""seq":0,"#, r#""seq":0,"\u0073eq":0,"#, 1);
    assert!(parse_checkpoint_json(dup_cp.as_bytes()).is_err());

    // 4. Hardened Docker rebuild checks.
    let tmp = tempfile::tempdir()?;
    std::fs::write(tmp.path().join("sovret_crypto_wasm.js"), &js_bytes)?;
    std::fs::write(tmp.path().join("sovret_crypto_wasm_bg.wasm"), &wasm_bytes)?;
    assert_eq!(verify_rebuilt_directory(&manifest, tmp.path())?, 2);

    // Unexpected extra file and unexpected subdirectory rejected recursively.
    std::fs::write(tmp.path().join("injected.js"), b"alert(1)")?;
    assert!(verify_rebuilt_directory(&manifest, tmp.path()).is_err());
    std::fs::remove_file(tmp.path().join("injected.js"))?;

    std::fs::create_dir(tmp.path().join("sneaky"))?;
    assert!(verify_rebuilt_directory(&manifest, tmp.path()).is_err());
    std::fs::remove_dir(tmp.path().join("sneaky"))?;

    // Valid nested artifact path supported and nested extra files rejected recursively.
    let nested_js = b"export const nested = 1;\n".to_vec();
    let mut nested_artifacts = manifest.artifacts.clone();
    nested_artifacts.push(hash_manifest_artifact(
        "/assets/v0.1.0/chunks/helper.js".to_owned(),
        "text/javascript".to_owned(),
        &nested_js,
    ));
    let nested_manifest = ReleaseManifestV1::build_from_artifacts(
        manifest.release_version.clone(),
        manifest.git_commit.clone(),
        manifest.source_date_epoch,
        manifest.builder_image_digest.clone(),
        manifest.toolchain.clone(),
        nested_artifacts,
    )?;
    std::fs::create_dir(tmp.path().join("chunks"))?;
    std::fs::write(tmp.path().join("chunks").join("helper.js"), &nested_js)?;
    assert_eq!(verify_rebuilt_directory(&nested_manifest, tmp.path())?, 3);
    std::fs::write(tmp.path().join("chunks").join("extra.js"), b"evil()")?;
    assert!(verify_rebuilt_directory(&nested_manifest, tmp.path()).is_err());
    std::fs::remove_dir_all(tmp.path().join("chunks"))?;

    // Oversized file fails bounded metadata length check immediately.
    let mut oversized = wasm_bytes.clone();
    oversized.push(0x00);
    std::fs::write(tmp.path().join("sovret_crypto_wasm_bg.wasm"), &oversized)?;
    assert!(matches!(
        verify_rebuilt_directory(&manifest, tmp.path()),
        Err(VerifyError::ArtifactHashMismatch { .. })
    ));

    // 1-byte change in rebuilt output fails.
    let mut modified = wasm_bytes;
    modified[0] ^= 0x01;
    std::fs::write(tmp.path().join("sovret_crypto_wasm_bg.wasm"), &modified)?;
    assert!(matches!(
        verify_rebuilt_directory(&manifest, tmp.path()),
        Err(VerifyError::ArtifactHashMismatch { .. })
    ));

    let valid_ref = format!(
        "ghcr.io/sovret/wasm-builder@{}",
        manifest.builder_image_digest
    );
    let args = build_docker_rebuild_args(&manifest, &valid_ref, tmp.path(), tmp.path(), false)?;
    assert!(args.contains(&"--network=none".to_owned()));
    assert!(args.contains(&"--mount".to_owned()));

    // Forbidden bind-mount paths (CSV comma injection, extra colon, relative drive, leading dash) rejected.
    for bad_path in [
        std::path::Path::new("-leading-dash"),
        std::path::Path::new("C:\\foo,readonly=false"),
        std::path::Path::new("C:\\foo:bar"),
        std::path::Path::new("C:relative"),
        std::path::Path::new("/tmp/a:b"),
    ] {
        assert!(
            build_docker_rebuild_args(&manifest, &valid_ref, bad_path, tmp.path(), false).is_err(),
            "expected bind-mount path reject: {}",
            bad_path.display()
        );
    }

    // Digest mismatch, unpinned tag, and leading-dash Docker flag injection rejected!
    for bad_ref in [
        "ghcr.io/sovret/wasm-builder:latest",
        "ghcr.io/sovret/wasm-builder@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "--privileged@sha256:39f68a3e8e3ff425f8945ffa91128e60ff930d53e17fbb5214e95824bdd46f1b",
        "evil;rm -rf /",
    ] {
        assert!(
            build_docker_rebuild_args(&manifest, bad_ref, tmp.path(), tmp.path(), false).is_err(),
            "expected builder ref reject: {bad_ref}"
        );
    }
    assert_eq!(compute_sha256_hex(b"").len(), 64);

    Ok(())
}

#[test]
fn offline_decryptor_strict_rcenc_rcstr_recovery_private_and_connect_src_csp()
-> Result<(), Box<dyn std::error::Error>> {
    use sovret_crypto_core::{
        Argon2idParams, DEFAULT_CHUNK_SIZE, EnvelopeContext, EnvelopeFlags, EnvelopeKind,
        MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST, OrgKeyBackupEntry,
        PrivacyTier, RcstrEncryptor, RecipientSpec, RecipientType, RecoveryMasterSecret,
        StrictAccountId, VipInviteFragment, encrypt, encrypt_private_product_password,
        encrypt_private_product_vip, wrap_recovery_backup,
    };
    use sovret_verify::{
        decrypt_merchant_with_recovery_offline, decrypt_private_password_offline,
        decrypt_private_vip_offline, decrypt_strict_offline,
    };

    // 1. connect-src + form-action + frame-ancestors CSP enforcement rejects arbitrary external origins and wildcards.
    assert!(audit_csp_header(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
    ).is_ok());
    assert!(audit_csp_header(
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src https://exfil.invalid; form-action 'self'; frame-ancestors 'none'"
    ).is_err());
    assert!(audit_csp_header(
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src *; form-action 'self'; frame-ancestors 'none'"
    ).is_err());

    // 2. Offline Strict RCENC + RCSTR decryption & Merchant BIP-39 Recovery offline decryption.
    let tenant_id = [0x61_u8; 16];
    let tenant_hex = hex::encode(tenant_id);
    let order_id = [0x62_u8; 16];
    let order_hex = hex::encode(order_id);
    let file_id = [0x63_u8; 16];
    let file_hex = hex::encode(file_id);

    let (store_id_sk, _store_id_vk) = Ed25519SigningKey::generate()?;
    let (org_sk, org_pk) = XWingSecretKey::generate()?;
    let recovery_secret = RecoveryMasterSecret::generate()?;
    let recovery_phrase = recovery_secret.to_mnemonic();
    let recovery_backup = wrap_recovery_backup(
        &recovery_secret,
        tenant_id,
        PrivacyTier::Strict,
        1,
        &store_id_sk,
        &[OrgKeyBackupEntry {
            vault_role: VaultRole::OrgMaster,
            key_version: 1,
            xwing_secret: &org_sk,
        }],
    )?;

    let strict_id = StrictAccountId::generate()?;
    let strict_id_str = strict_id.to_formatted_string();
    let buyer_vault = strict_id.derive_vault(&tenant_id)?;

    let order_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderFulfillment,
        tenant_id,
        resource_id: order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 1,
    };
    let recipients = [
        RecipientSpec::XWing {
            recipient_type: RecipientType::XWingOrgKey,
            key_id: org_pk.key_id(),
            key_version: 1,
            public_key: &org_pk,
        },
        RecipientSpec::XWing {
            recipient_type: RecipientType::XWingCustomerVault,
            key_id: buyer_vault.xwing_public().key_id(),
            key_version: 1,
            public_key: buyer_vault.xwing_public(),
        },
    ];
    let order_pt = b"{\"order\":\"SOV-2026-0001\",\"license\":\"LIC-ABCD-1234\"}";
    let order_ct = encrypt(order_pt, &order_ctx, EnvelopeFlags::default(), &recipients)?;

    // Buyer decrypts offline with Strict Account ID.
    let buyer_dec = decrypt_strict_offline(
        &order_ct,
        &strict_id_str,
        &tenant_hex,
        &order_hex,
        EnvelopeKind::OrderFulfillment,
        PrivacyTier::Strict,
        1,
        1,
    )?;
    assert_eq!(buyer_dec.as_slice(), order_pt);

    // Merchant decrypts offline with 24-word BIP-39 Recovery Kit + RCREC backup (zero Admin needed).
    let merchant_dec = decrypt_merchant_with_recovery_offline(
        &recovery_backup,
        &recovery_phrase,
        1,
        VaultRole::OrgMaster,
        &order_ct,
        &tenant_hex,
        &order_hex,
        EnvelopeKind::OrderFulfillment,
        PrivacyTier::Strict,
        1,
    )?;
    assert_eq!(merchant_dec.as_slice(), order_pt);

    // Buyer decrypts multi-chunk RCSTR encrypted digital download offline.
    let file_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::PortalMessage,
        tenant_id,
        resource_id: file_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 1,
    };
    let (mut enc, mut stream_bytes) =
        RcstrEncryptor::new(&file_ctx, DEFAULT_CHUNK_SIZE, &recipients)?;
    let chunk_0 = vec![0x42_u8; usize::try_from(DEFAULT_CHUNK_SIZE)?];
    let chunk_1 = b"final-digital-asset-tail".to_vec();
    stream_bytes.extend_from_slice(&enc.encrypt_chunk(&chunk_0, false)?);
    stream_bytes.extend_from_slice(&enc.encrypt_chunk(&chunk_1, true)?);
    let mut expected_file = chunk_0;
    expected_file.extend_from_slice(&chunk_1);
    let stream_dec = decrypt_strict_offline(
        &stream_bytes,
        &strict_id_str,
        &tenant_hex,
        &file_hex,
        EnvelopeKind::PortalMessage,
        PrivacyTier::Strict,
        1,
        1,
    )?;
    assert_eq!(stream_dec.as_slice(), expected_file.as_slice());

    // 3. Offline Private Product / Blog password & VIP #k= decrypt.
    let prod_id = [0x64_u8; 16];
    let prod_hex = hex::encode(prod_id);
    let prod_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::PrivateProduct,
        tenant_id,
        resource_id: prod_id,
        privacy_tier: PrivacyTier::Enhanced,
        schema_version: 1,
    };
    let params = Argon2idParams::new(MIN_ARGON2_M_COST_KIB, MIN_ARGON2_T_COST, MIN_ARGON2_P_COST)?;
    let pw_ct = encrypt_private_product_password(
        b"offline-private-blog-post",
        &prod_ctx,
        EnvelopeFlags::default(),
        b"secret-pass-42",
        1,
        params,
        &[],
    )?;
    assert_eq!(
        decrypt_private_password_offline(
            &pw_ct,
            "secret-pass-42",
            &tenant_hex,
            &prod_hex,
            PrivacyTier::Enhanced,
            1,
        )?
        .as_slice(),
        b"offline-private-blog-post"
    );

    let vip_group_id = [0x65_u8; 16];
    let vip_hex = hex::encode(vip_group_id);
    let (vip_sk, vip_pk) = XWingSecretKey::generate()?;
    let frag = VipInviteFragment::from_secret_key(1, &vip_sk)?;
    let vip_ct = encrypt_private_product_vip(
        b"offline-vip-secret",
        &prod_ctx,
        EnvelopeFlags::default(),
        vip_group_id,
        1,
        &vip_pk,
        &[],
    )?;
    assert_eq!(
        decrypt_private_vip_offline(
            &vip_ct,
            &vip_hex,
            &frag.to_url_fragment(),
            &tenant_hex,
            &prod_hex,
            PrivacyTier::Enhanced,
            1,
        )?
        .as_slice(),
        b"offline-vip-secret"
    );

    // 4. Stream capacity and input bound checks:
    //    a) Exact-chunk-multiple RCSTR streams (both without and with 0-byte final chunk)
    //       pre-allocate exact plaintext capacity (`capacity == len`).
    let min_chunk = sovret_crypto_core::MIN_CHUNK_SIZE;
    let min_chunk_usize = usize::try_from(min_chunk)?;
    let exact_buf = vec![0x5C_u8; min_chunk_usize];

    let (mut enc_no_tail, mut stream_no_tail) =
        RcstrEncryptor::new(&file_ctx, min_chunk, &recipients)?;
    stream_no_tail.extend_from_slice(&enc_no_tail.encrypt_chunk(&exact_buf, false)?);
    stream_no_tail.extend_from_slice(&enc_no_tail.encrypt_chunk(&exact_buf, true)?);
    let dec_no_tail = decrypt_strict_offline(
        &stream_no_tail,
        &strict_id_str,
        &tenant_hex,
        &file_hex,
        EnvelopeKind::PortalMessage,
        PrivacyTier::Strict,
        1,
        1,
    )?;
    assert_eq!(dec_no_tail.len(), min_chunk_usize * 2);
    assert_eq!(dec_no_tail.capacity(), dec_no_tail.len());

    let (mut enc_with_tail, mut stream_with_tail) =
        RcstrEncryptor::new(&file_ctx, min_chunk, &recipients)?;
    stream_with_tail.extend_from_slice(&enc_with_tail.encrypt_chunk(&exact_buf, false)?);
    stream_with_tail.extend_from_slice(&enc_with_tail.encrypt_chunk(b"", true)?);
    let dec_with_tail = decrypt_strict_offline(
        &stream_with_tail,
        &strict_id_str,
        &tenant_hex,
        &file_hex,
        EnvelopeKind::PortalMessage,
        PrivacyTier::Strict,
        1,
        1,
    )?;
    assert_eq!(dec_with_tail.as_slice(), exact_buf.as_slice());
    assert_eq!(dec_with_tail.capacity(), dec_with_tail.len());

    //    b) Oversized RCSTR stream (> MAX_OFFLINE_RCSTR_STREAM_BYTES) rejected before decapsulation,
    //       and >64-char hex/UUID input rejected before allocation.
    let oversized_rcstr = vec![0_u8; sovret_verify::MAX_OFFLINE_RCSTR_STREAM_BYTES + 1];
    assert!(matches!(
        sovret_verify::decrypt_rcstr_bytes(
            &oversized_rcstr,
            &file_ctx,
            &buyer_vault.recipient_credential(1)
        ),
        Err(VerifyError::InputTooLarge("RCSTR ciphertext stream"))
    ));
    let long_hex = "a".repeat(128);
    assert!(
        decrypt_strict_offline(
            &order_ct,
            &strict_id_str,
            &long_hex,
            &order_hex,
            EnvelopeKind::OrderFulfillment,
            PrivacyTier::Strict,
            1,
            1,
        )
        .is_err()
    );

    Ok(())
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0_u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5C_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1_u32.to_be_bytes());
    let mut u = hmac_sha256_bytes(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256_bytes(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

#[test]
fn workflow_hardening_and_storefront_js_security_suite() -> Result<(), Box<dyn std::error::Error>> {
    use sovret_crypto_core::{
        DEFAULT_CHUNK_SIZE, EnvelopeContext, EnvelopeFlags, EnvelopeKind, PrivacyTier,
        RecipientSpec, RecipientType, StrictAccountId, VipInviteFragment, XWingPublicKey, decrypt,
        encrypt, encrypt_stream,
    };
    use sovret_verify::decrypt_strict_offline;
    use std::io::Write as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    type JsSpecRow = (RecipientType, [u8; 16], u32, XWingPublicKey);

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to locate workspace root")?;

    // =========================================================================
    // 1. GitHub Actions workflow security checks (`release-wasm.yml` & `verify-live-store.yml`)
    // =========================================================================
    let release_wf =
        std::fs::read_to_string(workspace_root.join(".github/workflows/release-wasm.yml"))?;
    let verify_wf =
        std::fs::read_to_string(workspace_root.join(".github/workflows/verify-live-store.yml"))?;

    for (wf_name, wf_text) in [
        ("release-wasm.yml", &release_wf),
        ("verify-live-store.yml", &verify_wf),
    ] {
        assert!(
            wf_text.contains("timeout-minutes: 15"),
            "{wf_name} must set timeout-minutes: 15"
        );
        // Zero `${{ ... }}` expression interpolations inside any `run:` block!
        let mut in_run_block = false;
        let mut run_indent = 0_usize;
        for (line_no, raw_line) in wf_text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if in_run_block && indent <= run_indent {
                in_run_block = false;
            }
            if let Some(after_run) = trimmed.strip_prefix("run:") {
                assert!(
                    !after_run.contains("${{"),
                    "{wf_name}:{} interpolates GitHub expression inside inline run:",
                    line_no + 1
                );
                if after_run.trim().starts_with('|') || after_run.trim().starts_with('>') {
                    in_run_block = true;
                    run_indent = indent;
                }
            } else if in_run_block {
                assert!(
                    !raw_line.contains("${{"),
                    "{wf_name}:{} interpolates GitHub expression inside run block",
                    line_no + 1
                );
            }
        }
    }
    assert!(!release_wf.contains("0777"), "chmod 0777 must be removed");
    assert!(release_wf.contains("sudo chown 10001:10001 dist"));
    assert!(verify_wf.contains("^[0-9a-fA-F]{32}$"));

    // Extract and execute the `sign-and-release` pre-sign verification script against valid & tampered dist/
    let marker = "- name: Verify downloaded dist artifacts against release-manifest.json before signing\n        run: |\n";
    let script_tail = release_wf
        .split_once(marker)
        .map(|(_, rest)| rest)
        .ok_or("missing pre-sign verification step in release-wasm.yml")?;
    let mut verify_script = String::new();
    for line in script_tail.lines() {
        if !line.is_empty() && !line.starts_with("          ") {
            break;
        }
        verify_script.push_str(line.strip_prefix("          ").unwrap_or(""));
        verify_script.push('\n');
    }

    if Command::new("bash").arg("--version").output().is_ok()
        && Command::new("jq").arg("--version").output().is_ok()
    {
        let tmp = tempfile::tempdir()?;
        let dist_dir = tmp.path().join("dist");
        std::fs::create_dir_all(&dist_dir)?;
        let ver = "0.1.0";
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let files = [
            ("checkout.js", "text/javascript", &b"/* checkout */\n"[..]),
            ("datastar.js", "text/javascript", &b"/* datastar */\n"[..]),
            ("portal.js", "text/javascript", &b"/* portal */\n"[..]),
            (
                "sovret_crypto_wasm.js",
                "text/javascript",
                &b"export default init;\n"[..],
            ),
            (
                "sovret_crypto_wasm_bg.wasm",
                "application/wasm",
                &b"\0asm\x01\0\0\0"[..],
            ),
            (
                "storefront-live.js",
                "text/javascript",
                &b"/* live */\n"[..],
            ),
        ];
        let mut arts = Vec::new();
        for (fname, mime, bytes) in files {
            std::fs::write(dist_dir.join(fname), bytes)?;
            arts.push(hash_manifest_artifact(
                format!("/assets/v{ver}/{fname}"),
                mime.to_owned(),
                bytes,
            ));
        }
        let full_manifest = ReleaseManifestV1::build_from_artifacts(
            ver.to_owned(),
            commit.to_owned(),
            1_795_400_000,
            "sha256:39f68a3e8e3ff425f8945ffa91128e60ff930d53e17fbb5214e95824bdd46f1b".to_owned(),
            ToolchainVersions {
                rustc: "1.97.1".to_owned(),
                wasm_bindgen_cli: "0.2.130".to_owned(),
                binaryen: "version_133".to_owned(),
            },
            arts,
        )?;
        std::fs::write(
            dist_dir.join("release-manifest.json"),
            full_manifest.to_canonical_json()?,
        )?;

        let run_presign = |ref_name: &str, sha: &str| -> std::io::Result<bool> {
            Command::new("bash")
                .arg("-c")
                .arg(&verify_script)
                .current_dir(tmp.path())
                .env("GITHUB_REF_NAME", ref_name)
                .env("GITHUB_SHA", sha)
                .output()
                .map(|o| o.status.success())
        };

        assert!(
            run_presign("v0.1.0", commit)?,
            "valid dist/ must pass pre-sign check"
        );
        assert!(
            !run_presign("v0.1.0", "ffffffffffffffffffffffffffffffffffffffff")?,
            "divergent git_commit must fail pre-sign check"
        );
        assert!(
            !run_presign("v0.2.0", commit)?,
            "divergent release_version must fail pre-sign check"
        );
        std::fs::write(dist_dir.join("checkout.js"), b"/* tampered */\n")?;
        assert!(
            !run_presign("v0.1.0", commit)?,
            "tampered dist/checkout.js hash must fail pre-sign check"
        );
    }

    // =========================================================================
    // 2. End-to-end JS + Rust Cryptographic & DOM Security Test Suite
    // =========================================================================
    let node_bin = ["node", "node.exe"]
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok())
        .ok_or("node or node.exe required for storefront-js security test suite")?;

    let tenant_id = [0x71_u8; 16];
    let tenant_hex = hex::encode(tenant_id);
    let order_id = [0x72_u8; 16];
    let order_hex = hex::encode(order_id);

    let (store_id_sk, store_id_vk) = Ed25519SigningKey::generate()?;
    let (org_sk, org_pk) = XWingSecretKey::generate()?;
    let e0 = SklEntryV1::sign_genesis(
        tenant_id,
        VaultRole::OrgMaster,
        org_pk.clone(),
        &store_id_sk,
        1_795_400_000,
    )?;
    let valid_skl_json = serde_json::to_string(&SklDocumentJson {
        entries: vec![skl_entry_to_json(&e0)],
        latest_checkpoint: None,
    })?;

    let (attacker_id_sk, _attacker_id_vk) = Ed25519SigningKey::generate()?;
    let (_attacker_org_sk, attacker_org_pk) = XWingSecretKey::generate()?;
    let forged_e0 = SklEntryV1::sign_genesis(
        tenant_id,
        VaultRole::OrgMaster,
        attacker_org_pk,
        &attacker_id_sk,
        1_795_400_050,
    )?;
    let forged_skl_json = serde_json::to_string(&SklDocumentJson {
        entries: vec![skl_entry_to_json(&forged_e0)],
        latest_checkpoint: None,
    })?;

    let verified_summary = serde_json::json!({
        "tenant_id_hex": tenant_hex,
        "latest_seq": 0,
        "latest_entry_hash_hex": hex::encode(e0.entry_hash()),
        "current_identity_pk_hex": hex::encode(store_id_vk.to_bytes()),
        "org_master": {
            "key_version": 1,
            "key_id_hex": hex::encode(org_pk.key_id()),
            "xwing_pk_hex": hex::encode(org_pk.to_bytes()),
        },
        "fulfillment": null,
        "accounting": null,
    });

    let strict_id = StrictAccountId::generate()?;
    let strict_id_str = strict_id.to_formatted_string();
    let strict_keys = strict_id.derive_keys(&tenant_id)?;
    let strict_vault = strict_keys.derive_vault()?;
    let strict_session = serde_json::json!({
        "auth_lookup_id_hex": hex::encode(strict_keys.auth_lookup_id()),
        "xwing_public_key_hex": hex::encode(strict_vault.xwing_public().to_bytes()),
        "xwing_key_id_hex": hex::encode(strict_vault.xwing_public().key_id()),
        "ed25519_public_key_hex": hex::encode(strict_vault.ed25519_verifying().to_bytes()),
    });

    // Build real HMAC-SHA256-signed `altcha 1.1.0` PBKDF2/SHA-256 challenge (`CounterMode::Uint32`).
    let hmac_secret = b"sovret-altcha-v2-test-hmac-key";
    let altcha_nonce = [0xA1_u8; 16];
    let altcha_salt = [0xB2_u8; 16];
    let altcha_cost = 10_u32;
    let altcha_prefix = "0"; // 1-nibble hex prefix (~16 expected PBKDF2 rounds, instant in tests)
    // Canonical alphabetical key order matching `altcha::helpers::canonical_json(parameters)`:
    let canonical_params = format!(
        r#"{{"algorithm":"PBKDF2/SHA-256","cost":{altcha_cost},"keyLength":32,"keyPrefix":"{altcha_prefix}","nonce":"{}","salt":"{}"}}"#,
        hex::encode(altcha_nonce),
        hex::encode(altcha_salt)
    );
    let challenge_sig = hex::encode(hmac_sha256_bytes(hmac_secret, canonical_params.as_bytes()));
    let altcha_challenge = serde_json::json!({
        "parameters": serde_json::from_str::<serde_json::Value>(&canonical_params)?,
        "signature": challenge_sig,
    });

    // E2EE storefront golden vectors:
    // (a) Real 74-byte `RCVIP` v1 frame + Rust `VipInviteFragment` (`#k=...` with BLAKE3 checksum)
    //     to verify `checkout.js`'s pure-JS `buildVipFragmentFromSeed` byte-for-byte.
    let vip_group_id = [0x73_u8; 16];
    let vip_group_hex = hex::encode(vip_group_id);
    let vip_key_version: u32 = 3;
    let (vip_sk, _vip_pk) = XWingSecretKey::generate()?;
    let vip_seed = vip_sk.to_seed_bytes();
    let expected_vip_fragment =
        VipInviteFragment::from_secret_key(vip_key_version, &vip_sk)?.to_url_fragment();
    let mut rcvip_frame = Vec::with_capacity(74);
    rcvip_frame.extend_from_slice(b"RCVIP");
    rcvip_frame.push(1_u8);
    rcvip_frame.extend_from_slice(&tenant_id);
    rcvip_frame.extend_from_slice(&vip_group_id);
    rcvip_frame.extend_from_slice(&vip_key_version.to_be_bytes());
    rcvip_frame.extend_from_slice(vip_seed.as_ref());

    // (b) Real Rust-sealed E2EE `.txt` license key envelope (OrderFulfillment, schema_version=2)
    //     and FileDEK grant envelope (OrderFulfillment, schema_version=3) for Strict buyer.
    let dual_specs = [
        RecipientSpec::XWing {
            recipient_type: RecipientType::XWingOrgKey,
            key_id: org_pk.key_id(),
            key_version: 1,
            public_key: &org_pk,
        },
        RecipientSpec::XWing {
            recipient_type: RecipientType::XWingCustomerVault,
            key_id: strict_vault.xwing_public().key_id(),
            key_version: 1,
            public_key: strict_vault.xwing_public(),
        },
    ];
    let license_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderFulfillment,
        tenant_id,
        resource_id: order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 2,
    };
    let license_rcenc = encrypt(
        b"SOVRET-LICENSE-E2EE-9999",
        &license_ctx,
        EnvelopeFlags::default(),
        &dual_specs,
    )?;
    let file_id_hex = "74747474747474747474747474747474";
    let file_dek_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let file_dek_grant_json = serde_json::json!({
        "file_dek_hex": file_dek_hex,
        "file_id_hex": file_id_hex,
        "filename": "e2ee-manual.pdf",
    })
    .to_string();
    let file_dek_grant_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderFulfillment,
        tenant_id,
        resource_id: order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 3,
    };
    let file_dek_grant_rcenc = encrypt(
        file_dek_grant_json.as_bytes(),
        &file_dek_grant_ctx,
        EnvelopeFlags::default(),
        &dual_specs,
    )?;

    // Golden wire-contract cryptographic vectors anchored to `storefront_contracts_golden.json`:
    let golden_contracts_rel =
        "crates/sovret-verify/tests/fixtures/storefront_contracts_golden.json";
    let golden_contracts_raw = std::fs::read_to_string(workspace_root.join(golden_contracts_rel))?;
    let golden_contracts: serde_json::Value = serde_json::from_str(&golden_contracts_raw)?;
    let golden_order_hex = golden_contracts["checkout_order"]["order_id"]
        .as_str()
        .ok_or("missing golden checkout_order.order_id")?
        .replace('-', "");
    let mut golden_order_id = [0_u8; 16];
    hex::decode_to_slice(&golden_order_hex, &mut golden_order_id)?;
    let golden_file_hex = golden_contracts["portal_entitlement"]["file_id_hex"]
        .as_str()
        .ok_or("missing golden portal_entitlement.file_id_hex")?;
    let mut golden_file_id = [0_u8; 16];
    hex::decode_to_slice(golden_file_hex, &mut golden_file_id)?;

    let golden_license_plaintext =
        golden_contracts["e2ee_payload_shapes"]["license_key_aad"]["plaintext_license_key"]
            .as_str()
            .ok_or("missing golden e2ee license plaintext")?;
    let golden_license_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderFulfillment,
        tenant_id,
        resource_id: golden_order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 2,
    };
    let golden_license_rcenc = encrypt(
        golden_license_plaintext.as_bytes(),
        &golden_license_ctx,
        EnvelopeFlags::default(),
        &dual_specs,
    )?;

    let golden_file_dek_json_bytes = serde_json::to_vec(
        &golden_contracts["e2ee_payload_shapes"]["file_dek_grant_aad"]["json_payload"],
    )?;
    let golden_file_dek_grant_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderFulfillment,
        tenant_id,
        resource_id: golden_order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 3,
    };
    let golden_file_dek_json_rcenc = encrypt(
        &golden_file_dek_json_bytes,
        &golden_file_dek_grant_ctx,
        EnvelopeFlags::default(),
        &dual_specs,
    )?;

    let golden_file_dek_raw32_bytes = hex::decode(
        golden_contracts["e2ee_payload_shapes"]["file_dek_grant_aad"]["raw_32b_dek_hex"]
            .as_str()
            .ok_or("missing golden raw_32b_dek_hex")?,
    )?;
    assert_eq!(golden_file_dek_raw32_bytes.len(), 32);
    let golden_file_dek_raw32_rcenc = encrypt(
        &golden_file_dek_raw32_bytes,
        &golden_file_dek_grant_ctx,
        EnvelopeFlags::default(),
        &dual_specs,
    )?;

    let golden_rcstr_plaintext = b"%PDF-1.7\n% Sovret Golden RCSTR E2EE Asset\n%%EOF\n";
    let golden_rcstr_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::PortalMessage,
        tenant_id,
        resource_id: golden_file_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 1,
    };
    let golden_rcstr_stream = encrypt_stream(
        golden_rcstr_plaintext,
        &golden_rcstr_ctx,
        DEFAULT_CHUNK_SIZE,
        &dual_specs,
    )?;

    let harness_input = serde_json::json!({
        "storefront_js_dir": "storefront-js",
        "golden_contracts_path": golden_contracts_rel,
        "tenant_id_hex": tenant_hex,
        "order_id_hex": order_hex,
        "valid_skl_json": valid_skl_json,
        "forged_skl_json": forged_skl_json,
        "verified_skl_summary_json": verified_summary.to_string(),
        "strict_account_id": strict_id_str.as_str(),
        "strict_session_json": strict_session.to_string(),
        "altcha_challenge": altcha_challenge,
        "vip_invite_vector": {
            "vip_group_id_hex": vip_group_hex,
            "group_key_version": vip_key_version,
            "rcvip_frame_hex": hex::encode(&rcvip_frame),
            "expected_fragment": expected_vip_fragment.as_str(),
        },
        "e2ee_license_rcenc_hex": hex::encode(&license_rcenc),
        "e2ee_file_dek_grant_rcenc_hex": hex::encode(&file_dek_grant_rcenc),
        "e2ee_file_dek_expected_hex": file_dek_hex,
        "e2ee_file_id_hex": file_id_hex,
        "golden_license_rcenc_hex": hex::encode(&golden_license_rcenc),
        "golden_file_dek_json_rcenc_hex": hex::encode(&golden_file_dek_json_rcenc),
        "golden_file_dek_raw32_rcenc_hex": hex::encode(&golden_file_dek_raw32_rcenc),
        "golden_rcstr_stream_hex": hex::encode(&golden_rcstr_stream),
    });

    let mut child = Command::new(node_bin)
        .arg("--experimental-vm-modules")
        .arg("crates/sovret-verify/tests/js_security_harness.mjs")
        .current_dir(workspace_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(harness_input.to_string().as_bytes())?;
    }
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "js_security_harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let js_res: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(js_res["ok"], true);

    // Verify in Rust: `solveAltchaChallenge` output passes `altcha 1.1.0` HMAC + PBKDF2/Uint32 check.
    let solved_counter = u32::try_from(
        js_res["solved_altcha"]["solution"]["counter"]
            .as_u64()
            .ok_or("missing counter")?,
    )?;
    let solved_derived_hex = js_res["solved_altcha"]["solution"]["derivedKey"]
        .as_str()
        .ok_or("missing derivedKey")?;
    let mut pw_input = Vec::with_capacity(20);
    pw_input.extend_from_slice(&altcha_nonce);
    pw_input.extend_from_slice(&solved_counter.to_be_bytes());
    let expected_dk = pbkdf2_hmac_sha256_32(&pw_input, &altcha_salt, altcha_cost);
    assert_eq!(solved_derived_hex, hex::encode(expected_dk));
    assert!(solved_derived_hex.starts_with(altcha_prefix));

    // Verify in Rust: `checkout.js` OrderFulfillment & OrderAccounting recipient specs + `order_id`
    // produce real `RCENC` envelopes decryptable by `decrypt_strict_offline` AND merchant key!
    let checkout_out = &js_res["strict_checkout"];
    assert_eq!(
        checkout_out["order_id_hex"].as_str(),
        Some(order_hex.as_str())
    );

    let parse_js_specs =
        |arr: &serde_json::Value| -> Result<Vec<JsSpecRow>, Box<dyn std::error::Error>> {
            let list = arr.as_array().ok_or("recipients must be array")?;
            let mut out = Vec::with_capacity(list.len());
            for item in list {
                let rtype = RecipientType::from_u8(u8::try_from(
                    item["recipient_type"].as_u64().ok_or("missing rtype")?,
                )?)?;
                let mut kid = [0_u8; 16];
                hex::decode_to_slice(
                    item["key_id_hex"].as_str().ok_or("missing key_id_hex")?,
                    &mut kid,
                )?;
                let ver = u32::try_from(item["key_version"].as_u64().ok_or("missing ver")?)?;
                let pk_bytes = hex::decode(
                    item["xwing_public_key_hex"]
                        .as_str()
                        .ok_or("missing xwing_public_key_hex")?,
                )?;
                let pk = XWingPublicKey::from_bytes(&pk_bytes)?;
                out.push((rtype, kid, ver, pk));
            }
            Ok(out)
        };

    let fulf_parsed = parse_js_specs(&checkout_out["fulfillment_call"]["recipients"])?;
    let acct_parsed = parse_js_specs(&checkout_out["accounting_call"]["recipients"])?;
    assert_eq!(acct_parsed.len(), 1);
    assert_eq!(acct_parsed[0].0, RecipientType::XWingOrgKey);

    let fulf_specs: Vec<RecipientSpec<'_>> = fulf_parsed
        .iter()
        .map(|(rt, kid, ver, pk)| RecipientSpec::XWing {
            recipient_type: *rt,
            key_id: *kid,
            key_version: *ver,
            public_key: pk,
        })
        .collect();
    let acct_specs: Vec<RecipientSpec<'_>> = acct_parsed
        .iter()
        .map(|(rt, kid, ver, pk)| RecipientSpec::XWing {
            recipient_type: *rt,
            key_id: *kid,
            key_version: *ver,
            public_key: pk,
        })
        .collect();

    let pt_utf8 = checkout_out["fulfillment_call"]["plaintext_utf8"]
        .as_str()
        .ok_or("missing plaintext_utf8")?;
    let fulf_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderFulfillment,
        tenant_id,
        resource_id: order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 1,
    };
    let acct_ctx = EnvelopeContext {
        envelope_kind: EnvelopeKind::OrderAccounting,
        tenant_id,
        resource_id: order_id,
        privacy_tier: PrivacyTier::Strict,
        schema_version: 1,
    };
    let fulf_rcenc = encrypt(
        pt_utf8.as_bytes(),
        &fulf_ctx,
        EnvelopeFlags::default(),
        &fulf_specs,
    )?;
    let acct_rcenc = encrypt(
        pt_utf8.as_bytes(),
        &acct_ctx,
        EnvelopeFlags::default(),
        &acct_specs,
    )?;

    // Buyer decrypts OrderFulfillment offline using persisted `order_id` (`resource_id`).
    let buyer_pt = decrypt_strict_offline(
        &fulf_rcenc,
        &strict_id_str,
        &tenant_hex,
        &order_hex,
        EnvelopeKind::OrderFulfillment,
        PrivacyTier::Strict,
        1,
        1,
    )?;
    assert_eq!(buyer_pt.as_slice(), pt_utf8.as_bytes());

    // Store Accounting role key decrypts OrderAccounting, while Strict buyer CANNOT decrypt OrderAccounting.
    let org_cred = sovret_crypto_core::RecipientCredential::XWing {
        recipient_type: RecipientType::XWingOrgKey,
        key_id: org_pk.key_id(),
        key_version: 1,
        secret_key: &org_sk,
    };
    let acct_pt = decrypt(&acct_rcenc, &acct_ctx, &org_cred)?;
    assert_eq!(acct_pt.plaintext.as_slice(), pt_utf8.as_bytes());
    assert!(
        decrypt_strict_offline(
            &acct_rcenc,
            &strict_id_str,
            &tenant_hex,
            &order_hex,
            EnvelopeKind::OrderAccounting,
            PrivacyTier::Strict,
            1,
            1,
        )
        .is_err()
    );

    // Verify E2EE cryptographic contracts in Rust:
    // 1. `checkout.js` passes the exact RCVIP group_key_version + 32-byte VIP seed directly to WASM
    //    `decrypt_private_product_vip_seed` (zero pure-JS BLAKE3 fallback).
    let e2ee_contracts = &js_res["e2ee_contracts"];
    let vip_seed_call = &e2ee_contracts["rcvip_vip_seed_call"];
    let js_vip_ver = u32::try_from(
        vip_seed_call["groupKeyVer"]
            .as_u64()
            .ok_or("missing e2ee_contracts.rcvip_vip_seed_call.groupKeyVer")?,
    )?;
    let js_vip_seed_hex = vip_seed_call["seedHex"]
        .as_str()
        .ok_or("missing e2ee_contracts.rcvip_vip_seed_call.seedHex")?;
    assert_eq!(js_vip_ver, vip_key_version);
    assert_eq!(
        js_vip_seed_hex,
        hex::encode(vip_sk.to_seed_bytes().as_ref())
    );
    let parsed_vip = VipInviteFragment::parse_url_fragment(expected_vip_fragment.as_str())?;
    assert_eq!(parsed_vip.key_version(), vip_key_version);

    // 2. `portal.js` E2EE `.txt` license key AAD tuple decrypts real Rust-sealed `schema_version=2` envelope.
    let lic_aad = &e2ee_contracts["license_aad_call"];
    let lic_pt = decrypt_strict_offline(
        &license_rcenc,
        &strict_id_str,
        lic_aad["tenant_id_hex"]
            .as_str()
            .ok_or("missing license tenant_id_hex")?,
        lic_aad["resource_id_hex"]
            .as_str()
            .ok_or("missing license resource_id_hex")?,
        EnvelopeKind::from_u8(u8::try_from(
            lic_aad["envelope_kind"]
                .as_u64()
                .ok_or("missing license envelope_kind")?,
        )?)?,
        PrivacyTier::from_u8(u8::try_from(
            lic_aad["privacy_tier"]
                .as_u64()
                .ok_or("missing license privacy_tier")?,
        )?)?,
        u16::try_from(
            lic_aad["schema_version"]
                .as_u64()
                .ok_or("missing license schema_version")?,
        )?,
        u32::try_from(
            lic_aad["customer_key_version"]
                .as_u64()
                .ok_or("missing license customer_key_version")?,
        )?,
    )?;
    assert_eq!(lic_pt.as_slice(), b"SOVRET-LICENSE-E2EE-9999");

    // 3. `portal.js` E2EE FileDEK grant AAD tuple decrypts real Rust-sealed `schema_version=3` envelope.
    let grant_aad = &e2ee_contracts["file_dek_grant_aad_call"];
    let grant_pt = decrypt_strict_offline(
        &file_dek_grant_rcenc,
        &strict_id_str,
        grant_aad["tenant_id_hex"]
            .as_str()
            .ok_or("missing grant tenant_id_hex")?,
        grant_aad["resource_id_hex"]
            .as_str()
            .ok_or("missing grant resource_id_hex")?,
        EnvelopeKind::from_u8(u8::try_from(
            grant_aad["envelope_kind"]
                .as_u64()
                .ok_or("missing grant envelope_kind")?,
        )?)?,
        PrivacyTier::from_u8(u8::try_from(
            grant_aad["privacy_tier"]
                .as_u64()
                .ok_or("missing grant privacy_tier")?,
        )?)?,
        u16::try_from(
            grant_aad["schema_version"]
                .as_u64()
                .ok_or("missing grant schema_version")?,
        )?,
        u32::try_from(
            grant_aad["customer_key_version"]
                .as_u64()
                .ok_or("missing grant customer_key_version")?,
        )?,
    )?;
    assert_eq!(grant_pt.as_slice(), file_dek_grant_json.as_bytes());

    // Verify Brotli payload budgets & golden wire-contract JS <-> Rust round-trips:
    let browsing_brotli = js_res["browsing_brotli_bytes"]
        .as_u64()
        .ok_or("missing browsing_brotli_bytes")?;
    let total_brotli = js_res["total_brotli_bytes"]
        .as_u64()
        .ok_or("missing total_brotli_bytes")?;
    assert!(
        browsing_brotli <= 20_480,
        "browsing Brotli budget exceeded 20 KiB: {browsing_brotli} bytes"
    );
    assert!(
        total_brotli <= 50_000,
        "total Brotli budget exceeded 50 KB: {total_brotli} bytes"
    );

    let golden_res = &js_res["golden_contracts"];
    assert_eq!(golden_res["all_fixtures_verified"], true);
    let fixtures_checked = golden_res["fixtures_checked"]
        .as_array()
        .ok_or("missing golden_contracts.fixtures_checked")?;
    assert!(
        fixtures_checked.len() >= 10,
        "expected >= 10 golden fixture groups verified, got {}",
        fixtures_checked.len()
    );

    let decrypt_from_js_aad = |ciphertext: &[u8],
                               aad: &serde_json::Value,
                               res_field: &str|
     -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let pt = decrypt_strict_offline(
            ciphertext,
            &strict_id_str,
            aad["tenant_id_hex"]
                .as_str()
                .ok_or("missing golden tenant_id_hex")?,
            aad[res_field]
                .as_str()
                .ok_or("missing golden resource/file id hex")?,
            EnvelopeKind::from_u8(u8::try_from(
                aad["envelope_kind"]
                    .as_u64()
                    .ok_or("missing golden envelope_kind")?,
            )?)?,
            PrivacyTier::from_u8(u8::try_from(
                aad["privacy_tier"]
                    .as_u64()
                    .ok_or("missing golden privacy_tier")?,
            )?)?,
            u16::try_from(
                aad["schema_version"]
                    .as_u64()
                    .ok_or("missing golden schema_version")?,
            )?,
            u32::try_from(
                aad["customer_key_version"]
                    .as_u64()
                    .ok_or("missing golden customer_key_version")?,
            )?,
        )?;
        Ok(pt.to_vec())
    };

    // Golden E2EE `PortalLicenseDto` AAD tuple decrypts real Rust-sealed license envelope.
    let golden_lic_pt = decrypt_from_js_aad(
        &golden_license_rcenc,
        &golden_res["license_aad_call"],
        "resource_id_hex",
    )?;
    assert_eq!(
        golden_lic_pt.as_slice(),
        golden_license_plaintext.as_bytes()
    );

    // Canonical `PortalEntitlementDto` JSON FileDEK grant AAD tuple decrypts cleanly.
    let golden_json_grant_pt = decrypt_from_js_aad(
        &golden_file_dek_json_rcenc,
        &golden_res["file_dek_json_aad_call"],
        "resource_id_hex",
    )?;
    assert_eq!(
        golden_json_grant_pt.as_slice(),
        golden_file_dek_json_bytes.as_slice()
    );

    // Ticket-flow raw 32-byte FileDEK grant AAD tuple decrypts cleanly.
    let golden_raw_grant_pt = decrypt_from_js_aad(
        &golden_file_dek_raw32_rcenc,
        &golden_res["file_dek_raw32_aad_call"],
        "resource_id_hex",
    )?;
    assert_eq!(
        golden_raw_grant_pt.as_slice(),
        golden_file_dek_raw32_bytes.as_slice()
    );

    // Direct buyer-recipient `RCSTR` fallback AAD tuple decrypts real Rust RCSTR stream.
    let golden_rcstr_pt = decrypt_from_js_aad(
        &golden_rcstr_stream,
        &golden_res["rcstr_direct_aad_call"],
        "file_id_hex",
    )?;
    assert_eq!(golden_rcstr_pt.as_slice(), golden_rcstr_plaintext);

    // Dynamic i18n dictionary, Intl currency/date formatting, pickI18n & structured flags.
    assert_eq!(js_res["i18n_checks"]["all_verified"], true);

    Ok(())
}

#[test]
fn storefront_golden_fixtures_schema_and_invariants() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::Path;

    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/storefront_contracts_golden.json");
    let raw = std::fs::read_to_string(&fixture_path)?;
    let doc: serde_json::Value = serde_json::from_str(&raw)?;

    assert_eq!(doc["schema_version"], 1);

    // RFC 9457 ProblemDetailsDto invariants
    assert_eq!(doc["problem_details"]["status"], 429);
    assert_eq!(doc["problem_details"]["code"], "rate_limited");
    assert_eq!(
        doc["problem_details_queue_token_required"]["code"],
        "queue_token_required"
    );

    // All 10 canonical PaymentMethodKindSlug values present
    let kinds: Vec<&str> = doc["payment_method_kinds"]
        .as_array()
        .ok_or("missing payment_method_kinds")?
        .iter()
        .map(|v| v.as_str().ok_or("non-string payment method kind"))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        kinds,
        vec![
            "stripe_byo",
            "btcpay_byo",
            "monero_selfhosted",
            "mollie_byo",
            "paypal_redirect",
            "manual_invoice",
            "manual_sepa_bank",
            "manual_cod_pickup",
            "manual_b2b_net_invoice",
            "plugin_wasm",
        ]
    );

    // Canonical PromoPreviewResponseDto free-shipping contract (`discount_minor: 0`)
    let promo = &doc["promo_preview"];
    assert_eq!(promo["valid"], true);
    assert_eq!(promo["applied"], true);
    assert_eq!(promo["free_shipping"], true);
    assert_eq!(promo["discount_minor"], 0);
    assert_eq!(promo["code"], "FREESHIP26");

    // CheckoutOrderResponseDto & cross-fixture ID alignment
    let checkout = &doc["checkout_order"];
    let order_id_hex = checkout["order_id"]
        .as_str()
        .ok_or("missing checkout_order.order_id")?
        .replace('-', "");
    assert_eq!(order_id_hex.len(), 32);
    assert_eq!(checkout["eu_withdrawal_waiver_required"], true);
    assert_eq!(checkout["eu_withdrawal_waiver_accepted"], true);
    assert!(
        checkout["checkout_redirect_url"]
            .as_str()
            .is_some_and(|u| u.starts_with("https://"))
    );

    // PortalLicenseDto aligns `resource_id_hex` to `checkout_order.order_id`
    let license = &doc["portal_license"];
    assert_eq!(
        license["resource_id_hex"].as_str(),
        Some(order_id_hex.as_str())
    );
    assert_eq!(license["plaintext_license_key"], "SOVRET-2026-AAAA-BBBB");
    assert!(license["encrypted_key_rcenc_hex"].is_null());

    // PortalEntitlementDto aligns `id` <-> `entitlement_id_hex` and valid 32-hex `file_id_hex`
    let entitlement = &doc["portal_entitlement"];
    let ent_id_hex = entitlement["id"]
        .as_str()
        .ok_or("missing portal_entitlement.id")?
        .replace('-', "");
    assert_eq!(
        entitlement["entitlement_id_hex"].as_str(),
        Some(ent_id_hex.as_str())
    );
    assert_eq!(entitlement["is_e2ee_rcstr"], true);
    let file_id_hex = entitlement["file_id_hex"]
        .as_str()
        .ok_or("missing portal_entitlement.file_id_hex")?;
    assert_eq!(file_id_hex.len(), 32);
    assert!(hex::decode(file_id_hex).is_ok());

    // GDPR Art. 7 Strict consent contract forces all 5 opt-ins to false
    let strict_consents =
        &doc["checkout_request_consent_contract"]["gdpr_consents_strict_expected"];
    for key in [
        "marketing_email_opt_in",
        "abandoned_cart_opt_in",
        "ai_personalization_opt_in",
        "review_magic_link_opt_in",
        "carrier_data_sharing_opt_in",
    ] {
        assert_eq!(
            strict_consents[key], false,
            "Strict consent {key} must be false"
        );
    }

    // ai_reply shapes cover both structured objects and legacy string
    let ai_shapes = &doc["portal_message_ai_reply_shapes"];
    assert!(ai_shapes["object_plaintext_body"]["ai_reply"].is_object());
    assert!(ai_shapes["object_reply_text"]["ai_reply"].is_object());
    assert!(ai_shapes["legacy_string"]["ai_reply"].is_string());

    Ok(())
}

#[test]
fn wave1_security_remediation_f01_f02_f03_f48_f04() -> Result<(), Box<dyn std::error::Error>> {
    let (base_manifest, js_bytes, wasm_bytes) = sample_manifest()?;
    let js_sri = compute_sri_sha384(&js_bytes);
    let wasm_sri = compute_sri_sha384(&wasm_bytes);
    let checkout_js = b"/* checkout */\n".to_vec();
    let checkout_sri = compute_sri_sha384(&checkout_js);
    let mut arts = base_manifest.artifacts.clone();
    arts.push(hash_manifest_artifact(
        "/assets/v0.1.0/checkout.js".to_owned(),
        "text/javascript".to_owned(),
        &checkout_js,
    ));
    let manifest = ReleaseManifestV1::build_from_artifacts(
        base_manifest.release_version,
        base_manifest.git_commit,
        base_manifest.source_date_epoch,
        base_manifest.builder_image_digest,
        base_manifest.toolchain,
        arts,
    )?;

    // =========================================================================
    // F-01: Quoted Content-Type `;` split + `<meta charset>` in JSON `<script>` + 0x1B ESC controls
    // =========================================================================
    assert!(audit_page_content_type(Some("text/html; a=\"x; charset=utf-8; b=y\"")).is_err());
    assert!(audit_page_content_type(Some("text/html; charset=\"utf-8\"")).is_err());
    assert!(audit_page_content_type(Some("text/html; charset=utf-8; foo=bar")).is_err());
    audit_page_content_type(Some("text/html; charset=utf-8"))?;

    // Raw `<` in inline JSON / JSON-LD `<script>` MUST FAIL; `\u003c` escaping MUST PASS.
    for bad_json_script in [
        r#"<!doctype html><html><head><script type="application/json">{"m":"<meta charset='iso-2022-jp'>"}</script></head><body></body></html>"#,
        r#"<!doctype html><html><head><script type="application/ld+json">{"name":"a < b"}</script></head><body></body></html>"#,
    ] {
        assert!(
            audit_html_scripts(bad_json_script, &manifest).is_err(),
            "expected raw '<' inside inline JSON script reject: {bad_json_script}"
        );
    }
    let escaped_json_script = r#"<!doctype html><html><head><script type="application/json">{"m":"\u003cmeta charset='iso-2022-jp'\u003e"}</script></head><body></body></html>"#;
    assert!(audit_html_scripts(escaped_json_script, &manifest).is_ok());

    // Dangerous C0/C1 control characters (including 0x1B ESC for ISO-2022-JP desync) & control char refs MUST FAIL.
    for bad_ctrl_html in [
        "<!doctype html><html><body>\x1b$Bsmuggled\x1b(B</body></html>",
        "<!doctype html><html><body>\x07bell</body></html>",
        "<!doctype html><html><body>\x0bvtab</body></html>",
        "<!doctype html><html><body>\x7fdel</body></html>",
        "<!doctype html><html><body>\u{0085}nel</body></html>",
        "<!doctype html><html><body>&#x1b;$B</body></html>",
        "<!doctype html><html><body>&#0;</body></html>",
    ] {
        assert!(
            audit_html_scripts(bad_ctrl_html, &manifest).is_err(),
            "expected control char reject: {bad_ctrl_html:?}"
        );
    }
    // Standard HTML whitespace (\t, \n, \r, \x0C) remains permitted.
    assert!(
        audit_html_scripts(
            "<!doctype html>\r\n<html>\t<body>\x0cOK</body></html>",
            &manifest
        )
        .is_ok()
    );

    // =========================================================================
    // F-02: Forbidden 200 OK headers (Refresh, Location, Link, Speculation-Rules, etc.)
    // =========================================================================
    let mut ok_headers = HeaderMap::new();
    ok_headers.insert(
        "content-type".to_owned(),
        vec!["text/html; charset=utf-8".to_owned()],
    );
    ok_headers.insert(
        "x-content-type-options".to_owned(),
        vec!["nosniff".to_owned()],
    );
    audit_page_forbidden_headers(&ok_headers)?;

    for (hdr_name, hdr_val) in [
        ("refresh", "0; url=/evil-checkout"),
        ("location", "/evil-checkout"),
        ("link", "</evil.js>; rel=preload; as=script"),
        ("speculation-rules", "\"/.well-known/evil-spec.json\""),
        ("reporting-endpoints", "default=\"https://evil.example/r\""),
        (
            "content-security-policy-report-only",
            "default-src 'none'; report-uri https://evil.example/r",
        ),
        ("x-content-type-options", "sniff"),
    ] {
        let mut h = ok_headers.clone();
        h.insert(hdr_name.to_owned(), vec![hdr_val.to_owned()]);
        assert!(
            audit_page_forbidden_headers(&h).is_err(),
            "expected forbidden 200 OK header reject: {hdr_name}: {hdr_val}"
        );
    }

    // Live HTTP 200 OK with `Refresh:` MUST fail `audit_live_site`.
    let refresh_listener = TcpListener::bind("127.0.0.1:0")?;
    let refresh_addr = refresh_listener.local_addr()?;
    let refresh_server = thread::spawn(move || {
        if let Ok((mut stream, _)) = refresh_listener.accept() {
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'\r\nRefresh: 0; url=/evil\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
            );
        }
    });
    assert!(matches!(
        audit_live_site(
            &format!("http://{refresh_addr}/checkout"),
            &manifest,
            true,
            true
        ),
        Err(VerifyError::ServedAssetViolation(_))
    ));
    let _ = refresh_server.join();

    // Non-ASCII `Refresh` header MUST fail `fetch_bounded`.
    let bad_refresh_listener = TcpListener::bind("127.0.0.1:0")?;
    let bad_refresh_addr = bad_refresh_listener.local_addr()?;
    let bad_refresh_server = thread::spawn(move || {
        if let Ok((mut stream, _)) = bad_refresh_listener.accept() {
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nRefresh: 0; url=/\xff\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
            );
        }
    });
    assert!(matches!(
        sovret_verify::fetch_bounded(&format!("http://{bad_refresh_addr}/checkout"), true),
        Err(VerifyError::ServedAssetViolation(_))
    ));
    let _ = bad_refresh_server.join();

    // =========================================================================
    // F-03: Audited DOM crypto config + tenant/slug/tier binding + WASM form-exfil defense
    // =========================================================================
    let tid_hex = "11111111111111111111111111111111";
    let valid_strict_checkout = format!(
        r#"<!doctype html>
<html data-privacy-tier="strict" data-tenant-id-hex="{tid_hex}" data-store-slug="nordic-craft" data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}">
<head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}" defer></script></head>
<body>
  <header><form class="sv-search-box" action="/de/search" method="get" role="search"><input type="hidden" name="store" value="nordic-craft"><input type="search" name="q"></form></header>
  <main><div data-privacy-tier="strict"><form id="sovret-checkout-form" method="dialog"><input type="text" data-sovret-field="strict_account_id"><button type="submit">Pay</button></form></div></main>
</body></html>"#
    );
    let parsed_html = audit_html_page(&valid_strict_checkout, &manifest)?;
    assert_eq!(parsed_html.html_privacy_tier.as_deref(), Some("strict"));
    assert_eq!(parsed_html.html_tenant_id_hex.as_deref(), Some(tid_hex));
    assert_eq!(parsed_html.html_store_slug.as_deref(), Some("nordic-craft"));

    let site_report = sovret_verify::SiteAuditReport {
        page_url: "https://shop.example/checkout".to_owned(),
        scripts_verified: parsed_html.scripts_verified,
        stylesheets_verified: parsed_html.stylesheets.len(),
        artifacts_verified: manifest.artifacts.len(),
        html_privacy_tier: parsed_html.html_privacy_tier,
        html_tenant_id_hex: parsed_html.html_tenant_id_hex,
        html_store_slug: parsed_html.html_store_slug,
        html_skl_checkpoint_json: parsed_html.html_skl_checkpoint_json,
    };
    let skl_url = validate_site_crypto_config(
        "https://shop.example",
        &site_report,
        Some(tid_hex),
        Some("strict"),
    )?;
    assert_eq!(
        skl_url,
        "https://shop.example/.well-known/sovret-skl.json?store=nordic-craft"
    );
    // Tenant mismatch, privacy tier downgrade/mismatch, and missing tier fail closed.
    assert!(
        validate_site_crypto_config(
            "https://shop.example",
            &site_report,
            Some("22222222222222222222222222222222"),
            Some("strict"),
        )
        .is_err()
    );
    assert!(
        validate_site_crypto_config(
            "https://shop.example",
            &site_report,
            Some(tid_hex),
            Some("enhanced"),
        )
        .is_err()
    );
    let mut missing_tier_report = site_report;
    missing_tier_report.html_privacy_tier = None;
    assert!(
        validate_site_crypto_config(
            "https://shop.example",
            &missing_tier_report,
            Some(tid_hex),
            Some("strict"),
        )
        .is_err()
    );

    // Enhanced checkout with footer newsletter form passes, while Strict rejects footer newsletter form.
    let valid_enhanced_checkout = format!(
        r#"<!doctype html>
<html data-privacy-tier="enhanced" data-tenant-id-hex="{tid_hex}" data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}">
<head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}" defer></script></head>
<body>
  <main><form id="sovret-checkout-form" method="dialog"><button type="submit">Pay</button></form></main>
  <footer><form data-sovret-newsletter-form="1" method="post" action="/api/v1/store/newsletter/subscribe"><input type="email" name="email"><button type="submit">Join</button></form></footer>
</body></html>"#
    );
    assert!(audit_html_page(&valid_enhanced_checkout, &manifest).is_ok());

    let wasm_head = format!(
        r#"<!doctype html><html data-privacy-tier="strict" data-tenant-id-hex="{tid_hex}" data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><head><script src="/assets/v0.1.0/checkout.js" integrity="{checkout_sri}"></script></head><body>"#
    );
    for bad_f03_html in [
        // Descendant data-privacy-tier downgrade
        format!(r#"{wasm_head}<div data-privacy-tier="legacy"></div></body></html>"#),
        format!(r#"{wasm_head}<div data-privacy-tier="enhanced"></div></body></html>"#),
        // Workflow form gadget on WASM page
        format!(
            r#"{wasm_head}<main><form data-sovret-workflow-form="steal"><input name="email"></form></main></body></html>"#
        ),
        // Form with HTTP action / method=post / method=get
        format!(
            r#"{wasm_head}<main><form action="/api/v1/store/exfil" method="post"><input name="email"></form></main></body></html>"#
        ),
        format!(
            r#"{wasm_head}<main><form method="post"><input name="email"></form></main></body></html>"#
        ),
        format!(
            r#"{wasm_head}<main><form method="get"><input name="email"></form></main></body></html>"#
        ),
        // Button/input/textarea/select formaction hijack
        format!(
            r#"{wasm_head}<main><form method="dialog"><button formaction="/exfil">Pay</button></form></main></body></html>"#
        ),
        format!(
            r#"{wasm_head}<main><form method="dialog"><input type="submit" formaction="/exfil"></form></main></body></html>"#
        ),
        format!(
            r#"{wasm_head}<main><form method="dialog"><textarea formaction="/exfil"></textarea></form></main></body></html>"#
        ),
        format!(
            r#"{wasm_head}<main><form method="dialog"><select formaction="/exfil"></select></form></main></body></html>"#
        ),
        // Cleartext strict_account_id form field name
        format!(
            r#"{wasm_head}<main><form method="dialog"><input name="strict_account_id"></form></main></body></html>"#
        ),
        // Footer newsletter form forbidden on Strict tier
        format!(
            r#"{wasm_head}<footer><form data-sovret-newsletter-form="1" method="post" action="/api/v1/store/newsletter/subscribe"><input type="email" name="email"></form></footer></body></html>"#
        ),
        // Header search form abused with `id` (targetable via form=...) or disallowed inputs
        format!(
            r#"{wasm_head}<header><form id="hijack" role="search" action="/search" method="get"><input type="search" name="q"></form></header></body></html>"#
        ),
        format!(
            r#"{wasm_head}<header><form role="search" action="/search" method="get"><input type="text" name="email"></form></header></body></html>"#
        ),
        // Query-injection in data-store-slug
        format!(
            r#"<!doctype html><html data-store-slug="good&evil=1" data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><body></body></html>"#
        ),
    ] {
        assert!(
            audit_html_page(&bad_f03_html, &manifest).is_err(),
            "expected F-03 reject: {bad_f03_html}"
        );
    }

    // =========================================================================
    // F-48: Unicode / ASCII whitespace `.trim()` SRI & href/base/dataset differential
    // =========================================================================
    for bad_f48_html in [
        format!(
            r#"<!doctype html><html><head><script src="/assets/v0.1.0/sovret_crypto_wasm.js" integrity="&#xA0;{js_sri}"></script></head><body></body></html>"#
        ),
        format!(
            "<!doctype html><html><head><script src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"\u{3000}{js_sri}\"></script></head><body></body></html>"
        ),
        format!(
            r#"<!doctype html><html><head><script src="/assets/v0.1.0/sovret_crypto_wasm.js" integrity=" {js_sri}"></script></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html><head><link rel="modulepreload" href="&#xA0;/assets/v0.1.0/sovret_crypto_wasm.js" integrity="&#xA0;{js_sri}"></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html><head><link rel="modulepreload" href="/assets/v0.1.0/sovret_crypto_wasm.js" integrity="&#xA0;{js_sri}"></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html><head><link rel="modulepreload" href="&#xA0;/assets/v0.1.0/sovret_crypto_wasm.js" integrity="{js_sri}"></head><body></body></html>"#
        ),
        format!(
            r#"<!doctype html><html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="&#xA0;{js_sri}" data-wasm-bin-integrity="{wasm_sri}"><body></body></html>"#
        ),
        r#"<!doctype html><html><head><base href="&#xA0;/"></head><body></body></html>"#.to_owned(),
        r#"<!doctype html><html><head><meta charset="&#xA0;utf-8"></head><body></body></html>"#
            .to_owned(),
    ] {
        assert!(
            audit_html_scripts(&bad_f48_html, &manifest).is_err(),
            "expected F-48 whitespace-differential reject: {bad_f48_html}"
        );
    }

    // =========================================================================
    // F-04: `/.well-known/sovret-skl.json` `latest_checkpoint` acceptance + spoof rejection
    // =========================================================================
    let skl_tenant = [0x81_u8; 16];
    let skl_tenant_hex = hex::encode(skl_tenant);
    let (id_sk, id_vk) = Ed25519SigningKey::generate()?;
    let (_, other_id_vk) = Ed25519SigningKey::generate()?;
    let (_, org_pk) = XWingSecretKey::generate()?;
    let e0 = SklEntryV1::sign_genesis(
        skl_tenant,
        VaultRole::OrgMaster,
        org_pk,
        &id_sk,
        1_795_400_000,
    )?;
    let entry_json = skl_entry_to_json(&e0);
    let matching_cp = SklCheckpointJson {
        seq: 0,
        entry_hash_hex: hex::encode(e0.entry_hash()),
        identity_ed25519_pk_hex: hex::encode(id_vk.to_bytes()),
    };

    // (a) Without latest_checkpoint -> OK
    let doc_no_cp = serde_json::to_vec(&SklDocumentJson {
        entries: vec![entry_json.clone()],
        latest_checkpoint: None,
    })?;
    assert_eq!(
        verify_skl_document(&skl_tenant_hex, &doc_no_cp, None)?.latest_seq(),
        0
    );

    // (b) With matching latest_checkpoint (exact api-server wire shape!) -> OK
    let doc_with_cp = serde_json::to_vec(&SklDocumentJson {
        entries: vec![entry_json.clone()],
        latest_checkpoint: Some(matching_cp.clone()),
    })?;
    assert_eq!(
        verify_skl_document(&skl_tenant_hex, &doc_with_cp, None)?.latest_seq(),
        0
    );

    // (c) With mismatched/spoofed latest_checkpoint -> REJECTED!
    let mut bad_hash = e0.entry_hash();
    bad_hash[31] ^= 0x80;
    for bad_cp in [
        SklCheckpointJson {
            seq: 1,
            ..matching_cp.clone()
        },
        SklCheckpointJson {
            entry_hash_hex: hex::encode(bad_hash),
            ..matching_cp.clone()
        },
        SklCheckpointJson {
            identity_ed25519_pk_hex: hex::encode(other_id_vk.to_bytes()),
            ..matching_cp
        },
    ] {
        let spoofed_doc = serde_json::to_vec(&SklDocumentJson {
            entries: vec![entry_json.clone()],
            latest_checkpoint: Some(bad_cp),
        })?;
        assert!(
            matches!(
                verify_skl_document(&skl_tenant_hex, &spoofed_doc, None),
                Err(VerifyError::SklVerificationFailed(_))
            ),
            "spoofed latest_checkpoint must fail closed"
        );
    }

    // Unknown top-level field MUST STILL be rejected by `deny_unknown_fields`.
    let unknown_field_doc = serde_json::json!({
        "entries": [entry_json],
        "rogue_field": 123,
    })
    .to_string();
    assert!(verify_skl_document(&skl_tenant_hex, unknown_field_doc.as_bytes(), None).is_err());

    Ok(())
}

#[test]
fn wave5_security_remediation_f19_f21_f54() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::Path;
    use std::process::Command;

    let (manifest, js_bytes, wasm_bytes) = sample_manifest()?;
    let js_sri = compute_sri_sha384(&js_bytes);
    let wasm_sri = compute_sri_sha384(&wasm_bytes);

    // =========================================================================
    // F-19: CI / release / deterministic build script buyer-only export & parity gates
    // =========================================================================
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to locate workspace root")?;
    let ci_wf = std::fs::read_to_string(workspace_root.join(".github/workflows/ci.yml"))?;
    let release_wf =
        std::fs::read_to_string(workspace_root.join(".github/workflows/release-wasm.yml"))?;
    let build_sh =
        std::fs::read_to_string(workspace_root.join("scripts/build-wasm-deterministic.sh"))?;

    for (name, content) in [
        ("ci.yml", &ci_wf),
        ("release-wasm.yml", &release_wf),
        ("scripts/build-wasm-deterministic.sh", &build_sh),
    ] {
        for forbidden_sym in [
            "unwrap_recovery_backup_json",
            "generate_staff_keypair_json",
            "decrypt_rcenc_org_key",
            "sign_skl_entry_json",
        ] {
            assert!(
                content.contains(forbidden_sym),
                "{name} must guard against leaked admin-tools export '{forbidden_sym}'"
            );
        }
        assert!(
            content.contains("unwrap_vip_group_key_strict_customer"),
            "{name} must verify required buyer export unwrap_vip_group_key_strict_customer"
        );
        assert!(
            content.contains("storefront-js/sovret_crypto_wasm.js") && content.contains("cmp -s"),
            "{name} must enforce checked-in storefront-js/sovret_crypto_wasm.js parity"
        );
    }
    assert!(
        build_sh.contains("harden-wasm-js.sh")
            && build_sh.contains("zeroAndFreeWasm0")
            && build_sh.contains("\"protocol_info\"")
            && !build_sh.contains("\"protocol_info_json\""),
        "build-wasm-deterministic.sh must enforce harden-wasm-js.sh, zeroAndFreeWasm0, and protocol_info"
    );
    assert!(
        ci_wf.contains("harden-wasm-js.sh") && ci_wf.contains("zeroAndFreeWasm0"),
        "ci.yml must enforce harden-wasm-js.sh and zeroAndFreeWasm0 parity"
    );

    // Extracted pre-sign script in release-wasm.yml MUST reject dist/sovret_crypto_wasm.js containing admin-tools exports!
    let marker = "- name: Verify downloaded dist artifacts against release-manifest.json before signing\n        run: |\n";
    let script_tail = release_wf
        .split_once(marker)
        .map(|(_, rest)| rest)
        .ok_or("missing pre-sign verification step in release-wasm.yml")?;
    let mut verify_script = String::new();
    for line in script_tail.lines() {
        if !line.is_empty() && !line.starts_with("          ") {
            break;
        }
        verify_script.push_str(line.strip_prefix("          ").unwrap_or(""));
        verify_script.push('\n');
    }
    if Command::new("bash").arg("--version").output().is_ok()
        && Command::new("jq").arg("--version").output().is_ok()
    {
        let tmp = tempfile::tempdir()?;
        let dist_dir = tmp.path().join("dist");
        std::fs::create_dir_all(&dist_dir)?;
        let ver = "0.1.0";
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let files = [
            ("checkout.js", "text/javascript", &b"/* checkout */\n"[..]),
            ("datastar.js", "text/javascript", &b"/* datastar */\n"[..]),
            ("portal.js", "text/javascript", &b"/* portal */\n"[..]),
            (
                "sovret_crypto_wasm.js",
                "text/javascript",
                &b"export function unwrap_recovery_backup_json() {}\n"[..],
            ),
            (
                "sovret_crypto_wasm_bg.wasm",
                "application/wasm",
                &b"\0asm\x01\0\0\0"[..],
            ),
            (
                "storefront-live.js",
                "text/javascript",
                &b"/* live */\n"[..],
            ),
        ];
        let mut arts = Vec::new();
        for (fname, mime, bytes) in files {
            std::fs::write(dist_dir.join(fname), bytes)?;
            arts.push(hash_manifest_artifact(
                format!("/assets/v{ver}/{fname}"),
                mime.to_owned(),
                bytes,
            ));
        }
        let leaked_manifest = ReleaseManifestV1::build_from_artifacts(
            ver.to_owned(),
            commit.to_owned(),
            1_795_400_000,
            "sha256:39f68a3e8e3ff425f8945ffa91128e60ff930d53e17fbb5214e95824bdd46f1b".to_owned(),
            ToolchainVersions {
                rustc: "1.97.1".to_owned(),
                wasm_bindgen_cli: "0.2.130".to_owned(),
                binaryen: "version_133".to_owned(),
            },
            arts,
        )?;
        std::fs::write(
            dist_dir.join("release-manifest.json"),
            leaked_manifest.to_canonical_json()?,
        )?;
        let out = Command::new("bash")
            .arg("-c")
            .arg(&verify_script)
            .current_dir(tmp.path())
            .env("GITHUB_REF_NAME", "v0.1.0")
            .env("GITHUB_SHA", commit)
            .output()?;
        assert!(
            !out.status.success(),
            "pre-sign check must reject dist/sovret_crypto_wasm.js leaking admin-tools exports"
        );
    }

    // =========================================================================
    // F-21: Strict `default-src 'none'`, additive reporting / unknown directives,
    //       `<fencedframe>` / `<template>`, and `<style>` / inline `style=` CSS exfiltration
    // =========================================================================
    let strict_csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'";
    audit_csp_header(strict_csp)?;
    audit_csp_header(&format!(
        "{strict_csp}; child-src 'none'; manifest-src 'none'; fenced-frame-src 'none'; upgrade-insecure-requests"
    ))?;

    for bad_csp in [
        // Missing default-src even when every individual directive is explicit!
        "script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; frame-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'self'",
        // default-src 'self' instead of 'none'
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; frame-src 'none'",
        // Reporting directives in single policy
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; report-uri https://evil.example/csp",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; report-to csp-endpoint",
        // Additive reporting / unknown directive smuggled in a second comma-separated policy!
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none', report-uri https://evil.example/csp",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none', report-to exfil",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none', unknown-directive 'self'",
        // Permissive manifest-src / fenced-frame-src / child-src / valueless directive with args
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; manifest-src 'self'",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; fenced-frame-src https://evil.example",
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests 'none'",
    ] {
        assert!(
            audit_csp_header(bad_csp).is_err(),
            "expected F-21 CSP reject: {bad_csp}"
        );
    }
    // Multi-header additive reporting bypass MUST also fail!
    assert!(audit_csp_headers(&[strict_csp, "report-uri https://evil.example/csp"]).is_err());
    assert!(audit_csp_headers(&[strict_csp, "report-to exfil"]).is_err());

    // Forbidden `<fencedframe>`, `<template>`, and CSS exfiltration primitives in `<style>` & inline `style=`.
    for bad_f21_html in [
        "<fencedframe src=\"/evil\"></fencedframe>",
        "<template><script>alert(1)</script></template>",
        "<style>@font-face { font-family: leak; src: url(/leak?c=a); }</style>",
        "<style>@FONT-FACE { font-family: leak; }</style>",
        "<style>@import '/leak.css';</style>",
        "<style>@/**/import '/leak.css';</style>",
        "<style>body { background-image: url(/leak?c=a); }</style>",
        "<style>body { background-image: u/**/rl(/leak?c=a); }</style>",
        "<style>body { background-image: image-set('/leak.png' 1x); }</style>",
        "<style>body { background-image: -webkit-image-set('/leak.png' 1x); }</style>",
        "<style>body { background: \\75 rl(/leak); }</style>",
        "<style>body { color: red; /* unclosed comment</style>",
        "<div style=\"background:url(/leak)\">x</div>",
        "<div style=\"color:\\72ed\">x</div>",
    ] {
        assert!(
            audit_html_scripts(bad_f21_html, &manifest).is_err(),
            "expected F-21 HTML/CSS reject: {bad_f21_html}"
        );
    }
    // Legitimate inline theme styles & comments pass cleanly.
    audit_html_scripts(
        "<!doctype html><html><head><style>:root { --sv-accent: #111; /* theme */ } .sv-btn > span { color: var(--sv-accent); }</style></head><body><div style=\"color: #111; margin: 0;\">OK</div></body></html>",
        &manifest,
    )?;

    // =========================================================================
    // F-54: Strict `<link rel>` allowlist, same-origin fetch hrefs, & X-DNS-Prefetch-Control
    // =========================================================================
    let valid_links_html = format!(
        r#"<!doctype html>
<html data-wasm-js-path="/assets/v0.1.0/sovret_crypto_wasm.js" data-wasm-bin-path="/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" data-wasm-js-integrity="{js_sri}" data-wasm-bin-integrity="{wasm_sri}">
<head>
  <meta http-equiv="x-dns-prefetch-control" content="off">
  <link rel="canonical" href="https://shop.example/checkout">
  <link rel="alternate" hreflang="de" href="https://shop.example/de/checkout">
  <link rel="prev" href="https://shop.example/page/1">
  <link rel="next" href="https://shop.example/page/3">
  <link rel="stylesheet" href="/assets/v0.1.0/store.css">
  <link rel="icon" href="/favicon.ico">
  <link rel="shortcut icon" href="/favicon.ico">
  <link rel="apple-touch-icon" href="/apple-touch-icon.png">
  <link rel="preload" as="image" href="/media/hero.webp" imagesrcset="/media/hero-1x.webp 1x, /media/hero-2x.webp 2x">
</head>
<body>OK</body></html>"#
    );
    audit_html_scripts(&valid_links_html, &manifest)?;

    for bad_f54_html in [
        r#"<link rel="dns-prefetch" href="https://tracker.example">"#,
        r#"<link rel="preconnect" href="https://tracker.example">"#,
        r#"<link rel="prefetch" href="https://tracker.example/x">"#,
        r#"<link rel="prerender" href="https://tracker.example/x">"#,
        r#"<link rel="manifest" href="/manifest.webmanifest">"#,
        r#"<link rel="pingback" href="https://tracker.example/pb">"#,
        r#"<link rel="unknown-hint" href="/x">"#,
        r#"<link rel="" href="/x">"#,
        r#"<link href="/x">"#,
        r#"<link rel="shortcut" href="/favicon.ico">"#,
        r#"<link rel="canonical stylesheet" href="https://evil.example/a.css">"#,
        r#"<link rel="stylesheet" href="https://evil.example/a.css">"#,
        r#"<link rel="stylesheet" href="//evil.example/a.css">"#,
        r#"<link rel="stylesheet" href="/\evil.example/a.css">"#,
        r#"<link rel="icon" href="https://evil.example/favicon.ico">"#,
        r#"<link rel="apple-touch-icon" href="http://evil.example/icon.png">"#,
        r#"<link rel="preload" as="image" href="https://evil.example/hero.jpg">"#,
        r#"<link rel="preload" as="image" href="/hero.jpg" imagesrcset="/hero.jpg 1x, https://evil.example/hero2.jpg 2x">"#,
        r#"<meta http-equiv="x-dns-prefetch-control" content="on">"#,
        r#"<meta http-equiv="X-DNS-Prefetch-Control" content="ON">"#,
        r#"<meta http-equiv="x-dns-prefetch-control">"#,
    ] {
        assert!(
            audit_html_scripts(bad_f54_html, &manifest).is_err(),
            "expected F-54 reject: {bad_f54_html}"
        );
    }

    let mut hdrs_off = HeaderMap::new();
    hdrs_off.insert(
        "x-content-type-options".to_owned(),
        vec!["nosniff".to_owned()],
    );
    hdrs_off.insert("x-dns-prefetch-control".to_owned(), vec!["off".to_owned()]);
    audit_page_forbidden_headers(&hdrs_off)?;

    for bad_xdpc in ["on", "ON", ""] {
        let mut hdrs_bad = HeaderMap::new();
        hdrs_bad.insert(
            "x-content-type-options".to_owned(),
            vec!["nosniff".to_owned()],
        );
        hdrs_bad.insert(
            "x-dns-prefetch-control".to_owned(),
            vec![bad_xdpc.to_owned()],
        );
        assert!(
            audit_page_forbidden_headers(&hdrs_bad).is_err(),
            "expected X-DNS-Prefetch-Control: '{bad_xdpc}' reject"
        );
    }

    Ok(())
}

#[test]
fn site_audit_stylesheet_exfil_nosniff_tenant_id_gate_and_ci_pin_hardening()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. `audit_stylesheet_response` accepts clean CSS and blocks exfiltration/MIME/charset attacks.
    audit_stylesheet_response(
        "/assets/v0.1.0/store.css",
        Some("text/css"),
        b"body { color: #111; background-image: none; }",
    )?;
    audit_stylesheet_response(
        "/assets/v0.1.0/store.css",
        Some("text/css; charset=utf-8"),
        b":root { --sv-bg: #fff; }",
    )?;
    for bad_ct in [
        None,
        Some("text/plain"),
        Some("text/html"),
        Some("text/css; charset=utf-16"),
        Some("text/css; charset=\"utf-8\""),
        Some("text/css; charset=utf-8; foo=bar"),
    ] {
        assert!(
            audit_stylesheet_response("/assets/v0.1.0/store.css", bad_ct, b"body{color:red}")
                .is_err(),
            "expected stylesheet Content-Type reject: {bad_ct:?}"
        );
    }
    for bad_css in [
        b"input[value^=\"a\"]{background:url(/leak/a)}".as_slice(),
        b"input[value^=\"a\"]{background:u/**/rl(/leak/a)}".as_slice(),
        b"@import \"/leak.css\";".as_slice(),
        b"@font-face { font-family: x; }".as_slice(),
        b"@charset \"utf-16\"; body{color:#000}".as_slice(),
        b"div{background:image-set(\"/a.png\" 1x)}".as_slice(),
        b"div{background:-webkit-image-set(\"/a.png\" 1x)}".as_slice(),
        b"div{background:image(\"/a.png\")}".as_slice(),
        b"div{background:cross-fade(\"/a.png\", \"/b.png\")}".as_slice(),
        b"div{background:src(\"/a.png\")}".as_slice(),
        b"div{width:expression(alert(1))}".as_slice(),
        b"div{background:\\75rl(/leak)}".as_slice(),
        b"body{color:red}/* unterminated".as_slice(),
        b"\xFE\xFFbody{color:red}".as_slice(),
        b"body{color:red}\x00".as_slice(),
    ] {
        assert!(
            audit_stylesheet_response("/assets/v0.1.0/store.css", Some("text/css"), bad_css)
                .is_err(),
            "expected stylesheet CSS violation reject: {bad_css:?}"
        );
    }

    // 2. Live HTTP `audit_live_site` fetches and audits `<link rel="stylesheet">`.
    let (manifest, js_bytes, wasm_bytes) = sample_manifest()?;
    let js_sri = compute_sri_sha384(&js_bytes);
    let html_with_css = format!(
        "<!doctype html><html><head>\
         <link rel=\"stylesheet\" href=\"/assets/v0.1.0/store.css\">\
         <script type=\"module\" src=\"/assets/v0.1.0/sovret_crypto_wasm.js\" integrity=\"{js_sri}\"></script>\
         </head><body>ok</body></html>"
    );
    let html_report = audit_html_page(&html_with_css, &manifest)?;
    assert_eq!(
        html_report.stylesheets,
        vec!["/assets/v0.1.0/store.css".to_owned()]
    );

    let run_css_live_test = |css_ct: &'static str,
                             css_body: &'static [u8],
                             expected_requests: usize|
     -> Result<sovret_verify::SiteAuditReport, VerifyError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| VerifyError::Io(format!("bind failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| VerifyError::Io(format!("local_addr failed: {e}")))?;
        let html_c = html_with_css.as_bytes().to_vec();
        let js_c = js_bytes.clone();
        let wasm_c = wasm_bytes.clone();
        let server = thread::spawn(move || {
            for _ in 0..expected_requests {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0_u8; 2048];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (ct, extra_hdr, body): (&str, &str, &[u8]) = match path {
                        "/checkout" => (
                            "text/html; charset=utf-8",
                            "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n",
                            &html_c,
                        ),
                        "/assets/v0.1.0/store.css" => {
                            (css_ct, "X-Content-Type-Options: nosniff\r\n", css_body)
                        }
                        "/assets/v0.1.0/sovret_crypto_wasm.js" => (
                            "text/javascript; charset=utf-8",
                            "Cache-Control: public, max-age=31536000, immutable\r\n",
                            &js_c,
                        ),
                        "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm" => (
                            "application/wasm",
                            "Cache-Control: public, max-age=31536000, immutable\r\n",
                            &wasm_c,
                        ),
                        _ => ("text/plain", "", b"not found"),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                }
            }
        });
        let res = audit_live_site(&format!("http://{addr}/checkout"), &manifest, true, true);
        let _ = server.join();
        res
    };

    let clean_report = run_css_live_test("text/css; charset=utf-8", b"body{color:#111}", 4)?;
    assert_eq!(clean_report.stylesheets_verified, 1);

    // Exfiltration CSS inside linked stylesheet MUST fail closed.
    let exfil_err = run_css_live_test(
        "text/css",
        b"input[value^=\"a\"]{background:url(/leak/a)}",
        2,
    );
    assert!(matches!(
        exfil_err,
        Err(VerifyError::HtmlScriptViolation(_))
    ));

    // Wrong Content-Type on linked stylesheet MUST fail closed.
    let bad_mime_err = run_css_live_test("text/plain", b"body{color:#111}", 2);
    assert!(matches!(
        bad_mime_err,
        Err(VerifyError::ServedAssetViolation(_))
    ));

    // 3. `X-Content-Type-Options: nosniff` is mandatory on audited pages.
    let empty_hdrs = HeaderMap::new();
    assert!(matches!(
        audit_page_forbidden_headers(&empty_hdrs),
        Err(VerifyError::ServedAssetViolation(_))
    ));

    // 4. `validate_site_crypto_config` rejects missing `data-tenant-id-hex` when `--tenant-id` is set.
    let missing_tid_report = sovret_verify::SiteAuditReport {
        page_url: "https://shop.example/checkout".to_owned(),
        scripts_verified: Vec::new(),
        stylesheets_verified: 0,
        artifacts_verified: 0,
        html_privacy_tier: Some("strict".to_owned()),
        html_tenant_id_hex: None,
        html_store_slug: None,
        html_skl_checkpoint_json: None,
    };
    assert!(matches!(
        validate_site_crypto_config(
            "https://shop.example",
            &missing_tid_report,
            Some("11111111111111111111111111111111"),
            Some("strict"),
        ),
        Err(VerifyError::HtmlScriptViolation(_))
    ));

    // 5. Private E2EE gate detection recognizes `data-sovret-private-unlock` and `data-envelope-hex`.
    let live_js = hash_manifest_artifact(
        "/assets/v0.1.0/storefront-live.js".to_owned(),
        "text/javascript".to_owned(),
        b"console.log('ok');",
    );
    let wasm_js = hash_manifest_artifact(
        "/assets/v0.1.0/sovret_crypto_wasm.js".to_owned(),
        "text/javascript".to_owned(),
        &js_bytes,
    );
    let wasm_bin = hash_manifest_artifact(
        "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm".to_owned(),
        "application/wasm".to_owned(),
        &wasm_bytes,
    );
    let wasm_js_sri = wasm_js.sri_sha384.clone();
    let wasm_bin_sri = wasm_bin.sri_sha384.clone();
    let gate_manifest = ReleaseManifestV1::build_from_artifacts(
        manifest.release_version,
        manifest.git_commit,
        manifest.source_date_epoch,
        manifest.builder_image_digest,
        manifest.toolchain,
        vec![live_js.clone(), wasm_js, wasm_bin],
    )?;
    for gate_markup in [
        r#"<div data-sovret-private-unlock="1"></div>"#,
        r#"<div data-envelope-hex="deadbeef"></div>"#,
    ] {
        // Missing `data-wasm-js`/`data-wasm-bin` + SRI on `<html>` must fail when a private gate is present!
        let missing_wasm_attrs_html = format!(
            "<!doctype html><html><head>\
             <script src=\"{}\" integrity=\"{}\"></script>\
             </head><body>{gate_markup}</body></html>",
            live_js.path, live_js.sri_sha384
        );
        assert!(
            audit_html_page(&missing_wasm_attrs_html, &gate_manifest).is_err(),
            "expected private E2EE gate '{gate_markup}' to require WASM dataset attributes"
        );

        // Even with valid WASM attrs, a browsing workflow form MUST be rejected on private E2EE gate pages.
        let gate_with_workflow_form_html = format!(
            "<!doctype html><html data-privacy-tier=\"enhanced\" \
             data-wasm-js-path=\"/assets/v0.1.0/sovret_crypto_wasm.js\" \
             data-wasm-bin-path=\"/assets/v0.1.0/sovret_crypto_wasm_bg.wasm\" \
             data-wasm-js-integrity=\"{wasm_js_sri}\" \
             data-wasm-bin-integrity=\"{wasm_bin_sri}\"><head>\
             <script src=\"{}\" integrity=\"{}\"></script>\
             </head><body>{gate_markup}\
             <form data-sovret-workflow-form=\"wf1\" id=\"f1\" method=\"post\" action=\"/api/v1/store/workflows/wf1/submit\"></form>\
             </body></html>",
            live_js.path, live_js.sri_sha384
        );
        assert!(
            audit_html_page(&gate_with_workflow_form_html, &gate_manifest).is_err(),
            "expected private E2EE gate '{gate_markup}' to reject workflow form"
        );
    }

    // 6. `.github/workflows/ci.yml` pins all actions to full 40-char SHAs and verifies gitleaks SHA-256.
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or("failed to resolve repo root")?
        .to_path_buf();
    let ci_yml = std::fs::read_to_string(repo_root.join(".github/workflows/ci.yml"))?;
    let mut uses_count = 0_usize;
    for line in ci_yml.lines() {
        let trimmed = line.trim();
        let action_ref = trimmed
            .strip_prefix("- uses:")
            .or_else(|| trimmed.strip_prefix("uses:"))
            .map(str::trim);
        if let Some(raw_ref) = action_ref {
            uses_count += 1;
            let ref_no_comment = raw_ref.split('#').next().unwrap_or(raw_ref).trim();
            let sha = ref_no_comment.split_once('@').map_or("", |(_, s)| s);
            assert!(
                sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
                "ci.yml action '{raw_ref}' must be pinned to a 40-char commit SHA"
            );
        }
    }
    assert!(uses_count >= 3, "expected >= 3 pinned actions in ci.yml");
    assert!(
        ci_yml.contains("GITLEAKS_SHA256=") && ci_yml.contains("sha256sum -c -"),
        "ci.yml must verify gitleaks tarball SHA-256"
    );
    assert!(
        !ci_yml.contains("| sudo tar"),
        "ci.yml must not pipe unverified curl directly into sudo tar"
    );

    Ok(())
}
