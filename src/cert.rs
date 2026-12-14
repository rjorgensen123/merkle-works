// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standalone Merkle Tree certificates (draft-ietf-plants-merkle-tree-certs-09 §6, §7):
//! build a Certificate whose `signatureAlgorithm` is `id-alg-mtcProof` and whose
//! `signatureValue` carries the `MTCProof`, and parse/verify one against a configured set
//! of trusted cosigners and their quorum.

use rustls_pki_types::CertificateDer;

use crate::anchor::TrustAnchorId;
use crate::cosign::{CosignedSubtree, oid_name, verify_mldsa65};
use crate::der;
use crate::entry::{MtcLogEntry, MtcLogEntryType, TbsCertificateLogEntry};
use crate::error::MtcError;
use crate::proof::{Cosignature, MtcProof};
use crate::tree::{Hash, evaluate_inclusion, is_valid_subtree, leaf_hash};

/// Length of a hash in bytes.
const HASH_LEN: usize = 32;

/// The dotted OID of `id-alg-mtcProof`, the signature algorithm of every MTC (draft §6.2):
/// `{ iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5)
/// pkix(7) algorithms(6) 67 }`.
pub const ID_ALG_MTC_PROOF_OID: &str = "1.3.6.1.5.5.7.6.67";

/// Parameters for building one standalone MTC, draft §6.2. All name/validity/SPKI fields are
/// full DER TLVs, exactly as they appear in the certificate (and must equal the log entry's).
#[derive(Clone, Debug)]
pub struct MtcCertParams {
    /// The issuance log's number (1..=65535); goes into the serialNumber's top 16 bits.
    pub log_number: u16,
    /// The entry's index in the log; the serialNumber is `(log_number << 48) | index`.
    pub index: u64,
    /// The issuer `Name` (full DER TLV); for an MTC CA this is the log's CA ID as a
    /// PKIX distinguished name (draft §5.2.1).
    pub issuer_der: Vec<u8>,
    /// The validity (full DER TLV of the `Validity` SEQUENCE).
    pub validity_der: Vec<u8>,
    /// The subject `Name` (full DER TLV).
    pub subject_der: Vec<u8>,
    /// The subjectPublicKeyInfo (full DER TLV of the `SubjectPublicKeyInfo` SEQUENCE).
    pub spki_der: Vec<u8>,
    /// The extensions, as the full DER TLV of the `[3] EXPLICIT` field, if any.
    pub extensions_der: Option<Vec<u8>>,
    /// The log entry's extensions blob (verbatim into `MTCProof.extensions`).
    pub log_entry_extensions: Vec<u8>,
    /// The subtree's start index.
    pub subtree_start: u64,
    /// The subtree's end index (exclusive).
    pub subtree_end: u64,
    /// The subtree inclusion proof for `index`: each hash concatenated in order (32 bytes each).
    pub inclusion_proof: Vec<u8>,
    /// The subtree's cosignatures, ordered by cosigner ID.
    pub cosignatures: Vec<Cosignature>,
}

/// Build the DER of a standalone MTC as an X.509 Certificate: TBSCertificate with
/// `signature` = id-alg-mtcProof, serialNumber = `(log_number << 48) | index`, and
/// signatureValue = BIT STRING over the encoded `MTCProof` (draft §6.2).
pub fn build_standalone_cert(params: &MtcCertParams) -> Result<CertificateDer<'static>, MtcError> {
    if params.index > crate::proof::MAX_SUBTREE_INDEX {
        return Err(MtcError::InvalidCertificate);
    }
    if params.log_number == 0 {
        return Err(MtcError::InvalidCertificate); // log numbers are 1..=65535 (draft §5.2)
    }
    if !(params.subtree_start <= params.index && params.index < params.subtree_end) {
        return Err(MtcError::InvalidCertificate); // the entry must lie in the subtree
    }
    let proof = MtcProof {
        extensions: params.log_entry_extensions.clone(),
        start: params.subtree_start,
        end: params.subtree_end,
        inclusion_proof: params.inclusion_proof.clone(),
        signatures: params.cosignatures.clone(),
    };
    let proof_bytes = proof.encode()?;
    let serial = (u64::from(params.log_number) << 48) | params.index;
    let alg = alg_mtc_proof_der();
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der::tlv(der::TAG_CTX_0, &der::tlv(0x02, &[2]))); // version v3
    tbs.extend_from_slice(&der::tlv(0x02, &int_der(serial))); // serialNumber
    tbs.extend_from_slice(&alg); // signature
    tbs.extend_from_slice(&params.issuer_der);
    tbs.extend_from_slice(&params.validity_der);
    tbs.extend_from_slice(&params.subject_der);
    tbs.extend_from_slice(&params.spki_der);
    if let Some(ext) = &params.extensions_der {
        tbs.extend_from_slice(ext);
    }
    let tbs = der::tlv(der::TAG_SEQUENCE, &tbs);
    let mut cert = Vec::new();
    cert.extend_from_slice(&tbs);
    cert.extend_from_slice(&alg);
    let mut bit = vec![0x00]; // no unused bits
    bit.extend_from_slice(&proof_bytes);
    cert.extend_from_slice(&der::tlv(0x03, &bit));
    Ok(CertificateDer::from(der::tlv(der::TAG_SEQUENCE, &cert)))
}

/// The parsed view of an MTC: the certificate fields and the `MTCProof` from `signatureValue`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ParsedMtc {
    /// The `[0]` version field (full DER TLV), if present.
    pub version: Option<Vec<u8>>,
    /// serialNumber, which encodes `(log_number << 48) | index`.
    pub serial: u64,
    /// The issuer `Name` (full DER TLV).
    pub issuer_der: Vec<u8>,
    /// The validity (full DER TLV).
    pub validity_der: Vec<u8>,
    /// The subject `Name` (full DER TLV).
    pub subject_der: Vec<u8>,
    /// The subjectPublicKeyInfo (full DER TLV).
    pub spki_der: Vec<u8>,
    /// The `[3]` extensions field (full DER TLV), if present.
    pub extensions_der: Option<Vec<u8>>,
    /// The issuerUniqueID content (`[1] IMPLICIT`), if present.
    pub issuer_unique_id: Option<Vec<u8>>,
    /// The subjectUniqueID content (`[2] IMPLICIT`), if present.
    pub subject_unique_id: Option<Vec<u8>>,
    /// The `MTCProof` from the signatureValue.
    pub proof: MtcProof,
}

/// Parse a Certificate DER and extract the MTC parts. Fails unless both signature algorithm
/// fields are `id-alg-mtcProof` and the signatureValue decodes as an `MTCProof` (draft §6.2).
pub fn parse_mtc(cert_der: &[u8]) -> Result<ParsedMtc, MtcError> {
    let (cert_tlv, rest) = der::read_tlv(cert_der)?;
    if cert_tlv.tag != der::TAG_SEQUENCE || !rest.is_empty() {
        return Err(MtcError::InvalidCertificate);
    }
    let mut rest = cert_tlv.content;
    let (tbs_tlv, r) = der::read_tlv(rest)?;
    if tbs_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    rest = r;
    let (alg_tlv, r) = der::read_tlv(rest)?;
    if !is_alg_mtc_proof(&alg_tlv) {
        return Err(MtcError::InvalidCertificate);
    }
    rest = r;
    let (sig_tlv, r) = der::read_tlv(rest)?;
    if sig_tlv.tag != 0x03 || !r.is_empty() {
        return Err(MtcError::InvalidCertificate);
    }
    if sig_tlv.content.first() != Some(&0) {
        return Err(MtcError::InvalidCertificate); // unused-bits octet must be zero
    }
    let proof = MtcProof::decode(&sig_tlv.content[1..])?;

    // TBSCertificate fields.
    let mut tbs = tbs_tlv.content;
    let mut version: Option<Vec<u8>> = None;
    if let Ok((tlv, r)) = der::read_tlv(tbs)
        && tlv.tag == der::TAG_CTX_0
    {
        // [0] EXPLICIT Version: the content must be exactly one INTEGER TLV.
        let (inner, irest) = der::read_tlv(tlv.content)?;
        if inner.tag != 0x02 || !irest.is_empty() {
            return Err(MtcError::InvalidCertificate);
        }
        // DER omits the DEFAULT v1 (0), so a present version is v2 (1) or v3 (2), in one
        // content octet.
        if !matches!(inner.content, [1] | [2]) {
            return Err(MtcError::Malformed);
        }
        version = Some(der::tlv(der::TAG_CTX_0, tlv.content));
        tbs = r;
    }
    let (serial_tlv, r) = der::read_tlv(tbs)?;
    if serial_tlv.tag != 0x02 {
        return Err(MtcError::InvalidCertificate);
    }
    let serial = int_of(serial_tlv.content)?;
    tbs = r;
    let (tbs_alg, r) = der::read_tlv(tbs)?;
    if !is_alg_mtc_proof(&tbs_alg) {
        return Err(MtcError::InvalidCertificate);
    }
    tbs = r;
    let issuer_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let validity_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let subject_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let spki_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let mut extensions_der = None;
    let mut issuer_unique_id = None;
    let mut subject_unique_id = None;
    // The optional fields come in DER order: [1], [2], [3].
    while !tbs.is_empty() {
        let (tlv, r) = der::read_tlv(tbs)?;
        tbs = r;
        match tlv.tag {
            der::TAG_CTX_3 => {
                if extensions_der.is_some() {
                    return Err(MtcError::InvalidCertificate); // duplicate field
                }
                extensions_der = Some(der::tlv(der::TAG_CTX_3, tlv.content));
            }
            0x81 => {
                if issuer_unique_id.is_some() {
                    return Err(MtcError::InvalidCertificate); // duplicate field
                }
                if subject_unique_id.is_some() || extensions_der.is_some() {
                    return Err(MtcError::Malformed); // [1] after [2] or [3]
                }
                issuer_unique_id = Some(tlv.content.to_vec());
            }
            0x82 => {
                if subject_unique_id.is_some() {
                    return Err(MtcError::InvalidCertificate); // duplicate field
                }
                if extensions_der.is_some() {
                    return Err(MtcError::Malformed); // [2] after [3]
                }
                subject_unique_id = Some(tlv.content.to_vec());
            }
            _ => return Err(MtcError::InvalidCertificate),
        }
    }
    Ok(ParsedMtc {
        version,
        serial,
        issuer_der,
        validity_der,
        subject_der,
        spki_der,
        extensions_der,
        issuer_unique_id,
        subject_unique_id,
        proof,
    })
}

/// A trusted cosigner: its trust anchor ID (which pins key and algorithm) and its ML-DSA-65
/// public key (1952 bytes, as it stands in the cosigner's certificate).
#[derive(Clone, Debug)]
pub struct TrustedCosigner {
    /// The cosigner ID.
    pub id: TrustAnchorId,
    /// The ML-DSA-65 public key.
    pub public_key: Vec<u8>,
}

/// The relying party's trust configuration for one issuance log: the log ID and the trusted
/// cosigners with the quorum their cosignatures must reach (draft §7.3).
#[derive(Clone, Debug)]
pub struct TrustAnchors {
    /// The log ID (CA ID + `.0.` + log number, as a trust anchor ID).
    pub log_id: TrustAnchorId,
    /// The trusted cosigners.
    pub cosigners: Vec<TrustedCosigner>,
    /// How many trusted cosignatures a standalone certificate needs.
    pub quorum: usize,
}

impl TrustAnchors {
    /// Build the configuration; fails if `quorum` is 0 or exceeds the cosigner count.
    pub fn new(
        log_id: TrustAnchorId,
        cosigners: Vec<TrustedCosigner>,
        quorum: usize,
    ) -> Result<Self, MtcError> {
        if quorum == 0 || quorum > cosigners.len() {
            return Err(MtcError::InvalidConfig);
        }
        Ok(Self {
            log_id,
            cosigners,
            quorum,
        })
    }
}

/// What a verified standalone MTC proves: the subject, its public key, and the log position.
#[derive(Clone, Debug)]
pub struct VerifiedMtc {
    /// The subject `Name` (full DER TLV).
    pub subject_der: Vec<u8>,
    /// The subjectPublicKeyInfo (full DER TLV).
    pub spki_der: Vec<u8>,
    /// The serialNumber.
    pub serial: u64,
    /// The log number (top 16 bits of the serial).
    pub log_number: u16,
    /// The entry index (low 48 bits of the serial).
    pub index: u64,
}

/// Verify a standalone MTC against the trust configuration, draft §6–§7: parse, check the
/// algorithm and serial rule, reconstruct the log entry from the certificate, evaluate the
/// inclusion proof to the subtree hash, and verify the cosignatures over that subtree with
/// each trusted cosigner's key, requiring the quorum. Unrecognized cosigner IDs are
/// ignored (draft §7.2, incl. GREASE); an invalid cosignature from a trusted cosigner
/// simply does not count toward the quorum.
///
/// Per draft §7.2 (last paragraph) this replaces only the *signature verification* part of
/// X.509 path validation: the relying party MUST still perform the other checks, such as
/// checking the certificate's validity window (notBefore/notAfter) against the current
/// time and binding the subject name to the requested server name. This crate exposes the
/// parsed `validity_der`/`subject_der` for exactly that.
pub fn verify_standalone_mtc(
    cert_der: &[u8],
    anchors: &TrustAnchors,
) -> Result<VerifiedMtc, MtcError> {
    // The fields of `TrustAnchors` are public, so the quorum rule of `TrustAnchors::new`
    // is checked here as well: a quorum of 0 would accept a certificate without any
    // cosignature.
    if anchors.quorum == 0 || anchors.quorum > anchors.cosigners.len() {
        return Err(MtcError::InvalidConfig);
    }
    let parsed = parse_mtc(cert_der)?;
    let serial = parsed.serial;
    let log_number = (serial >> 48) as u16;
    if log_number == 0 {
        return Err(MtcError::InvalidCertificate); // draft §7.2 step 5: abort
    }
    let index = serial & crate::proof::MAX_SUBTREE_INDEX;
    // The log ID's last arc is the log number (log ID = caID . 0 . log_number, §5.2). The
    // arc can have any width; one above 65535 is no log number and does not match.
    let log_id_dotted = anchors.log_id.to_oid_dotted();
    let last_arc = log_id_dotted
        .rsplit('.')
        .next()
        .filter(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(MtcError::InvalidAnchor)?;
    if last_arc.parse::<u16>().ok() != Some(log_number) {
        return Err(MtcError::InvalidCertificate);
    }
    let proof = &parsed.proof;
    if !(proof.start <= index && index < proof.end) {
        return Err(MtcError::InvalidCertificate);
    }
    // The subtree must be a valid subtree (draft §4.1): start a multiple of
    // BIT_CEIL(end - start). The verifier does not know the log size, so pass u64::MAX
    // (start/end are uint48 on the wire and always fit).
    if !is_valid_subtree(proof.start, proof.end, u64::MAX) {
        return Err(MtcError::InvalidProof);
    }
    // Reconstruct the log entry from the certificate fields (draft §6.2/§7.2).
    let (spki_alg, _) = {
        let (spki_tlv, _) = der::read_tlv(&parsed.spki_der)?;
        if spki_tlv.tag != der::TAG_SEQUENCE {
            return Err(MtcError::InvalidCertificate);
        }
        let (alg, _) = der::read_tlv(spki_tlv.content)?;
        if alg.tag != der::TAG_SEQUENCE {
            return Err(MtcError::InvalidCertificate);
        }
        (der::tlv(der::TAG_SEQUENCE, alg.content), ())
    };
    let entry = TbsCertificateLogEntry {
        version: parsed.version.clone(),
        issuer: parsed.issuer_der.clone(),
        validity: parsed.validity_der.clone(),
        subject: parsed.subject_der.clone(),
        subject_public_key_algorithm: spki_alg,
        subject_public_key_info_hash: krypto::sha256(&parsed.spki_der).to_vec(),
        issuer_unique_id: parsed.issuer_unique_id.clone(),
        subject_unique_id: parsed.subject_unique_id.clone(),
        extensions: parsed.extensions_der.clone(),
    };
    let log_entry = MtcLogEntry {
        extensions: Vec::new(), // decoded from the proof blob below
        entry_type: MtcLogEntryType::TbsCert,
        tbs_cert_entry_data: entry.encode(),
    };
    // The proof's extensions blob is the log entry's extensions, verbatim (§6.2).
    let mut full = Vec::new();
    full.extend_from_slice(&(proof.extensions.len() as u16).to_be_bytes());
    full.extend_from_slice(&proof.extensions);
    full.extend_from_slice(&1u16.to_be_bytes());
    full.extend_from_slice(&log_entry.tbs_cert_entry_data);
    let log_entry = MtcLogEntry::decode(&full)?;
    let leaf = leaf_hash(&log_entry.encode()?);
    if proof.inclusion_proof.len() % 32 != 0 {
        return Err(MtcError::Malformed);
    }
    let hashes: Vec<Hash> = proof
        .inclusion_proof
        .chunks(HASH_LEN)
        .map(|c| <[u8; HASH_LEN]>::try_from(c).expect("length checked above"))
        .collect();
    let subtree_hash = evaluate_inclusion(&leaf, index, proof.start, proof.end, &hashes)?;
    // Verify the cosignatures over the subtree; count the valid ones from trusted
    // cosigners. Unrecognized cosigner IDs are ignored (draft §7.2, incl. GREASE); an
    // invalid cosignature from a trusted cosigner does not count but does not abort
    // either — the draft asks for a sufficient set of *valid* signatures.
    let log_origin = oid_name(&anchors.log_id);
    let mut trusted_seen = false;
    let mut trusted_verified = 0usize;
    for sig in &proof.signatures {
        let Some(cosigner) = anchors.cosigners.iter().find(|c| c.id == sig.cosigner_id) else {
            continue; // unrecognized cosigner: ignored
        };
        trusted_seen = true;
        let subtree = CosignedSubtree {
            cosigner_name: oid_name(&cosigner.id),
            timestamp: 0, // zero inside an MTCProof (§6.2)
            log_origin: log_origin.clone(),
            start: proof.start,
            end: proof.end,
            subtree_hash,
        };
        if verify_mldsa65(&cosigner.public_key, &subtree, &sig.signature).is_ok() {
            trusted_verified += 1;
        }
    }
    if trusted_verified < anchors.quorum {
        return Err(if trusted_seen {
            MtcError::QuorumNotMet
        } else {
            MtcError::UntrustedCosigner
        });
    }
    Ok(VerifiedMtc {
        subject_der: parsed.subject_der,
        spki_der: parsed.spki_der,
        serial,
        log_number,
        index,
    })
}

/// The DER of the `id-alg-mtcProof` AlgorithmIdentifier (parameters omitted, §6.2).
fn alg_mtc_proof_der() -> Vec<u8> {
    // 1.3.6.1.5.5.7.6.67: first two arcs combine to 40*1+3 = 43 = 0x2b.
    let content = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];
    der::tlv(der::TAG_SEQUENCE, &der::tlv(0x06, &content))
}

/// Whether an AlgorithmIdentifier TLV is exactly the DER of `id-alg-mtcProof` with
/// parameters omitted (§6.2). `der::read_tlv` accepts only minimal lengths, so the TLV
/// re-encodes to the bytes it was read from, and the comparison is byte for byte.
fn is_alg_mtc_proof(alg: &der::Tlv<'_>) -> bool {
    der::tlv(alg.tag, alg.content) == alg_mtc_proof_der()
}

/// Encode a non-negative INTEGER's content octets (leading zero when the high bit is set).
fn int_der(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        bytes.push((value & 0xff) as u8);
        value >>= 8;
        if value == 0 {
            break;
        }
    }
    bytes.reverse();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    bytes
}

/// Decode an INTEGER's content octets to u64; fails on negative or overlong.
fn int_of(content: &[u8]) -> Result<u64, MtcError> {
    // DER INTEGER, non-negative and fitting u64: the content is not empty, and its first
    // octet has the high bit clear. A leading zero octet is minimal only before an octet
    // with the high bit set. The value fits u64 in at most 8 octets after that leading
    // zero, so 9 content octets only with it (a value from 2^63 to 2^64-1). Draft §7.2
    // step 3 aborts on serials greater than 2^64-1.
    if content.is_empty() || content[0] & 0x80 != 0 {
        return Err(MtcError::Malformed); // empty or negative
    }
    let magnitude = if content.len() > 1 && content[0] == 0 {
        if content[1] & 0x80 == 0 {
            // non-minimal: a leading zero octet before an octet without the high bit
            return Err(MtcError::Malformed);
        }
        &content[1..]
    } else {
        content
    };
    if magnitude.len() > 8 {
        return Err(MtcError::Malformed); // value >= 2^64
    }
    let mut value = 0u64;
    for &b in magnitude {
        value = (value << 8) | u64::from(b);
    }
    Ok(value)
}

fn read_tlv_field(rest: &mut &[u8], tag: u8) -> Result<Vec<u8>, MtcError> {
    let (tlv, r) = der::read_tlv(rest)?;
    if tlv.tag != tag {
        return Err(MtcError::Malformed);
    }
    *rest = r;
    Ok(der::tlv(tag, tlv.content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cosign::sign_mldsa65;
    use crate::tree::MerkleTree;

    fn dn(cn: &str) -> Vec<u8> {
        // SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String cn } } }
        let cn_tlv = der::tlv(0x0c, cn.as_bytes());
        let oid = der::tlv(0x06, &[0x55, 0x04, 0x03]);
        let attr = der::tlv(0x30, &[&oid[..], &cn_tlv[..]].concat());
        let set = der::tlv(0x31, &attr);
        der::tlv(0x30, &set)
    }

    fn validity() -> Vec<u8> {
        // Validity ::= SEQUENCE { UTCTime, UTCTime }
        let t = der::tlv(0x17, b"260101000000Z");
        der::tlv(0x30, &[&t[..], &t[..]].concat())
    }

    struct Fixture {
        cert: CertificateDer<'static>,
        anchors: TrustAnchors,
        log_id: TrustAnchorId,
    }

    fn fixture() -> Fixture {
        fixture_with_log_number(1)
    }

    /// The fixture, issued from log `log_number`: the serial and the log ID's last arc
    /// carry that number.
    fn fixture_with_log_number(log_number: u16) -> Fixture {
        let mut tree = MerkleTree::new();
        let (cosigner_key, cosigner_pub) = krypto::sign::mldsa65_keypair().unwrap();
        let ca_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
        let log_id =
            TrustAnchorId::from_oid_dotted(&format!("{}.0.{log_number}", ca_id.to_oid_dotted()))
                .unwrap();
        let cosigner_id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();

        // The subjectPublicKeyInfo, shared by the log entry (hashed) and the certificate.
        let spki_der = {
            let alg = der::tlv(
                0x30,
                &der::tlv(
                    0x06,
                    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x0d, 0x01, 0x01],
                ),
            );
            let key = der::tlv(0x03, &[0, 1, 2, 3]);
            let mut inner = alg;
            inner.extend_from_slice(&key);
            der::tlv(0x30, &inner)
        };
        // One log entry: a tbs_cert_entry with minimal fields.
        let entry_tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]), // v3, same as the certificate
            issuer: dn("Test MTC CA"),
            validity: validity(),
            subject: dn("example.test"),
            subject_public_key_algorithm: der::tlv(
                0x30,
                &der::tlv(
                    0x06,
                    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x0d, 0x01, 0x01],
                ),
            ),
            subject_public_key_info_hash: krypto::sha256(&spki_der).to_vec(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };
        let log_entry = MtcLogEntry {
            extensions: vec![],
            entry_type: MtcLogEntryType::TbsCert,
            tbs_cert_entry_data: entry_tbs.encode(),
        };
        tree.append(&log_entry.encode().unwrap());

        let n = tree.tree_size();
        let index = 0u64;
        let proof_hashes = tree.inclusion_proof(index, 0, n).unwrap();
        let mut inclusion_proof = Vec::new();
        for h in &proof_hashes {
            inclusion_proof.extend_from_slice(h);
        }
        let subtree_hash = tree.mth(0, n).unwrap();
        let subtree = CosignedSubtree {
            cosigner_name: oid_name(&cosigner_id),
            timestamp: 0,
            log_origin: oid_name(&log_id),
            start: 0,
            end: n,
            subtree_hash,
        };
        let sig = sign_mldsa65(&cosigner_key, &subtree).unwrap();
        let params = MtcCertParams {
            log_number,
            index,
            issuer_der: dn("Test MTC CA"),
            validity_der: validity(),
            subject_der: dn("example.test"),
            spki_der: spki_der.clone(),
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: 0,
            subtree_end: n,
            inclusion_proof,
            cosignatures: vec![Cosignature {
                cosigner_id: cosigner_id.clone(),
                signature: sig,
            }],
        };
        let cert = build_standalone_cert(&params).unwrap();
        let anchors = TrustAnchors::new(
            log_id.clone(),
            vec![TrustedCosigner {
                id: cosigner_id,
                public_key: cosigner_pub,
            }],
            1,
        )
        .unwrap();
        Fixture {
            cert,
            anchors,
            log_id,
        }
    }

    #[test]
    fn build_parse_verify_roundtrip() {
        let f = fixture();
        let parsed = parse_mtc(&f.cert).unwrap();
        assert_eq!(parsed.proof.start, 0);
        let verified = verify_standalone_mtc(&f.cert, &f.anchors).unwrap();
        assert_eq!(verified.log_number, 1);
        assert_eq!(verified.index, 0);
        assert_eq!(verified.subject_der, dn("example.test"));
    }

    #[test]
    fn wrong_cosigner_key_fails() {
        let f = fixture();
        let (_k, other_pub) = krypto::sign::mldsa65_keypair().unwrap();
        let cosigner_id = f.anchors.cosigners[0].id.clone();
        let anchors = TrustAnchors::new(
            f.log_id.clone(),
            vec![TrustedCosigner {
                id: cosigner_id,
                public_key: other_pub,
            }],
            1,
        )
        .unwrap();
        // The wrong key makes the cosignature invalid; it does not count toward the
        // quorum (draft §7.2 step 12), so with quorum 1 the result is QuorumNotMet.
        assert!(matches!(
            verify_standalone_mtc(&f.cert, &anchors),
            Err(MtcError::QuorumNotMet)
        ));
    }

    #[test]
    fn quorum_not_met_fails() {
        let f = fixture();
        let anchors = TrustAnchors::new(
            f.log_id.clone(),
            f.anchors.cosigners.clone(),
            2, // only one cosigner configured
        );
        assert!(matches!(anchors, Err(MtcError::InvalidConfig))); // constructor rejects quorum > count
    }

    #[test]
    fn tampered_cert_fails() {
        let f = fixture();
        let mut der_bytes = f.cert.as_ref().to_vec();
        let last = der_bytes.len() - 1;
        der_bytes[last] ^= 1; // flip a bit inside the MTCProof
        assert!(verify_standalone_mtc(&der_bytes, &f.anchors).is_err());
    }

    #[test]
    fn empty_oid_in_alg_is_rejected_not_panic() {
        // A certificate whose signatureAlgorithm carries an empty
        // OID (06 00) must be a clean error, never a panic.
        let blob: &[u8] = &[
            0x30, 0x09, 0x30, 0x00, 0x30, 0x02, 0x06, 0x00, 0x03, 0x01, 0x00,
        ];
        assert!(parse_mtc(blob).is_err());
        assert!(
            verify_standalone_mtc(
                blob,
                &TrustAnchors::new(
                    TrustAnchorId::from_oid_dotted("32473.100.0.1").unwrap(),
                    vec![TrustedCosigner {
                        id: TrustAnchorId::from_oid_dotted("32473.1").unwrap(),
                        public_key: vec![0u8; 1952],
                    }],
                    1,
                )
                .unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn oversized_or_nonminimal_serial_rejected() {
        // 9 content octets (value >= 2^64) and non-minimal INTEGERs
        // must fail, not truncate.
        let nine = [0x01u8, 0, 0, 0, 0, 0, 0, 0x05, 0x2a];
        assert!(int_of(&nine).is_err());
        assert!(int_of(&[0x00, 0x05]).is_err());
        assert_eq!(int_of(&[0x05]).unwrap(), 5);
        assert_eq!(int_of(&[0x01, 0x00]).unwrap(), 256);
    }

    #[test]
    fn log_number_zero_rejected_in_verify_and_build() {
        // Draft §7.2 step 5 — log_number 0 aborts. Rebuild a well-formed MTC
        // from the fixture's parsed parts, but with serialNumber = 5 (log_number 0).
        let f = fixture();
        let parsed = parse_mtc(f.cert.as_ref()).unwrap();
        let proof_bytes = parsed.proof.encode().unwrap();
        let alg = alg_mtc_proof_der();
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der::tlv(der::TAG_CTX_0, &der::tlv(0x02, &[2])));
        tbs.extend_from_slice(&der::tlv(0x02, &[5])); // serial 5: log_number = 0
        tbs.extend_from_slice(&alg);
        tbs.extend_from_slice(&parsed.issuer_der);
        tbs.extend_from_slice(&parsed.validity_der);
        tbs.extend_from_slice(&parsed.subject_der);
        tbs.extend_from_slice(&parsed.spki_der);
        let tbs = der::tlv(der::TAG_SEQUENCE, &tbs);
        let mut cert = Vec::new();
        cert.extend_from_slice(&tbs);
        cert.extend_from_slice(&alg);
        let mut bit = vec![0x00];
        bit.extend_from_slice(&proof_bytes);
        cert.extend_from_slice(&der::tlv(0x03, &bit));
        let cert = der::tlv(der::TAG_SEQUENCE, &cert);
        assert!(matches!(
            verify_standalone_mtc(&cert, &f.anchors),
            Err(MtcError::InvalidCertificate)
        ));
        // build-side: log_number 0 is refused
        let mut params = MtcCertParams {
            log_number: 0,
            index: 0,
            issuer_der: dn("x"),
            validity_der: validity(),
            subject_der: dn("y"),
            spki_der: vec![0x30, 0x00],
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: 0,
            subtree_end: 1,
            inclusion_proof: vec![],
            cosignatures: vec![],
        };
        assert!(build_standalone_cert(&params).is_err());
        // Index outside the subtree is refused at build time
        params.log_number = 1;
        params.subtree_end = 0; // now index 0 is not < end
        assert!(build_standalone_cert(&params).is_err());
    }

    #[test]
    fn unique_ids_are_carried_into_the_log_entry() {
        // The issuerUniqueID/subjectUniqueID in the certificate are part of the
        // reconstructed log entry, so a cert with uniqueIDs verifies only if the logged
        // entry had the same ones. Here: the fixture cert has no uniqueIDs; parse gives
        // both fields as None, and the cert verifies.
        let f = fixture();
        // The fixture cert has no uniqueIDs; parse must carry the fields through as None,
        // and verify still succeeds (regression for the fields being dropped silently).
        let parsed = parse_mtc(f.cert.as_ref()).unwrap();
        assert!(parsed.issuer_unique_id.is_none() && parsed.subject_unique_id.is_none());
        assert!(verify_standalone_mtc(f.cert.as_ref(), &f.anchors).is_ok());
    }

    #[test]
    fn invalid_trusted_cosignature_does_not_abort_when_quorum_met() {
        // Two trusted cosigners, one valid + one garbage cosignature: quorum 1
        // verifies (garbage simply does not count), quorum 2 fails with QuorumNotMet.
        let spki_der = {
            let alg = der::tlv(
                0x30,
                &der::tlv(
                    0x06,
                    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x0d, 0x01, 0x01],
                ),
            );
            let key = der::tlv(0x03, &[0, 1, 2, 3]);
            let mut inner = alg.clone();
            inner.extend_from_slice(&key);
            der::tlv(0x30, &inner)
        };
        let entry_tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]),
            issuer: dn("Test MTC CA"),
            validity: validity(),
            subject: dn("example.test"),
            subject_public_key_algorithm: der::tlv(
                0x30,
                &der::tlv(
                    0x06,
                    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x0d, 0x01, 0x01],
                ),
            ),
            subject_public_key_info_hash: krypto::sha256(&spki_der).to_vec(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };
        let mut tree = MerkleTree::new();
        tree.append(
            &MtcLogEntry {
                extensions: vec![],
                entry_type: MtcLogEntryType::TbsCert,
                tbs_cert_entry_data: entry_tbs.encode(),
            }
            .encode()
            .unwrap(),
        );
        let n = tree.tree_size();
        let subtree_hash = tree.mth(0, n).unwrap();
        let ca_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
        let log_id =
            TrustAnchorId::from_oid_dotted(&format!("{}.0.1", ca_id.to_oid_dotted())).unwrap();
        let c1 = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        let c2 = TrustAnchorId::from_oid_dotted("32473.2").unwrap();
        let (k1, pub1) = krypto::sign::mldsa65_keypair().unwrap();
        let (k2, pub2) = krypto::sign::mldsa65_keypair().unwrap();
        let mk = |id: &TrustAnchorId, key: &krypto::SecretBuf| {
            let st = CosignedSubtree {
                cosigner_name: crate::cosign::oid_name(id),
                timestamp: 0,
                log_origin: crate::cosign::oid_name(&log_id),
                start: 0,
                end: n,
                subtree_hash,
            };
            Cosignature {
                cosigner_id: id.clone(),
                signature: sign_mldsa65(key, &st).unwrap(),
            }
        };
        let mut garbage = mk(&c2, &k2);
        garbage.signature[0] ^= 0xff;
        let params = MtcCertParams {
            log_number: 1,
            index: 0,
            issuer_der: dn("Test MTC CA"),
            validity_der: validity(),
            subject_der: dn("example.test"),
            spki_der: spki_der.clone(),
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: 0,
            subtree_end: n,
            inclusion_proof: vec![], // index 0 in [0, 1): empty proof
            cosignatures: vec![mk(&c1, &k1), garbage],
        };
        let cert = build_standalone_cert(&params).unwrap();
        let cosigners = vec![
            TrustedCosigner {
                id: c1.clone(),
                public_key: pub1,
            },
            TrustedCosigner {
                id: c2.clone(),
                public_key: pub2,
            },
        ];
        let q1 = TrustAnchors::new(log_id.clone(), cosigners.clone(), 1).unwrap();
        assert!(verify_standalone_mtc(&cert, &q1).is_ok());
        let q2 = TrustAnchors::new(log_id, cosigners, 2).unwrap();
        assert!(matches!(
            verify_standalone_mtc(&cert, &q2),
            Err(MtcError::QuorumNotMet)
        ));
    }

    #[test]
    fn no_trusted_cosigner_id_yields_untrusted_cosigner() {
        // A proof whose cosignatures all carry unknown IDs -> UntrustedCosigner.
        let f = fixture();
        let mut p = parse_mtc(f.cert.as_ref()).unwrap().proof;
        p.signatures.clear();
        let unknown = TrustAnchorId::from_oid_dotted("32473.99").unwrap();
        p.signatures.push(Cosignature {
            cosigner_id: unknown,
            signature: vec![0xaa; 3309],
        });
        // re-encode the proof into the cert's signatureValue is complex; instead verify
        // the quorum logic through a rebuilt cert:
        let mut params = MtcCertParams {
            log_number: 1,
            index: 0,
            issuer_der: dn("Test MTC CA"),
            validity_der: validity(),
            subject_der: dn("example.test"),
            spki_der: parse_mtc(f.cert.as_ref()).unwrap().spki_der,
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: 0,
            subtree_end: 1,
            inclusion_proof: vec![],
            cosignatures: p.signatures,
        };
        let cert = build_standalone_cert(&params).unwrap();
        assert!(matches!(
            verify_standalone_mtc(&cert, &f.anchors),
            Err(MtcError::UntrustedCosigner)
        ));
        let _ = &mut params;
    }

    #[test]
    fn misaligned_subtree_rejected() {
        // [1, 3) is not a valid subtree (1 is not a multiple of BIT_CEIL(2)=2).
        assert!(!is_valid_subtree(1, 3, u64::MAX));
        assert!(is_valid_subtree(0, 2, u64::MAX));
        assert!(is_valid_subtree(2, 4, u64::MAX));
    }

    #[test]
    fn wrong_algorithm_rejected() {
        // Flip the last arc of the id-alg-mtcProof OID inside the built certificate:
        // 06 08 2b 06 01 05 05 07 06 43  ->  ... 44
        let f = fixture();
        let mut der_bytes = f.cert.as_ref().to_vec();
        let needle: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];
        let at = der_bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("alg OID present");
        der_bytes[at + needle.len() - 1] = 0x44;
        assert!(parse_mtc(&der_bytes).is_err());
    }

    /// A certificate re-encoded from parsed parts, with the given `[0]` version TLV (empty
    /// for none), TBS signature algorithm, optional TBS fields after the
    /// subjectPublicKeyInfo, and outer signatureAlgorithm.
    fn rebuild_cert(
        parsed: &ParsedMtc,
        version: &[u8],
        tbs_alg: &[u8],
        optional_fields: &[u8],
        outer_alg: &[u8],
    ) -> Vec<u8> {
        let mut tbs = version.to_vec();
        tbs.extend_from_slice(&der::tlv(0x02, &int_der(parsed.serial)));
        tbs.extend_from_slice(tbs_alg);
        tbs.extend_from_slice(&parsed.issuer_der);
        tbs.extend_from_slice(&parsed.validity_der);
        tbs.extend_from_slice(&parsed.subject_der);
        tbs.extend_from_slice(&parsed.spki_der);
        tbs.extend_from_slice(optional_fields);
        let mut cert = der::tlv(der::TAG_SEQUENCE, &tbs);
        cert.extend_from_slice(outer_alg);
        let mut bit = vec![0x00];
        bit.extend_from_slice(&parsed.proof.encode().unwrap());
        cert.extend_from_slice(&der::tlv(0x03, &bit));
        der::tlv(der::TAG_SEQUENCE, &cert)
    }

    const VERSION_V3: [u8; 5] = [0xa0, 0x03, 0x02, 0x01, 0x02];

    #[test]
    fn unterminated_oid_in_alg_is_rejected_not_panic() {
        // OID content 80 and 81 82: no octet ends a subidentifier.
        let blobs: [&[u8]; 2] = [
            &[0x30, 0x07, 0x30, 0x00, 0x30, 0x03, 0x06, 0x01, 0x80],
            &[0x30, 0x08, 0x30, 0x00, 0x30, 0x04, 0x06, 0x02, 0x81, 0x82],
        ];
        let anchors = TrustAnchors::new(
            TrustAnchorId::from_oid_dotted("32473.100.0.1").unwrap(),
            vec![TrustedCosigner {
                id: TrustAnchorId::from_oid_dotted("32473.1").unwrap(),
                public_key: vec![0u8; 1952],
            }],
            1,
        )
        .unwrap();
        for blob in blobs {
            assert!(matches!(parse_mtc(blob), Err(MtcError::InvalidCertificate)));
            assert!(matches!(
                verify_standalone_mtc(blob, &anchors),
                Err(MtcError::InvalidCertificate)
            ));
        }
    }

    #[test]
    fn non_der_alg_oid_rejected_in_both_positions() {
        let f = fixture();
        let parsed = parse_mtc(f.cert.as_ref()).unwrap();
        let alg = alg_mtc_proof_der();
        // The re-encoding with the DER algorithm is the fixture certificate itself.
        assert_eq!(
            rebuild_cert(&parsed, &VERSION_V3, &alg, &[], &alg),
            f.cert.as_ref()
        );
        let non_der_oids: [&[u8]; 3] = [
            // unterminated tail after the OID
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43, 0x80],
            // non-minimal 0x80 group
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x80, 0x43],
            // subidentifier wider than 64 bits
            &[
                0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
                0x80, 0x80, 0x43,
            ],
        ];
        for oid in non_der_oids {
            let bad = der::tlv(der::TAG_SEQUENCE, &der::tlv(0x06, oid));
            let outer = rebuild_cert(&parsed, &VERSION_V3, &alg, &[], &bad);
            assert!(matches!(
                parse_mtc(&outer),
                Err(MtcError::InvalidCertificate)
            ));
            let tbs = rebuild_cert(&parsed, &VERSION_V3, &bad, &[], &alg);
            assert!(matches!(parse_mtc(&tbs), Err(MtcError::InvalidCertificate)));
        }
    }

    #[test]
    fn quorum_out_of_range_in_struct_literal_rejected() {
        let f = fixture();
        let zero = TrustAnchors {
            quorum: 0,
            ..f.anchors.clone()
        };
        let above = TrustAnchors {
            quorum: f.anchors.cosigners.len() + 1,
            ..f.anchors.clone()
        };
        for anchors in [&zero, &above] {
            assert!(matches!(
                verify_standalone_mtc(f.cert.as_ref(), anchors),
                Err(MtcError::InvalidConfig)
            ));
            // Checked before the certificate bytes are read.
            assert!(matches!(
                verify_standalone_mtc(&[], anchors),
                Err(MtcError::InvalidConfig)
            ));
        }
    }

    #[test]
    fn serial_from_2_pow_63_accepted() {
        assert_eq!(
            int_of(&[0x00, 0x80, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            1u64 << 63
        );
        assert_eq!(
            int_of(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap(),
            u64::MAX
        );
        // A leading 01 (value >= 2^64), and a leading 00 before an octet without the high
        // bit (non-minimal).
        assert!(int_of(&[0x01, 0x80, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(int_of(&[0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        for log_number in [0x8000u16, 0xffff] {
            let f = fixture_with_log_number(log_number);
            let verified = verify_standalone_mtc(f.cert.as_ref(), &f.anchors).unwrap();
            assert_eq!(verified.log_number, log_number);
            assert_eq!(verified.serial, u64::from(log_number) << 48);
        }
    }

    #[test]
    fn serial_with_leading_zero_octet_below_9_octets_accepted() {
        assert_eq!(int_of(&[0x00, 0x80]).unwrap(), 128);
        assert!(int_of(&[0x00, 0x7f]).is_err());
        for log_number in [0x80u16, 0xff] {
            let f = fixture_with_log_number(log_number);
            let verified = verify_standalone_mtc(f.cert.as_ref(), &f.anchors).unwrap();
            assert_eq!(verified.log_number, log_number);
            assert_eq!(verified.serial, u64::from(log_number) << 48);
        }
    }

    #[test]
    fn tbs_optional_fields_out_of_der_order_rejected() {
        let f = fixture();
        let parsed = parse_mtc(f.cert.as_ref()).unwrap();
        let alg = alg_mtc_proof_der();
        let issuer_uid = der::tlv(0x81, &[0x00, 0x01]);
        let subject_uid = der::tlv(0x82, &[0x00, 0x02]);
        let extensions = der::tlv(der::TAG_CTX_3, &der::tlv(der::TAG_SEQUENCE, &[]));
        let in_order = [&issuer_uid[..], &subject_uid[..], &extensions[..]].concat();
        let cert = rebuild_cert(&parsed, &VERSION_V3, &alg, &in_order, &alg);
        assert!(parse_mtc(&cert).is_ok());
        // [3] before [1].
        let out_of_order = [&extensions[..], &issuer_uid[..]].concat();
        let cert = rebuild_cert(&parsed, &VERSION_V3, &alg, &out_of_order, &alg);
        assert!(matches!(parse_mtc(&cert), Err(MtcError::Malformed)));
    }

    #[test]
    fn tbs_version_other_than_v2_or_v3_rejected() {
        let f = fixture();
        let parsed = parse_mtc(f.cert.as_ref()).unwrap();
        let alg = alg_mtc_proof_der();
        let bad_versions: [&[u8]; 3] = [
            &[0xa0, 0x02, 0x02, 0x00],             // empty INTEGER
            &[0xa0, 0x04, 0x02, 0x02, 0x00, 0x02], // non-minimal INTEGER
            &[0xa0, 0x03, 0x02, 0x01, 0x00],       // explicit DEFAULT v1
        ];
        for version in bad_versions {
            let cert = rebuild_cert(&parsed, version, &alg, &[], &alg);
            assert!(matches!(parse_mtc(&cert), Err(MtcError::Malformed)));
        }
    }

    #[test]
    fn log_id_last_arc_wider_than_64_bits_does_not_match_log_number() {
        // The fixture is issued from log 1; this log ID's last arc is 2^64 + 1, which a
        // 64-bit accumulator would read as 1.
        let f = fixture();
        let log_id = TrustAnchorId::from_binary(&[
            0x81, 0xfd, 0x59, 0x64, 0x00, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
            0x01,
        ])
        .unwrap();
        assert_eq!(log_id.to_oid_dotted(), "32473.100.0.18446744073709551617");
        let anchors = TrustAnchors::new(log_id, f.anchors.cosigners.clone(), 1).unwrap();
        assert!(matches!(
            verify_standalone_mtc(f.cert.as_ref(), &anchors),
            Err(MtcError::InvalidCertificate)
        ));
    }
}
