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
use crate::tree::{Hash, evaluate_inclusion, leaf_hash};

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
    if alg_tlv.tag != der::TAG_SEQUENCE || oid_of(alg_tlv.content)? != ID_ALG_MTC_PROOF_OID {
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
    if tbs_alg.tag != der::TAG_SEQUENCE || oid_of(tbs_alg.content)? != ID_ALG_MTC_PROOF_OID {
        return Err(MtcError::InvalidCertificate);
    }
    tbs = r;
    let issuer_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let validity_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let subject_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let spki_der = read_tlv_field(&mut tbs, der::TAG_SEQUENCE)?;
    let mut extensions_der = None;
    while !tbs.is_empty() {
        let (tlv, r) = der::read_tlv(tbs)?;
        tbs = r;
        match tlv.tag {
            der::TAG_CTX_3 => extensions_der = Some(der::tlv(der::TAG_CTX_3, tlv.content)),
            0x81 | 0x82 => {} // uniqueIDs: must match the log entry, carried there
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
            return Err(MtcError::QuorumNotMet);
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
/// each trusted cosigner's key, requiring the quorum.
pub fn verify_standalone_mtc(
    cert_der: &[u8],
    anchors: &TrustAnchors,
) -> Result<VerifiedMtc, MtcError> {
    let parsed = parse_mtc(cert_der)?;
    let serial = parsed.serial;
    let log_number = (serial >> 48) as u16;
    let index = serial & crate::proof::MAX_SUBTREE_INDEX;
    // The log ID's last arc is the log number (log ID = caID . 0 . log_number, §5.2).
    let log_number_from_id: u64 = anchors
        .log_id
        .to_oid_dotted()
        .rsplit('.')
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(MtcError::InvalidAnchor)?;
    if u64::from(log_number) != log_number_from_id {
        return Err(MtcError::InvalidCertificate);
    }
    let proof = &parsed.proof;
    if !(proof.start <= index && index < proof.end) {
        return Err(MtcError::InvalidCertificate);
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
        issuer_unique_id: None,
        subject_unique_id: None,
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
    // Verify the cosignatures over the subtree; count the trusted ones.
    let log_origin = oid_name(&anchors.log_id);
    let mut trusted_verified = 0usize;
    for sig in &proof.signatures {
        let Some(cosigner) = anchors.cosigners.iter().find(|c| c.id == sig.cosigner_id) else {
            continue; // not trusted: ignored, but must not be the only ones
        };
        let subtree = CosignedSubtree {
            cosigner_name: oid_name(&cosigner.id),
            timestamp: 0, // zero inside an MTCProof (§6.2)
            log_origin: log_origin.clone(),
            start: proof.start,
            end: proof.end,
            subtree_hash,
        };
        verify_mldsa65(&cosigner.public_key, &subtree, &sig.signature)?;
        trusted_verified += 1;
    }
    if trusted_verified < anchors.quorum {
        return Err(MtcError::QuorumNotMet);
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

/// Decode an AlgorithmIdentifier's content to its dotted OID.
fn oid_of(alg_content: &[u8]) -> Result<String, MtcError> {
    let (oid_tlv, rest) = der::read_tlv(alg_content)?;
    if oid_tlv.tag != 0x06 || !rest.is_empty() {
        return Err(MtcError::Malformed);
    }
    Ok(oid_dotted(oid_tlv.content))
}

/// The dotted decimal of an ABSOLUTE OID from its content octets.
fn oid_dotted(content: &[u8]) -> String {
    let first = content[0];
    let mut arcs = vec![u64::from(first / 40), u64::from(first % 40)];
    let mut value = 0u64;
    for &b in &content[1..] {
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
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
    if content.is_empty() || content.len() > 9 || content[0] & 0x80 != 0 {
        return Err(MtcError::Malformed);
    }
    let mut value = 0u64;
    for &b in content {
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
        let mut tree = MerkleTree::new();
        let (cosigner_key, cosigner_pub) = krypto::sign::mldsa65_keypair().unwrap();
        let ca_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
        let log_id =
            TrustAnchorId::from_oid_dotted(&format!("{}.0.1", ca_id.to_oid_dotted())).unwrap();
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
            log_number: 1,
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
        assert!(matches!(
            verify_standalone_mtc(&f.cert, &anchors),
            Err(MtcError::BadCosignature)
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
        assert!(anchors.is_err()); // constructor rejects quorum > count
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
}
