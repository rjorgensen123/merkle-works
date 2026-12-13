// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(test)]
use rustls_pki_types::CertificateDer;

use super::anchor::TrustAnchorId;
use super::cosign::{CosignedSubtree, oid_name, verify_mldsa65};
use super::der;
use super::entry::{MtcLogEntry, MtcLogEntryType, TbsCertificateLogEntry};
use super::error::MtcError;
#[cfg(test)]
use super::proof::Cosignature;
use super::proof::MtcProof;
use super::sha256;
use super::tree::{Hash, evaluate_inclusion, leaf_hash};

const HASH_LEN: usize = 32;

pub const ID_ALG_MTC_PROOF_OID: &str = "1.3.6.1.5.5.7.6.67";

#[derive(Clone, Debug)]
pub struct ParsedMtc {
    pub version: Option<Vec<u8>>,
    pub serial: u64,
    pub issuer_der: Vec<u8>,
    pub validity_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub issuer_unique_id: Option<Vec<u8>>,
    pub subject_unique_id: Option<Vec<u8>>,
    pub extensions_der: Option<Vec<u8>>,
    pub proof: MtcProof,
}

#[derive(Clone, Debug)]
pub struct InspectedMtc {
    pub parsed: ParsedMtc,
    pub log_number: u16,
    pub index: u64,
    pub spki_alg_oid: String,
    pub spki_hash: Hash,
    pub leaf_hash: Hash,
    pub subtree_hash: Hash,
    pub inclusion_proof_hashes: usize,
}

#[derive(Clone, Debug)]
pub struct TrustedCosigner {
    pub id: TrustAnchorId,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct TrustAnchors {
    pub log_id: TrustAnchorId,
    pub cosigners: Vec<TrustedCosigner>,
    pub quorum: usize,
}

impl TrustAnchors {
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

#[derive(Clone, Debug)]
pub struct VerifiedMtc {
    pub inspected: InspectedMtc,
    pub verified_cosigners: Vec<TrustAnchorId>,
}

/// Extract `(algorithm_oid, raw_public_key_bytes)` from a DER `SubjectPublicKeyInfo` SEQUENCE TLV.
pub fn parse_spki(spki_der: &[u8]) -> Result<(String, Vec<u8>), MtcError> {
    let (spki_tlv, rest) = der::read_tlv(spki_der)?;
    if spki_tlv.tag != der::TAG_SEQUENCE || !rest.is_empty() {
        return Err(MtcError::InvalidCertificate);
    }
    let (alg_tlv, after_alg) = der::read_tlv(spki_tlv.content)?;
    if alg_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    let (oid_tlv, _) = der::read_tlv(alg_tlv.content)?;
    if oid_tlv.tag != 0x06 {
        return Err(MtcError::InvalidCertificate);
    }
    let oid = der::oid_dotted(oid_tlv.content)?;
    let (pk_bits, tail) = der::read_tlv(after_alg)?;
    if pk_bits.tag != 0x03 || !tail.is_empty() || pk_bits.content.first() != Some(&0) {
        return Err(MtcError::InvalidCertificate);
    }
    Ok((oid, pk_bits.content[1..].to_vec()))
}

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
        return Err(MtcError::InvalidCertificate);
    }
    let proof = MtcProof::decode(&sig_tlv.content[1..])?;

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
    let mut issuer_unique_id = None;
    let mut subject_unique_id = None;
    let mut extensions_der = None;
    while !tbs.is_empty() {
        let (tlv, r) = der::read_tlv(tbs)?;
        tbs = r;
        match tlv.tag {
            der::TAG_CTX_3 => extensions_der = Some(der::tlv(der::TAG_CTX_3, tlv.content)),
            der::TAG_CTX_1_IMPLICIT => issuer_unique_id = Some(tlv.content.to_vec()),
            der::TAG_CTX_2_IMPLICIT => subject_unique_id = Some(tlv.content.to_vec()),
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
        issuer_unique_id,
        subject_unique_id,
        extensions_der,
        proof,
    })
}

/// Parse an MTC, reconstruct its `MTCLogEntry`, and evaluate its Merkle inclusion proof to the
/// subtree hash (without yet checking cosignatures against trust anchors).
pub fn inspect_mtc(cert_der: &[u8]) -> Result<InspectedMtc, MtcError> {
    let parsed = parse_mtc(cert_der)?;
    let serial = parsed.serial;
    let log_number = (serial >> 48) as u16;
    let index = serial & super::proof::MAX_SUBTREE_INDEX;
    let proof = &parsed.proof;
    if !(proof.start <= index && index < proof.end) {
        return Err(MtcError::InvalidCertificate);
    }
    let (spki_alg_oid, _) = parse_spki(&parsed.spki_der)?;
    let spki_alg = {
        let (spki_tlv, _) = der::read_tlv(&parsed.spki_der)?;
        let (alg, _) = der::read_tlv(spki_tlv.content)?;
        der::tlv(der::TAG_SEQUENCE, alg.content)
    };
    let spki_hash = sha256(&parsed.spki_der);
    let entry = TbsCertificateLogEntry {
        version: parsed.version.clone(),
        issuer: parsed.issuer_der.clone(),
        validity: parsed.validity_der.clone(),
        subject: parsed.subject_der.clone(),
        subject_public_key_algorithm: spki_alg,
        subject_public_key_info_hash: spki_hash.to_vec(),
        issuer_unique_id: parsed.issuer_unique_id.clone(),
        subject_unique_id: parsed.subject_unique_id.clone(),
        extensions: parsed.extensions_der.clone(),
    };
    let log_entry = MtcLogEntry {
        extensions: Vec::new(),
        entry_type: MtcLogEntryType::TbsCert,
        tbs_cert_entry_data: entry.encode(),
    };
    let mut full = Vec::new();
    full.extend_from_slice(&(proof.extensions.len() as u16).to_be_bytes());
    full.extend_from_slice(&proof.extensions);
    full.extend_from_slice(&1u16.to_be_bytes());
    full.extend_from_slice(&log_entry.tbs_cert_entry_data);
    let log_entry = MtcLogEntry::decode(&full)?;
    let leaf = leaf_hash(&log_entry.encode()?);
    if proof.inclusion_proof.len() % HASH_LEN != 0 {
        return Err(MtcError::Malformed);
    }
    let hashes: Vec<Hash> = proof
        .inclusion_proof
        .chunks(HASH_LEN)
        .map(|c| <[u8; HASH_LEN]>::try_from(c).expect("length checked"))
        .collect();
    let subtree_hash = evaluate_inclusion(&leaf, index, proof.start, proof.end, &hashes)?;
    Ok(InspectedMtc {
        parsed,
        log_number,
        index,
        spki_alg_oid,
        spki_hash,
        leaf_hash: leaf,
        subtree_hash,
        inclusion_proof_hashes: hashes.len(),
    })
}

pub fn verify_standalone_mtc(
    cert_der: &[u8],
    anchors: &TrustAnchors,
) -> Result<VerifiedMtc, MtcError> {
    let inspected = inspect_mtc(cert_der)?;
    let log_number_from_id: u64 = anchors
        .log_id
        .to_oid_dotted()
        .rsplit('.')
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(MtcError::InvalidAnchor)?;
    if u64::from(inspected.log_number) != log_number_from_id {
        return Err(MtcError::InvalidCertificate);
    }
    let log_origin = oid_name(&anchors.log_id);
    let mut verified_cosigners = Vec::new();
    for sig in &inspected.parsed.proof.signatures {
        let Some(cosigner) = anchors.cosigners.iter().find(|c| c.id == sig.cosigner_id) else {
            continue;
        };
        let subtree = CosignedSubtree {
            cosigner_name: oid_name(&cosigner.id),
            timestamp: 0,
            log_origin: log_origin.clone(),
            start: inspected.parsed.proof.start,
            end: inspected.parsed.proof.end,
            subtree_hash: inspected.subtree_hash,
        };
        verify_mldsa65(&cosigner.public_key, &subtree, &sig.signature)?;
        verified_cosigners.push(cosigner.id.clone());
    }
    if verified_cosigners.len() < anchors.quorum {
        return Err(MtcError::QuorumNotMet);
    }
    Ok(VerifiedMtc {
        inspected,
        verified_cosigners,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn build_standalone_cert_for_test(
    log_number: u16,
    index: u64,
    issuer_der: &[u8],
    validity_der: &[u8],
    subject_der: &[u8],
    spki_der: &[u8],
    subtree_start: u64,
    subtree_end: u64,
    inclusion_proof: Vec<u8>,
    cosignatures: Vec<Cosignature>,
) -> Result<CertificateDer<'static>, MtcError> {
    let proof = MtcProof {
        extensions: Vec::new(),
        start: subtree_start,
        end: subtree_end,
        inclusion_proof,
        signatures: cosignatures,
    };
    let proof_bytes = proof.encode()?;
    let serial = (u64::from(log_number) << 48) | index;
    let alg = der::tlv(
        der::TAG_SEQUENCE,
        &der::tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43]),
    );
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der::tlv(der::TAG_CTX_0, &der::tlv(0x02, &[2])));
    tbs.extend_from_slice(&der::tlv(0x02, &int_der(serial)));
    tbs.extend_from_slice(&alg);
    tbs.extend_from_slice(issuer_der);
    tbs.extend_from_slice(validity_der);
    tbs.extend_from_slice(subject_der);
    tbs.extend_from_slice(spki_der);
    let tbs = der::tlv(der::TAG_SEQUENCE, &tbs);
    let mut cert = Vec::new();
    cert.extend_from_slice(&tbs);
    cert.extend_from_slice(&alg);
    let mut bit = vec![0x00];
    bit.extend_from_slice(&proof_bytes);
    cert.extend_from_slice(&der::tlv(0x03, &bit));
    Ok(CertificateDer::from(der::tlv(der::TAG_SEQUENCE, &cert)))
}

#[cfg(test)]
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

fn oid_of(alg_content: &[u8]) -> Result<String, MtcError> {
    let (oid_tlv, rest) = der::read_tlv(alg_content)?;
    if oid_tlv.tag != 0x06 || !rest.is_empty() {
        return Err(MtcError::Malformed);
    }
    der::oid_dotted(oid_tlv.content)
}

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
    use crate::mtc::tree::MerkleTree;
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    use signature::Signer;

    fn dn(cn: &str) -> Vec<u8> {
        let cn_tlv = der::tlv(0x0c, cn.as_bytes());
        let oid = der::tlv(0x06, &[0x55, 0x04, 0x03]);
        let attr = der::tlv(0x30, &[&oid[..], &cn_tlv[..]].concat());
        let set = der::tlv(0x31, &attr);
        der::tlv(0x30, &set)
    }

    fn validity() -> Vec<u8> {
        let t = der::tlv(0x17, b"260101000000Z");
        der::tlv(0x30, &[&t[..], &t[..]].concat())
    }

    #[test]
    fn roundtrip_verify_with_mldsa65() {
        let mut tree = MerkleTree::new();
        let seed = [0x42u8; 32].into();
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let cosigner_pub = sk.verifying_key().encode().to_vec();
        assert_eq!(cosigner_pub.len(), 1952);

        let log_id = TrustAnchorId::from_oid_dotted("32473.100.0.1").unwrap();
        let cosigner_id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();

        let spki_alg = der::tlv(0x30, &der::tlv(0x06, &[0x2b, 0x65, 0x70])); // Ed25519
        let spki_der = der::tlv(0x30, &[&spki_alg[..], &der::tlv(0x03, &[0, 1, 2, 3])[..]].concat());

        let entry_tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]),
            issuer: dn("Test MTC CA"),
            validity: validity(),
            subject: dn("example.test"),
            subject_public_key_algorithm: spki_alg,
            subject_public_key_info_hash: sha256(&spki_der).to_vec(),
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
        let proof_hashes = tree.inclusion_proof(0, 0, n).unwrap();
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
        let sig = sk.sign(&subtree.encode()).encode().to_vec();
        assert_eq!(sig.len(), 3309);

        let cert = build_standalone_cert_for_test(
            1,
            0,
            &dn("Test MTC CA"),
            &validity(),
            &dn("example.test"),
            &spki_der,
            0,
            n,
            inclusion_proof,
            vec![Cosignature {
                cosigner_id: cosigner_id.clone(),
                signature: sig,
            }],
        )
        .unwrap();

        let anchors = TrustAnchors::new(
            log_id,
            vec![TrustedCosigner {
                id: cosigner_id,
                public_key: cosigner_pub,
            }],
            1,
        )
        .unwrap();

        let verified = verify_standalone_mtc(&cert, &anchors).unwrap();
        assert_eq!(verified.inspected.log_number, 1);
        assert_eq!(verified.inspected.index, 0);
        assert_eq!(verified.verified_cosigners.len(), 1);
    }
}
