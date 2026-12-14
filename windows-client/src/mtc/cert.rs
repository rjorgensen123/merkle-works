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
use super::tree::{Hash, evaluate_inclusion, is_valid_subtree, leaf_hash};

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

/// A range of revoked serial numbers, both ends included (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedRange {
    pub first: u64,
    pub last: u64,
}

/// A subtree of one of the CA's logs that the relying party trusts by its hash (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedSubtree {
    pub log_number: u16,
    pub start: u64,
    pub end: u64,
    pub hash: Hash,
}

/// The configuration of a relying party (§7.1): the CA's ID, the cosigners as pairs of
/// cosigner ID and public key, the number of them whose cosignatures are required, the
/// revoked ranges of serial numbers and the trusted subtrees. The CA cosigner is the
/// cosigner whose ID is the CA ID (§5.4).
#[derive(Clone, Debug)]
pub struct TrustAnchors {
    pub ca_id: TrustAnchorId,
    pub cosigners: Vec<TrustedCosigner>,
    pub quorum: usize,
    pub revoked_ranges: Vec<RevokedRange>,
    pub trusted_subtrees: Vec<TrustedSubtree>,
}

impl TrustAnchors {
    /// The trust anchors of the CA `ca_id`, accepting every log of the CA, with no revoked
    /// ranges and no trusted subtrees. The quorum must be from 1 to the number of
    /// cosigners, and one cosigner must have the CA ID as its ID.
    pub fn for_ca(
        ca_id: TrustAnchorId,
        cosigners: Vec<TrustedCosigner>,
        quorum: usize,
    ) -> Result<Self, MtcError> {
        check_quorum(quorum, cosigners.len())?;
        check_ca_cosigner(&ca_id, &cosigners)?;
        Ok(Self {
            ca_id,
            cosigners,
            quorum,
            revoked_ranges: Vec::new(),
            trusted_subtrees: Vec::new(),
        })
    }

    /// The trust anchors of the one log `log_id`: the CA ID is the log ID without its last
    /// two arcs, which must be `0` and a log number from 1 to 65535 (else
    /// [`MtcError::InvalidAnchor`]), and every serial number outside that log is revoked.
    /// The quorum and the CA cosigner are checked as by [`TrustAnchors::for_ca`].
    pub fn new(
        log_id: TrustAnchorId,
        cosigners: Vec<TrustedCosigner>,
        quorum: usize,
    ) -> Result<Self, MtcError> {
        check_quorum(quorum, cosigners.len())?;
        let (ca_id, log_number) = split_log_id(&log_id)?;
        let mut anchors = Self::for_ca(ca_id, cosigners, quorum)?;
        // The serial numbers of log `log_number` are `log_number << 48` up to
        // `((log_number + 1) << 48) - 1`; log number 65535 is the last log.
        let first_of_log = u64::from(log_number) << 48;
        anchors.revoked_ranges.push(RevokedRange {
            first: 0,
            last: first_of_log - 1,
        });
        if log_number < u16::MAX {
            anchors.revoked_ranges.push(RevokedRange {
                first: (u64::from(log_number) + 1) << 48,
                last: u64::MAX,
            });
        }
        Ok(anchors)
    }

    /// These trust anchors with `ranges` added to their revoked ranges. A range whose
    /// `first` is above its `last` is [`MtcError::InvalidConfig`].
    pub fn with_revoked_ranges(mut self, ranges: Vec<RevokedRange>) -> Result<Self, MtcError> {
        check_revoked_ranges(&ranges)?;
        self.revoked_ranges.extend(ranges);
        Ok(self)
    }

    /// These trust anchors with `subtrees` added to their trusted subtrees. A subtree with
    /// log number 0, with `start` not below `end`, or that is not a valid subtree is
    /// [`MtcError::InvalidConfig`].
    pub fn with_trusted_subtrees(
        mut self,
        subtrees: Vec<TrustedSubtree>,
    ) -> Result<Self, MtcError> {
        check_trusted_subtrees(&subtrees)?;
        self.trusted_subtrees.extend(subtrees);
        Ok(self)
    }
}

/// A revoked range must not have its `first` serial number above its `last`: such a range
/// would revoke nothing.
fn check_revoked_ranges(ranges: &[RevokedRange]) -> Result<(), MtcError> {
    if ranges.iter().any(|range| range.first > range.last) {
        return Err(MtcError::InvalidConfig);
    }
    Ok(())
}

/// A trusted subtree must be of a log (log number 1 or above), not empty, and a valid
/// subtree: any other entry would never match a certificate.
fn check_trusted_subtrees(subtrees: &[TrustedSubtree]) -> Result<(), MtcError> {
    if subtrees.iter().any(|subtree| {
        subtree.log_number == 0
            || subtree.start >= subtree.end
            || !is_valid_subtree(subtree.start, subtree.end, u64::MAX)
    }) {
        return Err(MtcError::InvalidConfig);
    }
    Ok(())
}

/// A quorum must be from 1 to the number of cosigners: a quorum of 0 would accept a
/// certificate without any cosignature.
fn check_quorum(quorum: usize, cosigner_count: usize) -> Result<(), MtcError> {
    if quorum == 0 || quorum > cosigner_count {
        return Err(MtcError::QuorumNotMet);
    }
    Ok(())
}

/// One cosigner must be the CA cosigner, whose ID is the CA ID (§5.4), since its
/// cosignature is required (§7.3).
fn check_ca_cosigner(ca_id: &TrustAnchorId, cosigners: &[TrustedCosigner]) -> Result<(), MtcError> {
    if !cosigners.iter().any(|cosigner| cosigner.id == *ca_id) {
        return Err(MtcError::InvalidConfig);
    }
    Ok(())
}

/// The log ID of log `log_number` of the CA `ca_id` (§5.2): the CA ID, then the arc `0`,
/// then the log number. [`MtcError::InvalidAnchor`] when it does not fit in
/// [`MAX_TRUST_ANCHOR_ID_BYTES`](super::anchor::MAX_TRUST_ANCHOR_ID_BYTES) octets.
pub fn build_log_id(ca_id: &TrustAnchorId, log_number: u16) -> Result<TrustAnchorId, MtcError> {
    let mut bytes = ca_id.as_bytes().to_vec();
    bytes.push(0);
    // The log number as a base-128 subidentifier: big-endian 7-bit groups, the high bit
    // set on every octet but the last.
    let mut groups = vec![(log_number & 0x7f) as u8];
    let mut rest = log_number >> 7;
    while rest != 0 {
        groups.push(0x80 | (rest & 0x7f) as u8);
        rest >>= 7;
    }
    bytes.extend(groups.iter().rev());
    TrustAnchorId::from_binary(&bytes)
}

/// The CA ID and the log number of the log ID `log_id` (§5.2): the CA ID is the log ID
/// without its last two arcs, which must be `0` and a log number from 1 to 65535, else
/// [`MtcError::InvalidAnchor`].
pub fn split_log_id(log_id: &TrustAnchorId) -> Result<(TrustAnchorId, u16), MtcError> {
    let bytes = log_id.as_bytes();
    // The end (exclusive) of each arc: an arc ends at an octet without the high bit.
    let arc_ends: Vec<usize> = bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| *b & 0x80 == 0)
        .map(|(i, _)| i + 1)
        .collect();
    let [.., ca_end, zero_end, log_end] = arc_ends[..] else {
        return Err(MtcError::InvalidAnchor);
    };
    // `TrustAnchorId` holds minimal subidentifiers, so the arc 0 is the one octet 0x00, and
    // a log number up to 65535 takes at most three octets.
    if zero_end != ca_end + 1 || bytes[ca_end] != 0 || log_end - zero_end > 3 {
        return Err(MtcError::InvalidAnchor);
    }
    let value = bytes[zero_end..log_end]
        .iter()
        .fold(0u32, |acc, b| (acc << 7) | u32::from(b & 0x7f));
    let log_number = u16::try_from(value)
        .ok()
        .filter(|n| *n != 0)
        .ok_or(MtcError::InvalidAnchor)?;
    let ca_id = TrustAnchorId::from_binary(&bytes[..ca_end])?;
    Ok((ca_id, log_number))
}

#[derive(Clone, Debug)]
pub struct VerifiedMtc {
    pub inspected: InspectedMtc,
    pub verified_cosigners: Vec<TrustAnchorId>,
    /// The subtree matched a trusted subtree, and was accepted by its hash without
    /// cosignatures (§7.2 step 11).
    pub trusted_subtree: bool,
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
    if !is_alg_mtc_proof(&alg_tlv) {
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
    let mut issuer_unique_id = None;
    let mut subject_unique_id = None;
    let mut extensions_der = None;
    // The optional fields come in DER order: [1], [2], [3], each at most once.
    while !tbs.is_empty() {
        let (tlv, r) = der::read_tlv(tbs)?;
        tbs = r;
        match tlv.tag {
            der::TAG_CTX_3 => {
                if extensions_der.is_some() {
                    return Err(MtcError::InvalidCertificate);
                }
                extensions_der = Some(der::tlv(der::TAG_CTX_3, tlv.content));
            }
            der::TAG_CTX_1_IMPLICIT => {
                if issuer_unique_id.is_some() {
                    return Err(MtcError::InvalidCertificate);
                }
                if subject_unique_id.is_some() || extensions_der.is_some() {
                    return Err(MtcError::Malformed);
                }
                issuer_unique_id = Some(tlv.content.to_vec());
            }
            der::TAG_CTX_2_IMPLICIT => {
                if subject_unique_id.is_some() {
                    return Err(MtcError::InvalidCertificate);
                }
                if extensions_der.is_some() {
                    return Err(MtcError::Malformed);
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
    // The fields of `TrustAnchors` are public, so every rule of its constructors and of its
    // `with_` methods is checked here as well, before the certificate is read: the quorum,
    // the CA cosigner, the revoked ranges and the trusted subtrees.
    check_quorum(anchors.quorum, anchors.cosigners.len())?;
    check_ca_cosigner(&anchors.ca_id, &anchors.cosigners)?;
    check_revoked_ranges(&anchors.revoked_ranges)?;
    check_trusted_subtrees(&anchors.trusted_subtrees)?;
    let inspected = inspect_mtc(cert_der)?;
    // §7.2 step 4: a serial number in a revoked range.
    let serial = inspected.parsed.serial;
    if anchors
        .revoked_ranges
        .iter()
        .any(|range| range.first <= serial && serial <= range.last)
    {
        return Err(MtcError::Revoked);
    }
    // Step 5: log number 0 is no log.
    if inspected.log_number == 0 {
        return Err(MtcError::InvalidCertificate);
    }
    // Step 6: the issuer is the CA ID as a distinguished name, byte for byte, and the log ID
    // is built from the CA ID and the log number.
    if inspected.parsed.issuer_der != anchors.ca_id.to_name_der() {
        return Err(MtcError::IssuerMismatch);
    }
    let log_id = build_log_id(&anchors.ca_id, inspected.log_number)?;
    // The subtree must be a valid subtree: start a multiple of BIT_CEIL(end - start). The
    // verifier does not know the log size, so it passes u64::MAX.
    let (start, end) = (inspected.parsed.proof.start, inspected.parsed.proof.end);
    if !is_valid_subtree(start, end, u64::MAX) {
        return Err(MtcError::InvalidProof);
    }
    // Step 11: a trusted subtree decides by its hash alone.
    if let Some(trusted) = anchors.trusted_subtrees.iter().find(|subtree| {
        subtree.log_number == inspected.log_number && subtree.start == start && subtree.end == end
    }) {
        if trusted.hash != inspected.subtree_hash {
            return Err(MtcError::InvalidProof);
        }
        return Ok(VerifiedMtc {
            inspected,
            verified_cosigners: Vec::new(),
            trusted_subtree: true,
        });
    }
    // Step 12: the signatures of the configured cosigners; the others are ignored. The CA
    // cosigner's is required (§7.3), and the quorum must be met.
    let log_origin = oid_name(&log_id);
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
    if !verified_cosigners.contains(&anchors.ca_id) {
        return Err(MtcError::CaCosignatureMissing);
    }
    if verified_cosigners.len() < anchors.quorum {
        return Err(MtcError::QuorumNotMet);
    }
    Ok(VerifiedMtc {
        inspected,
        verified_cosigners,
        trusted_subtree: false,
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

/// The DER of the `id-alg-mtcProof` AlgorithmIdentifier, with the parameters omitted.
fn alg_mtc_proof_der() -> Vec<u8> {
    let content = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];
    der::tlv(der::TAG_SEQUENCE, &der::tlv(0x06, &content))
}

/// Whether an AlgorithmIdentifier TLV is exactly the DER of `id-alg-mtcProof` with the
/// parameters omitted. `der::read_tlv` accepts only minimal lengths, so the TLV re-encodes
/// to the bytes it was read from, and the comparison is byte for byte.
fn is_alg_mtc_proof(alg: &der::Tlv<'_>) -> bool {
    der::tlv(alg.tag, alg.content) == alg_mtc_proof_der()
}

/// Decode a non-negative DER INTEGER's content octets to u64.
fn int_of(content: &[u8]) -> Result<u64, MtcError> {
    // The content is not empty and its first octet has the high bit clear. A leading zero
    // octet is minimal only before an octet with the high bit set. The value fits u64 in at
    // most 8 octets after that leading zero.
    if content.is_empty() || content[0] & 0x80 != 0 {
        return Err(MtcError::Malformed);
    }
    let magnitude = if content.len() > 1 && content[0] == 0 {
        if content[1] & 0x80 == 0 {
            return Err(MtcError::Malformed);
        }
        &content[1..]
    } else {
        content
    };
    if magnitude.len() > 8 {
        return Err(MtcError::Malformed);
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
        // The CA cosigner: its ID is the CA ID, which is also the issuer.
        let cosigner_id = ca_id();

        let spki_alg = der::tlv(0x30, &der::tlv(0x06, &[0x2b, 0x65, 0x70])); // Ed25519
        let spki_der = der::tlv(0x30, &[&spki_alg[..], &der::tlv(0x03, &[0, 1, 2, 3])[..]].concat());

        let entry_tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]),
            issuer: ca_id().to_name_der(),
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
            &ca_id().to_name_der(),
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

    /// The seed of the CA cosigner's key, and of the key of another cosigner.
    const CA_SEED: u8 = 0x42;
    const OTHER_SEED: u8 = 0x43;

    /// The CA ID of the fixtures.
    fn ca_id() -> TrustAnchorId {
        TrustAnchorId::from_oid_dotted("32473.100").unwrap()
    }

    /// The ID of a cosigner other than the CA cosigner.
    fn other_cosigner_id() -> TrustAnchorId {
        TrustAnchorId::from_oid_dotted("32473.1").unwrap()
    }

    fn signing_key(seed: u8) -> SigningKey<MlDsa65> {
        SigningKey::<MlDsa65>::from_seed(&[seed; 32].into())
    }

    fn trusted(id: &TrustAnchorId, key: &SigningKey<MlDsa65>) -> TrustedCosigner {
        TrustedCosigner {
            id: id.clone(),
            public_key: key.verifying_key().encode().to_vec(),
        }
    }

    /// A certificate from log `log_number` of the CA `ca_id()` for entry `index` of a log
    /// of `end` entries, with `issuer`, its inclusion proof to the subtree `[start, end)` and
    /// one cosignature over that subtree by each of `signers`; and the subtree's hash.
    fn signed_cert(
        log_number: u16,
        index: u64,
        start: u64,
        end: u64,
        issuer: &[u8],
        signers: &[(&TrustAnchorId, &SigningKey<MlDsa65>)],
    ) -> (CertificateDer<'static>, Hash) {
        let log_id = build_log_id(&ca_id(), log_number).unwrap();
        let spki_alg = der::tlv(0x30, &der::tlv(0x06, &[0x2b, 0x65, 0x70]));
        let spki_der = der::tlv(
            0x30,
            &[&spki_alg[..], &der::tlv(0x03, &[0, 1, 2, 3])[..]].concat(),
        );
        let entry_tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]),
            issuer: issuer.to_vec(),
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
        let mut tree = MerkleTree::new();
        for i in 0..end {
            if i == index {
                tree.append(&log_entry.encode().unwrap());
            } else {
                tree.append(b"another entry");
            }
        }
        let mut inclusion_proof = Vec::new();
        for h in &tree.inclusion_proof(index, start, end).unwrap() {
            inclusion_proof.extend_from_slice(h);
        }
        let subtree_hash = tree.mth(start, end).unwrap();
        let mut cosignatures: Vec<Cosignature> = signers
            .iter()
            .map(|(id, key)| {
                let subtree = CosignedSubtree {
                    cosigner_name: oid_name(id),
                    timestamp: 0,
                    log_origin: oid_name(&log_id),
                    start,
                    end,
                    subtree_hash,
                };
                Cosignature {
                    cosigner_id: (*id).clone(),
                    signature: key.sign(&subtree.encode()).encode().to_vec(),
                }
            })
            .collect();
        // The proof holds the cosignatures ordered by cosigner ID: shorter first, then by
        // the octets.
        cosignatures.sort_by(|a, b| {
            let (a, b) = (a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes());
            (a.len(), a).cmp(&(b.len(), b))
        });
        let cert = build_standalone_cert_for_test(
            log_number,
            index,
            issuer,
            &validity(),
            &dn("example.test"),
            &spki_der,
            start,
            end,
            inclusion_proof,
            cosignatures,
        )
        .unwrap();
        (cert, subtree_hash)
    }

    /// A certificate from log `log_number` of the CA `ca_id()` for entry `index` of a log
    /// of `end` entries, with the CA ID as issuer, its inclusion proof to the subtree
    /// `[start, end)` and the CA cosigner's cosignature over that subtree; and the trust
    /// anchors of the CA, for every log, with the CA cosigner and a quorum of 1.
    fn signed_fixture(
        log_number: u16,
        index: u64,
        start: u64,
        end: u64,
    ) -> (CertificateDer<'static>, TrustAnchors) {
        let key = signing_key(CA_SEED);
        let (cert, _) = signed_cert(
            log_number,
            index,
            start,
            end,
            &ca_id().to_name_der(),
            &[(&ca_id(), &key)],
        );
        let anchors = TrustAnchors::for_ca(ca_id(), vec![trusted(&ca_id(), &key)], 1).unwrap();
        (cert, anchors)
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
    fn non_der_alg_oid_rejected_in_both_positions() {
        let (cert, _) = signed_fixture(1, 0, 0, 1);
        let parsed = parse_mtc(cert.as_ref()).unwrap();
        let alg = alg_mtc_proof_der();
        // The re-encoding with the DER algorithm is the certificate itself.
        assert_eq!(
            rebuild_cert(&parsed, &VERSION_V3, &alg, &[], &alg),
            cert.as_ref()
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
        let (cert, anchors) = signed_fixture(1, 0, 0, 1);
        assert!(verify_standalone_mtc(cert.as_ref(), &anchors).is_ok());
        let zero = TrustAnchors {
            quorum: 0,
            ..anchors.clone()
        };
        let above = TrustAnchors {
            quorum: anchors.cosigners.len() + 1,
            ..anchors.clone()
        };
        for anchors in [&zero, &above] {
            assert!(matches!(
                verify_standalone_mtc(cert.as_ref(), anchors),
                Err(MtcError::QuorumNotMet)
            ));
            // Checked before the certificate bytes are read.
            assert!(matches!(
                verify_standalone_mtc(&[], anchors),
                Err(MtcError::QuorumNotMet)
            ));
        }
    }

    #[test]
    fn tbs_version_other_than_v2_or_v3_rejected() {
        let (cert, _) = signed_fixture(1, 0, 0, 1);
        let parsed = parse_mtc(cert.as_ref()).unwrap();
        let alg = alg_mtc_proof_der();
        for version in [&[][..], &[0xa0, 0x03, 0x02, 0x01, 0x01], &VERSION_V3] {
            let cert = rebuild_cert(&parsed, version, &alg, &[], &alg);
            assert!(parse_mtc(&cert).is_ok());
        }
        let malformed: [&[u8]; 3] = [
            &[0xa0, 0x02, 0x02, 0x00],             // empty INTEGER
            &[0xa0, 0x04, 0x02, 0x02, 0x00, 0x02], // non-minimal INTEGER
            &[0xa0, 0x03, 0x02, 0x01, 0x00],       // explicit DEFAULT v1
        ];
        for version in malformed {
            let cert = rebuild_cert(&parsed, version, &alg, &[], &alg);
            assert!(matches!(parse_mtc(&cert), Err(MtcError::Malformed)));
        }
        let not_one_integer: [&[u8]; 2] = [
            &[0xa0, 0x03, 0x04, 0x01, 0x02],                   // not an INTEGER
            &[0xa0, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02], // two INTEGERs
        ];
        for version in not_one_integer {
            let cert = rebuild_cert(&parsed, version, &alg, &[], &alg);
            assert!(matches!(
                parse_mtc(&cert),
                Err(MtcError::InvalidCertificate)
            ));
        }
    }

    #[test]
    fn tbs_optional_fields_repeated_or_out_of_der_order_rejected() {
        let (cert, _) = signed_fixture(1, 0, 0, 1);
        let parsed = parse_mtc(cert.as_ref()).unwrap();
        let alg = alg_mtc_proof_der();
        let issuer_uid = der::tlv(der::TAG_CTX_1_IMPLICIT, &[0x00, 0x01]);
        let subject_uid = der::tlv(der::TAG_CTX_2_IMPLICIT, &[0x00, 0x02]);
        let extensions = der::tlv(der::TAG_CTX_3, &der::tlv(der::TAG_SEQUENCE, &[]));
        let in_order = [&issuer_uid[..], &subject_uid[..], &extensions[..]].concat();
        let cert = rebuild_cert(&parsed, &VERSION_V3, &alg, &in_order, &alg);
        assert!(parse_mtc(&cert).is_ok());
        let out_of_order = [
            [&extensions[..], &issuer_uid[..]].concat(),
            [&subject_uid[..], &issuer_uid[..]].concat(),
            [&extensions[..], &subject_uid[..]].concat(),
        ];
        for fields in out_of_order {
            let cert = rebuild_cert(&parsed, &VERSION_V3, &alg, &fields, &alg);
            assert!(matches!(parse_mtc(&cert), Err(MtcError::Malformed)));
        }
        for field in [&issuer_uid, &subject_uid, &extensions] {
            let repeated = [&field[..], &field[..]].concat();
            let cert = rebuild_cert(&parsed, &VERSION_V3, &alg, &repeated, &alg);
            assert!(matches!(
                parse_mtc(&cert),
                Err(MtcError::InvalidCertificate)
            ));
        }
    }

    #[test]
    fn non_der_serial_rejected_and_leading_zero_accepted() {
        assert_eq!(int_of(&[0x00, 0x80]).unwrap(), 128);
        assert_eq!(
            int_of(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap(),
            u64::MAX
        );
        // A leading 00 before an octet without the high bit, and nine octets of value.
        assert!(matches!(int_of(&[0x00, 0x01]), Err(MtcError::Malformed)));
        assert!(matches!(
            int_of(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x2a]),
            Err(MtcError::Malformed)
        ));
        // Log number 0x80 puts a leading 00 in front of the serial's first octet 0x80.
        let (cert, anchors) = signed_fixture(0x80, 0, 0, 1);
        let parsed = parse_mtc(cert.as_ref()).unwrap();
        assert_eq!(int_der(parsed.serial)[..2], [0x00, 0x80]);
        let verified = verify_standalone_mtc(cert.as_ref(), &anchors).unwrap();
        assert_eq!(verified.inspected.log_number, 0x80);
    }

    #[test]
    fn log_number_zero_rejected() {
        let (cert, anchors) = signed_fixture(0, 0, 0, 1);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &anchors),
            Err(MtcError::InvalidCertificate)
        ));
        let (cert, anchors) = signed_fixture(1, 0, 0, 1);
        assert!(verify_standalone_mtc(cert.as_ref(), &anchors).is_ok());
    }

    #[test]
    fn misaligned_subtree_rejected() {
        // [1, 3) is not a valid subtree: 1 is not a multiple of BIT_CEIL(2) = 2.
        let (cert, anchors) = signed_fixture(1, 1, 1, 3);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &anchors),
            Err(MtcError::InvalidProof)
        ));
        let (cert, anchors) = signed_fixture(1, 2, 2, 4);
        assert!(verify_standalone_mtc(cert.as_ref(), &anchors).is_ok());
    }

    #[test]
    fn log_id_last_arc_wider_than_64_bits_does_not_match_log_number() {
        // This log ID's last arc is 2^64 + 1, which a 64-bit accumulator would read as 1: it
        // is no log number, so the log ID is refused.
        let (_, anchors) = signed_fixture(1, 0, 0, 1);
        let log_id = TrustAnchorId::from_binary(&[
            0x81, 0xfd, 0x59, 0x64, 0x00, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
            0x01,
        ])
        .unwrap();
        assert_eq!(log_id.to_oid_dotted(), "32473.100.0.18446744073709551617");
        assert!(matches!(
            TrustAnchors::new(log_id, anchors.cosigners, 1),
            Err(MtcError::InvalidAnchor)
        ));
    }

    #[test]
    fn serial_in_a_revoked_range_rejected() {
        let (cert, anchors) = signed_fixture(1, 2, 2, 4);
        let serial = parse_mtc(cert.as_ref()).unwrap().serial;
        assert_eq!(serial, (1 << 48) | 2);
        let around = anchors
            .clone()
            .with_revoked_ranges(vec![
                RevokedRange {
                    first: 0,
                    last: serial - 1,
                },
                RevokedRange {
                    first: serial + 1,
                    last: u64::MAX,
                },
            ])
            .unwrap();
        assert!(verify_standalone_mtc(cert.as_ref(), &around).is_ok());
        let revoked = anchors
            .clone()
            .with_revoked_ranges(vec![RevokedRange {
                first: serial,
                last: serial,
            }])
            .unwrap();
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &revoked),
            Err(MtcError::Revoked)
        ));
        // A range whose first serial number is above its last is refused.
        assert!(matches!(
            anchors.with_revoked_ranges(vec![RevokedRange {
                first: serial + 1,
                last: serial,
            }]),
            Err(MtcError::InvalidConfig)
        ));
    }

    #[test]
    fn new_revokes_every_other_log_of_the_ca_and_for_ca_accepts_them() {
        let cosigners = vec![trusted(&ca_id(), &signing_key(CA_SEED))];
        let anchors_of_log = |log_number| {
            TrustAnchors::new(
                build_log_id(&ca_id(), log_number).unwrap(),
                cosigners.clone(),
                1,
            )
        };
        let (cert, for_ca) = signed_fixture(2, 0, 0, 1);
        assert!(for_ca.revoked_ranges.is_empty());
        assert!(verify_standalone_mtc(cert.as_ref(), &for_ca).is_ok());
        let log_2 = anchors_of_log(2).unwrap();
        assert_eq!(log_2.ca_id, ca_id());
        assert_eq!(
            log_2.revoked_ranges,
            [
                RevokedRange {
                    first: 0,
                    last: (2 << 48) - 1,
                },
                RevokedRange {
                    first: 3 << 48,
                    last: u64::MAX,
                },
            ]
        );
        assert!(verify_standalone_mtc(cert.as_ref(), &log_2).is_ok());
        for log_number in [1, 3] {
            assert!(matches!(
                verify_standalone_mtc(cert.as_ref(), &anchors_of_log(log_number).unwrap()),
                Err(MtcError::Revoked)
            ));
        }
        // Log number 65535 is the last log: only the serial numbers below it are revoked.
        assert_eq!(
            anchors_of_log(u16::MAX).unwrap().revoked_ranges,
            [RevokedRange {
                first: 0,
                last: (u64::from(u16::MAX) << 48) - 1,
            }]
        );
        // The last two arcs of a log ID are 0 and a log number from 1 to 65535, after a CA ID.
        for log_id in [
            "32473.100.0.0",
            "32473.100.0.65536",
            "32473.100.0.2097152",
            "32473.100.1.1",
            "0.1",
        ] {
            let log_id = TrustAnchorId::from_oid_dotted(log_id).unwrap();
            assert!(matches!(
                TrustAnchors::new(log_id, cosigners.clone(), 1),
                Err(MtcError::InvalidAnchor)
            ));
        }
        // A log ID must fit in 32 octets: a CA ID of 30 octets leaves room for the arcs 0
        // and 1, one of 31 octets does not.
        assert!(build_log_id(&TrustAnchorId::from_binary(&[0x01; 30]).unwrap(), 1).is_ok());
        assert!(matches!(
            build_log_id(&TrustAnchorId::from_binary(&[0x01; 31]).unwrap(), 1),
            Err(MtcError::InvalidAnchor)
        ));
    }

    #[test]
    fn issuer_other_than_the_ca_id_rejected() {
        let key = signing_key(CA_SEED);
        let (_, anchors) = signed_fixture(1, 0, 0, 1);
        // Cosigned by the CA cosigner, with another name as issuer.
        for issuer in [dn("Test MTC CA"), other_cosigner_id().to_name_der()] {
            let (cert, _) = signed_cert(1, 0, 0, 1, &issuer, &[(&ca_id(), &key)]);
            assert!(matches!(
                verify_standalone_mtc(cert.as_ref(), &anchors),
                Err(MtcError::IssuerMismatch)
            ));
        }
    }

    #[test]
    fn trusted_subtree_decides_by_its_hash_without_cosignatures() {
        let (_, anchors) = signed_fixture(1, 0, 0, 1);
        let (cert, hash) = signed_cert(1, 2, 0, 4, &ca_id().to_name_der(), &[]);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &anchors),
            Err(MtcError::CaCosignatureMissing)
        ));
        let with_subtree = |log_number, start, end, hash| {
            anchors.clone().with_trusted_subtrees(vec![TrustedSubtree {
                log_number,
                start,
                end,
                hash,
            }])
        };
        let verified =
            verify_standalone_mtc(cert.as_ref(), &with_subtree(1, 0, 4, hash).unwrap()).unwrap();
        assert!(verified.trusted_subtree);
        assert!(verified.verified_cosigners.is_empty());
        let mut other_hash = hash;
        other_hash[0] ^= 0x01;
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &with_subtree(1, 0, 4, other_hash).unwrap()),
            Err(MtcError::InvalidProof)
        ));
        // A trusted subtree of another log does not match, and the cosignatures decide.
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &with_subtree(2, 0, 4, hash).unwrap()),
            Err(MtcError::CaCosignatureMissing)
        ));
        // Log number 0, an empty subtree and a misaligned one are refused.
        for (log_number, start, end) in [(0, 0, 4), (1, 4, 4), (1, 1, 3)] {
            assert!(matches!(
                with_subtree(log_number, start, end, hash),
                Err(MtcError::InvalidConfig)
            ));
        }
    }

    #[test]
    fn cosignatures_without_the_ca_cosigner_rejected() {
        let ca_key = signing_key(CA_SEED);
        let other_key = signing_key(OTHER_SEED);
        let anchors = TrustAnchors::for_ca(
            ca_id(),
            vec![
                trusted(&ca_id(), &ca_key),
                trusted(&other_cosigner_id(), &other_key),
            ],
            1,
        )
        .unwrap();
        let issuer = ca_id().to_name_der();
        let (cert, _) = signed_cert(1, 0, 0, 1, &issuer, &[(&other_cosigner_id(), &other_key)]);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &anchors),
            Err(MtcError::CaCosignatureMissing)
        ));
        let (cert, _) = signed_cert(
            1,
            0,
            0,
            1,
            &issuer,
            &[(&ca_id(), &ca_key), (&other_cosigner_id(), &other_key)],
        );
        let verified = verify_standalone_mtc(cert.as_ref(), &anchors).unwrap();
        assert_eq!(verified.verified_cosigners.len(), 2);
        assert!(!verified.trusted_subtree);
    }

    #[test]
    fn configuration_without_the_ca_cosigner_rejected() {
        let others = vec![trusted(&other_cosigner_id(), &signing_key(OTHER_SEED))];
        assert!(matches!(
            TrustAnchors::for_ca(ca_id(), others.clone(), 1),
            Err(MtcError::InvalidConfig)
        ));
        assert!(matches!(
            TrustAnchors::new(build_log_id(&ca_id(), 1).unwrap(), others.clone(), 1),
            Err(MtcError::InvalidConfig)
        ));
        // In a struct literal, refused before the certificate bytes are read.
        let (cert, anchors) = signed_fixture(1, 0, 0, 1);
        let without = TrustAnchors {
            cosigners: others,
            ..anchors
        };
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &without),
            Err(MtcError::InvalidConfig)
        ));
        assert!(matches!(
            verify_standalone_mtc(&[], &without),
            Err(MtcError::InvalidConfig)
        ));
    }

    #[test]
    fn invalid_ranges_or_subtrees_in_struct_literal_rejected() {
        let (cert, anchors) = signed_fixture(1, 0, 0, 1);
        assert!(verify_standalone_mtc(cert.as_ref(), &anchors).is_ok());
        let subtree = |log_number, start, end| TrustedSubtree {
            log_number,
            start,
            end,
            hash: [0; 32],
        };
        let invalid = [
            TrustAnchors {
                revoked_ranges: vec![RevokedRange { first: 1, last: 0 }],
                ..anchors.clone()
            },
            TrustAnchors {
                trusted_subtrees: vec![subtree(0, 0, 4)],
                ..anchors.clone()
            },
            TrustAnchors {
                trusted_subtrees: vec![subtree(1, 4, 4)],
                ..anchors.clone()
            },
            TrustAnchors {
                trusted_subtrees: vec![subtree(1, 1, 3)],
                ..anchors.clone()
            },
        ];
        for anchors in &invalid {
            assert!(matches!(
                verify_standalone_mtc(cert.as_ref(), anchors),
                Err(MtcError::InvalidConfig)
            ));
            // Checked before the certificate bytes are read.
            assert!(matches!(
                verify_standalone_mtc(&[], anchors),
                Err(MtcError::InvalidConfig)
            ));
        }
    }
}
