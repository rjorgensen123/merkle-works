// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standalone Merkle Tree certificates (draft-ietf-plants-merkle-tree-certs-09 §6, §7):
//! build a Certificate whose `signatureAlgorithm` is `id-alg-mtcProof` and whose
//! `signatureValue` carries the `MTCProof`, and parse one, or verify one against the relying
//! party's configuration of draft §7.1 ([`TrustAnchors`]) with [`verify_standalone_mtc`].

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

/// A revoked range of serial numbers (draft §7.5): every serial number from `first` to
/// `last`, both included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedRange {
    /// The first serial number of the range.
    pub first: u64,
    /// The last serial number of the range, included, so a range can reach 2^64-1.
    pub last: u64,
}

/// A trusted subtree (draft §7.4): the subtree `[start, end)` of the CA's log `log_number`,
/// and its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedSubtree {
    /// The log number, from 1 to 65535.
    pub log_number: u16,
    /// The subtree's start index.
    pub start: u64,
    /// The subtree's end index (exclusive).
    pub end: u64,
    /// The subtree's hash.
    pub hash: Hash,
}

/// The relying party's configuration for one CA (draft §7.1): the CA ID, the CA cosigner and
/// any other trusted cosigners, the quorum of valid cosigner signatures a certificate needs
/// (§7.3), the revoked ranges of serial numbers (§7.5) and the trusted subtrees (§7.4).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TrustAnchors {
    /// The CA ID (draft §5.1). A certificate's issuer must be this ID as a distinguished name,
    /// and the CA cosigner has it as its cosigner ID (§5.4).
    pub ca_id: TrustAnchorId,
    /// The trusted cosigners: the CA cosigner and any others.
    pub cosigners: Vec<TrustedCosigner>,
    /// How many of the configured cosigners must have signed the subtree validly when no
    /// trusted subtree applies; the CA cosigner must be among them.
    pub quorum: usize,
    /// The revoked ranges of serial numbers (§7.5).
    pub revoked_ranges: Vec<RevokedRange>,
    /// The trusted subtrees (§7.4).
    pub trusted_subtrees: Vec<TrustedSubtree>,
}

impl TrustAnchors {
    /// The configuration for the CA `ca_id`, with no revoked ranges and no trusted subtrees.
    /// Fails with [`MtcError::InvalidConfig`] when `quorum` is 0 or exceeds the cosigner count,
    /// or when no cosigner has the CA ID as its ID: the CA cosigner must be among them.
    pub fn for_ca(
        ca_id: TrustAnchorId,
        cosigners: Vec<TrustedCosigner>,
        quorum: usize,
    ) -> Result<Self, MtcError> {
        let anchors = Self {
            ca_id,
            cosigners,
            quorum,
            revoked_ranges: Vec::new(),
            trusted_subtrees: Vec::new(),
        };
        anchors.check()?;
        Ok(anchors)
    }

    /// The configuration for one log of a CA, from its log ID. The CA ID is the log ID without
    /// its last two arcs, which must be `0` and a log number from 1 to 65535 (draft §5.2), else
    /// [`MtcError::InvalidAnchor`]. Every serial number outside that log is revoked (§7.5): the
    /// range below `log_number << 48`, and the range from `(log_number + 1) << 48` up, which
    /// log 65535 does not have. The cosigners and the quorum are checked as in
    /// [`TrustAnchors::for_ca`].
    pub fn new(
        log_id: TrustAnchorId,
        cosigners: Vec<TrustedCosigner>,
        quorum: usize,
    ) -> Result<Self, MtcError> {
        let (ca_id, log_number) = split_log_id(&log_id)?;
        let log_number = u64::from(log_number);
        let mut other_logs = vec![RevokedRange {
            first: 0,
            last: (log_number << 48) - 1,
        }];
        if log_number < u64::from(u16::MAX) {
            other_logs.push(RevokedRange {
                first: (log_number + 1) << 48,
                last: u64::MAX,
            });
        }
        Self::for_ca(ca_id, cosigners, quorum)?.with_revoked_ranges(other_logs)
    }

    /// The configuration with `ranges` added to its revoked ranges. Fails with
    /// [`MtcError::InvalidConfig`] when a range's `first` is above its `last`.
    pub fn with_revoked_ranges(self, ranges: Vec<RevokedRange>) -> Result<Self, MtcError> {
        if !ranges.iter().all(RevokedRange::is_valid) {
            return Err(MtcError::InvalidConfig);
        }
        let mut anchors = self;
        anchors.revoked_ranges.extend(ranges);
        Ok(anchors)
    }

    /// The configuration with `subtrees` added to its trusted subtrees. Fails with
    /// [`MtcError::InvalidConfig`] when a subtree's log number is 0, its `start` is not below
    /// its `end`, or it is not a valid subtree by [`is_valid_subtree`].
    pub fn with_trusted_subtrees(self, subtrees: Vec<TrustedSubtree>) -> Result<Self, MtcError> {
        if !subtrees.iter().all(TrustedSubtree::is_valid) {
            return Err(MtcError::InvalidConfig);
        }
        let mut anchors = self;
        anchors.trusted_subtrees.extend(subtrees);
        Ok(anchors)
    }

    /// The rules every configuration meets: a quorum from 1 to the number of cosigners, the
    /// CA cosigner, whose cosigner ID is the CA ID (draft §5.4), among the cosigners, and
    /// every revoked range and trusted subtree as [`TrustAnchors::with_revoked_ranges`] and
    /// [`TrustAnchors::with_trusted_subtrees`] accept them.
    fn check(&self) -> Result<(), MtcError> {
        if self.quorum == 0 || self.quorum > self.cosigners.len() {
            return Err(MtcError::InvalidConfig);
        }
        if !self
            .cosigners
            .iter()
            .any(|cosigner| cosigner.id == self.ca_id)
        {
            return Err(MtcError::InvalidConfig);
        }
        if !self.revoked_ranges.iter().all(RevokedRange::is_valid)
            || !self.trusted_subtrees.iter().all(TrustedSubtree::is_valid)
        {
            return Err(MtcError::InvalidConfig);
        }
        Ok(())
    }
}

impl RevokedRange {
    /// Whether the range is one a relying party can configure: `first` is not above `last`.
    fn is_valid(&self) -> bool {
        self.first <= self.last
    }
}

impl TrustedSubtree {
    /// Whether the subtree is one a relying party can configure: its log number is not 0, its
    /// `start` is below its `end`, and it is a valid subtree by [`is_valid_subtree`].
    fn is_valid(&self) -> bool {
        self.log_number != 0
            && self.start < self.end
            && is_valid_subtree(self.start, self.end, u64::MAX)
    }
}

/// The subidentifiers of a trust anchor ID's binary form, each as its base-128 octets.
fn subidentifiers(bytes: &[u8]) -> Vec<&[u8]> {
    let mut arcs = Vec::new();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b & 0x80 == 0 {
            arcs.push(&bytes[start..=i]);
            start = i + 1;
        }
    }
    arcs
}

/// The CA ID and the log number of a log ID, which is the CA ID, then the arc `0`, then a log
/// number from 1 to 65535 (draft §5.2). [`MtcError::InvalidAnchor`] for any other form.
fn split_log_id(log_id: &TrustAnchorId) -> Result<(TrustAnchorId, u16), MtcError> {
    let bytes = log_id.as_bytes();
    let arcs = subidentifiers(bytes);
    let [.., zero, number] = arcs.as_slice() else {
        return Err(MtcError::InvalidAnchor);
    };
    if *zero != [0x00] {
        return Err(MtcError::InvalidAnchor);
    }
    // `TrustAnchorId` holds only minimal subidentifiers, so one of more than three octets is
    // at least 2^21 and no log number.
    if number.len() > 3 {
        return Err(MtcError::InvalidAnchor);
    }
    let value = number
        .iter()
        .fold(0u32, |acc, &b| (acc << 7) | u32::from(b & 0x7f));
    let log_number = u16::try_from(value)
        .ok()
        .filter(|&n| n != 0)
        .ok_or(MtcError::InvalidAnchor)?;
    let ca_id = TrustAnchorId::from_binary(&bytes[..bytes.len() - zero.len() - number.len()])?;
    Ok((ca_id, log_number))
}

/// The log ID of the CA `ca_id`'s log `log_number`: the CA ID, then the arc `0`, then the log
/// number, in the binary form of a relative OID (draft §5.2). [`MtcError::InvalidAnchor`] when
/// it exceeds `MAX_TRUST_ANCHOR_ID_BYTES`.
fn log_id_of(ca_id: &TrustAnchorId, log_number: u16) -> Result<TrustAnchorId, MtcError> {
    // The log number's 7-bit groups, least significant first.
    let mut groups = Vec::new();
    let mut rest = log_number;
    loop {
        groups.push((rest & 0x7f) as u8);
        rest >>= 7;
        if rest == 0 {
            break;
        }
    }
    let mut bytes = ca_id.as_bytes().to_vec();
    bytes.push(0x00);
    for (i, group) in groups.iter().enumerate().rev() {
        bytes.push(if i == 0 { *group } else { group | 0x80 });
    }
    TrustAnchorId::from_binary(&bytes)
}

/// What a verified standalone MTC proves: the issuer, the subject, its public key, the log
/// position, and how the subtree was trusted.
#[derive(Clone, Debug)]
#[non_exhaustive]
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
    /// The issuer `Name` (full DER TLV): the CA ID as a distinguished name.
    pub issuer_der: Vec<u8>,
    /// The validity (full DER TLV).
    pub validity_der: Vec<u8>,
    /// The `[3]` extensions field (full DER TLV), if present.
    pub extensions_der: Option<Vec<u8>>,
    /// The IDs of the configured cosigners whose signatures over the subtree were valid, in
    /// the order of the proof; empty when a trusted subtree verified the certificate.
    pub verified_cosigners: Vec<TrustAnchorId>,
    /// Whether a configured trusted subtree verified the certificate, in place of the
    /// cosignatures (draft §7.2 step 11).
    pub trusted_subtree: bool,
}

/// Verify a standalone MTC against the relying party's configuration `anchors`, in the steps
/// of draft-ietf-plants-merkle-tree-certs-09 §7.2. Before the certificate is read, `anchors`
/// must meet the rules its constructors and its `with_` methods apply (a quorum from 1 to the
/// number of cosigners, the CA cosigner among the cosigners, and every revoked range and
/// trusted subtree as those methods accept them), else [`MtcError::InvalidConfig`].
///
/// - Steps 1 to 3: parse the certificate. Both signature algorithm fields must be
///   `id-alg-mtcProof`, the `signatureValue` must decode as an `MTCProof`, and the serial
///   number must be a non-negative, minimally encoded INTEGER below 2^64.
/// - Step 4: a serial number in one of `anchors.revoked_ranges` is [`MtcError::Revoked`].
/// - Step 5: the index is the low 48 bits of the serial number and the log number the bits
///   above; log number 0 is [`MtcError::InvalidCertificate`].
/// - Step 6: the issuer must be `anchors.ca_id` as a distinguished name, byte for byte, else
///   [`MtcError::IssuerMismatch`]. The log ID is built from the CA ID and the log number
///   (§5.2), [`MtcError::InvalidAnchor`] when it exceeds `MAX_TRUST_ANCHOR_ID_BYTES`.
/// - Steps 7 to 10: the index must lie in the proof's subtree `[start, end)`
///   ([`MtcError::InvalidCertificate`]), which must be a valid subtree
///   ([`MtcError::InvalidProof`]); the log entry is rebuilt from the certificate's fields, and
///   the inclusion proof is evaluated from its hash to the subtree hash.
/// - Step 11: when the log number, `start` and `end` equal those of one of
///   `anchors.trusted_subtrees`, the first such entry decides: an equal hash is success
///   without looking at the cosignatures, an unequal hash is [`MtcError::InvalidProof`].
/// - Step 12: otherwise the cosignatures are verified over the subtree with the keys of the
///   configured cosigners. A cosignature whose cosigner ID is not configured is ignored, and
///   an invalid signature by a configured cosigner does not count. No cosignature by a
///   configured cosigner is [`MtcError::UntrustedCosigner`]; fewer valid ones than
///   `anchors.quorum` is [`MtcError::QuorumNotMet`]; and no valid one by the CA cosigner, the
///   configured cosigner whose ID is the CA ID (§5.4, §7.3), is
///   [`MtcError::CaCosignatureMissing`].
///
/// This replaces only the signature verification part of X.509 path validation (§7.2). Left
/// to the caller are: the validity time, the name (subject and subjectAltName), key usage,
/// extended key usage, basicConstraints, critical extensions, whether the subject public key
/// algorithm is acceptable, any revocation beyond the configured ranges, and, for trusted
/// subtrees, the assurance §7.4 requires before one is configured: that the subtree is
/// consistent with the log.
pub fn verify_standalone_mtc(
    cert_der: &[u8],
    anchors: &TrustAnchors,
) -> Result<VerifiedMtc, MtcError> {
    // The fields of `TrustAnchors` are public, so the rules of its constructors and `with_`
    // methods are checked here as well: a quorum of 0 would accept a certificate without any
    // cosignature, and a revoked range or trusted subtree pushed into its field directly must
    // not be silently without effect.
    anchors.check()?;
    // Steps 1 to 3.
    let parsed = parse_mtc(cert_der)?;
    let serial = parsed.serial;
    // Step 4.
    if anchors
        .revoked_ranges
        .iter()
        .any(|range| range.first <= serial && serial <= range.last)
    {
        return Err(MtcError::Revoked);
    }
    // Step 5.
    let log_number = (serial >> 48) as u16;
    if log_number == 0 {
        return Err(MtcError::InvalidCertificate);
    }
    let index = serial & crate::proof::MAX_SUBTREE_INDEX;
    // Step 6.
    if parsed.issuer_der != anchors.ca_id.to_name_der() {
        return Err(MtcError::IssuerMismatch);
    }
    let log_id = log_id_of(&anchors.ca_id, log_number)?;
    // Steps 7 to 10.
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
    // Step 11: the first trusted subtree with this log number, start and end decides.
    let trusted_hash = anchors
        .trusted_subtrees
        .iter()
        .find(|subtree| {
            subtree.log_number == log_number
                && subtree.start == proof.start
                && subtree.end == proof.end
        })
        .map(|subtree| subtree.hash);
    let mut verified_cosigners = Vec::new();
    match trusted_hash {
        Some(hash) if hash != subtree_hash => return Err(MtcError::InvalidProof),
        Some(_) => {}
        None => {
            // Step 12: verify the cosignatures over the subtree and keep the configured
            // cosigners whose signatures are valid. Unrecognized cosigner IDs are ignored
            // (draft §7.2, incl. GREASE); an invalid cosignature from a configured cosigner
            // does not count but does not abort either — the draft asks for a sufficient
            // set of *valid* signatures.
            let log_origin = oid_name(&log_id);
            let mut configured_seen = false;
            for sig in &proof.signatures {
                let Some(cosigner) = anchors.cosigners.iter().find(|c| c.id == sig.cosigner_id)
                else {
                    continue; // unrecognized cosigner: ignored
                };
                configured_seen = true;
                let subtree = CosignedSubtree {
                    cosigner_name: oid_name(&cosigner.id),
                    timestamp: 0, // zero inside an MTCProof (§6.2)
                    log_origin: log_origin.clone(),
                    start: proof.start,
                    end: proof.end,
                    subtree_hash,
                };
                if verify_mldsa65(&cosigner.public_key, &subtree, &sig.signature).is_ok() {
                    verified_cosigners.push(cosigner.id.clone());
                }
            }
            if verified_cosigners.len() < anchors.quorum {
                return Err(if configured_seen {
                    MtcError::QuorumNotMet
                } else {
                    MtcError::UntrustedCosigner
                });
            }
            // The CA cosigner's ID is the CA ID (§5.4), and its signature is required (§7.3).
            if !verified_cosigners.contains(&anchors.ca_id) {
                return Err(MtcError::CaCosignatureMissing);
            }
        }
    }
    Ok(VerifiedMtc {
        subject_der: parsed.subject_der,
        spki_der: parsed.spki_der,
        serial,
        log_number,
        index,
        issuer_der: parsed.issuer_der,
        validity_der: parsed.validity_der,
        extensions_der: parsed.extensions_der,
        verified_cosigners,
        trusted_subtree: trusted_hash.is_some(),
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

    /// The CA ID of the test certificates; the CA cosigner has it as its cosigner ID.
    const CA_ID: &str = "32473.100";

    /// The ID of a cosigner that is not the CA cosigner.
    const OTHER_COSIGNER_ID: &str = "32473.1";

    /// A cosigner of the test certificates: its ID and its ML-DSA-65 key pair.
    struct TestCosigner {
        id: TrustAnchorId,
        key: krypto::SecretBuf,
        public_key: Vec<u8>,
    }

    impl TestCosigner {
        fn new(id: &str) -> Self {
            let (key, public_key) = krypto::sign::mldsa65_keypair().unwrap();
            Self {
                id: TrustAnchorId::from_oid_dotted(id).unwrap(),
                key,
                public_key,
            }
        }

        /// The cosigner as a relying party configures it.
        fn trusted(&self) -> TrustedCosigner {
            TrustedCosigner {
                id: self.id.clone(),
                public_key: self.public_key.clone(),
            }
        }
    }

    /// The log ID of the CA `ca_id`'s log `log_number`, built from the dotted form.
    fn dotted_log_id(ca_id: &TrustAnchorId, log_number: u16) -> TrustAnchorId {
        TrustAnchorId::from_oid_dotted(&format!("{}.0.{log_number}", ca_id.to_oid_dotted()))
            .unwrap()
    }

    /// A certificate for entry 0 of a log of one entry, the CA `ca_id`'s log `log_number`,
    /// with `issuer_der` as the issuer of the log entry and the certificate, and the subtree
    /// `[0, 1)` signed by `signers`. Returns the certificate and the subtree hash.
    fn issue_test_cert(
        ca_id: &TrustAnchorId,
        log_number: u16,
        issuer_der: &[u8],
        signers: &[&TestCosigner],
    ) -> (CertificateDer<'static>, Hash) {
        let mut tree = MerkleTree::new();
        let log_id = dotted_log_id(ca_id, log_number);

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
            issuer: issuer_der.to_vec(),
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
        let mut cosignatures: Vec<Cosignature> = signers
            .iter()
            .map(|signer| {
                let subtree = CosignedSubtree {
                    cosigner_name: oid_name(&signer.id),
                    timestamp: 0,
                    log_origin: oid_name(&log_id),
                    start: 0,
                    end: n,
                    subtree_hash,
                };
                Cosignature {
                    cosigner_id: signer.id.clone(),
                    signature: sign_mldsa65(&signer.key, &subtree).unwrap(),
                }
            })
            .collect();
        // The proof orders its cosignatures by cosigner ID: shorter first, then lexicographic.
        cosignatures.sort_by(|a, b| {
            let (a, b) = (a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes());
            (a.len(), a).cmp(&(b.len(), b))
        });
        let params = MtcCertParams {
            log_number,
            index,
            issuer_der: issuer_der.to_vec(),
            validity_der: validity(),
            subject_der: dn("example.test"),
            spki_der,
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: 0,
            subtree_end: n,
            inclusion_proof,
            cosignatures,
        };
        (build_standalone_cert(&params).unwrap(), subtree_hash)
    }

    struct Fixture {
        cert: CertificateDer<'static>,
        anchors: TrustAnchors,
        log_id: TrustAnchorId,
        ca_id: TrustAnchorId,
        ca_cosigner: TestCosigner,
        subtree_hash: Hash,
    }

    fn fixture() -> Fixture {
        fixture_with_log_number(1)
    }

    /// The fixture, issued from log `log_number` of the CA [`CA_ID`], with the CA ID as its
    /// issuer and signed by the CA cosigner; its anchors are built by `TrustAnchors::new` from
    /// the log ID, with the CA cosigner and quorum 1.
    fn fixture_with_log_number(log_number: u16) -> Fixture {
        let ca_id = TrustAnchorId::from_oid_dotted(CA_ID).unwrap();
        let log_id = dotted_log_id(&ca_id, log_number);
        let ca_cosigner = TestCosigner::new(CA_ID);
        let (cert, subtree_hash) =
            issue_test_cert(&ca_id, log_number, &ca_id.to_name_der(), &[&ca_cosigner]);
        let anchors = TrustAnchors::new(log_id.clone(), vec![ca_cosigner.trusted()], 1).unwrap();
        Fixture {
            cert,
            anchors,
            log_id,
            ca_id,
            ca_cosigner,
            subtree_hash,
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
                        id: TrustAnchorId::from_oid_dotted(CA_ID).unwrap(),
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
        // Anchors without revoked ranges, so step 4 passes and step 5 decides.
        let anchors =
            TrustAnchors::for_ca(f.ca_id.clone(), f.anchors.cosigners.clone(), 1).unwrap();
        assert!(matches!(
            verify_standalone_mtc(&cert, &anchors),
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
        // Two trusted cosigners, the CA cosigner with a valid and another with a garbage
        // cosignature: quorum 1 verifies (garbage simply does not count), quorum 2 fails
        // with QuorumNotMet.
        let ca_id = TrustAnchorId::from_oid_dotted(CA_ID).unwrap();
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
            issuer: ca_id.to_name_der(),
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
        let log_id =
            TrustAnchorId::from_oid_dotted(&format!("{}.0.1", ca_id.to_oid_dotted())).unwrap();
        let c1 = ca_id.clone();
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
            issuer_der: ca_id.to_name_der(),
            validity_der: validity(),
            subject_der: dn("example.test"),
            spki_der: spki_der.clone(),
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: 0,
            subtree_end: n,
            inclusion_proof: vec![], // index 0 in [0, 1): empty proof
            // Ordered by cosigner ID: 32473.2 before 32473.100.
            cosignatures: vec![garbage, mk(&c1, &k1)],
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
            issuer_der: f.ca_id.to_name_der(),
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
                id: TrustAnchorId::from_oid_dotted(CA_ID).unwrap(),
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
        // This log ID's last arc is 2^64 + 1, which a 64-bit accumulator would read as 1. It
        // is no log number, so `new` refuses the log ID.
        let f = fixture();
        let log_id = TrustAnchorId::from_binary(&[
            0x81, 0xfd, 0x59, 0x64, 0x00, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
            0x01,
        ])
        .unwrap();
        assert_eq!(log_id.to_oid_dotted(), "32473.100.0.18446744073709551617");
        assert!(matches!(
            TrustAnchors::new(log_id, f.anchors.cosigners.clone(), 1),
            Err(MtcError::InvalidAnchor)
        ));
    }

    #[test]
    fn new_refuses_a_log_id_that_is_not_a_ca_id_0_and_a_log_number() {
        let f = fixture();
        for text in [
            "32473.100.1.1",
            "32473.100.0.0",
            "32473.100.0.65536",
            "0.1",
            "32473",
        ] {
            let log_id = TrustAnchorId::from_oid_dotted(text).unwrap();
            assert!(
                matches!(
                    TrustAnchors::new(log_id, f.anchors.cosigners.clone(), 1),
                    Err(MtcError::InvalidAnchor)
                ),
                "{text}"
            );
        }
        // The largest log number, in three base-128 octets, is accepted.
        let anchors = TrustAnchors::new(
            TrustAnchorId::from_oid_dotted("32473.100.0.65535").unwrap(),
            f.anchors.cosigners.clone(),
            1,
        )
        .unwrap();
        assert_eq!(anchors.ca_id, f.ca_id);
    }

    #[test]
    fn log_id_of_appends_0_and_the_log_number() {
        let ca_id = TrustAnchorId::from_oid_dotted(CA_ID).unwrap();
        for log_number in [1u16, 127, 128, 16383, 16384, 65535] {
            assert_eq!(
                log_id_of(&ca_id, log_number).unwrap(),
                dotted_log_id(&ca_id, log_number)
            );
        }
        // A CA ID of 30 bytes leaves room for `0` and a log number of one octet only.
        let mut long = vec![0x01; 29];
        long.push(0x02);
        let long_ca_id = TrustAnchorId::from_binary(&long).unwrap();
        assert_eq!(log_id_of(&long_ca_id, 1).unwrap().as_bytes().len(), 32);
        assert!(matches!(
            log_id_of(&long_ca_id, 128),
            Err(MtcError::InvalidAnchor)
        ));
    }

    #[test]
    fn serial_in_a_revoked_range_is_revoked() {
        let f = fixture();
        let serial = parse_mtc(f.cert.as_ref()).unwrap().serial;
        let anchors = || TrustAnchors::for_ca(f.ca_id.clone(), f.anchors.cosigners.clone(), 1);
        let revoked = |first, last| {
            anchors()
                .unwrap()
                .with_revoked_ranges(vec![RevokedRange { first, last }])
                .unwrap()
        };
        // The serial number as the first, and as the last, serial number of a range.
        for range in [revoked(serial, serial + 10), revoked(serial - 10, serial)] {
            assert!(matches!(
                verify_standalone_mtc(f.cert.as_ref(), &range),
                Err(MtcError::Revoked)
            ));
        }
        // Ranges just below and just above the serial number.
        for range in [revoked(0, serial - 1), revoked(serial + 1, u64::MAX)] {
            assert!(verify_standalone_mtc(f.cert.as_ref(), &range).is_ok());
        }
    }

    #[test]
    fn new_revokes_every_other_log_and_for_ca_accepts_another_log() {
        // A certificate from log 2 of the CA.
        let f = fixture_with_log_number(2);
        let log_1 = dotted_log_id(&f.ca_id, 1);
        let anchors = TrustAnchors::new(log_1, f.anchors.cosigners.clone(), 1).unwrap();
        assert_eq!(
            anchors.revoked_ranges,
            vec![
                RevokedRange {
                    first: 0,
                    last: (1 << 48) - 1
                },
                RevokedRange {
                    first: 2 << 48,
                    last: u64::MAX
                },
            ]
        );
        assert!(matches!(
            verify_standalone_mtc(f.cert.as_ref(), &anchors),
            Err(MtcError::Revoked)
        ));
        let anchors =
            TrustAnchors::for_ca(f.ca_id.clone(), f.anchors.cosigners.clone(), 1).unwrap();
        assert!(anchors.revoked_ranges.is_empty());
        let verified = verify_standalone_mtc(f.cert.as_ref(), &anchors).unwrap();
        assert_eq!(verified.log_number, 2);
    }

    #[test]
    fn log_number_65535_with_new() {
        let f = fixture_with_log_number(65535);
        // No log above 65535, so only the range below it is revoked.
        assert_eq!(
            f.anchors.revoked_ranges,
            vec![RevokedRange {
                first: 0,
                last: (65535 << 48) - 1
            }]
        );
        let verified = verify_standalone_mtc(f.cert.as_ref(), &f.anchors).unwrap();
        assert_eq!(verified.log_number, 65535);
        // A certificate from log 65534 of the same CA is revoked.
        let below = fixture_with_log_number(65534);
        let anchors =
            TrustAnchors::new(f.log_id.clone(), below.anchors.cosigners.clone(), 1).unwrap();
        assert!(matches!(
            verify_standalone_mtc(below.cert.as_ref(), &anchors),
            Err(MtcError::Revoked)
        ));
    }

    #[test]
    fn issuer_that_is_another_name_is_issuer_mismatch() {
        let f = fixture();
        let (cert, _) = issue_test_cert(&f.ca_id, 1, &dn("Test MTC CA"), &[&f.ca_cosigner]);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &f.anchors),
            Err(MtcError::IssuerMismatch)
        ));
    }

    #[test]
    fn issuer_of_another_ca_id_is_issuer_mismatch() {
        let f = fixture();
        let other_ca_id = TrustAnchorId::from_oid_dotted("32473.101").unwrap();
        let (cert, _) = issue_test_cert(&f.ca_id, 1, &other_ca_id.to_name_der(), &[&f.ca_cosigner]);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &f.anchors),
            Err(MtcError::IssuerMismatch)
        ));
    }

    #[test]
    fn trusted_subtree_verifies_without_cosignatures_and_an_unequal_hash_is_invalid_proof() {
        let f = fixture();
        // The same log entry, with no cosignature at all.
        let (cert, subtree_hash) = issue_test_cert(&f.ca_id, 1, &f.ca_id.to_name_der(), &[]);
        assert_eq!(subtree_hash, f.subtree_hash);
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &f.anchors),
            Err(MtcError::UntrustedCosigner)
        ));
        let trusting = |hash| {
            f.anchors
                .clone()
                .with_trusted_subtrees(vec![TrustedSubtree {
                    log_number: 1,
                    start: 0,
                    end: 1,
                    hash,
                }])
                .unwrap()
        };
        let verified = verify_standalone_mtc(cert.as_ref(), &trusting(subtree_hash)).unwrap();
        assert!(verified.trusted_subtree);
        assert!(verified.verified_cosigners.is_empty());
        let mut other_hash = subtree_hash;
        other_hash[0] ^= 1;
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &trusting(other_hash)),
            Err(MtcError::InvalidProof)
        ));
    }

    #[test]
    fn signature_only_by_a_non_ca_cosigner_is_ca_cosignature_missing() {
        let f = fixture();
        let other = TestCosigner::new(OTHER_COSIGNER_ID);
        let (cert, _) = issue_test_cert(&f.ca_id, 1, &f.ca_id.to_name_der(), &[&other]);
        let anchors = TrustAnchors::new(
            f.log_id.clone(),
            vec![f.ca_cosigner.trusted(), other.trusted()],
            1,
        )
        .unwrap();
        assert!(matches!(
            verify_standalone_mtc(cert.as_ref(), &anchors),
            Err(MtcError::CaCosignatureMissing)
        ));
    }

    #[test]
    fn quorum_2_with_the_ca_cosigner_and_one_other() {
        let f = fixture();
        let other = TestCosigner::new(OTHER_COSIGNER_ID);
        let (cert, _) = issue_test_cert(
            &f.ca_id,
            1,
            &f.ca_id.to_name_der(),
            &[&f.ca_cosigner, &other],
        );
        let anchors = TrustAnchors::new(
            f.log_id.clone(),
            vec![f.ca_cosigner.trusted(), other.trusted()],
            2,
        )
        .unwrap();
        let verified = verify_standalone_mtc(cert.as_ref(), &anchors).unwrap();
        assert!(!verified.trusted_subtree);
        // In the order of the proof: 32473.1 before 32473.100.
        assert_eq!(
            verified.verified_cosigners,
            vec![other.id.clone(), f.ca_id.clone()]
        );
    }

    #[test]
    fn configuration_without_the_ca_cosigner_is_invalid_config() {
        let f = fixture();
        let other = TestCosigner::new(OTHER_COSIGNER_ID);
        assert!(matches!(
            TrustAnchors::new(f.log_id.clone(), vec![other.trusted()], 1),
            Err(MtcError::InvalidConfig)
        ));
        assert!(matches!(
            TrustAnchors::for_ca(f.ca_id.clone(), vec![other.trusted()], 1),
            Err(MtcError::InvalidConfig)
        ));
        let without = TrustAnchors {
            cosigners: vec![other.trusted()],
            ..f.anchors.clone()
        };
        assert!(matches!(
            verify_standalone_mtc(f.cert.as_ref(), &without),
            Err(MtcError::InvalidConfig)
        ));
        // Checked before the certificate bytes are read.
        assert!(matches!(
            verify_standalone_mtc(&[], &without),
            Err(MtcError::InvalidConfig)
        ));
    }

    #[test]
    fn configuration_methods_refuse_invalid_entries() {
        let anchors = fixture().anchors;
        let range = |first, last| {
            anchors
                .clone()
                .with_revoked_ranges(vec![RevokedRange { first, last }])
        };
        assert!(matches!(range(5, 4), Err(MtcError::InvalidConfig)));
        assert!(range(5, 5).is_ok());
        let subtree = |log_number, start, end| {
            anchors.clone().with_trusted_subtrees(vec![TrustedSubtree {
                log_number,
                start,
                end,
                hash: [0; 32],
            }])
        };
        for (log_number, start, end) in [(0, 0, 1), (1, 1, 1), (1, 2, 1), (1, 1, 3)] {
            assert!(
                matches!(
                    subtree(log_number, start, end),
                    Err(MtcError::InvalidConfig)
                ),
                "{log_number} [{start}, {end})"
            );
        }
        assert!(subtree(1, 2, 4).is_ok());
    }

    #[test]
    fn invalid_range_or_subtree_in_struct_literal_is_invalid_config() {
        let f = fixture();
        let bad_range = TrustAnchors {
            revoked_ranges: vec![RevokedRange { first: 5, last: 4 }],
            ..f.anchors.clone()
        };
        let bad_subtree = TrustAnchors {
            trusted_subtrees: vec![TrustedSubtree {
                log_number: 1,
                start: 1,
                end: 3,
                hash: f.subtree_hash,
            }],
            ..f.anchors.clone()
        };
        for anchors in [&bad_range, &bad_subtree] {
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
    fn verified_mtc_carries_the_issuer_validity_and_extensions() {
        let f = fixture();
        let verified = verify_standalone_mtc(f.cert.as_ref(), &f.anchors).unwrap();
        assert_eq!(verified.issuer_der, f.ca_id.to_name_der());
        assert_eq!(verified.validity_der, validity());
        assert_eq!(verified.extensions_der, None);
        assert_eq!(verified.verified_cosigners, vec![f.ca_id.clone()]);
        assert!(!verified.trusted_subtree);
    }
}
