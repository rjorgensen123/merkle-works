// SPDX-License-Identifier: MIT OR Apache-2.0
//! Issuance-log entries, draft-ietf-plants-merkle-tree-certs-09 §5.2.1: the `MTCLogEntry`
//! in TLS presentation language, and the `TBSCertificateLogEntry` in DER (carried as the
//! contents octets of its SEQUENCE in `tbs_cert_entry_data`).

use crate::der;
use crate::error::MtcError;

/// `MTCLogEntryType`: 0 = null entry, 1 = tbs_cert_entry (draft §5.2.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MtcLogEntryType {
    /// A null entry: certifies nothing, may appear at any index.
    Null,
    /// A `TBSCertificateLogEntry` follows in `tbs_cert_entry_data`.
    TbsCert,
}

impl MtcLogEntryType {
    fn from_u16(v: u16) -> Result<Self, MtcError> {
        match v {
            0 => Ok(Self::Null),
            1 => Ok(Self::TbsCert),
            _ => Err(MtcError::Malformed),
        }
    }

    fn to_u16(self) -> u16 {
        match self {
            Self::Null => 0,
            Self::TbsCert => 1,
        }
    }
}

/// One extension of a log entry: a type and its data (draft §5.2.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtcLogEntryExtension {
    /// The extension type.
    pub extension_type: u16,
    /// The extension data.
    pub extension_data: Vec<u8>,
}

/// One entry of an issuance log (draft §5.2.1), in TLS presentation language.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtcLogEntry {
    /// The entry's extensions, ascending by type, unique.
    pub extensions: Vec<MtcLogEntryExtension>,
    /// The entry type.
    pub entry_type: MtcLogEntryType,
    /// For `TbsCert`: the contents octets of the DER `TBSCertificateLogEntry`. Empty for `Null`.
    pub tbs_cert_entry_data: Vec<u8>,
}

impl MtcLogEntry {
    /// Encode in TLS presentation language: `extensions<0..2^16-1>`, `type` (uint16), then
    /// the rest of the entry as `tbs_cert_entry_data`. Fails if the extensions are not in
    /// ascending order with unique types (draft §5.2.1) or a `Null` entry carries data.
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        let mut ext = Vec::new();
        let mut prev: Option<u16> = None;
        for e in &self.extensions {
            if let Some(p) = prev
                && e.extension_type <= p
            {
                return Err(MtcError::Malformed); // ascending and unique, draft §5.2.1
            }
            prev = Some(e.extension_type);
            ext.extend_from_slice(&e.extension_type.to_be_bytes());
            ext.extend_from_slice(&(e.extension_data.len() as u16).to_be_bytes());
            ext.extend_from_slice(&e.extension_data);
        }
        if ext.len() > u16::MAX as usize {
            return Err(MtcError::Malformed);
        }
        if self.entry_type == MtcLogEntryType::Null && !self.tbs_cert_entry_data.is_empty() {
            return Err(MtcError::Malformed);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        out.extend_from_slice(&ext);
        out.extend_from_slice(&self.entry_type.to_u16().to_be_bytes());
        out.extend_from_slice(&self.tbs_cert_entry_data);
        Ok(out)
    }

    /// Decode. `bytes` is the whole entry (its total length is known by context, draft §5.2.1).
    pub fn decode(bytes: &[u8]) -> Result<Self, MtcError> {
        let mut rest = bytes;
        let (ext_len, r) = read_u16(rest)?;
        rest = r;
        let ext_len = ext_len as usize;
        if rest.len() < ext_len {
            return Err(MtcError::Malformed);
        }
        let (ext_bytes, r) = rest.split_at(ext_len);
        rest = r;
        let extensions = decode_extensions(ext_bytes)?;
        let (ty, r) = read_u16(rest)?;
        let entry_type = MtcLogEntryType::from_u16(ty)?;
        let tbs_cert_entry_data = r.to_vec();
        if entry_type == MtcLogEntryType::Null && !tbs_cert_entry_data.is_empty() {
            return Err(MtcError::Malformed);
        }
        Ok(Self {
            extensions,
            entry_type,
            tbs_cert_entry_data,
        })
    }
}

fn decode_extensions(mut bytes: &[u8]) -> Result<Vec<MtcLogEntryExtension>, MtcError> {
    let mut out = Vec::new();
    let mut prev: Option<u16> = None;
    while !bytes.is_empty() {
        let (ty, r) = read_u16(bytes)?;
        let (len, r) = read_u16(r)?;
        bytes = r;
        let len = len as usize;
        if bytes.len() < len {
            return Err(MtcError::Malformed);
        }
        let (data, r) = bytes.split_at(len);
        bytes = r;
        if let Some(p) = prev
            && ty <= p
        {
            return Err(MtcError::Malformed); // must be ascending and unique
        }
        prev = Some(ty);
        out.push(MtcLogEntryExtension {
            extension_type: ty,
            extension_data: data.to_vec(),
        });
    }
    Ok(out)
}

fn read_u16(bytes: &[u8]) -> Result<(u16, &[u8]), MtcError> {
    if bytes.len() < 2 {
        return Err(MtcError::Malformed);
    }
    Ok((u16::from_be_bytes([bytes[0], bytes[1]]), &bytes[2..]))
}

/// The `TBSCertificateLogEntry` (draft §5.2.1), held as the raw DER TLVs of its fields.
///
/// Fields, in order: \[0\] version (optional, default v1), issuer, validity, subject,
/// subjectPublicKeyAlgorithm, subjectPublicKeyInfoHash, \[1\] issuerUniqueID (optional),
/// \[2\] subjectUniqueID (optional), \[3\] extensions (optional).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TbsCertificateLogEntry {
    /// The full DER TLV of the version field, if present.
    pub version: Option<Vec<u8>>,
    /// The full DER TLV of the issuer `Name`.
    pub issuer: Vec<u8>,
    /// The full DER TLV of the validity.
    pub validity: Vec<u8>,
    /// The full DER TLV of the subject `Name`.
    pub subject: Vec<u8>,
    /// The full DER TLV of the subjectPublicKeyAlgorithm `AlgorithmIdentifier`.
    pub subject_public_key_algorithm: Vec<u8>,
    /// The subjectPublicKeyInfoHash value (SHA-256 of the DER subjectPublicKeyInfo).
    pub subject_public_key_info_hash: Vec<u8>,
    /// The issuerUniqueID content, if present.
    pub issuer_unique_id: Option<Vec<u8>>,
    /// The subjectUniqueID content, if present.
    pub subject_unique_id: Option<Vec<u8>>,
    /// The full DER TLV of the extensions field, if present.
    pub extensions: Option<Vec<u8>>,
}

impl TbsCertificateLogEntry {
    /// Decode from the contents octets of the DER SEQUENCE (what `tbs_cert_entry_data`
    /// carries). Strict: no trailing bytes.
    pub fn decode(data: &[u8]) -> Result<Self, MtcError> {
        let mut rest = data;
        let mut version = None;
        if let Ok((tlv, r)) = der::read_tlv(rest)
            && tlv.tag == der::TAG_CTX_0
        {
            // [0] EXPLICIT Version: the content must be exactly one INTEGER TLV.
            let (inner, irest) = der::read_tlv(tlv.content)?;
            if inner.tag != 0x02 || !irest.is_empty() {
                return Err(MtcError::Malformed);
            }
            // DER omits the DEFAULT v1 (0), so a present version is v2 (1) or v3 (2), in
            // one content octet.
            if !matches!(inner.content, [1] | [2]) {
                return Err(MtcError::Malformed);
            }
            version = Some(der::tlv(der::TAG_CTX_0, tlv.content));
            rest = r;
        }
        let issuer = read_field(&mut rest, der::TAG_SEQUENCE)?;
        let validity = read_field(&mut rest, der::TAG_SEQUENCE)?;
        let subject = read_field(&mut rest, der::TAG_SEQUENCE)?;
        let subject_public_key_algorithm = read_field(&mut rest, der::TAG_SEQUENCE)?;
        let (spki_tlv, r) = der::read_tlv(rest)?;
        if spki_tlv.tag != der::TAG_OCTET_STRING {
            return Err(MtcError::Malformed);
        }
        if spki_tlv.content.len() != 32 {
            return Err(MtcError::Malformed); // subjectPublicKeyInfoHash is HASH_SIZE (SHA-256)
        }
        rest = r;
        let spki_hash = spki_tlv.content.to_vec();
        let mut issuer_unique_id = None;
        let mut subject_unique_id = None;
        let mut extensions = None;
        // The optional fields come in DER order: [1], [2], [3].
        while !rest.is_empty() {
            let (tlv, r) = der::read_tlv(rest)?;
            rest = r;
            match tlv.tag {
                der::TAG_CTX_1_IMPLICIT => {
                    if issuer_unique_id.is_some() {
                        return Err(MtcError::Malformed); // duplicate field
                    }
                    if subject_unique_id.is_some() || extensions.is_some() {
                        return Err(MtcError::Malformed); // [1] after [2] or [3]
                    }
                    issuer_unique_id = Some(tlv.content.to_vec());
                }
                der::TAG_CTX_2_IMPLICIT => {
                    if subject_unique_id.is_some() {
                        return Err(MtcError::Malformed); // duplicate field
                    }
                    if extensions.is_some() {
                        return Err(MtcError::Malformed); // [2] after [3]
                    }
                    subject_unique_id = Some(tlv.content.to_vec());
                }
                der::TAG_CTX_3 => {
                    if extensions.is_some() {
                        return Err(MtcError::Malformed); // duplicate field
                    }
                    extensions = Some(der::tlv(der::TAG_CTX_3, tlv.content));
                }
                _ => return Err(MtcError::Malformed),
            }
        }
        Ok(Self {
            version,
            issuer,
            validity,
            subject,
            subject_public_key_algorithm,
            subject_public_key_info_hash: spki_hash,
            issuer_unique_id,
            subject_unique_id,
            extensions,
        })
    }

    /// Encode to the contents octets of the DER SEQUENCE (what `tbs_cert_entry_data` carries).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.version {
            out.extend_from_slice(v);
        }
        out.extend_from_slice(&self.issuer);
        out.extend_from_slice(&self.validity);
        out.extend_from_slice(&self.subject);
        out.extend_from_slice(&self.subject_public_key_algorithm);
        out.extend_from_slice(&der::tlv(
            der::TAG_OCTET_STRING,
            &self.subject_public_key_info_hash,
        ));
        if let Some(u) = &self.issuer_unique_id {
            out.extend_from_slice(&der::tlv(der::TAG_CTX_1_IMPLICIT, u));
        }
        if let Some(u) = &self.subject_unique_id {
            out.extend_from_slice(&der::tlv(der::TAG_CTX_2_IMPLICIT, u));
        }
        if let Some(e) = &self.extensions {
            out.extend_from_slice(e);
        }
        out
    }
}

fn read_field(rest: &mut &[u8], tag: u8) -> Result<Vec<u8>, MtcError> {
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

    fn sample_entry() -> MtcLogEntry {
        MtcLogEntry {
            extensions: vec![
                MtcLogEntryExtension {
                    extension_type: 1,
                    extension_data: b"a".to_vec(),
                },
                MtcLogEntryExtension {
                    extension_type: 7,
                    extension_data: b"bc".to_vec(),
                },
            ],
            entry_type: MtcLogEntryType::TbsCert,
            tbs_cert_entry_data: b"\x30\x03\x02\x01\x01".to_vec(),
        }
    }

    #[test]
    fn log_entry_roundtrip() {
        let e = sample_entry();
        let bytes = e.encode().unwrap();
        assert_eq!(MtcLogEntry::decode(&bytes).unwrap(), e);
    }

    #[test]
    fn null_entry_has_no_data() {
        let e = MtcLogEntry {
            extensions: vec![],
            entry_type: MtcLogEntryType::Null,
            tbs_cert_entry_data: vec![],
        };
        let bytes = e.encode().unwrap();
        assert_eq!(bytes, [0, 0, 0, 0]);
        assert_eq!(MtcLogEntry::decode(&bytes).unwrap(), e);
        let bad = MtcLogEntry {
            tbs_cert_entry_data: vec![1],
            ..e.clone()
        };
        assert!(bad.encode().is_err());
    }

    #[test]
    fn extensions_must_be_ascending_unique() {
        let mut e = sample_entry();
        e.extensions.swap(0, 1);
        assert!(e.encode().is_err());
        // duplicate types rejected on decode: extensions blob of two type-1 extensions,
        // then type = 1 (tbs_cert_entry)
        let raw: &[u8] = &[0, 10, 0, 1, 0, 1, b'x', 0, 1, 0, 1, b'y', 0, 1];
        assert!(MtcLogEntry::decode(raw).is_err());
    }

    #[test]
    fn tbs_cert_entry_roundtrip() {
        let tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]),
            issuer: der::tlv(der::TAG_SEQUENCE, b"issuer"),
            validity: der::tlv(der::TAG_SEQUENCE, b"valid"),
            subject: der::tlv(der::TAG_SEQUENCE, b"subject"),
            subject_public_key_algorithm: der::tlv(der::TAG_SEQUENCE, b"alg"),
            subject_public_key_info_hash: vec![7u8; 32],
            issuer_unique_id: None,
            subject_unique_id: Some(b"uid".to_vec()),
            extensions: Some(der::tlv(der::TAG_CTX_3, b"ext")),
        };
        let data = tbs.encode();
        let back = TbsCertificateLogEntry::decode(&data).unwrap();
        assert_eq!(back, tbs);
        assert_eq!(back.subject_public_key_info_hash, vec![7u8; 32]);
    }

    fn minimal_tbs(version: Option<Vec<u8>>) -> TbsCertificateLogEntry {
        TbsCertificateLogEntry {
            version,
            issuer: der::tlv(der::TAG_SEQUENCE, b"issuer"),
            validity: der::tlv(der::TAG_SEQUENCE, b"valid"),
            subject: der::tlv(der::TAG_SEQUENCE, b"subject"),
            subject_public_key_algorithm: der::tlv(der::TAG_SEQUENCE, b"alg"),
            subject_public_key_info_hash: vec![7u8; 32],
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        }
    }

    #[test]
    fn optional_fields_out_of_der_order_rejected() {
        // [3] before [1].
        let mut data = minimal_tbs(None).encode();
        data.extend_from_slice(&der::tlv(der::TAG_CTX_3, b"ext"));
        data.extend_from_slice(&der::tlv(der::TAG_CTX_1_IMPLICIT, b"uid"));
        assert_eq!(
            TbsCertificateLogEntry::decode(&data),
            Err(MtcError::Malformed)
        );
    }

    #[test]
    fn version_other_than_v2_or_v3_rejected() {
        let bad_versions: [&[u8]; 3] = [
            &[0xa0, 0x02, 0x02, 0x00],             // empty INTEGER
            &[0xa0, 0x04, 0x02, 0x02, 0x00, 0x02], // non-minimal INTEGER
            &[0xa0, 0x03, 0x02, 0x01, 0x00],       // explicit DEFAULT v1
        ];
        for v in bad_versions {
            let data = minimal_tbs(Some(v.to_vec())).encode();
            assert_eq!(
                TbsCertificateLogEntry::decode(&data),
                Err(MtcError::Malformed)
            );
        }
        for v in [1u8, 2] {
            let data = minimal_tbs(Some(vec![0xa0, 0x03, 0x02, 0x01, v])).encode();
            assert!(TbsCertificateLogEntry::decode(&data).is_ok());
        }
    }
}
