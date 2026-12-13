// SPDX-License-Identifier: MIT OR Apache-2.0

use super::der;
use super::error::MtcError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MtcLogEntryType {
    Null,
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

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtcLogEntryExtension {
    pub extension_type: u16,
    pub extension_data: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtcLogEntry {
    pub extensions: Vec<MtcLogEntryExtension>,
    pub entry_type: MtcLogEntryType,
    pub tbs_cert_entry_data: Vec<u8>,
}

impl MtcLogEntry {
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        let mut ext = Vec::new();
        let mut prev: Option<u16> = None;
        for e in &self.extensions {
            if let Some(p) = prev
                && e.extension_type <= p
            {
                return Err(MtcError::Malformed);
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
            return Err(MtcError::Malformed);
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

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TbsCertificateLogEntry {
    pub version: Option<Vec<u8>>,
    pub issuer: Vec<u8>,
    pub validity: Vec<u8>,
    pub subject: Vec<u8>,
    pub subject_public_key_algorithm: Vec<u8>,
    pub subject_public_key_info_hash: Vec<u8>,
    pub issuer_unique_id: Option<Vec<u8>>,
    pub subject_unique_id: Option<Vec<u8>>,
    pub extensions: Option<Vec<u8>>,
}

impl TbsCertificateLogEntry {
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
