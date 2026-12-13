// SPDX-License-Identifier: MIT OR Apache-2.0

use super::error::MtcError;

pub const MAX_TRUST_ANCHOR_ID_BYTES: usize = 32;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustAnchorId {
    bytes: Vec<u8>,
}

impl TrustAnchorId {
    pub fn from_binary(bytes: &[u8]) -> Result<Self, MtcError> {
        if bytes.is_empty() || bytes.len() > MAX_TRUST_ANCHOR_ID_BYTES {
            return Err(MtcError::InvalidAnchor);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn from_oid_dotted(text: &str) -> Result<Self, MtcError> {
        let mut arcs: Vec<u64> = Vec::new();
        for part in text.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(MtcError::InvalidAnchor);
            }
            let arc: u64 = part.parse().map_err(|_| MtcError::InvalidAnchor)?;
            arcs.push(arc);
        }
        if arcs.is_empty() {
            return Err(MtcError::InvalidAnchor);
        }
        let mut bytes = Vec::new();
        for arc in arcs {
            encode_base128(arc, &mut bytes);
        }
        Self::from_binary(&bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_oid_dotted(&self) -> String {
        let arcs = decode_base128(&self.bytes);
        arcs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }
}

impl std::fmt::Debug for TrustAnchorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TrustAnchorId({})", self.to_oid_dotted())
    }
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    let mut groups = vec![(value & 0x7f) as u8];
    value >>= 7;
    while value != 0 {
        groups.push((value & 0x7f) as u8);
        value >>= 7;
    }
    for (i, g) in groups.iter().rev().enumerate() {
        let last = i == groups.len() - 1;
        out.push(if last { *g } else { g | 0x80 });
    }
}

fn decode_base128(bytes: &[u8]) -> Vec<u64> {
    let mut arcs = Vec::new();
    let mut value: u64 = 0;
    for &b in bytes {
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    arcs
}
