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
        // The content octets of a relative OID: every subidentifier must be complete
        // (no dangling continuation bit) and minimally encoded, so its first octet is not
        // 0x80 (X.690 8.19.2); later in a subidentifier 0x80 is a valid octet.
        for (i, &b) in bytes.iter().enumerate() {
            let starts_subidentifier = i == 0 || bytes[i - 1] & 0x80 == 0;
            if b & 0x80 != 0 && (i == bytes.len() - 1 || (b == 0x80 && starts_subidentifier)) {
                return Err(MtcError::InvalidAnchor);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_der_relative_oid_rejected() {
        // 0x80 inside a subidentifier, after an octet with the continuation bit.
        let id = TrustAnchorId::from_binary(&[0x81, 0x80, 0x00]).unwrap();
        assert_eq!(id.to_oid_dotted(), "16384");
        let id = TrustAnchorId::from_binary(&[0x81, 0xfd, 0x59, 0x01]).unwrap();
        assert_eq!(id.to_oid_dotted(), "32473.1");
        // 0x80 as the first octet of a subidentifier, and a dangling continuation bit.
        for bytes in [
            &[0x80, 0x01][..],
            &[0x01, 0x80, 0x01],
            &[0x81, 0x80],
            &[0x81],
        ] {
            assert!(matches!(
                TrustAnchorId::from_binary(bytes),
                Err(MtcError::InvalidAnchor)
            ));
        }
    }
}
