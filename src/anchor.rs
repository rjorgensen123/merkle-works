// SPDX-License-Identifier: MIT OR Apache-2.0
//! Trust anchor IDs (draft-ietf-tls-trust-anchor-ids §4): an OID under the PEN arc
//! `1.3.6.1.4.1`, carried as a relative OID. The binary form is the contents octets of the
//! relative OID's DER encoding (tag and length omitted), at most 32 bytes; the ASCII form is
//! the dotted decimal, e.g. `32473.1`.

use crate::error::MtcError;

/// The maximum length of a trust anchor ID's binary form.
pub const MAX_TRUST_ANCHOR_ID_BYTES: usize = 32;

/// A trust anchor ID in binary form (the contents octets of the relative OID's DER encoding).
///
/// Identifies a CA, an issuance log (CA ID + `.0.` + log number), or a cosigner; the ID pins
/// the public key and signature algorithm of that trust anchor.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustAnchorId {
    bytes: Vec<u8>,
}

impl TrustAnchorId {
    /// From the binary form (1..=32 bytes).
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

    /// From the ASCII dotted-decimal form of the relative OID, e.g. `"32473.1"`.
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

    /// The binary form, as carried in TLS and in the `MTCProof` cosigner IDs.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The ASCII dotted-decimal form of the relative OID, e.g. `32473.1`.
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

/// Base-128 (DER subidentifier) encoding of one arc: big-endian 7-bit groups, high bit set on
/// all but the last octet.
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

/// Decode base-128 content octets into arcs. The caller has validated the bytes by
/// construction (`from_binary` limits the length); a non-minimal encoding still decodes.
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
    fn dotted_roundtrip_and_known_vector() {
        // The example of draft-ietf-tls-trust-anchor-ids §4: 32473.1 encodes to
        // {0x81, 0xfd, 0x59, 0x01}.
        let id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        assert_eq!(id.as_bytes(), &[0x81, 0xfd, 0x59, 0x01]);
        assert_eq!(id.to_oid_dotted(), "32473.1");
        assert_eq!(
            TrustAnchorId::from_binary(&[0x81, 0xfd, 0x59, 0x01]).unwrap(),
            id
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert!(TrustAnchorId::from_oid_dotted("").is_err());
        assert!(TrustAnchorId::from_oid_dotted("1..2").is_err());
        assert!(TrustAnchorId::from_oid_dotted("a.b").is_err());
        assert!(TrustAnchorId::from_binary(&[]).is_err());
        assert!(TrustAnchorId::from_binary(&[0u8; 33]).is_err());
    }

    #[test]
    fn octet_0x80_inside_a_subidentifier_accepted() {
        let id = TrustAnchorId::from_binary(&[0x81, 0x80, 0x00]).unwrap();
        assert_eq!(id.to_oid_dotted(), "16384");
        let id = TrustAnchorId::from_binary(&[0x82, 0x80, 0x00, 0x01]).unwrap();
        assert_eq!(id.to_oid_dotted(), "32768.1");
        assert_eq!(
            TrustAnchorId::from_oid_dotted("16384").unwrap().as_bytes(),
            &[0x81, 0x80, 0x00]
        );
        assert_eq!(
            TrustAnchorId::from_oid_dotted("32768.1")
                .unwrap()
                .as_bytes(),
            &[0x82, 0x80, 0x00, 0x01]
        );
        // 0x80 as the first octet of a subidentifier, and a dangling continuation bit.
        assert!(TrustAnchorId::from_binary(&[0x80, 0x01]).is_err());
        assert!(TrustAnchorId::from_binary(&[0x01, 0x80, 0x01]).is_err());
        assert!(TrustAnchorId::from_binary(&[0x81, 0x80]).is_err());
    }
}
