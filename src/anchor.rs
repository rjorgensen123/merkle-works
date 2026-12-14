// SPDX-License-Identifier: MIT OR Apache-2.0
//! Trust anchor IDs (draft-ietf-tls-trust-anchor-ids §4): an OID under the PEN arc
//! `1.3.6.1.4.1`, carried as a relative OID. The binary form is the contents octets of the
//! relative OID's DER encoding (tag and length omitted), at most 32 bytes; the ASCII form is
//! the dotted decimal, e.g. `32473.1`.

use crate::der;
use crate::error::MtcError;

/// The maximum length of a trust anchor ID's binary form.
pub const MAX_TRUST_ANCHOR_ID_BYTES: usize = 32;

/// The content octets of `id-rdna-trustAnchorID`, `1.3.6.1.5.5.7.25.3`
/// (draft-ietf-tls-trust-anchor-ids §4.1).
const ID_RDNA_TRUST_ANCHOR_ID: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03];

/// The DER tag of an OBJECT IDENTIFIER.
const TAG_OID: u8 = 0x06;
/// The DER tag of a RELATIVE-OID.
const TAG_RELATIVE_OID: u8 = 0x0d;
/// The DER tag of a SET OF.
const TAG_SET: u8 = 0x31;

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

    /// From the ASCII dotted-decimal form of the relative OID, e.g. `"32473.1"`. An arc may
    /// have any width, as long as the binary form stays within `MAX_TRUST_ANCHOR_ID_BYTES`.
    pub fn from_oid_dotted(text: &str) -> Result<Self, MtcError> {
        let mut arcs: Vec<Vec<u8>> = Vec::new();
        for part in text.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(MtcError::InvalidAnchor);
            }
            let arc = encode_base128(part).ok_or(MtcError::InvalidAnchor)?;
            arcs.push(arc);
        }
        if arcs.is_empty() {
            return Err(MtcError::InvalidAnchor);
        }
        Self::from_binary(&arcs.concat())
    }

    /// The binary form, as carried in TLS and in the `MTCProof` cosigner IDs.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The ASCII dotted-decimal form of the relative OID, e.g. `32473.1`. Every arc is
    /// given at its exact value, whatever its width.
    pub fn to_oid_dotted(&self) -> String {
        decode_base128(&self.bytes).join(".")
    }

    /// The trust anchor ID as a PKIX distinguished name: the DER of a `Name` with one
    /// relative distinguished name holding one attribute of type `id-rdna-trustAnchorID`
    /// (`1.3.6.1.5.5.7.25.3`), whose value is a RELATIVE-OID holding the ID
    /// (draft-ietf-tls-trust-anchor-ids §4.1). An MTC's issuer is its log's CA ID in this
    /// form (draft-ietf-plants-merkle-tree-certs §5.2.1, §6.2).
    pub fn to_name_der(&self) -> Vec<u8> {
        let attribute_type = der::tlv(TAG_OID, &ID_RDNA_TRUST_ANCHOR_ID);
        let attribute_value = der::tlv(TAG_RELATIVE_OID, &self.bytes);
        let attribute = der::tlv(
            der::TAG_SEQUENCE,
            &[attribute_type, attribute_value].concat(),
        );
        der::tlv(der::TAG_SEQUENCE, &der::tlv(TAG_SET, &attribute))
    }
}

impl std::fmt::Debug for TrustAnchorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TrustAnchorId({})", self.to_oid_dotted())
    }
}

/// Base-128 (DER subidentifier) encoding of one arc given in decimal: big-endian 7-bit
/// groups, high bit set on all but the last octet. The value is built group by group, so it
/// is exact at any width. `None` when the text is empty or not all ASCII digits, or when the
/// arc needs more than `MAX_TRUST_ANCHOR_ID_BYTES` octets.
fn encode_base128(decimal: &str) -> Option<Vec<u8>> {
    if decimal.is_empty() {
        return None;
    }
    // The 7-bit groups, least significant first; empty while the value is zero.
    let mut groups: Vec<u8> = Vec::new();
    for digit in decimal.bytes() {
        if !digit.is_ascii_digit() {
            return None;
        }
        // groups = groups * 10 + digit
        let mut carry = u16::from(digit - b'0');
        for g in groups.iter_mut() {
            let acc = u16::from(*g) * 10 + carry;
            *g = (acc & 0x7f) as u8;
            carry = acc >> 7;
        }
        while carry != 0 {
            groups.push((carry & 0x7f) as u8);
            carry >>= 7;
        }
        if groups.len() > MAX_TRUST_ANCHOR_ID_BYTES {
            return None;
        }
    }
    if groups.is_empty() {
        groups.push(0);
    }
    let mut out = Vec::with_capacity(groups.len());
    for (i, g) in groups.iter().rev().enumerate() {
        let last = i == groups.len() - 1;
        out.push(if last { *g } else { g | 0x80 });
    }
    Some(out)
}

/// Decode base-128 content octets into the decimal text of each arc, exact at any width.
/// The caller has validated the bytes by construction (`from_binary` limits the length); a
/// non-minimal encoding still decodes.
fn decode_base128(bytes: &[u8]) -> Vec<String> {
    let mut arcs = Vec::new();
    let mut groups: Vec<u8> = Vec::new();
    for &b in bytes {
        groups.push(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(base128_to_decimal(&groups));
            groups.clear();
        }
    }
    arcs
}

/// The decimal text of one arc from its 7-bit groups, most significant first, by repeated
/// division by ten.
fn base128_to_decimal(groups: &[u8]) -> String {
    let mut quotient: Vec<u8> = groups.iter().map(|g| g & 0x7f).collect();
    // The decimal digits, least significant first.
    let mut digits: Vec<u8> = Vec::new();
    loop {
        // quotient = quotient / 10; the remainder is the next digit. The remainder is at
        // most 9, so `acc` is at most 9 * 128 + 127 and `acc / 10` fits in 7 bits.
        let mut remainder: u16 = 0;
        for g in quotient.iter_mut() {
            let acc = remainder * 128 + u16::from(*g);
            *g = (acc / 10) as u8;
            remainder = acc % 10;
        }
        digits.push(remainder as u8);
        let leading_zeros = quotient.iter().take_while(|&&g| g == 0).count();
        quotient.drain(..leading_zeros);
        if quotient.is_empty() {
            break;
        }
    }
    digits.iter().rev().map(|&d| char::from(b'0' + d)).collect()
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
    fn name_der_is_the_draft_example() {
        // draft-ietf-tls-trust-anchor-ids §4.1: the name for 32473.1 is
        // 1.3.6.1.5.5.7.25.3=#0d0481fd5901.
        let id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();
        assert_eq!(
            id.to_name_der(),
            [
                0x30, 0x14, // Name
                0x31, 0x12, // RelativeDistinguishedName
                0x30, 0x10, // AttributeTypeAndValue
                // id-rdna-trustAnchorID
                0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
                // RELATIVE-OID 32473.1
                0x0d, 0x04, 0x81, 0xfd, 0x59, 0x01,
            ]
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

    #[test]
    fn ids_that_differ_above_bit_64_print_differently() {
        // The two arcs differ by 2^64, so a 64-bit accumulator would print them alike.
        let a = TrustAnchorId::from_binary(&[
            0x83, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01,
        ])
        .unwrap();
        let b = TrustAnchorId::from_binary(&[
            0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01,
        ])
        .unwrap();
        assert_eq!(a.to_oid_dotted(), "27742741087232475265");
        assert_eq!(b.to_oid_dotted(), "9295997013522923649");
        assert_ne!(a.to_oid_dotted(), b.to_oid_dotted());
    }

    #[test]
    fn arcs_wider_than_64_bits_roundtrip() {
        // 2^64, and 2^224 - 1: the widest arc that fits in 32 octets.
        let mut widest = vec![0xff; MAX_TRUST_ANCHOR_ID_BYTES - 1];
        widest.push(0x7f);
        let cases: [(&[u8], &str); 2] = [
            (
                &[0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
                "18446744073709551616",
            ),
            (
                &widest,
                "26959946667150639794667015087019630673637144422540572481103610249215",
            ),
        ];
        for (bytes, dotted) in cases {
            let id = TrustAnchorId::from_binary(bytes).unwrap();
            assert_eq!(id.to_oid_dotted(), dotted);
            assert_eq!(
                TrustAnchorId::from_oid_dotted(&id.to_oid_dotted()).unwrap(),
                id
            );
            let id = TrustAnchorId::from_oid_dotted(dotted).unwrap();
            assert_eq!(id.as_bytes(), bytes);
            assert_eq!(id.to_oid_dotted(), dotted);
        }
    }

    #[test]
    fn arc_of_2_pow_64_minus_1_unchanged() {
        let bytes = [0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        let id = TrustAnchorId::from_oid_dotted("18446744073709551615").unwrap();
        assert_eq!(id.as_bytes(), &bytes);
        assert_eq!(
            TrustAnchorId::from_binary(&bytes).unwrap().to_oid_dotted(),
            "18446744073709551615"
        );
    }

    #[test]
    fn dotted_rejected_when_binary_form_exceeds_32_bytes() {
        // 2^224 needs 33 octets; 2^224 - 1 needs 32, and a second arc one more.
        for text in [
            "26959946667150639794667015087019630673637144422540572481103610249216",
            "26959946667150639794667015087019630673637144422540572481103610249215.0",
        ] {
            assert!(matches!(
                TrustAnchorId::from_oid_dotted(text),
                Err(MtcError::InvalidAnchor)
            ));
        }
    }
}
