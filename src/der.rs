// SPDX-License-Identifier: MIT OR Apache-2.0
//! A minimal DER (X.690) reader and writer — only what the crate needs to parse
//! `TBSCertificateLogEntry` and to build a Certificate around an `MTCProof`. Not a general
//! ASN.1 library; parsing is strict: definite lengths, no trailing bytes.

use crate::error::MtcError;

/// One DER TLV: the tag octet and the content octets (identifier and length consumed).
#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
}

/// Read one TLV from the front of `input`; returns it and the rest.
pub(crate) fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), MtcError> {
    if input.len() < 2 {
        return Err(MtcError::Malformed);
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return Err(MtcError::Malformed); // multi-byte tags not needed here
    }
    let first = input[1];
    let (len, rest) = if first & 0x80 == 0 {
        (first as usize, &input[2..])
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(MtcError::Malformed);
        }
        // DER requires the minimal length encoding: no leading zero length octet, and a
        // single length octet must only be used when the short form would not do.
        if (n > 1 && input[2] == 0) || (n == 1 && input[2] < 0x80) {
            return Err(MtcError::Malformed);
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (len, &input[2 + n..])
    };
    if rest.len() < len {
        return Err(MtcError::Malformed);
    }
    Ok((
        Tlv {
            tag,
            content: &rest[..len],
        },
        &rest[len..],
    ))
}

/// Encode one TLV.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let mut len = content.len();
        let mut bytes = Vec::new();
        while len != 0 {
            bytes.push((len & 0xff) as u8);
            len >>= 8;
        }
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes.iter().rev());
    }
    out.extend_from_slice(content);
    out
}

/// DER tags used here.
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_CTX_0: u8 = 0xa0; // [0] EXPLICIT
pub(crate) const TAG_CTX_1_IMPLICIT: u8 = 0x81; // [1] IMPLICIT
pub(crate) const TAG_CTX_2_IMPLICIT: u8 = 0x82; // [2] IMPLICIT
pub(crate) const TAG_CTX_3: u8 = 0xa3; // [3] EXPLICIT
