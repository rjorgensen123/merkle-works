// SPDX-License-Identifier: MIT OR Apache-2.0

use super::error::MtcError;

#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
}

pub fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), MtcError> {
    if input.len() < 2 {
        return Err(MtcError::Malformed);
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return Err(MtcError::Malformed);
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
        // single length octet only when the short form would not do.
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

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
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

pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_CTX_0: u8 = 0xa0;
pub const TAG_CTX_1_IMPLICIT: u8 = 0x81;
pub const TAG_CTX_2_IMPLICIT: u8 = 0x82;
pub const TAG_CTX_3: u8 = 0xa3;

/// Format an OID's DER content octets as dotted decimal.
pub fn oid_dotted(content: &[u8]) -> Result<String, MtcError> {
    if content.is_empty() {
        return Err(MtcError::Malformed);
    }
    let first = content[0];
    let mut arcs = vec![u64::from(first / 40), u64::from(first % 40)];
    let mut value = 0u64;
    for &b in &content[1..] {
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    Ok(arcs
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

/// Best-effort human-readable formatting of an X.509 `Name` SEQUENCE TLV.
pub fn format_dn(name_der: &[u8]) -> String {
    let Ok((seq, _)) = read_tlv(name_der) else {
        return format!("(raw {} bytes)", name_der.len());
    };
    if seq.tag != TAG_SEQUENCE {
        return format!("(raw {} bytes)", name_der.len());
    }
    let mut parts = Vec::new();
    let mut rest = seq.content;
    while !rest.is_empty() {
        let Ok((set, r)) = read_tlv(rest) else {
            break;
        };
        rest = r;
        let mut set_rest = set.content;
        while !set_rest.is_empty() {
            let Ok((atv, sr)) = read_tlv(set_rest) else {
                break;
            };
            set_rest = sr;
            let Ok((oid_tlv, after_oid)) = read_tlv(atv.content) else {
                continue;
            };
            let Ok((val_tlv, _)) = read_tlv(after_oid) else {
                continue;
            };
            let oid = oid_dotted(oid_tlv.content).unwrap_or_default();
            let label = match oid.as_str() {
                "2.5.4.3" => "CN".to_string(),
                "2.5.4.6" => "C".to_string(),
                "2.5.4.7" => "L".to_string(),
                "2.5.4.8" => "ST".to_string(),
                "2.5.4.10" => "O".to_string(),
                "2.5.4.11" => "OU".to_string(),
                other => other.to_string(),
            };
            let val = String::from_utf8_lossy(val_tlv.content);
            parts.push(format!("{label}={val}"));
        }
    }
    if parts.is_empty() {
        "(empty)".to_string()
    } else {
        parts.join(", ")
    }
}

/// Best-effort human-readable formatting of an X.509 `Validity` SEQUENCE TLV.
pub fn format_validity(validity_der: &[u8]) -> String {
    let Ok((seq, _)) = read_tlv(validity_der) else {
        return format!("(raw {} bytes)", validity_der.len());
    };
    let Ok((not_before, rest)) = read_tlv(seq.content) else {
        return format!("(raw {} bytes)", validity_der.len());
    };
    let Ok((not_after, _)) = read_tlv(rest) else {
        return format!("(raw {} bytes)", validity_der.len());
    };
    format!(
        "{} .. {}",
        String::from_utf8_lossy(not_before.content),
        String::from_utf8_lossy(not_after.content)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_minimal_long_form_length_rejected() {
        let content = [0x2au8; 0x80];
        // Short form, and the long form where the short form would not do.
        let (tlv, rest) = read_tlv(&[0x04, 0x02, 0x01, 0x02]).unwrap();
        assert_eq!(tlv.content, &[0x01, 0x02]);
        assert!(rest.is_empty());
        let minimal = [&[0x04, 0x81, 0x80][..], &content[..]].concat();
        let (tlv, rest) = read_tlv(&minimal).unwrap();
        assert_eq!(tlv.content.len(), 0x80);
        assert!(rest.is_empty());
        // A long form for a length below 0x80, and a leading zero length octet.
        assert!(matches!(
            read_tlv(&[0x04, 0x81, 0x02, 0x01, 0x02]),
            Err(MtcError::Malformed)
        ));
        let leading_zero = [&[0x04, 0x82, 0x00, 0x80][..], &content[..]].concat();
        assert!(matches!(read_tlv(&leading_zero), Err(MtcError::Malformed)));
    }
}
