//! Minimal DER helpers for the demo (the crate itself takes raw TLVs).

/// Encode one DER TLV.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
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

/// Content octets of an absolute OID in dotted decimal (first two arcs combined).
pub fn oid_content(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
    let mut out = Vec::new();
    encode_base128(40 * arcs[0] + arcs[1], &mut out);
    for arc in &arcs[2..] {
        encode_base128(*arc, &mut out);
    }
    out
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    let mut groups = vec![(value & 0x7f) as u8];
    value >>= 7;
    while value != 0 {
        groups.push((value & 0x7f) as u8);
        value >>= 7;
    }
    for (i, g) in groups.iter().rev().enumerate() {
        out.push(if i == groups.len() - 1 { *g } else { g | 0x80 });
    }
}

/// A PKIX `Name` with a single commonName attribute.
pub fn dn(cn: &str) -> Vec<u8> {
    let oid = tlv(0x06, &oid_content("2.5.4.3"));
    let val = tlv(0x0c, cn.as_bytes());
    let mut attr_content = oid;
    attr_content.extend_from_slice(&val);
    let attr = tlv(0x30, &attr_content);
    tlv(0x30, &tlv(0x31, &attr))
}

/// UTCTime (YYMMDDHHMMSSZ) for a Unix timestamp.
pub fn utc_time(unix: u64) -> Vec<u8> {
    // Days since epoch -> civil date (Howard Hinnant's algorithm).
    let days = (unix / 86400) as i64;
    let secs = unix % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y % 100,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    tlv(0x17, text.as_bytes())
}

/// A `Validity` SEQUENCE from two Unix timestamps.
pub fn validity(not_before: u64, not_after: u64) -> Vec<u8> {
    let mut content = utc_time(not_before);
    content.extend_from_slice(&utc_time(not_after));
    tlv(0x30, &content)
}

/// The AlgorithmIdentifier for ECDSA P-256 (ecPublicKey + prime256v1).
pub fn alg_p256() -> Vec<u8> {
    let mut content = tlv(0x06, &oid_content("1.2.840.10045.2.1"));
    content.extend_from_slice(&tlv(0x06, &oid_content("1.2.840.10045.3.1.7")));
    tlv(0x30, &content)
}

/// The SubjectPublicKeyInfo for a P-256 public key in SEC1 uncompressed form.
pub fn spki_p256(sec1_point: &[u8]) -> Vec<u8> {
    let mut key = vec![0x00]; // no unused bits
    key.extend_from_slice(sec1_point);
    let mut content = alg_p256();
    content.extend_from_slice(&tlv(0x03, &key));
    tlv(0x30, &content)
}

/// Read one TLV from the front; returns (tag, content, rest).
pub fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first = input[1];
    let (len, rest) = if first & 0x80 == 0 {
        (first as usize, &input[2..])
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (len, &input[2 + n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Extract the SEC1 point from a P-256 SubjectPublicKeyInfo.
pub fn spki_point(spki_der: &[u8]) -> Option<Vec<u8>> {
    let (tag, content, _) = read_tlv(spki_der)?;
    if tag != 0x30 {
        return None;
    }
    let (_, _, rest) = read_tlv(content)?; // algorithm
    let (btag, bcontent, _) = read_tlv(rest)?;
    if btag != 0x03 || bcontent.first() != Some(&0) {
        return None;
    }
    Some(bcontent[1..].to_vec())
}

/// The first commonName (2.5.4.3) attribute value of a DER `Name`'s content octets.
pub fn extract_cn(name_content: &[u8]) -> Option<String> {
    let mut rest = name_content;
    while let Some((tag, set, r)) = read_tlv(rest) {
        if tag != 0x31 {
            break;
        }
        rest = r;
        let mut s = set;
        while let Some((tag, atv, r)) = read_tlv(s) {
            if tag != 0x30 {
                break;
            }
            s = r;
            if let Some((otag, oid, r2)) = read_tlv(atv)
                && otag == 0x06
                && oid == [0x55, 0x04, 0x03]
                && let Some((vtag, val, _)) = read_tlv(r2)
                && matches!(vtag, 0x0c | 0x13 | 0x14 | 0x16)
            {
                return String::from_utf8(val.to_vec()).ok();
            }
        }
    }
    None
}

/// notBefore/notAfter of a DER `Validity`'s content octets, as unix seconds.
pub fn validity_times(validity_content: &[u8]) -> Option<(u64, u64)> {
    let (t1, c1, r) = read_tlv(validity_content)?;
    let (t2, c2, _) = read_tlv(r)?;
    Some((time_to_unix(t1, c1)?, time_to_unix(t2, c2)?))
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) as unix seconds. The
/// digits are checked to be ASCII digits before they are sliced and parsed.
fn time_to_unix(tag: u8, s: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(s).ok()?;
    let all_digits = |digits: &[u8]| digits.iter().all(u8::is_ascii_digit);
    let (y, rest) = match tag {
        0x17 if s.len() == 13 && s.as_bytes()[12] == b'Z' && all_digits(&s.as_bytes()[..12]) => {
            let yy: u32 = s[..2].parse().ok()?;
            (
                (if yy < 50 { 2000 + yy } else { 1900 + yy }) as i64,
                &s[2..12],
            )
        }
        0x18 if s.len() == 15 && s.as_bytes()[14] == b'Z' && all_digits(&s.as_bytes()[..14]) => {
            (s[..4].parse::<i64>().ok()?, &s[4..14])
        }
        _ => return None,
    };
    let mo: i64 = rest[..2].parse().ok()?;
    let d: i64 = rest[2..4].parse().ok()?;
    let h: i64 = rest[4..6].parse().ok()?;
    let mi: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    let days = days_from_civil(y, mo, d);
    u64::try_from(days * 86400 + h * 3600 + mi * 60 + sec).ok()
}

/// Days since 1970-01-01 (Howard Hinnant's days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// (subject CN, notBefore, notAfter) of an X.509 certificate, parsed minimally.
pub fn cert_cn_and_validity(cert_der: &[u8]) -> Option<(String, u64, u64)> {
    let (tag, content, _) = read_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = read_tlv(content)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    if let Some((t, _, r)) = read_tlv(rest)
        && t == 0xa0
    {
        rest = r; // [0] version
    }
    let (_, _, r) = read_tlv(rest)?; // serial
    rest = r;
    let (_, _, r) = read_tlv(rest)?; // signature algorithm
    rest = r;
    let (_, _, r) = read_tlv(rest)?; // issuer
    rest = r;
    let (vtag, vcontent, r) = read_tlv(rest)?; // validity
    if vtag != 0x30 {
        return None;
    }
    let (nb, na) = validity_times(vcontent)?;
    let (stag, scontent, _) = read_tlv(r)?; // subject
    if stag != 0x30 {
        return None;
    }
    let cn = extract_cn(scontent)?;
    Some((cn, nb, na))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_field_with_a_non_digit_is_rejected() {
        assert_eq!(time_to_unix(0x17, b"260101000000Z"), Some(1767225600));
        // 13 bytes: the `é` takes two bytes, so position 2 is inside a character.
        assert_eq!(time_to_unix(0x17, "2é010100000Z".as_bytes()), None);
        assert_eq!(time_to_unix(0x17, b"26010100000aZ"), None);
        assert_eq!(time_to_unix(0x18, "20é0101000000Z".as_bytes()), None);
        // Exactly 12 (UTCTime) or 14 (GeneralizedTime) digits and `Z`: no bytes after the
        // `Z`, no other zone, no short form.
        for (tag, field) in [
            (0x17, &b"260101000000Z0"[..]),
            (0x17, b"260101000000+0100"),
            (0x17, b"260101000000+"),
            (0x17, b"2601010000Z"),
            (0x18, b"20260101000000Z0"),
            (0x18, b"20260101000000+0100"),
            (0x18, b"20260101000000+"),
            (0x18, b"202601010000Z"),
        ] {
            assert_eq!(
                time_to_unix(tag, field),
                None,
                "{}",
                String::from_utf8_lossy(field)
            );
        }
    }
}
