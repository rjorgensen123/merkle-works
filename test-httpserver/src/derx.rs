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
