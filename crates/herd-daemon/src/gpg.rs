//! Minimal strict OpenPGP detached-signature verifier (RFC 4880).
//!
//! Purpose: verify a MySQL release archive against the `.asc` signature
//! Oracle publishes next to it, without depending on an external `gpg`
//! binary (absent by default on Windows and macOS) and without pulling in
//! a full OpenPGP implementation. Only the one shape Oracle actually
//! publishes is supported, and anything else fails closed:
//!
//! * one v4 RSA signature packet (tag 2), detached, over a binary document
//! * SHA-256 only (hash algorithm 8), RSA only (public key algorithm 1)
//! * the hashed subpacket area must carry an issuer-fingerprint subpacket
//!   (type 33) equal to the pinned fingerprint
//! * the RSA PKCS#1 v1.5 signature is checked over the streaming SHA-256
//!   of the data, the hashed portion of the packet, and the v4 trailer
//!   (`0x04 0xFF` + big-endian length of the hashed portion)
//!
//! The pinned key is the current MySQL signing key for MySQL 8.0.44 and
//! later (also 8.4.7+ and 9.5.0+), taken verbatim from the official manual
//! page "Signature Checking Using GnuPG" (`dev.mysql.com/doc/refman/8.0/en/
//! checking-gpg-signature.html`): keyID `B7B3B788A8D3785C`, fingerprint
//! `BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C`, user ID
//! `MySQL Release Engineering <mysql-build@oss.oracle.com>`. The manual
//! states GnuPG checking is "more reliable than using MD5 checksums".
//! The embedded block was verified independently: its CRC24 checks out,
//! its primary key packet parses to exactly that fingerprint, and system
//! `gpg --verify` reports a good signature for the real
//! `mysql-8.0.46-linux-glibc2.28-x86_64.tar.xz` against its `.asc`.
//!
//! The verifier is generic over the key armor and fingerprint so tests can
//! pass a throwaway key; production callers must pass the pinned constants.
//! A wrong key, a tampered file, a truncated signature, or a signature made
//! by any other key all fail with an error. There is no path that skips
//! verification: callers that cannot obtain the `.asc` must fail the
//! install, never install unverified.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rsa::{BigUint, RsaPublicKey, pkcs1v15::Pkcs1v15Sign, traits::PublicKeyParts};
use sha1::Digest as Sha1Digest;
use sha2::Sha256;
use std::io::Read;

/// Armored public key block of the current MySQL signing key, verbatim from
/// the official MySQL 8.0 manual page "Signature Checking Using GnuPG".
/// KeyID `B7B3B788A8D3785C`, user ID
/// `MySQL Release Engineering <mysql-build@oss.oracle.com>`.
pub const MYSQL_PUBLIC_KEY_ARMOR: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGU2rNoBEACSi5t0nL6/Hj3d0PwsbdnbY+SqLUIZ3uWZQm6tsNhvTnahvPPZ
BGdl99iWYTt2KmXp0KeN2s9pmLKkGAbacQP1RqzMFnoHawSMf0qTUVjAvhnI4+qz
MDjTNSBq9fa3nHmOYxownnrRkpiQUM/yD7/JmVENgwWb6akZeGYrXch9jd4XV3t8
OD6TGzTedTki0TDNr6YZYhC7jUm9fK9Zs299pzOXSxRRNGd+3H9gbXizrBu4L/3l
UrNf//rM7OvV9Ho7u9YYyAQ3L3+OABK9FKHNhrpi8Q0cbhvWkD4oCKJ+YZ54XrOG
0YTg/YUAs5/3//FATI1sWdtLjJ5pSb0onV3LIbarRTN8lC4Le/5kd3lcot9J8b3E
MXL5p9OGW7wBfmNVRSUI74Vmwt+v9gyp0Hd0keRCUn8lo/1V0YD9i92KsE+/IqoY
Tjnya/5kX41jB8vr1ebkHFuJ404+G6ETd0owwxq64jLIcsp/GBZHGU0RKKAo9DRL
H7rpQ7PVlnw8TDNlOtWt5EJlBXFcPL+NgWbqkADAyA/XSNeWlqonvPlYfmasnAHA
pMd9NhPQhC7hJTjCiAwG8UyWpV8Dj07DHFQ5xBbkTnKH2OrJtguPqSNYtTASbsWz
09S8ujoTDXFT17NbFM2dMIiq0a4VQB3SzH13H2io9Cbg/TzJrJGmwgoXgwARAQAB
tDZNeVNRTCBSZWxlYXNlIEVuZ2luZWVyaW5nIDxteXNxbC1idWlsZEBvc3Mub3Jh
Y2xlLmNvbT6JAlQEEwEIAD4CGwMFCwkIBwIGFQoJCAsCBBYCAwECHgECF4AWIQS8
pDQXw7SF3RKOxtS3s7eIqNN4XAUCaPoZowUJB4XTyQAKCRC3s7eIqNN4XAIED/9F
8cSgF+VHilpXe8gSTbVn5sNRnAsIYgMonsGqsrzUOv+3Gy4+e4guhRLe3m1PpQJq
yIQ/upbGptP48YsIY8ix2pyzYr1dB8W1TcNUYcQvTdb8/Exd1nDpLzdwoil7b5W2
r3jpsor/b1cou7vju/ObBbkU5xai4waCMqO9llp3ePQTJBa1RwV01taryGZJa2xR
Ke7k1lwdWINALICIQ0aSfy3Q24lWlj0CRiDxAE7UdbtBaqyr5omqUnOXR5kZdnOf
jyAbsofMuQNSLTUg1hoSunp9llv/ayeaCu54qkmkqG8U5gKUDNnYhLTIto7uf2A8
6Ufr2/P1hiJ6MzvHKEI+xtvalKDm5M+/kwSXTnT4e2ERJ0eBnfxwfJlThcYCWOsy
M1jyRaFqXYKxF+r/bfvXga/C+n7VbDEV9VdXfTEjDiSjoeLzaNkNNaDqrp5k4VSk
ekeGluOhYdXOiBI2oSDAP2dvIcpQYuQIrU3TW2YHRLhrN57IaTeFYCA7ij6k8GdQ
YL15Hub9SavhMQ1qwLTLRp0QeKTvw2y1cZ9yJD3rih3NZq0Ul3rZel7TfDG+TX6n
57mBk2z0zmNGuqLirQr6TUUM0Fvl26Zael5w4n5wRKsUdj3/GjchMGWLlu52s+0M
KuB9nNowTIejuhT57x7H67Ho88eIZaWmFC9psvCHJLkCDQRlNqzaARAAsdvBo8WR
qZ5WVVk6lReD8b6Zx83eJUkV254YX9zn5t8KDRjYOySwS75mJIaZLsv0YQjJk+5r
t10tejyCrJIFo9CMvCmjUKtVbgmhfS5+fUDRrYCEZBBSa0Dvn68EBLiHugr+SPXF
6o1hXEUqdMCpB6oVp6X45JVQroCKIH5vsCtw2jU8S2/IjjV0V+E/zitGCiZaoZ1f
6NG7ozyFep1CSAReZu/sssk0pCLlfCebRd9Rz3QjSrQhWYuJa+eJmiF4oahnpUGk
txMD632I9aG+IMfjtNJNtX32MbO+Se+cCtVc3cxSa/pR+89a3cb9IBA5tFF2Qoek
hqo/1mmLi93Xn6uDUhl5tVxTnB217dBT27tw+p0hjd9hXZRQbrIZUTyh3+8EMfmA
jNSIeR+th86xRd9XFRr9EOqrydnALOUr9cT7TfXWGEkFvn6ljQX7f4RvjJOTbc4j
JgVFyu8K+VU6u1NnFJgDiNGsWvnYxAf7gDDbUSXEuC2anhWvxPvpLGmsspngge4y
l+3nv+UqZ9sm6LCebR/7UZ67tYz3p6xzAOVgYsYcxoIUuEZXjHQtsYfTZZhrjUWB
J09jrMvlKUHLnS437SLbgoXVYZmcqwAWpVNOLZf+fFm4IE5aGBG5Dho2CZ6ujngW
9Zkn98T1d4N0MEwwXa2V6T1ijzcqD7GApZUAEQEAAYkCPAQYAQgAJgIbDBYhBLyk
NBfDtIXdEo7G1Lezt4io03hcBQJo+hmtBQkHhdPTAAoJELezt4io03hcOTAP/2Js
Mj7a1xIeWN35+lvnsVE1t68hhipLUO0/Cj7pV8QsBUlIrs9u6cQ2Qzz5VGTHTd6Y
hrX5xsPP8TUh50DWBx74IeFf8o5WxKlZ3eH0WnO0O96qNKW5BpQRsWNjF1kBWx6l
nSyduMZRUTV4+2EeEciwXiBDPl5kHqW/Q7bGoV0YokwF1CC2igdCmHM+MY97Fpt8
cbzakl8kp2U4Z+fJ9oX467FF355pnEAxO0msZqjgyxolP/EcgIiqufzuRSYXk8te
RsaC7elR+Bpi51CBgyl9EIEpoX/PfIBN3buEbb5zwMNL0PGw6b44oams6P5cMpbz
GWikFGnDJyikVXlJuvaQdAQv7xMBvYU7HcLiYcM4Pt9uVGNEU321QIovFLhx/vH5
7Df+Fxx8FfHFP3MjVPzmldGHL67tUvquCTSxB/8fwEfA4b5abZwNy3E10DYhL4w5
PjzXl4/kbnVpZwtuyS5qMNg9n6cEWiSo15ldzV5iHTyprXx3RhO6krpJUFAcbCEw
r2LmI2XYZguvGCSFm3LCuf4g7GDJ1u3RAtivCNCQ4sVgTLPoCNGW90Unf44s3vzm
WDREXgkzSZthslxJHPE5y3Kh0qM1jQSuN+VNVHLGriOaOlYRtZoGGStONYhlBCoJ
udMv77etKsN/mPdhJotVLMUpzeespcu5G2qqc5zt

=6wRS
-----END PGP PUBLIC KEY BLOCK-----"#;

/// Fingerprint of the pinned MySQL signing key:
/// `BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C`.
pub const MYSQL_KEY_FINGERPRINT: [u8; 20] = [
    0xbc, 0xa4, 0x34, 0x17, 0xc3, 0xb4, 0x85, 0xdd, 0x12, 0x8e, 0xc6, 0xd4, 0xb7, 0xb3, 0xb7, 0x88,
    0xa8, 0xd3, 0x78, 0x5c,
];

/// Verify a MySQL release archive against its `.asc` detached signature
/// using the pinned MySQL signing key. `data` is streamed (archives are
/// ~851 MB) and never held in memory. Fails closed on any parse or
/// verification failure.
pub fn verify_mysql_archive(data: &mut impl Read, signature_armor: &str) -> Result<(), String> {
    verify_detached_signature(MYSQL_PUBLIC_KEY_ARMOR, &MYSQL_KEY_FINGERPRINT, data, signature_armor)
}

/// Verify a detached OpenPGP signature over streamed `data`.
///
/// `key_armor` is an armored public key block, `expected_fingerprint` is
/// the fingerprint the key must have and the signature must name as its
/// issuer, `signature_armor` is the armored detached signature. Only the
/// strict shape described in the module docs is accepted.
pub fn verify_detached_signature(
    key_armor: &str,
    expected_fingerprint: &[u8; 20],
    data: &mut impl Read,
    signature_armor: &str,
) -> Result<(), String> {
    let (key, fingerprint) = parse_public_key(key_armor)?;
    if &fingerprint != expected_fingerprint {
        return Err("public key fingerprint does not match the pinned fingerprint".to_string());
    }
    let sig_bytes = decode_armor(signature_armor, "PGP SIGNATURE")?;
    let packets = parse_packets(&sig_bytes)?;
    if packets.len() != 1 || packets[0].tag != 2 {
        return Err("signature must contain exactly one signature packet".to_string());
    }
    let body = packets[0].body;
    if body.len() < 6 {
        return Err("truncated signature packet".to_string());
    }
    let (version, sig_type, pkalgo, hashalgo) = (body[0], body[1], body[2], body[3]);
    if version != 4 {
        return Err(format!("unsupported signature version {version}; only v4 is supported"));
    }
    if sig_type != 0x00 {
        return Err(format!(
            "unsupported signature type {sig_type:#04x}; only binary document (0x00) is supported"
        ));
    }
    if pkalgo != 1 {
        return Err(format!(
            "unsupported signature public key algorithm {pkalgo}; only RSA (1) is supported"
        ));
    }
    if hashalgo != 8 {
        return Err(format!(
            "unsupported signature hash algorithm {hashalgo}; only SHA-256 (8) is supported"
        ));
    }
    let hashed_len = read_be_u16(body, 4)? as usize;
    let hashed_end =
        6usize.checked_add(hashed_len).ok_or("hashed subpacket area length overflow")?;
    let hashed = body.get(6..hashed_end).ok_or("truncated hashed subpacket area")?;
    let subpackets = parse_subpackets(hashed)?;
    let issuer = subpackets
        .iter()
        .find(|s| s.kind == 33)
        .ok_or("signature has no issuer fingerprint subpacket (type 33)")?;
    if issuer.body.len() != 21 || issuer.body[0] != 4 {
        return Err("malformed issuer fingerprint subpacket".to_string());
    }
    if issuer.body[1..] != expected_fingerprint[..] {
        return Err(
            "signature was not made by the pinned key (issuer fingerprint mismatch)".to_string()
        );
    }
    let unhashed_len = read_be_u16(body, hashed_end)? as usize;
    let unhashed_end = hashed_end
        .checked_add(2)
        .and_then(|v| v.checked_add(unhashed_len))
        .ok_or("unhashed subpacket area length overflow")?;
    let unhashed =
        body.get(hashed_end + 2..unhashed_end).ok_or("truncated unhashed subpacket area")?;
    // Parse the unhashed area strictly too: a corrupt area must not shift
    // the signature MPI that follows it.
    let _ = parse_subpackets(unhashed)?;
    let rest = body.get(unhashed_end..).ok_or("truncated signature (no hash prefix or MPI)")?;
    if rest.len() < 4 {
        return Err("truncated signature MPI".to_string());
    }
    let left2 = &rest[0..2];
    let (sig, mpi_end) = read_mpi(rest, 2)?;
    if mpi_end != rest.len() {
        return Err("trailing bytes after the signature MPI".to_string());
    }
    let sig = pad_signature_to_key_size(sig, key.size())?;
    // RFC 4880 section 5.2.4: the hash covers the data, then the hashed
    // portion of the signature packet (version through the hashed
    // subpackets), then the trailer 0x04 0xFF and the big-endian length of
    // that hashed portion.
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = data.read(&mut buf).map_err(|e| format!("failed to read signed data: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hasher.update(&body[..hashed_end]);
    hasher.update([0x04, 0xFF]);
    hasher.update((hashed_end as u32).to_be_bytes());
    let digest = hasher.finalize();
    if digest[0..2] != *left2 {
        return Err(
            "signature hash prefix mismatch: the signature is not for this file".to_string()
        );
    }
    key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &sig)
        .map_err(|_| "RSA signature verification failed".to_string())
}

/// Parse an armored public key block and return its RSA public key and its
/// v4 fingerprint (SHA-1 over `0x99` + big-endian body length + body,
/// RFC 4880 section 12.2). The first public key packet (tag 6) in the block
/// is used; subkeys and certification signatures are ignored.
pub fn parse_public_key(armor: &str) -> Result<(RsaPublicKey, [u8; 20]), String> {
    let data = decode_armor(armor, "PGP PUBLIC KEY BLOCK")?;
    let packets = parse_packets(&data)?;
    let key_packet =
        packets.iter().find(|p| p.tag == 6).ok_or("no public key packet (tag 6) in key block")?;
    let body = key_packet.body;
    if body.len() < 6 {
        return Err("truncated public key packet".to_string());
    }
    if body[0] != 4 {
        return Err(format!("unsupported public key version {}; only v4 is supported", body[0]));
    }
    if body[5] != 1 {
        return Err(format!(
            "unsupported public key algorithm {}; only RSA (1) is supported",
            body[5]
        ));
    }
    let (n_bytes, i) = read_mpi(body, 6)?;
    let (e_bytes, i) = read_mpi(body, i)?;
    if i != body.len() {
        return Err("trailing bytes in public key packet".to_string());
    }
    let key = RsaPublicKey::new(BigUint::from_bytes_be(&n_bytes), BigUint::from_bytes_be(&e_bytes))
        .map_err(|e| format!("invalid RSA public key: {e}"))?;
    let body_len = u16::try_from(body.len())
        .map_err(|_| "public key packet too large for a v4 fingerprint".to_string())?;
    let mut hasher = sha1::Sha1::new();
    hasher.update([0x99]);
    hasher.update(body_len.to_be_bytes());
    hasher.update(body);
    let fingerprint: [u8; 20] = hasher.finalize().into();
    Ok((key, fingerprint))
}

/// Decode an armored OpenPGP block (RFC 4880 section 6.2): the `BEGIN`/
/// `END` labels must match `expected_label`, the base64 payload is decoded,
/// and the CRC24 trailer (the `=XXXX` line) must be present and match.
fn decode_armor(armor: &str, expected_label: &str) -> Result<Vec<u8>, String> {
    let mut lines = armor.lines();
    let begin = lines.next().ok_or("empty armored input")?;
    let label = begin
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or("missing armored BEGIN line")?;
    if label != expected_label {
        return Err(format!("unexpected armor label {label:?}; expected {expected_label:?}"));
    }
    // Optional `Key: value` header lines, terminated by a blank line.
    let mut b64 = String::new();
    let mut crc: Option<String> = None;
    let mut saw_end = false;
    let mut in_headers = true;
    for line in lines {
        if let Some(end) = line.strip_prefix("-----END ") {
            let end_label = end.strip_suffix("-----").ok_or("malformed armored END line")?;
            if end_label != expected_label {
                return Err(format!(
                    "armor END label {end_label:?} does not match BEGIN label {expected_label:?}"
                ));
            }
            saw_end = true;
            break;
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if !line.contains(':') {
                return Err("malformed armored header line".to_string());
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('=') {
            if crc.is_some() {
                return Err("duplicate CRC24 line in armored input".to_string());
            }
            crc = Some(rest.to_string());
            continue;
        }
        if crc.is_some() {
            return Err("base64 data after the CRC24 line".to_string());
        }
        b64.push_str(line.trim());
    }
    if !saw_end {
        return Err("missing armored END line".to_string());
    }
    if b64.is_empty() {
        return Err("empty armored payload".to_string());
    }
    let crc = crc.ok_or("missing CRC24 line in armored input")?;
    let data = BASE64.decode(&b64).map_err(|e| format!("invalid base64 in armored input: {e}"))?;
    let expected_crc =
        BASE64.decode(&crc).map_err(|_| "invalid base64 in CRC24 line".to_string())?;
    if expected_crc.len() != 3 {
        return Err("malformed CRC24 line".to_string());
    }
    let actual = crc24(&data);
    let expected =
        ((expected_crc[0] as u32) << 16) | ((expected_crc[1] as u32) << 8) | expected_crc[2] as u32;
    if actual != expected {
        return Err("armored input CRC24 mismatch".to_string());
    }
    Ok(data)
}

/// CRC24 as used by OpenPGP armor (RFC 4880 section 6.1): initial value
/// `0xB704CE`, polynomial `0x1864CFB`.
fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xB704CE;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x1000000 != 0 {
                crc ^= 0x1864CFB;
            }
        }
    }
    crc & 0xFFFFFF
}

struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
}

/// Parse a sequence of OpenPGP packets (RFC 4880 section 4.2), old and new
/// format headers. Partial body lengths are rejected: signature and key
/// packets are never streamed that way.
fn parse_packets(data: &[u8]) -> Result<Vec<Packet<'_>>, String> {
    let mut packets = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        i += 1;
        if b0 & 0x80 == 0 {
            return Err("packet tag byte is missing the always-set bit".to_string());
        }
        let (tag, len, ni) = if b0 & 0x40 != 0 {
            let tag = b0 & 0x3F;
            let (len, ni) = read_new_length(data, i)?;
            (tag, len, ni)
        } else {
            let tag = (b0 >> 2) & 0x0F;
            let (len, ni) = match b0 & 0x03 {
                0 => (*data.get(i).ok_or("truncated packet length")? as usize, i + 1),
                1 => (read_be_u16(data, i)? as usize, i + 2),
                2 => (read_be_u32(data, i)? as usize, i + 4),
                _ => return Err("indeterminate packet length is not supported".to_string()),
            };
            (tag, len, ni)
        };
        let body = data
            .get(ni..ni.checked_add(len).ok_or("packet length overflow")?)
            .ok_or("truncated packet body")?;
        packets.push(Packet { tag, body });
        i = ni + len;
    }
    if packets.is_empty() {
        return Err("no packets in input".to_string());
    }
    Ok(packets)
}

/// New-format packet/subpacket length (RFC 4880 section 4.2.2): one octet
/// below 192, two octets 192..223, four octets after 255. Partial lengths
/// (224..254) are rejected.
fn read_new_length(data: &[u8], i: usize) -> Result<(usize, usize), String> {
    let b = *data.get(i).ok_or("truncated length")?;
    if b < 192 {
        Ok((b as usize, i + 1))
    } else if b < 224 {
        let b2 = *data.get(i + 1).ok_or("truncated length")?;
        Ok((((b as usize - 192) << 8) + b2 as usize + 192, i + 2))
    } else if b == 255 {
        Ok((read_be_u32(data, i + 1)? as usize, i + 5))
    } else {
        Err("partial lengths are not supported".to_string())
    }
}

fn read_be_u16(data: &[u8], i: usize) -> Result<u16, String> {
    let bytes = data.get(i..i + 2).ok_or("truncated u16")?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_be_u32(data: &[u8], i: usize) -> Result<u32, String> {
    let bytes = data.get(i..i + 4).ok_or("truncated u32")?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Left-pad a signature MPI to the RSA modulus size: RFC 4880
/// section 3.2 MPIs omit leading zero octets, so a valid signature
/// can be shorter than the modulus. Longer than the modulus is
/// impossible for a value below n and is rejected.
fn pad_signature_to_key_size(mut sig: Vec<u8>, key_size: usize) -> Result<Vec<u8>, String> {
    if sig.len() > key_size {
        return Err(format!(
            "signature length {} exceeds the {}-byte RSA key",
            sig.len(),
            key_size
        ));
    }
    if sig.len() < key_size {
        let mut padded = vec![0u8; key_size - sig.len()];
        padded.append(&mut sig);
        return Ok(padded);
    }
    Ok(sig)
}

/// Read an MPI (RFC 4880 section 3.2): a two-octet bit count followed by
/// that many bits, big-endian. The encoding must be canonical: the unused
/// top bits of the first byte must be zero.
fn read_mpi(data: &[u8], i: usize) -> Result<(Vec<u8>, usize), String> {
    let bits = read_be_u16(data, i)? as usize;
    if bits == 0 {
        return Err("zero-length MPI".to_string());
    }
    let nbytes = bits.div_ceil(8);
    let bytes = data.get(i + 2..i + 2 + nbytes).ok_or("truncated MPI")?;
    let unused = nbytes * 8 - bits;
    if unused > 0 && bytes[0] >> (8 - unused) != 0 {
        return Err("non-canonical MPI: unused top bits are set".to_string());
    }
    Ok((bytes.to_vec(), i + 2 + nbytes))
}

#[derive(Debug)]
struct Subpacket<'a> {
    kind: u8,
    body: &'a [u8],
}

/// Parse a subpacket area (RFC 4880 section 5.2.3.1): a run of
/// length-prefixed subpackets that must consume the area exactly.
fn parse_subpackets(mut area: &[u8]) -> Result<Vec<Subpacket<'_>>, String> {
    let mut out = Vec::new();
    while !area.is_empty() {
        let (len, used) = read_new_length(area, 0)?;
        if len == 0 {
            return Err("empty subpacket".to_string());
        }
        let body = area
            .get(used..used.checked_add(len).ok_or("subpacket length overflow")?)
            .ok_or("truncated subpacket")?;
        let raw_kind = body[0];
        let critical = raw_kind & 0x80 != 0;
        let kind = raw_kind & 0x7f;
        if critical && kind != 33 {
            return Err(format!(
                "unsupported critical signature subpacket type {kind}; failing closed"
            ));
        }
        out.push(Subpacket { kind, body: &body[1..] });
        area = &area[used + len..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Throwaway test key `Herd Test <test@herd.local>`, RSA 1024, generated
    /// with sandbox gpg 2.4.4 for these tests only. Fingerprint
    /// `D3B8E29DB36ABD3FF4DC8559CEE443100CFFCC8B`.
    const TEST_KEY_ARMOR: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

mI0EaxQeoQEEAMAlqppDnnw8TvzNJMNb+bcYpX6dsCDXsRXMTDaZhBFiZcQRrrv3
5UyywnKiXmxLbzEWWqg7ABGutZ/TxnuO6/4DKteOifC9RkhDpLInTK7jqL6Neczx
eLahlEwN33c8Zi0e47RpeKI84BktLnLJw94KFYiaMYaBmM6aKyYUraCzABEBAAG0
G0hlcmQgVGVzdCA8dGVzdEBoZXJkLmxvY2FsPojSBBMBCgA8FiEE07jinbNqvT/0
3IVZzuRDEAz/zIsFAmsUHqEDGy8EBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheA
AAoJEM7kQxAM/8yLCAEEAIB/OGfIhzohbth1KMVSEwf0tX6JnWF6omVDZGKAcA8D
fZf9czc1TXy8Lg0Ei+Zz6XWTbqW2NPuhKJCzfT4Erqn/mb7LgeGnZZRvDf0cjaYu
XeeBSQJKREaZb+7FGbbZquVS58qXF8MYluyTWCuRHhSgbm7n2oqPXiyl1y+qafM4
=kdtn
-----END PGP PUBLIC KEY BLOCK-----"#;

    const TEST_KEY_FINGERPRINT: [u8; 20] = [
        0xd3, 0xb8, 0xe2, 0x9d, 0xb3, 0x6a, 0xbd, 0x3f, 0xf4, 0xdc, 0x85, 0x59, 0xce, 0xe4, 0x43,
        0x10, 0x0c, 0xff, 0xcc, 0x8b,
    ];

    /// Detached signature over `b"hello herd\n"`, made with the test key,
    /// `--digest-algo SHA256`, sandbox gpg 2.4.4. Old-format packet header,
    /// so this also exercises the old-format parse path; the real MySQL
    /// `.asc` files use the new-format header.
    const TEST_SIGNATURE_ARMOR: &str = r#"-----BEGIN PGP SIGNATURE-----

iLMEAAEIAB0WIQTTuOKds2q9P/TchVnO5EMQDP/MiwUCaxQfBwAKCRDO5EMQDP/M
i8N8A/9JrXbA5/2MuhayQJVhnNYhJYpBx3sazEjOK3hmKljRBUfJyZQTXi7yFuk7
fqvkvkwLz/VIBQo2ThCE8Z7cMMukdf1u0iwcEtDeD+IRy+1z+HiMa+LXs54QAaBP
SL6WFcNtGG3f6SJZI1wEKSuAxHtTZqETYyIy3e5BLZUGkDMH2w==
=medw
-----END PGP SIGNATURE-----"#;

    /// Throwaway test key `Herd Short MPI Test <shortmpi@herd.local>`,
    /// RSA 1024, generated with sandbox gpg 2.4.4 for these tests
    /// only. Fingerprint
    /// `C8706AD8EBE878696B971F6D1AEBAC12AF4B5DD0`.
    const SHORT_MPI_KEY_ARMOR: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

mI0EaxR+jgEEALBGHvmM6PlGje+VO6/UXkHzuUH58AJgQbqPnEH5ubZ9xiX4TWcf
Dwo2z2VzpfUybbj9BX9JuiBlyuI6xQ0gjeJp+8c8LD3eoCjZ0kS2NGzol+guVAFL
SGdLOz50LKJHab7+06jW6cbEZ3pI5cEWVonLZCHC7MCoPqYx+SXZ+Ko/ABEBAAG0
KUhlcmQgU2hvcnQgTVBJIFRlc3QgPHNob3J0bXBpQGhlcmQubG9jYWw+iNEEEwEK
ADsWIQTIcGrY6+h4aWuXH20a66wSr0td0AUCaxR+jgIbAwULCQgHAgIiAgYVCgkI
CwIEFgIDAQIeBwIXgAAKCRAa66wSr0td0FzFA/9i40JIaTziEyYRmduWnKqZhTvg
ZTDKrZrTkvRVoKwyhvK7Z6VqiKWjOTcbC2NBgcThlyXNslm1uNSiBjOzXAX5op5D
1X+xkcuFLeBXIqSZxVIyOzI1s8h4rAS9POWZ8bijGRq8tuZ/9T8X+sRa+iHNEhxC
CzHG5miWo4NZpVO6ew==
=D+py
-----END PGP PUBLIC KEY BLOCK-----"#;

    const SHORT_MPI_KEY_FINGERPRINT: [u8; 20] = [
        0xc8, 0x70, 0x6a, 0xd8, 0xeb, 0xe8, 0x78, 0x69, 0x6b, 0x97, 0x1f, 0x6d, 0x1a, 0xeb, 0xac,
        0x12, 0xaf, 0x4b, 0x5d, 0xd0,
    ];

    /// Detached signature over `b"hello herd short mpi 35\n"`, made
    /// with the short-MPI test key, `--digest-algo SHA256`, sandbox
    /// gpg 2.4.4. Its MPI is 1016 bits (127 bytes), one byte shorter
    /// than the 128-byte modulus: a valid signature the old
    /// length-equality check rejected.
    const SHORT_MPI_SIGNATURE_ARMOR: &str = r#"-----BEGIN PGP SIGNATURE-----

iLIEAAEIAB0WIQTIcGrY6+h4aWuXH20a66wSr0td0AUCaxR+lAAKCRAa66wSr0td
0HMnA/jAGKuEiwR3cKGxDWah3HnSroiY97Ll+e0J9oQ3gmvj8dIQmshEPgpHi3bp
0BFpbJnn4JDShglcg1wA51+lPSo/0U7vmuOk9IhxXV6jN2UHOPRDeLR55PPGkLff
bQhnqF3xMwD3KCy5GLLemqsuYPwtpRjv35LRFkqzt4rEMgh7
=gsso
-----END PGP SIGNATURE-----"#;

    fn test_data() -> Cursor<&'static [u8]> {
        Cursor::new(b"hello herd\n".as_slice())
    }

    #[test]
    fn mysql_pinned_key_parses_to_the_pinned_fingerprint() {
        let (key, fingerprint) = parse_public_key(MYSQL_PUBLIC_KEY_ARMOR).unwrap();
        assert_eq!(fingerprint, MYSQL_KEY_FINGERPRINT);
        assert_eq!(key.size(), 512, "MySQL key must be RSA 4096");
        assert_eq!(key.e(), &BigUint::from(65537u32));
    }

    #[test]
    fn test_key_parses_to_its_fingerprint() {
        let (key, fingerprint) = parse_public_key(TEST_KEY_ARMOR).unwrap();
        assert_eq!(fingerprint, TEST_KEY_FINGERPRINT);
        assert_eq!(key.size(), 128, "test key must be RSA 1024");
    }

    #[test]
    fn valid_signature_verifies() {
        verify_detached_signature(
            TEST_KEY_ARMOR,
            &TEST_KEY_FINGERPRINT,
            &mut test_data(),
            TEST_SIGNATURE_ARMOR,
        )
        .unwrap();
    }

    #[test]
    fn short_mpi_signature_verifies() {
        // C5 end to end: the MPI is 127 bytes, the key is 128;
        // the verifier left-pads instead of rejecting.
        verify_detached_signature(
            SHORT_MPI_KEY_ARMOR,
            &SHORT_MPI_KEY_FINGERPRINT,
            &mut Cursor::new(b"hello herd short mpi 35\n".as_slice()),
            SHORT_MPI_SIGNATURE_ARMOR,
        )
        .unwrap();
    }

    #[test]
    fn tampered_data_fails() {
        let err = verify_detached_signature(
            TEST_KEY_ARMOR,
            &TEST_KEY_FINGERPRINT,
            &mut Cursor::new(b"hello herd!\n".as_slice()),
            TEST_SIGNATURE_ARMOR,
        )
        .unwrap_err();
        assert!(err.contains("hash prefix mismatch"), "{err}");
    }

    #[test]
    fn wrong_key_fails() {
        // The MySQL key did not make this signature.
        let err = verify_detached_signature(
            MYSQL_PUBLIC_KEY_ARMOR,
            &MYSQL_KEY_FINGERPRINT,
            &mut test_data(),
            TEST_SIGNATURE_ARMOR,
        )
        .unwrap_err();
        assert!(err.contains("issuer fingerprint mismatch"), "{err}");
    }

    #[test]
    fn wrong_pinned_fingerprint_fails() {
        let mut wrong = TEST_KEY_FINGERPRINT;
        wrong[19] ^= 0x01;
        let err = verify_detached_signature(
            TEST_KEY_ARMOR,
            &wrong,
            &mut test_data(),
            TEST_SIGNATURE_ARMOR,
        )
        .unwrap_err();
        assert!(err.contains("does not match the pinned fingerprint"), "{err}");
    }

    #[test]
    fn short_signature_is_left_padded_to_the_key_size() {
        // C5: an MPI one byte short of the modulus pads with a
        // leading zero; exact size passes through; longer fails.
        assert_eq!(pad_signature_to_key_size(vec![0x01, 0x02], 4).unwrap(), vec![0, 0, 0x01, 0x02]);
        assert_eq!(pad_signature_to_key_size(vec![1, 2, 3, 4], 4).unwrap(), vec![1, 2, 3, 4]);
        assert!(pad_signature_to_key_size(vec![1, 2, 3, 4, 5], 4).is_err());
    }

    #[test]
    fn subpacket_critical_bit_is_masked_and_unknown_critical_rejected() {
        // C16: a critical issuer-fingerprint subpacket (0x80 | 33)
        // must still match the kind-33 lookup.
        let mut area = vec![22u8, 0xA1, 0x04];
        area.extend([0u8; 20]);
        let parsed = parse_subpackets(&area).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].kind, 33);
        // An unknown critical subpacket fails closed.
        let err = parse_subpackets(&[2u8, 0x85, 0x01]).unwrap_err();
        assert!(err.contains("critical"), "{err}");
        // The same type non-critical parses and is ignored.
        let parsed = parse_subpackets(&[2u8, 0x05, 0x01]).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].kind, 5);
    }

    #[test]
    fn truncated_signature_fails() {
        let cut = &TEST_SIGNATURE_ARMOR[..TEST_SIGNATURE_ARMOR.len() / 2];
        let err =
            verify_detached_signature(TEST_KEY_ARMOR, &TEST_KEY_FINGERPRINT, &mut test_data(), cut)
                .unwrap_err();
        assert!(!err.is_empty(), "truncated armor must fail with an error");
    }

    #[test]
    fn corrupted_armor_crc_fails() {
        // Flip one base64 character inside the key block payload.
        let bad = TEST_KEY_ARMOR.replacen('m', "n", 1);
        let err = parse_public_key(&bad).unwrap_err();
        assert!(err.contains("CRC24 mismatch"), "{err}");
    }

    #[test]
    fn wrong_armor_label_fails() {
        let err = decode_armor(TEST_KEY_ARMOR, "PGP SIGNATURE").unwrap_err();
        assert!(err.contains("unexpected armor label"), "{err}");
    }

    #[test]
    fn mysql_wrapper_rejects_the_test_signature() {
        // The wrapper pins the MySQL key, so a signature by any other key
        // must fail rather than fall through.
        let err = verify_mysql_archive(&mut test_data(), TEST_SIGNATURE_ARMOR).unwrap_err();
        assert!(err.contains("issuer fingerprint mismatch"), "{err}");
    }
}
