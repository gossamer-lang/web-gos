//! JSON Web Keys (RFC 7517, RFC 7518 section 6, RFC 8037) as the SPKI PEM
//! public keys `jwt.rs` verifies with.

use crate::support::Error;

/// The SPKI PEM public key of the JWK `jwk_json`: an RSA key (`n`, `e`), a
/// P-256 key (`crv: "P-256"`, `x`, `y`), or an Ed25519 key (`kty: "OKP"`,
/// `crv: "Ed25519"`, `x`). A private JWK is refused, so a key set that
/// leaks private material is noticed.
pub fn to_pem(jwk_json: &str) -> Result<String, Error> {
    let jwk: serde_json::Value =
        serde_json::from_str(jwk_json).map_err(|e| Error::new(format!("jwk: not JSON: {e}")))?;
    if jwk.get("d").is_some() {
        return Err(Error::new(
            "jwk: refusing a private key; a key set holds public keys only",
        ));
    }
    match field(&jwk, "kty")?.as_str() {
        "RSA" => rsa_pem(&jwk),
        "EC" => ec_pem(&jwk),
        "OKP" => okp_pem(&jwk),
        other => Err(Error::new(format!("jwk: unsupported kty {other:?}"))),
    }
}

fn field(jwk: &serde_json::Value, name: &str) -> Result<String, Error> {
    jwk.get(name)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Error::new(format!("jwk: missing {name}")))
}

fn bytes_field(jwk: &serde_json::Value, name: &str) -> Result<Vec<u8>, Error> {
    crate::jwt::b64url_decode(&field(jwk, name)?)
        .map_err(|e| Error::new(format!("jwk: {name}: {}", e.message())))
}

fn rsa_pem(jwk: &serde_json::Value) -> Result<String, Error> {
    let n = strip_leading_zeros(&bytes_field(jwk, "n")?);
    let e = strip_leading_zeros(&bytes_field(jwk, "e")?);
    if n.is_empty() || e.is_empty() {
        return Err(Error::new("jwk: RSA n and e must be non-zero"));
    }
    // SubjectPublicKeyInfo { AlgorithmIdentifier { rsaEncryption, NULL },
    // BIT STRING { RSAPublicKey } }.
    const RSA_ALGORITHM: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let key = crate::jwt::encode_rsa_public_key_der(&n, &e);
    let mut bit_string = vec![0x03];
    crate::jwt::der_encode_length(&mut bit_string, key.len() + 1);
    bit_string.push(0x00);
    bit_string.extend_from_slice(&key);
    let mut body = RSA_ALGORITHM.to_vec();
    body.extend_from_slice(&bit_string);
    let mut spki = vec![0x30];
    crate::jwt::der_encode_length(&mut spki, body.len());
    spki.extend_from_slice(&body);
    Ok(pem("PUBLIC KEY", &spki))
}

fn ec_pem(jwk: &serde_json::Value) -> Result<String, Error> {
    use p256::pkcs8::{EncodePublicKey, LineEnding};

    let crv = field(jwk, "crv")?;
    if crv != "P-256" {
        return Err(Error::new(format!("jwk: unsupported EC curve {crv:?}")));
    }
    let x = bytes_field(jwk, "x")?;
    let y = bytes_field(jwk, "y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err(Error::new("jwk: P-256 x and y are 32 bytes each"));
    }
    let mut point = vec![0x04];
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    let key = p256::PublicKey::from_sec1_bytes(&point)
        .map_err(|_| Error::new("jwk: the P-256 point is not on the curve"))?;
    key.to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::new(format!("jwk: P-256 pem: {e}")))
}

fn okp_pem(jwk: &serde_json::Value) -> Result<String, Error> {
    use ed25519_dalek::pkcs8::{EncodePublicKey, spki::der::pem::LineEnding};

    let crv = field(jwk, "crv")?;
    if crv != "Ed25519" {
        return Err(Error::new(format!("jwk: unsupported OKP curve {crv:?}")));
    }
    let x: [u8; 32] = bytes_field(jwk, "x")?
        .try_into()
        .map_err(|_| Error::new("jwk: Ed25519 x is 32 bytes"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&x)
        .map_err(|_| Error::new("jwk: x is not an Ed25519 public key"))?;
    key.to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::new(format!("jwk: Ed25519 pem: {e}")))
}

fn strip_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7517 appendix A.1, the RSA key.
    const RSA_JWK: &str = r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#;

    #[test]
    fn rsa_jwk_becomes_a_pem_the_rsa_verifier_reads() {
        let pem = to_pem(RSA_JWK).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        let (n, e) = crate::jwt::parse_rsa_public_key_pem(&pem).unwrap();
        assert_eq!(n.len(), 256);
        assert_eq!(e, vec![1, 0, 1]);
    }

    #[test]
    fn ec_jwk_round_trips_through_a_signed_token() {
        use p256::ecdsa::SigningKey;
        use p256::pkcs8::{EncodePrivateKey, LineEnding};

        let signing = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": crate::jwt::b64url_encode(point.x().unwrap()),
            "y": crate::jwt::b64url_encode(point.y().unwrap()),
        });
        let pem = to_pem(&jwk.to_string()).unwrap();
        let private = signing.to_pkcs8_pem(LineEnding::LF).unwrap();
        let token = crate::jwt::sign_es256_json(r#"{"sub":"ada"}"#, &private).unwrap();
        let claims = crate::jwt::verify_es256_json(&token, &pem, 0).unwrap();
        assert!(claims.contains("ada"));
    }

    #[test]
    fn ed25519_jwk_from_rfc8037_reads() {
        // RFC 8037 appendix A.2.
        let jwk =
            r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
        let pem = to_pem(jwk).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    }

    #[test]
    fn private_and_unknown_keys_are_refused() {
        assert!(to_pem(r#"{"kty":"oct","k":"c2VjcmV0"}"#).is_err());
        assert!(to_pem(r#"{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}"#).is_err());
        assert!(to_pem(r#"{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}"#).is_err());
        assert!(to_pem(r#"{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}"#).is_err());
    }

    #[test]
    fn pem_lines_are_64_characters() {
        let text = pem("X", &[0u8; 100]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "-----BEGIN X-----",
                &"A".repeat(64),
                &"A".repeat(64),
                "AAAAAA==",
                "-----END X-----"
            ]
        );
    }
}
