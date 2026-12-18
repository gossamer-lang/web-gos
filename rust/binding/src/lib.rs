//! The native half of `web`: JSON Web Token signing and verification over
//! the RustCrypto and `ring` primitives, with claims crossing as JSON text,
//! JSON Web Keys, the HMAC-SHA-1 one-time passwords use, QR codes, and, with
//! the `h3` feature, HTTP/3 servers and clients.

#[cfg(feature = "h3")]
mod http3;
mod jwk;
mod jwt;
mod qr;
#[cfg(feature = "h3")]
mod quic;
mod support;

use gossamer_binding::{Bytes, GosError, gos_module};

fn gos_error(e: support::Error) -> GosError {
    GosError::new(e.message())
}

#[gos_module("web_native")]
mod native {
    use super::*;

    /// A token over `claims_json` signed with HS256, HS384, or HS512.
    pub fn jwt_sign_hs(alg: String, claims_json: String, key: Bytes) -> Result<String, GosError> {
        jwt::sign_hs_json(&alg, &claims_json, &key.0).map_err(gos_error)
    }

    /// The claims of an HS* token signed with `key`, as JSON.
    pub fn jwt_verify_hs(
        token: String,
        alg: String,
        key: Bytes,
        leeway_secs: i64,
    ) -> Result<String, GosError> {
        jwt::verify_hs_json(&token, &alg, &key.0, leeway_secs).map_err(gos_error)
    }

    /// A token over `claims_json` signed with ES256 under a PKCS#8 PEM key.
    pub fn jwt_sign_es256(
        claims_json: String,
        signing_key_pem: String,
    ) -> Result<String, GosError> {
        jwt::sign_es256_json(&claims_json, &signing_key_pem).map_err(gos_error)
    }

    /// The claims of an ES256 token under an SPKI PEM key, as JSON.
    pub fn jwt_verify_es256(
        token: String,
        verifying_key_pem: String,
        leeway_secs: i64,
    ) -> Result<String, GosError> {
        jwt::verify_es256_json(&token, &verifying_key_pem, leeway_secs).map_err(gos_error)
    }

    /// A token over `claims_json` signed with EdDSA under a PKCS#8 PEM key.
    pub fn jwt_sign_eddsa(
        claims_json: String,
        signing_key_pem: String,
    ) -> Result<String, GosError> {
        jwt::sign_eddsa_json(&claims_json, &signing_key_pem).map_err(gos_error)
    }

    /// The claims of an EdDSA token under an SPKI PEM key, as JSON.
    pub fn jwt_verify_eddsa(
        token: String,
        verifying_key_pem: String,
        leeway_secs: i64,
    ) -> Result<String, GosError> {
        jwt::verify_eddsa_json(&token, &verifying_key_pem, leeway_secs).map_err(gos_error)
    }

    /// The claims of a token under `alg` and `key`, as JSON, with the issuer
    /// and audience enforced when given.
    pub fn jwt_verify(
        token: String,
        alg: String,
        key: String,
        leeway_secs: i64,
        issuer: String,
        audience: String,
    ) -> Result<String, GosError> {
        jwt::verify_json(&token, &alg, &key, leeway_secs, &issuer, &[audience]).map_err(gos_error)
    }

    /// Like `jwt_verify`, with the token's `aud` required to contain one of
    /// `audiences` when that list is not empty.
    pub fn jwt_verify_audiences(
        token: String,
        alg: String,
        key: String,
        leeway_secs: i64,
        issuer: String,
        audiences: Vec<String>,
    ) -> Result<String, GosError> {
        jwt::verify_json(&token, &alg, &key, leeway_secs, &issuer, &audiences).map_err(gos_error)
    }

    /// The SPKI PEM public key of a JSON Web Key.
    pub fn jwk_to_pem(jwk_json: String) -> Result<String, GosError> {
        jwk::to_pem(&jwk_json).map_err(gos_error)
    }

    /// The HMAC-SHA-1 of `message` under `key`, for one-time passwords
    /// (RFC 4226), which authenticator apps compute with SHA-1.
    pub fn hmac_sha1(key: Bytes, message: Bytes) -> Bytes {
        Bytes(support::crypto::hmac::sha1_mac(&key.0, &message.0).to_vec())
    }

    /// `text` as a QR code drawn in SVG, `size` pixels square.
    pub fn qr_svg(text: String, size: i64) -> Result<String, GosError> {
        qr::svg(&text, size).map_err(gos_error)
    }

    /// The token's JOSE header as JSON, read without verifying anything.
    pub fn jwt_header(token: String) -> Result<String, GosError> {
        jwt::header_json(&token).map_err(gos_error)
    }
}
