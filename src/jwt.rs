//! The small slice of JOSE that "Sign in with authcraft" needs ([`crate::oidc`]):
//! strict base64url, Ed25519 compact JWS signing (client assertions), and
//! EdDSA ID-token verification against the provider's JWKS.
//!
//! The rules follow authcraft's verifier contract (its ADR 0003): only
//! `EdDSA`, a `kid` that names a key in the JWKS, the signature checked before
//! the payload is read, and canonical unpadded base64url.

use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url.
///
/// ```
/// assert_eq!(glossa::jwt::b64url_encode(b"abc"), "YWJj");
/// assert_eq!(glossa::jwt::b64url_encode(&[0xfb, 0xff]), "-_8");
/// ```
pub fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Strict unpadded base64url: no padding, no other characters, and unused
/// trailing bits must be zero (one canonical encoding per byte string).
///
/// ```
/// assert_eq!(glossa::jwt::b64url_decode("YWJj").unwrap(), b"abc");
/// assert!(glossa::jwt::b64url_decode("YWJj=").is_none());
/// assert!(glossa::jwt::b64url_decode("YR").is_none()); // non-zero unused bits
/// ```
pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> { ALPHABET.iter().position(|&a| a == c).map(|p| p as u32) };
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c)? << (18 - 6 * i);
        }
        let take = chunk.len() - 1;
        let unused_mask = match take {
            1 => 0xFFFF,
            2 => 0xFF,
            _ => 0,
        };
        if n & unused_mask != 0 {
            return None;
        }
        for i in 0..take {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// RFC 7638 thumbprint of an Ed25519 public key (used as `kid`).
pub fn ed25519_thumbprint(public: &[u8]) -> String {
    let canonical = format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
        b64url_encode(public)
    );
    b64url_encode(&Sha256::digest(canonical.as_bytes()))
}

/// The public JWK for `pair`, with `kid` = its thumbprint.
pub fn public_jwk(pair: &Ed25519KeyPair) -> Value {
    let public = pair.public_key().as_ref();
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": ed25519_thumbprint(public),
        "x": b64url_encode(public),
        "use": "sig",
        "alg": "EdDSA",
    })
}

/// Signs a compact JWS with `pair`.
pub fn sign_compact(pair: &Ed25519KeyPair, header: &Value, payload: &Value) -> String {
    let input = format!(
        "{}.{}",
        b64url_encode(header.to_string().as_bytes()),
        b64url_encode(payload.to_string().as_bytes())
    );
    let sig = pair.sign(input.as_bytes());
    format!("{input}.{}", b64url_encode(sig.as_ref()))
}

/// Ed25519 verification keys from a JWKS document, by `kid`. Entries that are
/// not usable Ed25519 signing keys are skipped.
pub fn ed25519_keys(jwks: &Value) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    let Some(keys) = jwks.get("keys").and_then(Value::as_array) else {
        return out;
    };
    for key in keys {
        let s = |name: &str| key.get(name).and_then(Value::as_str);
        let usable = s("kty") == Some("OKP")
            && s("crv") == Some("Ed25519")
            && s("use").is_none_or(|u| u == "sig")
            && s("alg").is_none_or(|a| a == "EdDSA");
        if let (true, Some(kid), Some(x)) = (usable, s("kid"), s("x")) {
            if let Some(bytes) = b64url_decode(x).filter(|b| b.len() == 32) {
                out.insert(kid.to_owned(), bytes);
            }
        }
    }
    out
}

/// Why a token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtError {
    Malformed,
    UnknownKey,
    BadSignature,
}

/// Verifies a compact EdDSA JWS and returns its header and payload. Checks
/// shape, `alg`, `kid` lookup, and the signature, in that order; the payload
/// is parsed only after the signature verifies. Claims are the caller's job.
pub fn verify_eddsa(
    token: &str,
    keys: &HashMap<String, Vec<u8>>,
) -> Result<(Value, Value), JwtError> {
    if token.len() > 16 * 1024 {
        return Err(JwtError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Malformed);
    };
    let header: Value = b64url_decode(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(JwtError::Malformed)?;
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") || header.get("crit").is_some() {
        return Err(JwtError::Malformed);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(JwtError::UnknownKey)?;
    let key = keys.get(kid).ok_or(JwtError::UnknownKey)?;
    let sig = b64url_decode(s).ok_or(JwtError::Malformed)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(format!("{h}.{p}").as_bytes(), &sig)
        .map_err(|_| JwtError::BadSignature)?;
    let payload: Value = b64url_decode(p)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(Value::is_object)
        .ok_or(JwtError::Malformed)?;
    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn pair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn base64url_round_trips() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64url_decode(&b64url_encode(&data)).unwrap(), data);
        }
        for bad in ["A", "AB=", "A+B", "A/B", "AB C"] {
            assert!(b64url_decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn rfc8037_thumbprint() {
        // RFC 8037 Appendix A.3.
        let x = b64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap();
        assert_eq!(
            ed25519_thumbprint(&x),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    #[test]
    fn sign_then_verify_and_reject_tampering() {
        let p = pair();
        let jwk = public_jwk(&p);
        let kid = jwk["kid"].as_str().unwrap().to_owned();
        let keys = ed25519_keys(&serde_json::json!({ "keys": [jwk] }));
        let token = sign_compact(
            &p,
            &serde_json::json!({"alg": "EdDSA", "kid": kid}),
            &serde_json::json!({"sub": "x"}),
        );
        let (_, claims) = verify_eddsa(&token, &keys).unwrap();
        assert_eq!(claims["sub"], "x");

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = b64url_encode(br#"{"sub":"y"}"#);
        parts[1] = &forged;
        assert_eq!(
            verify_eddsa(&parts.join("."), &keys),
            Err(JwtError::BadSignature)
        );
        let other = sign_compact(
            &pair(),
            &serde_json::json!({"alg": "EdDSA", "kid": kid}),
            &serde_json::json!({"sub": "x"}),
        );
        assert_eq!(verify_eddsa(&other, &keys), Err(JwtError::BadSignature));
        let none = format!(
            "{}.{}.",
            b64url_encode(br#"{"alg":"none"}"#),
            b64url_encode(b"{}")
        );
        assert_eq!(verify_eddsa(&none, &keys), Err(JwtError::Malformed));
        let unknown = sign_compact(
            &p,
            &serde_json::json!({"alg": "EdDSA", "kid": "nope"}),
            &serde_json::json!({}),
        );
        assert_eq!(verify_eddsa(&unknown, &keys), Err(JwtError::UnknownKey));
    }
}
