//! Thin FFI to system shared libraries (ordinary C-style dynamic linking).

use std::ffi::{CStr, CString};
use std::os::raw::c_int;

const ARGON2_OK: c_int = 0;
/// OWASP-ish parameters; m_cost is KiB (same as Tacto).
const T_COST: u32 = 2;
const M_COST: u32 = 19 * 1024;
const PARALLELISM: u32 = 1;
const HASH_LEN: usize = 32;
const SALT_LEN: usize = 16;
const ENCODED_LEN: usize = 256;

unsafe extern "C" {
    fn argon2id_hash_encoded(
        t_cost: u32,
        m_cost: u32,
        parallelism: u32,
        pwd: *const u8,
        pwdlen: usize,
        salt: *const u8,
        saltlen: usize,
        hashlen: usize,
        encoded: *mut u8,
        encodedlen: usize,
    ) -> c_int;

    fn argon2id_verify(encoded: *const i8, pwd: *const u8, pwdlen: usize) -> c_int;
}

/// Hash with system `libargon2` → PHC-encoded `$argon2id$…` string.
pub fn hash_password(password: &str) -> Result<String, String> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let mut encoded = [0u8; ENCODED_LEN];
    let rc = unsafe {
        argon2id_hash_encoded(
            T_COST,
            M_COST,
            PARALLELISM,
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            HASH_LEN,
            encoded.as_mut_ptr(),
            encoded.len(),
        )
    };
    if rc != ARGON2_OK {
        return Err(format!("argon2id_hash_encoded failed: {rc}"));
    }
    let cstr = CStr::from_bytes_until_nul(&encoded).map_err(|_| "argon2 encoded missing NUL")?;
    Ok(cstr.to_string_lossy().into_owned())
}

/// Verify against a PHC-encoded hash via system `libargon2`.
pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(encoded) = CString::new(hash) else {
        return false;
    };
    let rc = unsafe { argon2id_verify(encoded.as_ptr(), password.as_ptr(), password.len()) };
    rc == ARGON2_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let h = hash_password("secret123").expect("hash");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("secret123", &h));
        assert!(!verify_password("wrong", &h));
    }
}
