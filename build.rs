fn main() {
    // Ordinary dynamic link against system libargon2 (like tacto / a C binary).
    // libsqlite3 comes from rusqlite without the `bundled` feature; libssl from
    // reqwest's native-tls / openssl.
    println!("cargo:rustc-link-lib=dylib=argon2");
}
