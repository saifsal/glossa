//! Design-by-contract assertions.
//!
//! Each contract is a named predicate function (`fn …() -> bool`) so the same
//! check is shared by these macros, the Kani proofs (`#[cfg(kani)] mod proofs`
//! next to the code), and the property tests. The macros are `debug_assert!`s:
//! active under `cargo test` and `cargo run`, compiled out of release builds.
//!
//! Contracts state what the *program* guarantees. Untrusted input (requests,
//! provider payloads) is never checked with a contract; it is parsed into a
//! type or rejected with an error, and contracts then hold by construction.

/// Precondition: what a caller must guarantee before calling.
macro_rules! requires {
    ($cond:expr $(,)?) => {
        debug_assert!(
            $cond,
            concat!("contract violated: precondition: ", stringify!($cond))
        )
    };
    ($cond:expr, $($arg:tt)+) => {
        debug_assert!(
            $cond,
            "contract violated: precondition: {}: {}",
            stringify!($cond),
            format_args!($($arg)+)
        )
    };
}

/// Postcondition: what a function guarantees on return.
macro_rules! ensures {
    ($cond:expr $(,)?) => {
        debug_assert!(
            $cond,
            concat!("contract violated: postcondition: ", stringify!($cond))
        )
    };
    ($cond:expr, $($arg:tt)+) => {
        debug_assert!(
            $cond,
            "contract violated: postcondition: {}: {}",
            stringify!($cond),
            format_args!($($arg)+)
        )
    };
}

/// Invariant: what holds for a value or data structure between operations.
macro_rules! invariant {
    ($cond:expr $(,)?) => {
        debug_assert!(
            $cond,
            concat!("contract violated: invariant: ", stringify!($cond))
        )
    };
    ($cond:expr, $($arg:tt)+) => {
        debug_assert!(
            $cond,
            "contract violated: invariant: {}: {}",
            stringify!($cond),
            format_args!($($arg)+)
        )
    };
}

/// Nondeterministic inputs for the Kani proofs.
///
/// Strings are fixed-size ASCII buffers viewed as `&str`: no allocation and
/// trivial UTF-8, which keeps the model small enough for CBMC. Every slice
/// index in the proved parsers is next to an ASCII delimiter, so multi-byte
/// characters cannot change the result; the property tests feed arbitrary
/// Unicode to the same functions to cover that side.
#[cfg(kani)]
pub(crate) mod any {
    /// Tag and entity delimiters, letters and digits used in entity names,
    /// whitespace, and a comma (list separator).
    const ALPHABET: [u8; 12] = [
        b'<', b'>', b'&', b';', b'#', b'/', b'!', b'l', b't', b'6', b' ', b',',
    ];

    /// A buffer of up to `N` characters from the alphabet, plus its length.
    pub struct Text<const N: usize> {
        bytes: [u8; N],
        len: usize,
    }

    impl<const N: usize> Text<N> {
        pub fn as_str(&self) -> &str {
            core::str::from_utf8(&self.bytes[..self.len]).expect("ASCII")
        }
    }

    /// Any string of at most `N` characters from the alphabet.
    pub fn text<const N: usize>() -> Text<N> {
        let mut bytes = [b' '; N];
        for byte in bytes.iter_mut() {
            let i: usize = kani::any_where(|&i| i < ALPHABET.len());
            *byte = ALPHABET[i];
        }
        Text {
            bytes,
            len: kani::any_where(|&len| len <= N),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn satisfied_contracts_are_silent() {
        requires!(1 + 1 == 2);
        ensures!(true, "with {}", "context");
        invariant!(!false);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "contract violated: precondition: 1 > 2: context 7")]
    fn violated_contract_names_kind_condition_and_context() {
        requires!(1 > 2, "context {}", 7);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "contract violated: invariant: false")]
    fn violated_invariant_without_context() {
        invariant!(false);
    }
}
