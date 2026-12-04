use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use crate::error::CliError;

/// A TOTP shared secret, held as normalised base32 and as the key bytes it decodes to.
/// Deliberately has no Debug/Display so it cannot leak through logging or `{:?}` formatting.
pub struct Secret {
    base32: Zeroizing<String>,
    key_bytes: Zeroizing<Vec<u8>>,
}

impl Secret {
    /// Parses a secret typed or pasted by the user, ignoring case, whitespace, dashes and padding.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Usage`] if `input` is empty or is not valid base32.
    pub fn parse(input: &str) -> Result<Secret, CliError> {
        Self::decode(input).map_err(CliError::Usage)
    }

    /// Parses a secret read back from the credential store.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Store`] if `stored` is empty or is not valid base32.
    pub fn from_stored(stored: &str) -> Result<Secret, CliError> {
        Self::decode(stored)
            .map_err(|message| CliError::Store(format!("stored secret is unreadable: {message}")))
    }

    #[must_use]
    pub fn as_base32(&self) -> &str {
        &self.base32
    }

    #[must_use]
    pub fn key_bytes(&self) -> &[u8] {
        &self.key_bytes
    }

    fn decode(input: &str) -> Result<Secret, String> {
        let normalised: String = input
            .chars()
            .filter(|character| {
                !character.is_whitespace() && *character != '-' && *character != '='
            })
            .map(|character| character.to_ascii_uppercase())
            .collect();
        if normalised.is_empty() {
            return Err("secret is empty".into());
        }
        let key_bytes = BASE32_NOPAD
            .decode(normalised.as_bytes())
            .map_err(|_| "secret is not valid base32 (letters A-Z and digits 2-7)".to_string())?;
        Ok(Secret {
            base32: Zeroizing::new(normalised),
            key_bytes: Zeroizing::new(key_bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_case_whitespace_dashes_and_padding() {
        let secret = Secret::parse(" gezd gnbv-gy3t qojq gezdgnbvgy3tqojq== ").unwrap();
        assert_eq!(secret.as_base32(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(secret.key_bytes(), b"12345678901234567890");
    }

    #[test]
    fn rejects_characters_outside_the_base32_alphabet() {
        // Secret has no Debug on purpose, so unwrap_err() is unavailable here.
        let Err(error) = Secret::parse("GEZDGNBV0189") else {
            panic!("expected a usage error");
        };
        assert!(matches!(error, CliError::Usage(_)));
        assert!(error.to_string().contains("base32"));
    }

    #[test]
    fn rejects_empty_input() {
        assert!(matches!(Secret::parse("   "), Err(CliError::Usage(_))));
    }

    #[test]
    fn stored_values_that_fail_to_decode_are_store_errors() {
        assert!(matches!(
            Secret::from_stored("not!base32"),
            Err(CliError::Store(_))
        ));
    }
}
