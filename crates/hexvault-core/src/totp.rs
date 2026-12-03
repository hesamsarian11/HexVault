//! Authenticator keys: base32 handling, `otpauth://` links, and code generation.
//! The HMAC itself lives in `hexvault-crypto`.

use crate::error::{CoreError, CoreResult};
use hexvault_crypto::totp::{self, TotpAlgorithm, MAX_SECRET_LEN, MIN_SECRET_LEN};
use serde::{Deserialize, Serialize};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = usize::try_from((buffer >> bits) & 31).unwrap_or(0);
            out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'A')));
        }
        buffer &= (1u32 << bits) - 1;
    }
    if bits > 0 {
        let index = usize::try_from((buffer << (5 - bits)) & 31).unwrap_or(0);
        out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'A')));
    }
    out
}

/// Accepts upper or lower case, and ignores spaces, dashes, and `=` padding.
pub fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.chars() {
        if ch == ' ' || ch == '-' || ch == '=' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let value = match upper {
            'A'..='Z' => u32::from(upper) - u32::from('A'),
            '2'..='7' => u32::from(upper) - u32::from('2') + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap_or(0));
            buffer &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

fn default_algorithm() -> String {
    "SHA1".to_string()
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    /// Normalised base32 secret.
    pub secret: String,
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub valid_for: u64,
}

impl TotpConfig {
    /// Accepts a bare base32 key or an `otpauth://totp/...` link.
    pub fn parse(input: &str) -> CoreResult<Self> {
        let text = input.trim();
        if text.is_empty() {
            return Err(CoreError::Policy("the authenticator key is empty"));
        }
        let mut secret = text.to_string();
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6u32;
        let mut period = 30u64;
        let is_link = text
            .get(..10)
            .map(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
            .unwrap_or(false);
        if is_link {
            let rest = text.get(10..).unwrap_or("");
            let kind_ok = rest
                .get(..4)
                .map(|kind| kind.eq_ignore_ascii_case("totp"))
                .unwrap_or(false);
            if !kind_ok {
                return Err(CoreError::Policy(
                    "only time-based (totp) authenticator links are supported",
                ));
            }
            secret.clear();
            let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
            for pair in query.split('&') {
                let Some((key, value)) = pair.split_once('=') else {
                    continue;
                };
                match key.to_ascii_lowercase().as_str() {
                    "secret" => secret = value.to_string(),
                    "algorithm" => {
                        algorithm = TotpAlgorithm::parse(value)
                            .ok_or(CoreError::Policy("unsupported authenticator algorithm"))?;
                    }
                    "digits" => {
                        digits = value
                            .parse()
                            .map_err(|_| CoreError::Policy("authenticator digits are invalid"))?;
                    }
                    "period" => {
                        period = value
                            .parse()
                            .map_err(|_| CoreError::Policy("authenticator period is invalid"))?;
                    }
                    _ => {}
                }
            }
        }
        let decoded = decode_base32(&secret)
            .ok_or(CoreError::Policy("the authenticator key is not valid base32"))?;
        if decoded.len() < MIN_SECRET_LEN || decoded.len() > MAX_SECRET_LEN {
            return Err(CoreError::Policy(
                "the authenticator key has an unusual length",
            ));
        }
        let config = Self {
            secret: encode_base32(&decoded),
            algorithm: algorithm.as_str().to_string(),
            digits,
            period,
        };
        // Reject unusable parameters now instead of at first use.
        config.code_at(0)?;
        Ok(config)
    }

    /// A fresh random 160-bit key, for the vault's own second step.
    pub fn generate() -> CoreResult<Self> {
        let bytes = hexvault_crypto::random_bytes::<20>()?;
        Ok(Self {
            secret: encode_base32(&bytes),
            algorithm: default_algorithm(),
            digits: default_digits(),
            period: default_period(),
        })
    }

    pub fn code_at(&self, unix: u64) -> CoreResult<TotpCode> {
        let key = decode_base32(&self.secret)
            .ok_or(CoreError::Policy("the authenticator key is damaged"))?;
        let algorithm = TotpAlgorithm::parse(&self.algorithm)
            .ok_or(CoreError::Policy("unsupported authenticator algorithm"))?;
        let code = totp::totp(&key, unix, self.period, algorithm, self.digits)?;
        Ok(TotpCode {
            code,
            period: self.period,
            valid_for: self.period - unix % self.period,
        })
    }

    /// Checks a typed code. Returns the matching time step.
    pub fn verify(&self, code: &str, unix: u64) -> CoreResult<Option<u64>> {
        let key = decode_base32(&self.secret)
            .ok_or(CoreError::Policy("the authenticator key is damaged"))?;
        let algorithm = TotpAlgorithm::parse(&self.algorithm)
            .ok_or(CoreError::Policy("unsupported authenticator algorithm"))?;
        Ok(totp::verify_totp(
            &key,
            unix,
            self.period,
            algorithm,
            self.digits,
            code,
            1,
        )?)
    }

    /// A standard link that authenticator apps understand.
    pub fn uri(&self, label: &str, issuer: Option<&str>) -> String {
        let mut uri = format!(
            "otpauth://totp/{label}?secret={}&algorithm={}&digits={}&period={}",
            self.secret, self.algorithm, self.digits, self.period
        );
        if let Some(issuer) = issuer {
            uri.push_str("&issuer=");
            uri.push_str(issuer);
        }
        uri
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip_and_known_value() {
        assert_eq!(encode_base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(decode_base32("mzxw 6ytb-oi==").unwrap(), b"foobar");
        assert_eq!(decode_base32("MZXW1"), None);
        let bytes: Vec<u8> = (0u8..=40).collect();
        assert_eq!(decode_base32(&encode_base32(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn parses_bare_keys_and_links() {
        let bare = TotpConfig::parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(bare.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!((bare.digits, bare.period), (6, 30));

        let link = TotpConfig::parse(
            "otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(link.algorithm, "SHA256");
        assert_eq!((link.digits, link.period), (8, 60));

        assert!(TotpConfig::parse("").is_err());
        assert!(TotpConfig::parse("not base32!").is_err());
        assert!(TotpConfig::parse("MZXW6YQ=").is_err());
        assert!(TotpConfig::parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(
            TotpConfig::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12").is_err()
        );
    }

    #[test]
    fn codes_verify_and_report_remaining_time() {
        let config = TotpConfig::parse("JBSWY3DPEHPK3PXP").unwrap();
        let now = 1_700_000_020u64;
        let code = config.code_at(now).unwrap();
        assert_eq!(code.code.len(), 6);
        assert_eq!(code.valid_for, 20);
        assert!(config.verify(&code.code, now).unwrap().is_some());
        assert!(config.verify("000000", now).unwrap().is_none() || code.code == "000000");
        let link = config.uri("Entry", None);
        assert_eq!(TotpConfig::parse(&link).unwrap(), config);
    }
}
