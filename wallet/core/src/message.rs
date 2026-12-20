//!
//! Legacy message signing stubs (Dilithium removed; use SARAS-256-W16).
//!

/// A personal message (text) that can be signed.
#[derive(Clone)]
pub struct PersonalMessage<'a>(pub &'a str);

impl AsRef<[u8]> for PersonalMessage<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[derive(Clone)]
pub struct SignMessageOptions {
    pub no_aux_rand: bool,
}

/// Legacy Dilithium message signing has been removed.
pub fn sign_message(_msg: &PersonalMessage, _privkey: &[u8; 32], _options: &SignMessageOptions) -> Result<Vec<u8>, String> {
    Err("Legacy Dilithium message signing is removed; use SARAS-256-W16".to_string())
}

/// Legacy Dilithium message verification has been removed.
pub fn verify_message(_msg: &PersonalMessage, _signature: &[u8], _pubkey: &[u8]) -> Result<bool, String> {
    Err("Legacy Dilithium message verification is removed; use SARAS-256-W16".to_string())
}
