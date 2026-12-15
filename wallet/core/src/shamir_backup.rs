//! SAQB2 mnemonic recovery and threshold backup.
//!
//! Wire compatibility target:
//! - TypeScript @sahyadri-core/sdk SAQB2 v2
//! - 140-byte authenticated header
//! - Shamir GF(256), polynomial x^8+x^4+x^3+x+1 (0x11B)
//! - Argon2id / HKDF-SHA256 / XChaCha20-Poly1305
//! - SHA3-256 payload commitment
//!
//! This module backs up the original BIP39 entropy and optional BIP39
//! passphrase. It does not split the derived SALHER secret or STARK proof.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::{RngCore, rngs::OsRng};
use sahyadri_bip32::{Language, Mnemonic};
use sha2::{Sha256, Sha512};
use sha3::{Digest, Sha3_256};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"SAQB";
const VERSION: u8 = 2;
const PAYLOAD_VERSION: u8 = 1;
const TEXT_PREFIX: &str = "SAQB2.";

const HEADER_LENGTH: usize = 140;
const TAG_LENGTH: usize = 16;
const RAW_SHARE_INDEX_LENGTH: usize = 1;

const BACKUP_ID_LENGTH: usize = 16;
const KDF_SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const ADDRESS_LENGTH: usize = 32;
const COMMITMENT_LENGTH: usize = 32;

const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_ITERATIONS: u32 = 3;
const ARGON_PARALLELISM: u32 = 4;
const ARGON_KEY_LENGTH: usize = 32;

const MAX_ENTROPY_LENGTH: usize = 32;
const MAX_BIP39_PASSPHRASE_BYTES: usize = 256;
const MAX_PAYLOAD_LENGTH: usize = 4 + MAX_ENTROPY_LENGTH + MAX_BIP39_PASSPHRASE_BYTES;

const MAX_ENVELOPE_TEXT_LENGTH: usize = 1024;

const PAYLOAD_COMMITMENT_DOMAIN: &[u8] = b"SAHYADRI/SAQB2/PAYLOAD-COMMITMENT/V1";

const SHARE_KEY_DOMAIN: &[u8] = b"SAHYADRI/SAQB2/SHARE-KEY/V1";

const SALHER_ACCOUNT_HKDF_SALT: &[u8] = b"SAHYADRI/SALHER/HKDF-SHA512/V1";
const SALHER_HKDF_SALT: &[u8] = b"SAHYADRI/SALHER/HKDF-SHA512";

const SALHER_ACCOUNT_HKDF_INFO: &[u8] = b"SAHYADRI/SALHER/ACCOUNT-KEY/V1";
const SALHER_HKDF_INFO: &[u8] = b"SAHYADRI/SALHER/MASTER-SECRET";

const BIP39_ROUNDS: u32 = 2048;

#[derive(Debug, thiserror::Error)]
pub enum ShamirBackupError {
    #[error("invalid Shamir threshold parameters")]
    InvalidParameters,

    #[error("invalid BIP39 mnemonic or checksum")]
    InvalidMnemonic,

    #[error("invalid backup passphrase")]
    InvalidBackupPassphrase,

    #[error("invalid BIP39 passphrase")]
    InvalidBip39Passphrase,

    #[error("cryptographically secure random generation failed")]
    RandomGeneration,

    #[error("key derivation failed")]
    KeyDerivation,

    #[error("authenticated encryption failed")]
    Encryption,

    #[error("unable to authenticate SAQB2 share: wrong password or corrupted share")]
    Authentication,

    #[error("invalid or malformed SAQB2 share")]
    InvalidShare,

    #[error("unsupported SAQB2 version or parameters")]
    UnsupportedParameters,

    #[error("shares belong to different SAQB2 backup sets")]
    MixedBackupSets,

    #[error("duplicate share index or nonce")]
    DuplicateShare,

    #[error("insufficient or incorrect number of shares")]
    IncorrectShareCount,

    #[error("SAQB2 payload integrity check failed")]
    PayloadIntegrity,

    #[error("invalid reconstructed SAQB2 payload")]
    InvalidPayload,

    #[error("recovered wallet does not match the expected CSM address")]
    AddressMismatch,
}

pub type ShamirBackupResult<T> = std::result::Result<T, ShamirBackupError>;

/// Parameters for creating a new SAQB2 backup.
pub struct CreateShamirBackupSharesOptions<'a> {
    pub backup_passphrase: &'a str,
    pub bip39_passphrase: Option<&'a str>,
    pub expected_address: &'a [u8; ADDRESS_LENGTH],
    pub threshold: u8,
    pub total_shares: u8,
}

/// Recovered wallet material.
///
/// Sensitive values use Zeroizing and are wiped on drop on a best-effort basis.
pub struct RecoveredShamirWallet {
    pub mnemonic: Zeroizing<String>,
    pub bip39_passphrase: Zeroizing<String>,
    pub secret_key: Zeroizing<[u8; 64]>,
    pub address: [u8; ADDRESS_LENGTH],
}

struct ParsedShare {
    header: [u8; HEADER_LENGTH],
    ciphertext: Vec<u8>,
    index: u8,
    threshold: u8,
    total_shares: u8,
    entropy_length: usize,
    payload_length: usize,
    backup_id: [u8; BACKUP_ID_LENGTH],
    salt: [u8; KDF_SALT_LENGTH],
    nonce: [u8; NONCE_LENGTH],
    raw_address: [u8; ADDRESS_LENGTH],
    commitment: [u8; COMMITMENT_LENGTH],
}

fn fill_random(output: &mut [u8]) -> ShamirBackupResult<()> {
    let mut rng = OsRng;
    rng.try_fill_bytes(output).map_err(|_| ShamirBackupError::RandomGeneration)
}

fn random_array<const N: usize>() -> ShamirBackupResult<[u8; N]> {
    let mut output = [0u8; N];
    fill_random(&mut output)?;
    Ok(output)
}

fn equal_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        difference |= left ^ right;
    }

    difference == 0
}

fn assert_share_parameters(threshold: u8, total_shares: u8) -> ShamirBackupResult<()> {
    if threshold < 2 || total_shares < threshold {
        return Err(ShamirBackupError::InvalidParameters);
    }

    Ok(())
}

fn normalize_backup_password(value: &str) -> ShamirBackupResult<Zeroizing<Vec<u8>>> {
    let normalized: String = value.nfkc().collect();

    if normalized.chars().count() < 16 {
        return Err(ShamirBackupError::InvalidBackupPassphrase);
    }

    let bytes = normalized.into_bytes();

    if bytes.len() > 1024 {
        return Err(ShamirBackupError::InvalidBackupPassphrase);
    }

    Ok(Zeroizing::new(bytes))
}

fn normalize_bip39_passphrase(value: Option<&str>) -> ShamirBackupResult<Zeroizing<String>> {
    let normalized: String = value.unwrap_or("").nfkd().collect();

    if normalized.as_bytes().len() > MAX_BIP39_PASSPHRASE_BYTES {
        return Err(ShamirBackupError::InvalidBip39Passphrase);
    }

    Ok(Zeroizing::new(normalized))
}

/// Derive the current SDK-compatible account-zero SALHER secret.
///
/// BIP39:
/// PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || NFKD(passphrase), 2048, 64)
///
/// SALHER:
/// HKDF-SHA512 with the versioned Sahyadri salt and info labels.
/// Account index is currently fixed at zero, matching the SDK default.

/// Derive the account-zero SALHER secret from a standard BIP39 mnemonic.
///
/// Uses the same PBKDF2-HMAC-SHA512 and domain-separated HKDF-SHA512
/// profile as SAQB2 and the TypeScript SDK.
/// Derive the account-zero 32-byte SALHER master secret from a standard BIP39 mnemonic.
pub fn derive_salher_secret_from_mnemonic(phrase: &str, bip39_passphrase: Option<&str>) -> ShamirBackupResult<Zeroizing<[u8; 32]>> {
    let mnemonic = normalize_and_validate_mnemonic(phrase)?;
    let normalized_passphrase = normalize_bip39_passphrase(bip39_passphrase)?;

    let salt = Zeroizing::new(format!("mnemonic{}", normalized_passphrase.as_str()));
    let mut bip39_seed = Zeroizing::new([0u8; 64]);

    pbkdf2::<Hmac<Sha512>>(mnemonic.phrase().as_bytes(), salt.as_bytes(), BIP39_ROUNDS, &mut *bip39_seed)
        .map_err(|_| ShamirBackupError::KeyDerivation)?;

    let hk = Hkdf::<Sha512>::new(Some(SALHER_HKDF_SALT), &bip39_seed[..]);
    let mut info = Vec::with_capacity(SALHER_HKDF_INFO.len() + 4);
    info.extend_from_slice(SALHER_HKDF_INFO);
    info.extend_from_slice(&0u32.to_be_bytes());

    let mut secret = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *secret).map_err(|_| ShamirBackupError::KeyDerivation)?;

    info.zeroize();
    Ok(secret)
}

pub fn derive_salher_account_key_from_mnemonic(phrase: &str, bip39_passphrase: Option<&str>) -> ShamirBackupResult<Zeroizing<[u8; 64]>> {
    let mnemonic = normalize_and_validate_mnemonic(phrase)?;
    let normalized_passphrase = normalize_bip39_passphrase(bip39_passphrase)?;

    derive_salher_secret(&mnemonic, normalized_passphrase.as_str())
}

fn derive_salher_secret(mnemonic: &Mnemonic, bip39_passphrase: &str) -> ShamirBackupResult<Zeroizing<[u8; 64]>> {
    let salt = Zeroizing::new(format!("mnemonic{}", bip39_passphrase));
    let mut bip39_seed = Zeroizing::new([0u8; 64]);

    pbkdf2::<Hmac<Sha512>>(mnemonic.phrase().as_bytes(), salt.as_bytes(), BIP39_ROUNDS, &mut *bip39_seed)
        .map_err(|_| ShamirBackupError::KeyDerivation)?;

    let hk = Hkdf::<Sha512>::new(Some(SALHER_ACCOUNT_HKDF_SALT), &bip39_seed[..]);

    let mut info = Vec::with_capacity(SALHER_ACCOUNT_HKDF_INFO.len() + 4);
    info.extend_from_slice(SALHER_ACCOUNT_HKDF_INFO);
    info.extend_from_slice(&0u32.to_be_bytes());

    let mut secret = Zeroizing::new([0u8; 64]);

    hk.expand(&info, &mut *secret).map_err(|_| ShamirBackupError::KeyDerivation)?;

    info.zeroize();
    Ok(secret)
}

fn normalize_and_validate_mnemonic(phrase: &str) -> ShamirBackupResult<Mnemonic> {
    if phrase.len() > 512 {
        return Err(ShamirBackupError::InvalidMnemonic);
    }

    Mnemonic::new(phrase, Language::English).map_err(|_| ShamirBackupError::InvalidMnemonic)
}

fn create_payload(entropy: &[u8], bip39_passphrase: &[u8]) -> ShamirBackupResult<Zeroizing<Vec<u8>>> {
    if entropy.len() != 16 && entropy.len() != 32 {
        return Err(ShamirBackupError::InvalidPayload);
    }

    if bip39_passphrase.len() > MAX_BIP39_PASSPHRASE_BYTES {
        return Err(ShamirBackupError::InvalidBip39Passphrase);
    }

    let payload_length = 4 + entropy.len() + bip39_passphrase.len();

    if payload_length > MAX_PAYLOAD_LENGTH {
        return Err(ShamirBackupError::InvalidPayload);
    }

    let mut payload = Zeroizing::new(vec![0u8; payload_length]);

    payload[0] = PAYLOAD_VERSION;
    payload[1] = entropy.len() as u8;
    payload[2..4].copy_from_slice(&(bip39_passphrase.len() as u16).to_be_bytes());

    payload[4..4 + entropy.len()].copy_from_slice(entropy);
    payload[4 + entropy.len()..].copy_from_slice(bip39_passphrase);

    Ok(payload)
}

fn payload_commitment(payload: &[u8]) -> [u8; COMMITMENT_LENGTH] {
    let mut hasher = Sha3_256::new();
    hasher.update(PAYLOAD_COMMITMENT_DOMAIN);
    hasher.update(payload);

    let digest = hasher.finalize();
    let mut output = [0u8; COMMITMENT_LENGTH];
    output.copy_from_slice(&digest);
    output
}

fn derive_backup_master_key(password: &[u8], salt: &[u8; KDF_SALT_LENGTH]) -> ShamirBackupResult<Zeroizing<[u8; ARGON_KEY_LENGTH]>> {
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_ITERATIONS, ARGON_PARALLELISM, Some(ARGON_KEY_LENGTH))
        .map_err(|_| ShamirBackupError::KeyDerivation)?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = Zeroizing::new([0u8; ARGON_KEY_LENGTH]);

    argon.hash_password_into(password, salt, &mut *output).map_err(|_| ShamirBackupError::KeyDerivation)?;

    Ok(output)
}

fn derive_share_key(
    master_key: &[u8; ARGON_KEY_LENGTH],
    backup_id: &[u8; BACKUP_ID_LENGTH],
    share_index: u8,
) -> ShamirBackupResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(backup_id), master_key);

    let mut info = Vec::with_capacity(SHARE_KEY_DOMAIN.len() + 1);
    info.extend_from_slice(SHARE_KEY_DOMAIN);
    info.push(share_index);

    let mut output = Zeroizing::new([0u8; 32]);

    hk.expand(&info, &mut *output).map_err(|_| ShamirBackupError::KeyDerivation)?;

    info.zeroize();
    Ok(output)
}

fn build_header(
    index: u8,
    threshold: u8,
    total_shares: u8,
    entropy_length: usize,
    payload_length: usize,
    backup_id: &[u8; BACKUP_ID_LENGTH],
    salt: &[u8; KDF_SALT_LENGTH],
    nonce: &[u8; NONCE_LENGTH],
    raw_address: &[u8; ADDRESS_LENGTH],
    commitment: &[u8; COMMITMENT_LENGTH],
) -> [u8; HEADER_LENGTH] {
    let mut header = [0u8; HEADER_LENGTH];

    header[0..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5] = index;
    header[6] = threshold;
    header[7] = total_shares;
    header[8] = entropy_length as u8;
    header[9..11].copy_from_slice(&(payload_length as u16).to_be_bytes());

    header[11..27].copy_from_slice(backup_id);
    header[27..43].copy_from_slice(salt);
    header[43..67].copy_from_slice(nonce);

    header[67..71].copy_from_slice(&ARGON_MEMORY_KIB.to_be_bytes());
    header[71..75].copy_from_slice(&ARGON_ITERATIONS.to_be_bytes());
    header[75] = ARGON_PARALLELISM as u8;

    header[76..108].copy_from_slice(raw_address);
    header[108..140].copy_from_slice(commitment);

    header
}

// ---------------------------------------------------------------------------
// Shamir GF(256)
//
// The TypeScript package uses x^8+x^4+x^3+x+1, the AES polynomial 0x11B.
// Reduction byte after the high bit is shifted out is therefore 0x1B.
// ---------------------------------------------------------------------------

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;

    for _ in 0..8 {
        if (b & 1) != 0 {
            product ^= a;
        }

        let high_bit = a & 0x80;
        a <<= 1;

        if high_bit != 0 {
            a ^= 0x1B;
        }

        b >>= 1;
    }

    product
}

fn gf_pow(mut base: u8, mut exponent: u16) -> u8 {
    let mut result = 1u8;

    while exponent != 0 {
        if (exponent & 1) != 0 {
            result = gf_mul(result, base);
        }

        base = gf_mul(base, base);
        exponent >>= 1;
    }

    result
}

fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 { None } else { Some(gf_pow(value, 254)) }
}

fn shamir_split(secret: &[u8], total_shares: u8, threshold: u8) -> ShamirBackupResult<Vec<Zeroizing<Vec<u8>>>> {
    assert_share_parameters(threshold, total_shares)?;

    if secret.is_empty() {
        return Err(ShamirBackupError::InvalidPayload);
    }

    // The final byte of each raw share is its nonzero field coordinate.
    let mut indexes = Vec::with_capacity(total_shares as usize);
    while indexes.len() < total_shares as usize {
        let candidate = random_array::<1>()?[0];

        if candidate != 0 && !indexes.contains(&candidate) {
            indexes.push(candidate);
        }
    }

    let mut shares: Vec<Zeroizing<Vec<u8>>> = indexes
        .iter()
        .map(|index| {
            let mut share = vec![0u8; secret.len() + 1];
            share[secret.len()] = *index;
            Zeroizing::new(share)
        })
        .collect();

    let mut coefficients = Zeroizing::new(vec![0u8; threshold as usize]);

    for (position, secret_byte) in secret.iter().enumerate() {
        coefficients.fill(0);
        coefficients[0] = *secret_byte;

        fill_random(&mut coefficients[1..])?;

        for share in shares.iter_mut() {
            let x = share[secret.len()];

            let mut y = coefficients[threshold as usize - 1];

            for coefficient in coefficients[..threshold as usize - 1].iter().rev() {
                y = gf_mul(y, x) ^ coefficient;
            }

            share[position] = y;
        }
    }

    Ok(shares)
}

fn shamir_combine(shares: &[&[u8]]) -> ShamirBackupResult<Zeroizing<Vec<u8>>> {
    if shares.len() < 2 || shares.len() > 255 {
        return Err(ShamirBackupError::IncorrectShareCount);
    }

    let share_length = shares[0].len();

    if share_length < 3 {
        return Err(ShamirBackupError::InvalidShare);
    }

    let mut indexes = Vec::with_capacity(shares.len());

    for share in shares {
        if share.len() != share_length {
            return Err(ShamirBackupError::InvalidShare);
        }

        let index = share[share_length - 1];

        if index == 0 || indexes.contains(&index) {
            return Err(ShamirBackupError::DuplicateShare);
        }

        indexes.push(index);
    }

    let secret_length = share_length - 1;
    let mut output = Zeroizing::new(vec![0u8; secret_length]);

    // Lagrange interpolation at x=0 in GF(256).
    for position in 0..secret_length {
        let mut value = 0u8;

        for j in 0..shares.len() {
            let xj = indexes[j];
            let mut numerator = 1u8;
            let mut denominator = 1u8;

            for m in 0..shares.len() {
                if m == j {
                    continue;
                }

                let xm = indexes[m];
                numerator = gf_mul(numerator, xm);
                denominator = gf_mul(denominator, xm ^ xj);
            }

            let inverse = gf_inv(denominator).ok_or(ShamirBackupError::InvalidShare)?;

            let lambda = gf_mul(numerator, inverse);
            value ^= gf_mul(shares[j][position], lambda);
        }

        output[position] = value;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// Encoding and parsing
// ---------------------------------------------------------------------------

fn parse_share(value: &str) -> ShamirBackupResult<ParsedShare> {
    if value.len() > MAX_ENVELOPE_TEXT_LENGTH {
        return Err(ShamirBackupError::InvalidShare);
    }

    let encoded = value.strip_prefix(TEXT_PREFIX).ok_or(ShamirBackupError::InvalidShare)?;

    if encoded.is_empty() {
        return Err(ShamirBackupError::InvalidShare);
    }

    let envelope = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| ShamirBackupError::InvalidShare)?;

    // Reject non-canonical Base64URL encodings.
    if URL_SAFE_NO_PAD.encode(&envelope) != encoded {
        return Err(ShamirBackupError::InvalidShare);
    }

    if envelope.len() < HEADER_LENGTH + TAG_LENGTH + 2 {
        return Err(ShamirBackupError::InvalidShare);
    }

    let mut header = [0u8; HEADER_LENGTH];
    header.copy_from_slice(&envelope[..HEADER_LENGTH]);

    if &header[0..4] != MAGIC || header[4] != VERSION {
        return Err(ShamirBackupError::UnsupportedParameters);
    }

    let index = header[5];
    let threshold = header[6];
    let total_shares = header[7];
    let entropy_length = header[8] as usize;

    if index == 0 {
        return Err(ShamirBackupError::InvalidShare);
    }

    assert_share_parameters(threshold, total_shares)?;

    if entropy_length != 16 && entropy_length != 32 {
        return Err(ShamirBackupError::InvalidShare);
    }

    let payload_length = u16::from_be_bytes([header[9], header[10]]) as usize;

    if payload_length < 4 + entropy_length || payload_length > MAX_PAYLOAD_LENGTH {
        return Err(ShamirBackupError::InvalidShare);
    }

    let expected_length = HEADER_LENGTH + payload_length + RAW_SHARE_INDEX_LENGTH + TAG_LENGTH;

    if envelope.len() != expected_length {
        return Err(ShamirBackupError::InvalidShare);
    }

    let memory = u32::from_be_bytes(header[67..71].try_into().unwrap());
    let iterations = u32::from_be_bytes(header[71..75].try_into().unwrap());
    let parallelism = header[75] as u32;

    if memory != ARGON_MEMORY_KIB || iterations != ARGON_ITERATIONS || parallelism != ARGON_PARALLELISM {
        return Err(ShamirBackupError::UnsupportedParameters);
    }

    let mut backup_id = [0u8; BACKUP_ID_LENGTH];
    backup_id.copy_from_slice(&header[11..27]);

    let mut salt = [0u8; KDF_SALT_LENGTH];
    salt.copy_from_slice(&header[27..43]);

    let mut nonce = [0u8; NONCE_LENGTH];
    nonce.copy_from_slice(&header[43..67]);

    let mut raw_address = [0u8; ADDRESS_LENGTH];
    raw_address.copy_from_slice(&header[76..108]);

    let mut commitment = [0u8; COMMITMENT_LENGTH];
    commitment.copy_from_slice(&header[108..140]);

    Ok(ParsedShare {
        header,
        ciphertext: envelope[HEADER_LENGTH..].to_vec(),
        index,
        threshold,
        total_shares,
        entropy_length,
        payload_length,
        backup_id,
        salt,
        nonce,
        raw_address,
        commitment,
    })
}

fn assert_same_backup_set(first: &ParsedShare, other: &ParsedShare) -> ShamirBackupResult<()> {
    if first.threshold != other.threshold
        || first.total_shares != other.total_shares
        || first.entropy_length != other.entropy_length
        || first.payload_length != other.payload_length
        || !equal_bytes(&first.backup_id, &other.backup_id)
        || !equal_bytes(&first.salt, &other.salt)
        || !equal_bytes(&first.raw_address, &other.raw_address)
        || !equal_bytes(&first.commitment, &other.commitment)
    {
        return Err(ShamirBackupError::MixedBackupSets);
    }

    // Index [5] and nonce [43..67] are unique per share.
    // All remaining protocol metadata must be byte-identical.
    let ranges: [(usize, usize); 3] = [(0, 5), (6, 43), (67, HEADER_LENGTH)];

    for (start, end) in ranges {
        if !equal_bytes(&first.header[start..end], &other.header[start..end]) {
            return Err(ShamirBackupError::MixedBackupSets);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Create encrypted SAQB2 shares from a 12-word or 24-word BIP39 mnemonic.
///
/// `expected_address` is the independently known raw 32-byte CSM address.
/// The mnemonic must derive that address using the active SALHER account-zero
/// BIP39/HKDF profile.
pub fn create_shamir_backup_shares(
    mnemonic_phrase: &str,
    options: CreateShamirBackupSharesOptions<'_>,
) -> ShamirBackupResult<Vec<String>> {
    assert_share_parameters(options.threshold, options.total_shares)?;

    let mnemonic = normalize_and_validate_mnemonic(mnemonic_phrase)?;

    let entropy = Zeroizing::new(mnemonic.entropy().clone());
    if entropy.len() != 16 && entropy.len() != 32 {
        return Err(ShamirBackupError::InvalidMnemonic);
    }

    let bip39_passphrase = normalize_bip39_passphrase(options.bip39_passphrase)?;

    let backup_password = normalize_backup_password(options.backup_passphrase)?;

    let salher_ms = derive_salher_secret_from_mnemonic(mnemonic.phrase(), Some(bip39_passphrase.as_str()))?;
    let derived_address = { let h = salher::hash_suite::Shake256Suite; salher::epoch::keygen_epoch(&h, &salher::MasterSecret(*salher_ms)).address };

    if !equal_bytes(&derived_address, options.expected_address) {
        return Err(ShamirBackupError::AddressMismatch);
    }

    let payload = create_payload(&entropy, bip39_passphrase.as_bytes())?;

    let backup_id = random_array::<BACKUP_ID_LENGTH>()?;
    let salt = random_array::<KDF_SALT_LENGTH>()?;
    let commitment = payload_commitment(&payload);

    // One Argon2id operation per backup generation.
    let master_key = derive_backup_master_key(&backup_password, &salt)?;

    let raw_shares = shamir_split(&payload, options.total_shares, options.threshold)?;

    if raw_shares.len() != options.total_shares as usize {
        return Err(ShamirBackupError::InvalidShare);
    }

    let mut result = Vec::with_capacity(raw_shares.len());
    let mut used_indexes = Vec::new();
    let mut used_nonces: Vec<[u8; NONCE_LENGTH]> = Vec::new();

    for raw_share in raw_shares.iter() {
        let index = raw_share[payload.len()];

        if index == 0 || used_indexes.contains(&index) {
            return Err(ShamirBackupError::DuplicateShare);
        }

        used_indexes.push(index);

        let nonce = random_array::<NONCE_LENGTH>()?;

        if used_nonces.iter().any(|existing| equal_bytes(existing, &nonce)) {
            return Err(ShamirBackupError::DuplicateShare);
        }
        used_nonces.push(nonce);

        let header = build_header(
            index,
            options.threshold,
            options.total_shares,
            entropy.len(),
            payload.len(),
            &backup_id,
            &salt,
            &nonce,
            options.expected_address,
            &commitment,
        );

        let share_key = derive_share_key(&master_key, &backup_id, index)?;

        let cipher = XChaCha20Poly1305::new_from_slice(&*share_key).map_err(|_| ShamirBackupError::Encryption)?;

        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: raw_share.as_slice(), aad: &header })
            .map_err(|_| ShamirBackupError::Encryption)?;

        let mut envelope = Vec::with_capacity(HEADER_LENGTH + ciphertext.len());

        envelope.extend_from_slice(&header);
        envelope.extend_from_slice(&ciphertext);

        result.push(format!("{}{}", TEXT_PREFIX, URL_SAFE_NO_PAD.encode(&envelope),));
    }

    Ok(result)
}

/// Restore the original mnemonic and SALHER secret from exactly threshold shares.
///
/// The expected CSM address must be supplied independently; the address
/// carried in the share headers is not trusted as the only source of truth.
pub fn restore_shamir_backup_shares(
    shares: &[String],
    backup_passphrase: &str,
    expected_address: &[u8; ADDRESS_LENGTH],
) -> ShamirBackupResult<RecoveredShamirWallet> {
    if shares.len() < 2 || shares.len() > 255 {
        return Err(ShamirBackupError::IncorrectShareCount);
    }

    let parsed: Vec<ParsedShare> = shares.iter().map(|share| parse_share(share)).collect::<ShamirBackupResult<Vec<_>>>()?;

    let first = parsed.first().ok_or(ShamirBackupError::IncorrectShareCount)?;

    if shares.len() != first.threshold as usize {
        return Err(ShamirBackupError::IncorrectShareCount);
    }

    if !equal_bytes(&first.raw_address, expected_address) {
        return Err(ShamirBackupError::AddressMismatch);
    }

    let mut indexes = Vec::with_capacity(parsed.len());
    let mut nonces: Vec<[u8; NONCE_LENGTH]> = Vec::with_capacity(parsed.len());

    for item in parsed.iter() {
        assert_same_backup_set(first, item)?;

        if indexes.contains(&item.index) {
            return Err(ShamirBackupError::DuplicateShare);
        }
        indexes.push(item.index);

        if nonces.iter().any(|nonce| equal_bytes(nonce, &item.nonce)) {
            return Err(ShamirBackupError::DuplicateShare);
        }
        nonces.push(item.nonce);
    }

    let backup_password = normalize_backup_password(backup_passphrase)?;

    let master_key = derive_backup_master_key(&backup_password, &first.salt)?;

    let mut decrypted_shares: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(parsed.len());

    for item in parsed.iter() {
        let share_key = derive_share_key(&master_key, &first.backup_id, item.index)?;

        let cipher = XChaCha20Poly1305::new_from_slice(&*share_key).map_err(|_| ShamirBackupError::Encryption)?;

        let plaintext = cipher
            .decrypt(XNonce::from_slice(&item.nonce), Payload { msg: &item.ciphertext, aad: &item.header })
            .map_err(|_| ShamirBackupError::Authentication)?;

        let plaintext = Zeroizing::new(plaintext);

        if plaintext.len() != first.payload_length + 1 || plaintext[first.payload_length] != item.index {
            return Err(ShamirBackupError::InvalidShare);
        }

        decrypted_shares.push(plaintext);
    }

    let share_refs: Vec<&[u8]> = decrypted_shares.iter().map(|share| share.as_slice()).collect();

    let payload = shamir_combine(&share_refs)?;

    if payload.len() != first.payload_length {
        return Err(ShamirBackupError::InvalidPayload);
    }

    let actual_commitment = payload_commitment(&payload);
    if !equal_bytes(&actual_commitment, &first.commitment) {
        return Err(ShamirBackupError::PayloadIntegrity);
    }

    if payload[0] != PAYLOAD_VERSION || payload[1] as usize != first.entropy_length {
        return Err(ShamirBackupError::InvalidPayload);
    }

    let passphrase_length = u16::from_be_bytes([payload[2], payload[3]]) as usize;

    let expected_payload_length = 4 + first.entropy_length + passphrase_length;

    if passphrase_length > MAX_BIP39_PASSPHRASE_BYTES || expected_payload_length != payload.len() {
        return Err(ShamirBackupError::InvalidPayload);
    }

    let entropy = Zeroizing::new(payload[4..4 + first.entropy_length].to_vec());

    let passphrase_bytes = &payload[4 + first.entropy_length..];

    let passphrase_text = std::str::from_utf8(passphrase_bytes).map_err(|_| ShamirBackupError::InvalidBip39Passphrase)?;

    let normalized_passphrase: String = passphrase_text.nfkd().collect();

    if normalized_passphrase != passphrase_text {
        return Err(ShamirBackupError::InvalidBip39Passphrase);
    }

    let bip39_passphrase = Zeroizing::new(passphrase_text.to_string());

    let mnemonic = Mnemonic::from_entropy(entropy.to_vec(), Language::English).map_err(|_| ShamirBackupError::InvalidMnemonic)?;

    let secret_key = derive_salher_secret(&mnemonic, &bip39_passphrase)?;

    let salher_ms = derive_salher_secret_from_mnemonic(mnemonic.phrase(), Some(bip39_passphrase.as_str()))?;
    let derived_address = { let h = salher::hash_suite::Shake256Suite; salher::epoch::keygen_epoch(&h, &salher::MasterSecret(*salher_ms)).address };

    if !equal_bytes(&derived_address, expected_address) || !equal_bytes(&derived_address, &first.raw_address) {
        return Err(ShamirBackupError::AddressMismatch);
    }

    Ok(RecoveredShamirWallet {
        mnemonic: Zeroizing::new(mnemonic.phrase().to_string()),
        bip39_passphrase,
        secret_key,
        address: derived_address,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_matches_aes_polynomial_vector() {
        // Standard GF(2^8) test vector for polynomial 0x11B.
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x53, gf_inv(0x53).unwrap()), 1);
    }

    #[test]
    fn all_ten_three_of_five_subsets_reconstruct() {
        let secret: Vec<u8> = (0..64).map(|value| (value * 17 + 31) as u8).collect();

        let shares = shamir_split(&secret, 5, 3).unwrap();

        let combinations =
            [[0usize, 1, 2], [0, 1, 3], [0, 1, 4], [0, 2, 3], [0, 2, 4], [0, 3, 4], [1, 2, 3], [1, 2, 4], [1, 3, 4], [2, 3, 4]];

        for combination in combinations {
            let selected = [shares[combination[0]].as_slice(), shares[combination[1]].as_slice(), shares[combination[2]].as_slice()];

            let recovered = shamir_combine(&selected).unwrap();
            assert_eq!(recovered.as_slice(), secret.as_slice());
        }
    }

    #[test]
    fn shamir_restore_matches_wallet_salher_address() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let passphrase = "TREZOR";
        let ms = derive_salher_secret_from_mnemonic(phrase, Some(passphrase)).expect("SALHER master secret derivation must succeed");
        let id = salher::epoch::keygen_epoch(&salher::hash_suite::Shake256Suite, &salher::MasterSecret(*ms));

        let shares = create_shamir_backup_shares(
            phrase,
            CreateShamirBackupSharesOptions {
                backup_passphrase: "correct horse battery staple",
                bip39_passphrase: Some(passphrase),
                expected_address: &id.address,
                threshold: 2,
                total_shares: 3,
            },
        )
        .expect("Shamir share creation must accept derived SALHER address");

        let recovered = restore_shamir_backup_shares(&shares[..2], "correct horse battery staple", &id.address)
            .expect("Shamir restore must reconstruct matching SALHER address");
        let recovered_ms = derive_salher_secret_from_mnemonic(&recovered.mnemonic, Some(&recovered.bip39_passphrase))
            .expect("Recovered mnemonic must derive identical SALHER master secret");
        assert_eq!(*ms, *recovered_ms);
        assert_eq!(recovered.address, id.address);
    }

    #[test]
    fn duplicate_shamir_coordinates_are_rejected() {
        let first = [1u8, 2, 3, 7];
        let second = [4u8, 5, 6, 7];

        assert!(matches!(shamir_combine(&[&first, &second]), Err(ShamirBackupError::DuplicateShare)));
    }

    #[test]
    fn saqb2_12_word_create_and_restore() {
        let phrase = "abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon about";

        let mnemonic = Mnemonic::new(phrase, Language::English).unwrap();

        let passphrase = "TREZOR";

        let secret = derive_salher_secret(&mnemonic, passphrase).unwrap();

        let salher_ms = derive_salher_secret_from_mnemonic(phrase, Some(passphrase)).unwrap();
        let expected_address = { let h = salher::hash_suite::Shake256Suite; salher::epoch::keygen_epoch(&h, &salher::MasterSecret(*salher_ms)).address };

        let shares = create_shamir_backup_shares(
            phrase,
            CreateShamirBackupSharesOptions {
                backup_passphrase: "correct horse battery staple",
                bip39_passphrase: Some(passphrase),
                expected_address: &expected_address,
                threshold: 3,
                total_shares: 5,
            },
        )
        .unwrap();

        assert_eq!(shares.len(), 5);

        let recovered = restore_shamir_backup_shares(&shares[0..3], "correct horse battery staple", &expected_address).unwrap();

        assert_eq!(&*recovered.mnemonic, mnemonic.phrase());
        assert_eq!(&*recovered.bip39_passphrase, passphrase);
        assert_eq!(&*recovered.secret_key, &*secret);
        assert_eq!(recovered.address, expected_address);
    }
}
