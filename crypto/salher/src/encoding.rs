use crate::hash_suite::HashSuite;
use crate::params::{
    ActionDomain, FIRST_SPEND_PAYLOAD_BYTES, PROFILE_ID, STEADY_PAYLOAD_BYTES,
};
use crate::{
    authorize, verify, AccountIdentity, Address, Commitment, MasterSecret, SalherError,
    SalherPayload,
};

pub const ENVELOPE_VERSION: u8 = 0x01;
pub const HEADER_BYTES: usize = 1 + 1 + 4 + 1 + 32 + 8 + 8; // 55 B
pub const PAYMENT_BODY_BYTES: usize = 32 + 8 + 8;            // 48 B

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingError {
    Truncated,
    UnsupportedVersion(u8),
    UnsupportedProfile(u8),
    InvalidDomain(u8),
    TrailingBytes,
    Auth(SalherError),
}

impl From<SalherError> for EncodingError {
    fn from(e: SalherError) -> Self {
        Self::Auth(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentBody {
    pub recipient: Address,
    pub amount: u64,
    pub fee: u64,
}

impl PaymentBody {
    pub fn to_bytes(&self) -> [u8; PAYMENT_BODY_BYTES] {
        let mut out = [0u8; PAYMENT_BODY_BYTES];
        out[0..32].copy_from_slice(&self.recipient);
        out[32..40].copy_from_slice(&self.amount.to_le_bytes());
        out[40..48].copy_from_slice(&self.fee.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() != PAYMENT_BODY_BYTES {
            return Err(EncodingError::Truncated);
        }
        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&bytes[0..32]);
        let amount = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let fee = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        Ok(Self { recipient, amount, fee })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEnvelope {
    pub version: u8,
    pub profile_id: u8,
    pub net_id: u32,
    pub domain: ActionDomain,
    pub sender: Address,
    pub state_index: u64,
    pub expiry: u64,
    pub body: Vec<u8>,
}

impl UnsignedEnvelope {
    pub fn new_payment(
        net_id: u32,
        sender: Address,
        state_index: u64,
        expiry: u64,
        payment: &PaymentBody,
    ) -> Self {
        Self {
            version: ENVELOPE_VERSION,
            profile_id: PROFILE_ID,
            net_id,
            domain: ActionDomain::PaymentTx,
            sender,
            state_index,
            expiry,
            body: payment.to_bytes().to_vec(),
        }
    }

    pub fn new_web5_op(
        net_id: u32,
        domain: ActionDomain,
        sender: Address,
        state_index: u64,
        expiry: u64,
        payload_bytes: Vec<u8>,
    ) -> Self {
        Self {
            version: ENVELOPE_VERSION,
            profile_id: PROFILE_ID,
            net_id,
            domain,
            sender,
            state_index,
            expiry,
            body: payload_bytes,
        }
    }

    /// Canonical signing bytes bound by SALHER.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_BYTES + 4 + self.body.len());
        out.push(self.version);
        out.push(self.profile_id);
        out.extend_from_slice(&self.net_id.to_le_bytes());
        out.push(self.domain as u8);
        out.extend_from_slice(&self.sender);
        out.extend_from_slice(&self.state_index.to_le_bytes());
        out.extend_from_slice(&self.expiry.to_le_bytes());
        out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// 32-byte digest used as the WAL reservation key.
    pub fn body_hash<H: HashSuite>(&self, hasher: &H) -> [u8; 32] {
        let mut h = [0u8; 32];
        let raw = self.canonical_bytes();
        hasher.xof(b"SALHER_BODY_HASH_v1", &[&raw], &mut h);
        h
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnvelope {
    pub unsigned: UnsignedEnvelope,
    pub auth: SalherPayload,
}

impl SignedEnvelope {
    pub fn authorize<H: HashSuite>(
        hasher: &H,
        id: &AccountIdentity,
        sk: &MasterSecret,
        unsigned: UnsignedEnvelope,
        max_grind_attempts: u64,
    ) -> Result<Self, EncodingError> {
        let signing_bytes = unsigned.canonical_bytes();
        let (auth, _) = authorize(
            hasher,
            id,
            sk,
            unsigned.net_id,
            unsigned.domain,
            unsigned.state_index,
            &signing_bytes,
            max_grind_attempts,
        )?;
        Ok(Self { unsigned, auth })
    }

    pub fn verify<H: HashSuite>(
        &self,
        hasher: &H,
        expected_net_id: u32,
        onchain_index: u64,
        onchain_comm: Option<&Commitment>,
    ) -> Result<Commitment, EncodingError> {
        if self.unsigned.version != ENVELOPE_VERSION {
            return Err(EncodingError::UnsupportedVersion(self.unsigned.version));
        }
        if self.unsigned.profile_id != PROFILE_ID {
            return Err(EncodingError::UnsupportedProfile(self.unsigned.profile_id));
        }
        let signing_bytes = self.unsigned.canonical_bytes();
        let next_comm = verify(
            hasher,
            expected_net_id,
            self.unsigned.domain,
            &self.unsigned.sender,
            onchain_index,
            onchain_comm,
            self.unsigned.state_index,
            &signing_bytes,
            &self.auth,
        )?;
        Ok(next_comm)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.unsigned.canonical_bytes();
        out.extend_from_slice(&self.auth.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() < HEADER_BYTES + 4 {
            return Err(EncodingError::Truncated);
        }
        let version = bytes[0];
        if version != ENVELOPE_VERSION {
            return Err(EncodingError::UnsupportedVersion(version));
        }
        let profile_id = bytes[1];
        if profile_id != PROFILE_ID {
            return Err(EncodingError::UnsupportedProfile(profile_id));
        }
        let net_id = u32::from_le_bytes(bytes[2..6].try_into().unwrap());
        let domain = match bytes[6] {
            0x01 => ActionDomain::PaymentTx,
            0x02 => ActionDomain::DidUpdate,
            0x03 => ActionDomain::VcIssue,
            0x04 => ActionDomain::VcRevoke,
            other => return Err(EncodingError::InvalidDomain(other)),
        };

        let mut sender = [0u8; 32];
        sender.copy_from_slice(&bytes[7..39]);
        let state_index = u64::from_le_bytes(bytes[39..47].try_into().unwrap());
        let expiry = u64::from_le_bytes(bytes[47..55].try_into().unwrap());
        let body_len = u32::from_le_bytes(bytes[55..59].try_into().unwrap()) as usize;

        let body_end = 59usize.checked_add(body_len).ok_or(EncodingError::Truncated)?;
        let is_first = state_index == 0;
        let auth_len = if is_first {
            FIRST_SPEND_PAYLOAD_BYTES
        } else {
            STEADY_PAYLOAD_BYTES
        };
        let total_expected = body_end.checked_add(auth_len).ok_or(EncodingError::Truncated)?;
        if bytes.len() < total_expected {
            return Err(EncodingError::Truncated);
        }
        if bytes.len() > total_expected {
            return Err(EncodingError::TrailingBytes);
        }

        let body = bytes[59..body_end].to_vec();
        let auth = SalherPayload::from_bytes(&bytes[body_end..total_expected], is_first)?;

        Ok(Self {
            unsigned: UnsignedEnvelope {
                version,
                profile_id,
                net_id,
                domain,
                sender,
                state_index,
                expiry,
                body,
            },
            auth,
        })
    }
}
