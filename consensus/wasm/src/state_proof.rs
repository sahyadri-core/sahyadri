use sahyadri_smt::{H256, Proof, Terminal, verify_exclusion, verify_inclusion};
use serde::{Deserialize, Serialize};
#[cfg(feature = "wasm32-sdk")]
use wasm_bindgen::prelude::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ProofTerminalDto {
    Empty,
    Leaf { key: String, value: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateProofDto {
    pub siblings: Vec<String>,
    pub terminal: ProofTerminalDto,
}

fn decode_h256(hex_str: &str) -> Result<H256, String> {
    let trimmed = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let mut out = [0u8; 32];
    faster_hex::hex_decode(trimmed.as_bytes(), &mut out).map_err(|e| format!("invalid hex: {e}"))?;
    Ok(out)
}

fn decode_proof(dto: &StateProofDto) -> Result<Proof, String> {
    let mut siblings = Vec::with_capacity(dto.siblings.len());
    for s in &dto.siblings {
        siblings.push(decode_h256(s)?);
    }
    let terminal = match &dto.terminal {
        ProofTerminalDto::Empty => Terminal::Empty,
        ProofTerminalDto::Leaf { key, value } => Terminal::Leaf { key: decode_h256(key)?, value: decode_h256(value)? },
    };
    Ok(Proof { siblings, terminal })
}

/// Verify an SMT state inclusion proof against a committed header `account_commitment` root.
pub fn verify_state_inclusion_json(root_hex: &str, key_hex: &str, value_hex: &str, proof_json: &str) -> Result<bool, String> {
    let root = decode_h256(root_hex)?;
    let key = decode_h256(key_hex)?;
    let value = decode_h256(value_hex)?;
    let dto: StateProofDto = serde_json::from_str(proof_json).map_err(|e| format!("invalid proof json: {e}"))?;
    let proof = decode_proof(&dto)?;
    Ok(verify_inclusion(&root, &key, &value, &proof))
}

/// Verify an SMT state exclusion proof against a committed header `account_commitment` root.
pub fn verify_state_exclusion_json(root_hex: &str, key_hex: &str, proof_json: &str) -> Result<bool, String> {
    let root = decode_h256(root_hex)?;
    let key = decode_h256(key_hex)?;
    let dto: StateProofDto = serde_json::from_str(proof_json).map_err(|e| format!("invalid proof json: {e}"))?;
    let proof = decode_proof(&dto)?;
    Ok(verify_exclusion(&root, &key, &proof))
}

#[cfg(feature = "wasm32-sdk")]
#[wasm_bindgen(js_name = "verifyStateInclusion")]
pub fn wasm_verify_state_inclusion(root_hex: &str, key_hex: &str, value_hex: &str, proof_json: &str) -> Result<bool, JsValue> {
    verify_state_inclusion_json(root_hex, key_hex, value_hex, proof_json).map_err(|e| JsValue::from_str(&e))
}

#[cfg(feature = "wasm32-sdk")]
#[wasm_bindgen(js_name = "verifyStateExclusion")]
pub fn wasm_verify_state_exclusion(root_hex: &str, key_hex: &str, proof_json: &str) -> Result<bool, JsValue> {
    verify_state_exclusion_json(root_hex, key_hex, proof_json).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_smt::{EMPTY, MemStore, hash_key, prove, update};

    fn to_hex(h: &H256) -> String {
        faster_hex::hex_string(h)
    }

    #[test]
    fn verifies_inclusion_and_exclusion_json_proofs() {
        let mut store = MemStore::default();
        let k1 = hash_key(b"alice");
        let v1 = [0x11u8; 32];
        let k2 = hash_key(b"bob");
        let root = update(&mut store, EMPTY, &k1, Some(v1)).unwrap();

        let inc = prove(&store, root, &k1).unwrap();
        let inc_dto = StateProofDto {
            siblings: inc.siblings.iter().map(to_hex).collect(),
            terminal: match inc.terminal {
                Terminal::Empty => ProofTerminalDto::Empty,
                Terminal::Leaf { key, value } => ProofTerminalDto::Leaf { key: to_hex(&key), value: to_hex(&value) },
            },
        };
        let inc_json = serde_json::to_string(&inc_dto).unwrap();
        assert!(verify_state_inclusion_json(&to_hex(&root), &to_hex(&k1), &to_hex(&v1), &inc_json).unwrap());
        assert!(!verify_state_inclusion_json(&to_hex(&root), &to_hex(&k1), &to_hex(&[0x22u8; 32]), &inc_json).unwrap());

        let exc = prove(&store, root, &k2).unwrap();
        let exc_dto = StateProofDto {
            siblings: exc.siblings.iter().map(to_hex).collect(),
            terminal: match exc.terminal {
                Terminal::Empty => ProofTerminalDto::Empty,
                Terminal::Leaf { key, value } => ProofTerminalDto::Leaf { key: to_hex(&key), value: to_hex(&value) },
            },
        };
        let exc_json = serde_json::to_string(&exc_dto).unwrap();
        assert!(verify_state_exclusion_json(&to_hex(&root), &to_hex(&k2), &exc_json).unwrap());
    }
}
