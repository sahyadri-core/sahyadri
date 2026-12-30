use super::HasherExtensions;
use crate::tx::{RegistryRef, Transaction, TransactionId, TransactionInput, TransactionOutput};
use sahyadri_hashes::{Hash, Hasher};

bitflags::bitflags! {
    /// A bitmask defining which transaction fields we want to encode and which to ignore.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TxEncodingFlags: u8 {
        const FULL = 0;
        const EXCLUDE_SIGNATURE_SCRIPT = 1 << 0;
        const EXCLUDE_MASS_COMMIT = 1 << 1;
    }
}

/// Returns the transaction hash. Note that this is different than the transaction ID.
pub fn hash(tx: &Transaction) -> Hash {
    let mut hasher = sahyadri_hashes::TransactionHash::new();
    write_transaction(&mut hasher, tx, TxEncodingFlags::FULL);
    hasher.finalize()
}

/// Returns the transaction hash pre-raigad (which excludes the mass commitment)
pub fn hash_pre_raigad(tx: &Transaction) -> Hash {
    let mut hasher = sahyadri_hashes::TransactionHash::new();
    write_transaction(&mut hasher, tx, TxEncodingFlags::EXCLUDE_MASS_COMMIT);
    hasher.finalize()
}

/// Not intended for direct use by clients. Instead use `tx.id()`
pub(crate) fn id(tx: &Transaction) -> TransactionId {
    // Encode the transaction, replace signature script with an empty array, skip
    // sigop counts and mass commitment and hash the result.

    let encoding_flags = if tx.is_coinbase() {
        TxEncodingFlags::FULL
    } else {
        TxEncodingFlags::EXCLUDE_SIGNATURE_SCRIPT | TxEncodingFlags::EXCLUDE_MASS_COMMIT
    };
    let mut hasher = sahyadri_hashes::TransactionID::new();
    write_transaction(&mut hasher, tx, encoding_flags);
    hasher.finalize()
}

/// Write the transaction into the provided hasher according to the encoding flags
fn write_transaction<T: Hasher>(hasher: &mut T, tx: &Transaction, encoding_flags: TxEncodingFlags) {
    hasher.update(tx.version.to_le_bytes()).write_len(tx.inputs.len());
    for input in tx.inputs.iter() {
        // Write the tx input
        write_input(hasher, input, encoding_flags);
    }

    hasher.write_len(tx.outputs.len());
    for output in tx.outputs.iter() {
        // Write the tx output
        write_output(hasher, output);
    }

    hasher.update(tx.lock_time.to_le_bytes()).update(&tx.subnetwork_id).update(tx.gas.to_le_bytes()).write_var_bytes(&tx.payload);

    /*
       Design principles (mostly related to the new mass commitment field; see storage mass spec):
           1. The new mass field should not modify tx::id (since it is essentially a commitment by the miner re block space usage
              so there is no need to modify the id definition which will require wide-spread changes in ecosystem software).
           2. Coinbase tx hash should ideally remain unchanged

       Solution:
           1. Hash the mass field only for tx::hash
           2. Hash the mass field only if mass > 0
           3. Require in consensus that coinbase mass == 0

       This way we have:
           - Unique commitment for tx::hash per any possible mass value (with only zero being a no-op)
           - tx::id remains unmodified
           - Coinbase tx hash remains unchanged
    */

    if !encoding_flags.contains(TxEncodingFlags::EXCLUDE_MASS_COMMIT) {
        let mass = tx.mass();
        if mass > 0 {
            hasher.update(mass.to_le_bytes());
        }
    }
}

#[inline(always)]
fn write_input<T: Hasher>(hasher: &mut T, input: &TransactionInput, encoding_flags: TxEncodingFlags) {
    write_outpoint(hasher, &input.previous_outpoint);
    if !encoding_flags.contains(TxEncodingFlags::EXCLUDE_SIGNATURE_SCRIPT) {
        hasher.write_var_bytes(input.signature_script.as_slice()).update([input.sig_op_count]);
    } else {
        hasher.write_var_bytes(&[]);
    }
    hasher.update(input.sequence.to_le_bytes());
}

#[inline(always)]
fn write_outpoint<T: Hasher>(hasher: &mut T, outpoint: &RegistryRef) {
    hasher.update(outpoint.transaction_id).update(outpoint.index.to_le_bytes());
}

#[inline(always)]
fn write_output<T: Hasher>(hasher: &mut T, output: &TransactionOutput) {
    hasher
        .update(output.value.to_le_bytes())
        .update(output.script_public_key.version().to_le_bytes())
        .write_var_bytes(output.script_public_key.script());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        subnets::{self, SubnetworkId},
        tx::{ScriptPublicKey, scriptvec},
    };
    use std::str::FromStr;

    #[test]
    fn test_transaction_hashing() {
        struct Test {
            tx: Transaction,
            expected_id: &'static str,
            expected_hash: &'static str,
        }

        let mut tests = vec![
            // Test #1
            Test {
                tx: Transaction::new(0, Vec::new(), Vec::new(), 0, SubnetworkId::from_byte(0), 0, Vec::new()),
                expected_id: "e29ca769bb49368a8c7756b14c32a0161a14d3401a0ba396c21a8c6b0e194bbd",
                expected_hash: "75d1699f4b16c2b0427fe5eda87f21fd4463e8b16f79bc6a62dbe268db55015a",
            },
        ];

        let inputs = vec![TransactionInput::new(RegistryRef::new(Hash::from_u64_word(0), 2), vec![1, 2], 7, 5)];

        // Test #2
        tests.push(Test {
            tx: Transaction::new(1, inputs.clone(), Vec::new(), 0, SubnetworkId::from_byte(0), 0, Vec::new()),
            expected_id: "79e5c000c3fe5d523730cc4b4c52507010819b85b11f3f1cacafe88c8fa17cc6",
            expected_hash: "8b3b9dac9c668cb116f597ab40669b70a3a83e507e90218950a591a872f94289",
        });

        let outputs = vec![TransactionOutput::new(1564, ScriptPublicKey::new(7, scriptvec![1, 2, 3, 4, 5]))];

        // Test #3
        tests.push(Test {
            tx: Transaction::new(1, inputs.clone(), outputs.clone(), 0, SubnetworkId::from_byte(0), 0, Vec::new()),
            expected_id: "a37944eac31e91817ec4e3e93293dea6a7a615c635dbfad3322ba762f294ae88",
            expected_hash: "b66a970be949e807f0f394d1515fd77548356b3e0097e66598bafc8ecb510a4c",
        });

        // Test #4
        tests.push(Test {
            tx: Transaction::new(2, inputs, outputs.clone(), 54, SubnetworkId::from_byte(0), 3, Vec::new()),
            expected_id: "8dd1028f8e790243664d6b913e5ae457a41caadff80e99087eb68b600cf44623",
            expected_hash: "75e943e49ceb6fb516fb1a20841d1c06c7b3029548249da3cf3697e9c1b8b9e4",
        });

        let inputs = vec![TransactionInput::new(
            RegistryRef::new(Hash::from_str("59b3d6dc6cdc660c389c3fdb5704c48c598d279cdf1bab54182db586a4c95dd5").unwrap(), 2),
            vec![1, 2],
            7,
            5,
        )];

        // Test #5
        tests.push(Test {
            tx: Transaction::new(2, inputs.clone(), outputs.clone(), 54, SubnetworkId::from_byte(0), 3, Vec::new()),
            expected_id: "5eb2f16f1c4a933243171dd683dfbd64454e275e206c59d12ed9ebb3badbb7b0",
            expected_hash: "73d0edf6c31dc752e372479a698fe514513916e4b7016772db9a3f875863473f",
        });

        // Test #6
        tests.push(Test {
            tx: Transaction::new(2, inputs.clone(), outputs.clone(), 54, subnets::SUBNETWORK_ID_COINBASE, 3, Vec::new()),
            expected_id: "705f92ab39ce80c13888f8c8f1fb70d4b070ee8fe5d15b2d42de3f42eaddb256",
            expected_hash: "477063cafbe675cc2b9145f62f041f602b54c644864c29b79592f13e9f7df029",
        });

        // Test #7
        tests.push(Test {
            tx: Transaction::new(2, inputs.clone(), outputs.clone(), 54, subnets::SUBNETWORK_ID_REGISTRY, 3, Vec::new()),
            expected_id: "a04841546eaa9edce81e8f4ba814ad151d2fc7b8353aaa125523c2dc4463cf69",
            expected_hash: "327f88e2ebe5a3af586b71c060642ca4247b41f4af15ca30700f92dfb2d98b06",
        });

        // Test #8, same as 7 but with a non-zero payload. The test checks id and hash are affected by payload change
        tests.push(Test {
            tx: Transaction::new(2, inputs.clone(), outputs.clone(), 54, subnets::SUBNETWORK_ID_REGISTRY, 3, vec![1, 2, 3]),
            expected_id: "f0c40667c05530aa64e3189dafa317ab5f7c7cd2da46419ca0aaf3c1cce42fb4",
            expected_hash: "8994f24c48a7b1ab3222ac9d37109a951d776106058998376b7ae9145fbcc755",
        });

        for (i, test) in tests.iter().enumerate() {
            assert_eq!(test.tx.id(), Hash::from_str(test.expected_id).unwrap(), "transaction id failed for test {}", i + 1);
            assert_eq!(hash(&test.tx), Hash::from_str(test.expected_hash).unwrap(), "transaction hash failed for test {}", i + 1);
        }

        // Avoid compiler warnings on the last clone
        drop(inputs);
        drop(outputs);
    }
}
