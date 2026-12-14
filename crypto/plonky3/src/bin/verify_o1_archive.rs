//! Stand-alone checker for an O(1) chain proof archive.
//!
//!   verify_o1_archive <archive-file> <verifier-pin-file> [expected-block-hash-hex]
//!
//! Without a block hash it checks the archive against the pin. With a block
//! hash it also checks that the proof starts at the canonical empty DAG root
//! and ends at that block, and prints the final root and leaf count.
//! Exit code: 0 verified, 1 verification failed, 2 bad usage or unreadable input.
use std::{env, fs, process::ExitCode, time::Instant};

use sahyadri_plonky3::chain_recursion::{verify_dag_accumulator_archive_and_extract_with_pin, ChainProofArchive};

fn hex_to_32(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() != 64 {
        return Err(format!("block hash must be 64 hex characters, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "block hash is not valid hex".to_string())?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 2 || args.len() > 3 {
        eprintln!("usage: verify_o1_archive <archive-file> <verifier-pin-file> [expected-block-hash-hex]");
        return ExitCode::from(2);
    }
    let archive_bytes = match fs::read(&args[0]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read archive {}: {e}", args[0]);
            return ExitCode::from(2);
        }
    };
    let pin = match fs::read(&args[1]) {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => {
            eprintln!("verifier pin file is empty: {}", args[1]);
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("cannot read pin {}: {e}", args[1]);
            return ExitCode::from(2);
        }
    };
    let start = Instant::now();
    let result = match args.get(2) {
        Some(h) => match hex_to_32(h) {
            Ok(block) => verify_dag_accumulator_archive_and_extract_with_pin(&archive_bytes, &pin, block)
                .map(|(root, leaves)| format!("final_root={} leaves={leaves}", hex(&root))),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        },
        None => ChainProofArchive::from_bytes(&archive_bytes)
            .and_then(|a| a.verify_with_trusted_pin(&pin))
            .map(|_| "archive matches the pin".to_string()),
    };
    let micros = start.elapsed().as_micros();
    match result {
        Ok(info) => {
            println!("VERIFIED archive_bytes={} pin_bytes={} verify_us={micros} {info}", archive_bytes.len(), pin.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("REJECTED: {e}");
            ExitCode::from(1)
        }
    }
}
