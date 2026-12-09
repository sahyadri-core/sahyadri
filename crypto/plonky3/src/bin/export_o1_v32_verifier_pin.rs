use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("sahyadri_o1_v32.verifier-pin"));

    let prover = sahyadri_plonky3::chain_recursion::ChainStepProver::new()
        .map_err(|error| format!("initialize fixed V32 prover: {error}"))?;
    let pin = prover
        .fixed_v32_verifier_artifact()
        .map_err(|error| format!("derive fixed V32 verifier artifact: {error}"))?;
    if pin.is_empty() {
        return Err("derived fixed V32 verifier artifact is empty".into());
    }
    fs::write(&output, &pin)?;
    println!("V32 verifier pin written: {} ({} bytes)", output.display(), pin.len());
    println!("NOTE: this exports the repository's current verifier artifact; independently review and provision its exact bytes/hash before trusting it.");
    Ok(())
}
