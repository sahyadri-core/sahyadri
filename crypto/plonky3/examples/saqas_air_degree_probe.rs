use p3_air::symbolic::{get_all_symbolic_constraints, get_max_constraint_degree_extension, AirLayout};
use p3_air::BaseAir;
use p3_field::extension::BinomialExtensionField;
use p3_goldilocks::Goldilocks;
use sahyadri_plonky3::signatureless_auth::SignaturelessAuthAir;

fn main() {
    type F = Goldilocks;
    type EF = BinomialExtensionField<F, 2>;

    let air = SignaturelessAuthAir::new();
    let layout = AirLayout::from_air(&air);

    let (base_constraints, extension_constraints) = get_all_symbolic_constraints::<F, EF, _>(&air, layout);

    let symbolic_degree = get_max_constraint_degree_extension::<F, EF, _>(&air, layout, 128);

    let degree = symbolic_degree.max(air.max_constraint_degree().unwrap_or(0));

    let is_zk = 1usize;
    let constraint_degree = (degree + is_zk).max(2);
    let quotient_degree = constraint_degree - 1;

    let log_chunks = if quotient_degree <= 1 { 0 } else { usize::BITS as usize - (quotient_degree - 1).leading_zeros() as usize };

    let chunks = 1usize << (log_chunks + is_zk);
    let quotient_domain = 1usize << (8 + log_chunks);
    let chunk_domain = quotient_domain / chunks;

    println!("===== SAQAS SYMBOLIC AIR AUDIT =====");
    println!("Trace height:             128");
    println!("AIR main width:            {}", air.width());
    println!("Public values:             {}", air.num_public_values());
    println!("Periodic columns:          {}", air.num_periodic_columns());

    println!("Base constraint count:     {}", base_constraints.len());
    println!("Extension constraint count: {}", extension_constraints.len());
    println!("Total symbolic constraints: {}", base_constraints.len() + extension_constraints.len());
    println!("Symbolic constraint degree: {}", symbolic_degree);
    println!("Effective constraint degree: {}", degree);
    println!("ZK constraint degree:      {}", constraint_degree);
    println!("log quotient chunks:      {}", log_chunks);
    println!("Quotient chunk count:      {}", chunks);
    println!("Quotient domain size:      {}", quotient_domain);
    println!("Each chunk domain:         {}", chunk_domain);
    println!("Expected chunk domain:     128");
}
