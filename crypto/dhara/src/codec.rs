use crate::commit::AjtaiParams;
use crate::field::{Fp, Fp2, P};
use crate::fold::PublicEvalClaim;
use crate::ivc::{IvcAccumulator, IvcStepProof, PublicAccumulator};
use crate::rlc_reduce::CcsEvalClaim;
use crate::ring::{RingElem, RingElemK, D};

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        if self.pos + 4 > self.buf.len() {
            return Err("unexpected EOF reading u32");
        }
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_fp(&mut self) -> Result<Fp, &'static str> {
        if self.pos + 8 > self.buf.len() {
            return Err("unexpected EOF reading Fp");
        }
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        if v >= P {
            return Err("non-canonical Fp");
        }
        Ok(Fp(v))
    }

    fn read_fp2(&mut self) -> Result<Fp2, &'static str> {
        Ok(Fp2 {
            c0: self.read_fp()?,
            c1: self.read_fp()?,
        })
    }

    fn read_ring(&mut self) -> Result<RingElem, &'static str> {
        let mut coeffs = [Fp::ZERO; D];
        for c in &mut coeffs {
            *c = self.read_fp()?;
        }
        Ok(RingElem { coeffs })
    }

    fn read_ring_k(&mut self) -> Result<RingElemK, &'static str> {
        let mut coeffs = [Fp2::ZERO; D];
        for c in &mut coeffs {
            *c = self.read_fp2()?;
        }
        Ok(RingElemK { coeffs })
    }

    fn finish(&self) -> Result<(), &'static str> {
        if self.pos != self.buf.len() {
            return Err("trailing bytes in proof packet");
        }
        Ok(())
    }
}

fn write_fp(out: &mut Vec<u8>, v: Fp) {
    out.extend_from_slice(&v.0.to_le_bytes());
}

fn write_fp2(out: &mut Vec<u8>, v: Fp2) {
    write_fp(out, v.c0);
    write_fp(out, v.c1);
}

fn write_ring(out: &mut Vec<u8>, r: &RingElem) {
    for &c in &r.coeffs {
        write_fp(out, c);
    }
}

fn write_ring_k(out: &mut Vec<u8>, r: &RingElemK) {
    for &c in &r.coeffs {
        write_fp2(out, c);
    }
}

pub fn encode_pose_packet(private_comm: &[RingElem], proof: &IvcStepProof) -> Vec<u8> {
    let mut out = Vec::new();
    for r in private_comm {
        write_ring(&mut out, r);
    }
    let point = &proof.decomp_claims[0].point;
    for &p in point {
        write_fp2(&mut out, p);
    }
    for round in &proof.sumcheck_rounds {
        out.extend_from_slice(&(round.len() as u32).to_le_bytes());
        for &e in round {
            write_fp2(&mut out, e);
        }
    }
    for ev in &proof.eval_claims {
        write_ring_k(&mut out, &ev.y);
        for yr in &ev.y_rel {
            write_ring_k(&mut out, yr);
        }
    }
    for dc in &proof.decomp_claims {
        for r in &dc.commitment {
            write_ring(&mut out, r);
        }
        write_ring_k(&mut out, &dc.y);
        for yr in &dc.y_rel {
            write_ring_k(&mut out, yr);
        }
    }
    out
}

pub fn decode_pose_packet(
    bytes: &[u8],
    public_inputs: &[Fp],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
    kappa: usize,
    k: usize,
) -> Result<(Vec<RingElem>, IvcStepProof), &'static str> {
    let mut r = Reader::new(bytes);

    let mut private_comm = Vec::with_capacity(kappa);
    for _ in 0..kappa {
        private_comm.push(r.read_ring()?);
    }
    let fresh_comm =
        AjtaiParams::combine_public_commitment(ajtai_col0, public_inputs, &private_comm)?;

    let mut point = Vec::with_capacity(ell);
    for _ in 0..ell {
        point.push(r.read_fp2()?);
    }

    let mut sumcheck_rounds = Vec::with_capacity(ell);
    for _ in 0..ell {
        let rlen = r.read_u32()? as usize;
        if rlen < 2 || rlen > 32 {
            return Err("invalid sumcheck round length");
        }
        let mut round = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            round.push(r.read_fp2()?);
        }
        sumcheck_rounds.push(round);
    }

    let k_run = prev_pub.map_or(0, |p| p.claims.len());
    let mut eval_claims = Vec::with_capacity(1 + k_run);
    for i in 0..(1 + k_run) {
        let comm = if i == 0 {
            fresh_comm.clone()
        } else {
            prev_pub.unwrap().claims[i - 1].commitment.clone()
        };
        let y = r.read_ring_k()?;
        let mut y_rel = Vec::with_capacity(4);
        for _ in 0..4 {
            y_rel.push(r.read_ring_k()?);
        }
        eval_claims.push(PublicEvalClaim {
            commitment: comm,
            public_input: vec![],
            point: point.clone(),
            y,
            y_rel,
        });
    }

    let mut decomp_claims = Vec::with_capacity(k);
    for _ in 0..k {
        let mut comm = Vec::with_capacity(kappa);
        for _ in 0..kappa {
            comm.push(r.read_ring()?);
        }
        let y = r.read_ring_k()?;
        let mut y_rel = Vec::with_capacity(4);
        for _ in 0..4 {
            y_rel.push(r.read_ring_k()?);
        }
        decomp_claims.push(PublicEvalClaim {
            commitment: comm,
            public_input: vec![],
            point: point.clone(),
            y,
            y_rel,
        });
    }

    r.finish()?;
    Ok((
        private_comm,
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
    ))
}

pub fn encode_accumulator(acc: &PublicAccumulator) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(acc.point.len() as u32).to_le_bytes());
    for &p in &acc.point {
        write_fp2(&mut out, p);
    }
    out.extend_from_slice(&(acc.claims.len() as u32).to_le_bytes());
    let kappa = acc.claims.first().map_or(0, |c| c.commitment.len());
    out.extend_from_slice(&(kappa as u32).to_le_bytes());
    for c in &acc.claims {
        for r in &c.commitment {
            write_ring(&mut out, r);
        }
        write_ring_k(&mut out, &c.y);
        for yr in &c.y_rel {
            write_ring_k(&mut out, yr);
        }
    }
    out
}

pub fn decode_accumulator(bytes: &[u8]) -> Result<PublicAccumulator, &'static str> {
    let mut r = Reader::new(bytes);
    let ell = r.read_u32()? as usize;
    let mut point = Vec::with_capacity(ell);
    for _ in 0..ell {
        point.push(r.read_fp2()?);
    }
    let k = r.read_u32()? as usize;
    let kappa = r.read_u32()? as usize;
    let mut claims = Vec::with_capacity(k);
    for _ in 0..k {
        let mut comm = Vec::with_capacity(kappa);
        for _ in 0..kappa {
            comm.push(r.read_ring()?);
        }
        let y = r.read_ring_k()?;
        let mut y_rel = Vec::with_capacity(4);
        for _ in 0..4 {
            y_rel.push(r.read_ring_k()?);
        }
        claims.push(PublicEvalClaim {
            commitment: comm,
            public_input: vec![],
            point: point.clone(),
            y,
            y_rel,
        });
    }
    r.finish()?;
    Ok(PublicAccumulator { point, claims })
}

pub fn encode_prover_accumulator(acc: &IvcAccumulator) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(acc.point.len() as u32).to_le_bytes());
    for &p in &acc.point {
        write_fp2(&mut out, p);
    }
    out.extend_from_slice(&(acc.claims.len() as u32).to_le_bytes());
    let kappa = acc.claims.first().map_or(0, |c| c.commitment.len());
    let n_r = acc.claims.first().map_or(0, |c| c.witness.len());
    out.extend_from_slice(&(kappa as u32).to_le_bytes());
    out.extend_from_slice(&(n_r as u32).to_le_bytes());
    for c in &acc.claims {
        for r in &c.commitment {
            write_ring(&mut out, r);
        }
        write_ring_k(&mut out, &c.y);
        for yr in &c.y_rel {
            write_ring_k(&mut out, yr);
        }
        for w in &c.witness {
            write_ring(&mut out, w);
        }
    }
    out
}

pub fn decode_prover_accumulator(bytes: &[u8]) -> Result<IvcAccumulator, &'static str> {
    let mut r = Reader::new(bytes);
    let ell = r.read_u32()? as usize;
    let mut point = Vec::with_capacity(ell);
    for _ in 0..ell {
        point.push(r.read_fp2()?);
    }
    let k = r.read_u32()? as usize;
    let kappa = r.read_u32()? as usize;
    let n_r = r.read_u32()? as usize;
    let mut claims = Vec::with_capacity(k);
    for _ in 0..k {
        let mut comm = Vec::with_capacity(kappa);
        for _ in 0..kappa {
            comm.push(r.read_ring()?);
        }
        let y = r.read_ring_k()?;
        let mut y_rel = Vec::with_capacity(4);
        for _ in 0..4 {
            y_rel.push(r.read_ring_k()?);
        }
        let mut witness = Vec::with_capacity(n_r);
        for _ in 0..n_r {
            witness.push(r.read_ring()?);
        }
        claims.push(CcsEvalClaim {
            commitment: comm,
            public_input: vec![],
            point: point.clone(),
            y,
            y_rel,
            witness,
        });
    }
    r.finish()?;
    Ok(IvcAccumulator { point, claims })
}

pub fn encode_pose_batch_packet(
    private_comms: &[Vec<RingElem>],
    proof: &IvcStepProof,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(private_comms.len() as u32).to_le_bytes());
    for comm in private_comms {
        for r in comm {
            write_ring(&mut out, r);
        }
    }
    out.extend_from_slice(&(proof.sumcheck_rounds.len() as u32).to_le_bytes());
    for round in &proof.sumcheck_rounds {
        out.extend_from_slice(&(round.len() as u32).to_le_bytes());
        for &e in round {
            write_fp2(&mut out, e);
        }
    }
    out.extend_from_slice(&(proof.eval_claims.len() as u32).to_le_bytes());
    for c in &proof.eval_claims {
        write_ring_k(&mut out, &c.y);
        for yr in &c.y_rel {
            write_ring_k(&mut out, yr);
        }
    }
    out.extend_from_slice(&(proof.decomp_claims.len() as u32).to_le_bytes());
    for c in &proof.decomp_claims {
        for r in &c.commitment {
            write_ring(&mut out, r);
        }
        write_ring_k(&mut out, &c.y);
        for yr in &c.y_rel {
            write_ring_k(&mut out, yr);
        }
    }
    out
}

pub fn decode_pose_batch_packet(
    bytes: &[u8],
    public_inputs_batch: &[[Fp; crate::pof::circuit::PUBLIC_INPUT_LEN]],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
    kappa: usize,
    k: usize,
) -> Result<(Vec<Vec<RingElem>>, IvcStepProof), &'static str> {
    let mut r = Reader::new(bytes);
    let p_cnt = r.read_u32()? as usize;
    if p_cnt != public_inputs_batch.len() || p_cnt == 0 {
        return Err("batch private commitment count mismatch");
    }
    let mut private_comms = Vec::with_capacity(p_cnt);
    let mut full_comms = Vec::with_capacity(p_cnt);
    for pub_in in public_inputs_batch {
        let mut priv_c = Vec::with_capacity(kappa);
        for _ in 0..kappa {
            priv_c.push(r.read_ring()?);
        }
        let full_c =
            crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, pub_in, &priv_c)?;
        private_comms.push(priv_c);
        full_comms.push(full_c);
    }

    let n_rounds = r.read_u32()? as usize;
    if n_rounds != ell {
        return Err("batch sumcheck round count mismatch");
    }
    let mut sumcheck_rounds = Vec::with_capacity(n_rounds);
    for _ in 0..n_rounds {
        let rlen = r.read_u32()? as usize;
        let mut round = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            round.push(r.read_fp2()?);
        }
        sumcheck_rounds.push(round);
    }

    // Recompute point_prime from batch transcript so wire doesn't repeat points
    let mut t = crate::transcript::Transcript::new(b"dhara-ivc-batch-v1");
    t.absorb_fp(Fp::new(ell as u64));
    t.absorb_fp(Fp::new(p_cnt as u64));
    for comm in &full_comms {
        for elem in comm {
            t.absorb_ring(elem);
        }
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            for &p in &prev.point {
                t.absorb_fp2(p);
            }
            for c in &prev.claims {
                for elem in &c.commitment {
                    t.absorb_ring(elem);
                }
                for x in &c.y.coeffs {
                    t.absorb_fp2(*x);
                }
                for yr in &c.y_rel {
                    for x in &yr.coeffs {
                        t.absorb_fp2(*x);
                    }
                }
            }
        }
        None => t.absorb_fp(Fp::ZERO),
    }
    for _ in 0..ell {
        let _ = t.challenge_fp2();
    }
    let _ = t.challenge_fp2(); // gamma
    let _ = t.challenge_fp2(); // batch_beta

    let mut point_prime = Vec::with_capacity(ell);
    for round in &sumcheck_rounds {
        for &e in round {
            t.absorb_fp2(e);
        }
        point_prime.push(t.challenge_fp2());
    }

    let k_run = prev_pub.map_or(0, |p| p.claims.len());
    let n_eval = r.read_u32()? as usize;
    if n_eval != p_cnt + k_run {
        return Err("batch eval claim count mismatch");
    }
    let mut eval_claims = Vec::with_capacity(n_eval);
    for i in 0..n_eval {
        let y = r.read_ring_k()?;
        let mut y_rel = Vec::with_capacity(4);
        for _ in 0..4 {
            y_rel.push(r.read_ring_k()?);
        }
        let comm = if i < p_cnt {
            full_comms[i].clone()
        } else {
            prev_pub.unwrap().claims[i - p_cnt].commitment.clone()
        };
        eval_claims.push(PublicEvalClaim {
            commitment: comm,
            public_input: vec![],
            point: point_prime.clone(),
            y,
            y_rel,
        });
    }

    let n_decomp = r.read_u32()? as usize;
    if n_decomp != k {
        return Err("batch decomp claim count mismatch");
    }
    let mut decomp_claims = Vec::with_capacity(n_decomp);
    for _ in 0..n_decomp {
        let mut comm = Vec::with_capacity(kappa);
        for _ in 0..kappa {
            comm.push(r.read_ring()?);
        }
        let y = r.read_ring_k()?;
        let mut y_rel = Vec::with_capacity(4);
        for _ in 0..4 {
            y_rel.push(r.read_ring_k()?);
        }
        decomp_claims.push(PublicEvalClaim {
            commitment: comm,
            public_input: vec![],
            point: point_prime.clone(),
            y,
            y_rel,
        });
    }
    r.finish()?;
    Ok((
        private_comms,
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
    ))
}
