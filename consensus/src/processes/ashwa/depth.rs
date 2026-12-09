use std::collections::HashSet;

use sahyadri_consensus_core::blockhash::ORIGIN;
use sahyadri_hashes::Hash;

/// Determines whether `ancestor` lies on the Ashwa chain-parent path
/// ending at `descendant`.
///
/// ORIGIN is the unique Ashwa root and is therefore an ancestor of every
/// block in the validated Ashwa DAG.
pub fn is_chain_ancestor<ParentOf>(ancestor: Hash, descendant: Hash, mut parent_of: ParentOf) -> Result<bool, String>
where
    ParentOf: FnMut(Hash) -> Result<Option<Hash>, String>,
{
    if ancestor == ORIGIN {
        return Ok(true);
    }

    let mut cursor = descendant;
    let mut visited = HashSet::new();

    loop {
        if cursor == ancestor {
            return Ok(true);
        }

        if cursor == ORIGIN {
            return Ok(false);
        }

        if !visited.insert(cursor) {
            return Err(format!("cycle detected in Ashwa chain-parent path at {cursor}"));
        }

        match parent_of(cursor)? {
            Some(parent) => cursor = parent,
            None => return Ok(false),
        }
    }
}

/// Calculates a depth point on the Ashwa chain-parent path.
///
/// `candidate_dag_score` is the candidate's Ashwa DAG score (number of
/// blocks in its past). `depth` is measured in DAG-score units.
///
/// The result is the closest chain-parent ancestor whose DAG score does
/// not exceed `candidate_dag_score - depth`.
///
/// ORIGIN is returned when the pruning point is not on the Ashwa
/// chain-parent path or the candidate has not accumulated enough depth
/// beyond the pruning point.
pub fn calculate_depth_point<ParentOf, ScoreOf>(
    chain_parent: Option<Hash>,
    candidate_dag_score: u64,
    pruning_point: Hash,
    depth: u64,
    genesis_hash: Hash,
    mut parent_of: ParentOf,
    mut dag_score_of: ScoreOf,
) -> Result<Hash, String>
where
    ParentOf: FnMut(Hash) -> Result<Option<Hash>, String>,
    ScoreOf: FnMut(Hash) -> Result<u64, String>,
{
    if depth == 0 {
        return Err("Ashwa depth must be greater than zero".into());
    }

    if candidate_dag_score < depth {
        return Ok(genesis_hash);
    }

    let Some(mut cursor) = chain_parent else {
        return Ok(genesis_hash);
    };

    if cursor == ORIGIN {
        return Ok(ORIGIN);
    }

    let pruning_score = dag_score_of(pruning_point)?;
    let required_score = pruning_score.checked_add(depth).ok_or_else(|| "Ashwa pruning-score depth overflow".to_string())?;

    if candidate_dag_score < required_score {
        return Ok(ORIGIN);
    }

    let pruning_is_ancestor = is_chain_ancestor(pruning_point, cursor, |block| parent_of(block))?;

    if !pruning_is_ancestor {
        return Ok(ORIGIN);
    }

    let target_score = candidate_dag_score - depth;
    let mut visited = HashSet::new();

    loop {
        if cursor == ORIGIN {
            return Ok(genesis_hash);
        }

        if !visited.insert(cursor) {
            return Err(format!("cycle detected while calculating Ashwa depth point at {cursor}"));
        }

        let current_score = dag_score_of(cursor)?;

        if current_score <= target_score {
            return Ok(cursor);
        }

        match parent_of(cursor)? {
            Some(parent) => cursor = parent,
            None => return Ok(genesis_hash),
        }
    }
}
