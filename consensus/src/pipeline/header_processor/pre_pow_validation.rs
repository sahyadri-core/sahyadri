use super::*;
use crate::errors::{BlockProcessResult, RuleError};
use crate::model::services::reachability::ReachabilityService;
use sahyadri_consensus_core::header::Header;

impl HeaderProcessor {
    pub(super) fn pre_pow_validation(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        self.check_pruning_violation(ctx)?;
        self.check_difficulty_and_daa_score(ctx, header)?;
        Ok(())
    }

    fn check_pruning_violation(&self, ctx: &HeaderProcessingContext) -> BlockProcessResult<()> {
        let known_parents = ctx.known_direct_parents.as_slice();

        // We check that the new block is in the future of the pruning point by verifying that at least
        // one of its parents is in the pruning point future (or the pruning point itself). Otherwise,
        // the Prunality proof implies that the block can be discarded.
        if !self.reachability_service.is_dag_ancestor_of_any(ctx.pruning_point, &mut known_parents.iter().copied()) {
            return Err(RuleError::PruningViolation(ctx.pruning_point));
        }
        Ok(())
    }

    fn check_difficulty_and_daa_score(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        // ASHWA_HEADER_DAA_AUTHORITY_V1
        let candidate = self
            .ashwa_daa_candidate(ctx, header)
            .ok_or_else(|| RuleError::AshwaConsensusFailed(format!("missing staged Ashwa candidate metadata for {}", ctx.hash)))?;

        let ashwa_window = self
            .ashwa_daa_engine
            .build_candidate_window(&candidate, self.ashwa_daa_params)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("header Ashwa DAA window for {}: {error:?}", ctx.hash)))?;

        if header.daa_score != ashwa_window.daa_score {
            return Err(RuleError::UnexpectedHeaderDaaScore(ashwa_window.daa_score, header.daa_score));
        }

        let expected_bits = self
            .ashwa_daa_engine
            .calculate_candidate_difficulty_bits(&candidate, &ashwa_window, self.ashwa_difficulty_params)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("header Ashwa difficulty for {}: {error:?}", ctx.hash)))?;

        if header.bits != expected_bits {
            return Err(RuleError::UnexpectedDifficulty(header.hash, header.bits, expected_bits));
        }

        // DAA exclusion is now derived from Ashwa's own canonical mergeset.
        let ashwa_mergeset_non_daa: sahyadri_consensus_core::BlockHashSet = ashwa_window.mergeset_non_daa.iter().copied().collect();
        ctx.mergeset_non_daa = Some(ashwa_mergeset_non_daa);

        log::debug!("ASHWA_HEADER_DAA_AUTHORITY block={} daa_score={} bits={:#x}", ctx.hash, ashwa_window.daa_score, expected_bits);

        Ok(())
    }
}
