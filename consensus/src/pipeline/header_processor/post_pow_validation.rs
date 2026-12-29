use super::{HeaderProcessingContext, HeaderProcessor};
use crate::errors::{BlockProcessResult, RuleError, TwoDimVecDisplay};
use crate::model::services::reachability::ReachabilityService;
use crate::model::stores::ashwa_consensus::AshwaConsensusStoreReader;
use crate::model::stores::ashwa_metrics::AshwaMetricsStoreReader;
use sahyadri_consensus_core::header::Header;
use sahyadri_hashes::Hash;
use std::collections::HashSet;

impl HeaderProcessor {
    pub fn post_pow_validation(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        self.check_blue_score(ctx, header)?;
        self.check_blue_work(ctx, header)?;
        self.check_median_timestamp(ctx, header)?;
        self.check_mergeset_size_limit(ctx)?;
        self.check_bounded_merge_depth(ctx)?;
        self.check_indirect_parents(ctx, header)
    }

    pub fn check_median_timestamp(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        // ASHWA_HEADER_PMT_AUTHORITY_V1
        let candidate = self
            .ashwa_daa_candidate(ctx, header)
            .ok_or_else(|| RuleError::AshwaConsensusFailed(format!("missing staged Ashwa PMT candidate metadata for {}", ctx.hash)))?;

        let ashwa_window = self
            .ashwa_daa_engine
            .build_candidate_window(&candidate, self.ashwa_pmt_params)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("header Ashwa PMT window for {}: {error:?}", ctx.hash)))?;

        let ashwa_pmt = self
            .ashwa_daa_engine
            .calculate_candidate_past_median_time(&candidate, &ashwa_window)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("header Ashwa PMT for {}: {error:?}", ctx.hash)))?;

        if header.timestamp <= ashwa_pmt {
            return Err(RuleError::TimeTooOld(header.timestamp, ashwa_pmt));
        }

        log::debug!("ASHWA_HEADER_PMT_AUTHORITY block={} timestamp={} pmt={}", ctx.hash, header.timestamp, ashwa_pmt);

        Ok(())
    }

    pub fn check_mergeset_size_limit(&self, ctx: &mut HeaderProcessingContext) -> BlockProcessResult<()> {
        // ASHWA_MERGESET_SIZE_AUTHORITY_V1
        // Enforce the merge-set bound against the canonical Ashwa ORDER-DAG.
        // Do not use legacy ordering blue/red mergeset classification.
        let mergeset_size = ctx
            .ashwa_ordered_mergeset
            .as_ref()
            .ok_or_else(|| {
                RuleError::AshwaConsensusFailed("missing Ashwa ORDER-DAG mergeset during header size validation".to_string())
            })?
            .len() as u64;
        let mergeset_size_limit = self.mergeset_size_limit;
        if mergeset_size > mergeset_size_limit {
            return Err(RuleError::MergeSetTooBig(mergeset_size, mergeset_size_limit));
        }
        Ok(())
    }

    fn check_blue_score(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        let metrics = ctx
            .ashwa_metrics
            .as_ref()
            .ok_or_else(|| RuleError::AshwaConsensusFailed("missing Ashwa metrics for header blue-score validation".to_string()))?;
        let expected = metrics.dag_score;
        if expected != header.blue_score {
            return Err(RuleError::UnexpectedHeaderBlueScore(expected, header.blue_score));
        }
        Ok(())
    }

    fn check_blue_work(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        let metrics = ctx
            .ashwa_metrics
            .as_ref()
            .ok_or_else(|| RuleError::AshwaConsensusFailed("missing Ashwa metrics for header blue-work validation".to_string()))?;
        let expected = metrics.cumulative_work;
        if expected != header.blue_work {
            return Err(RuleError::AshwaConsensusFailed(format!(
                "unexpected Ashwa header cumulative work: expected {:?}, got {:?}",
                expected, header.blue_work,
            )));
        }
        Ok(())
    }

    pub fn check_indirect_parents(&self, ctx: &mut HeaderProcessingContext, header: &Header) -> BlockProcessResult<()> {
        let expected_block_parents = self.parents_manager.calc_block_parents(ctx.pruning_point, header.direct_parents());
        if header.parents_by_level.expanded_len() != expected_block_parents.expanded_len()
            || !expected_block_parents.expanded_iter().zip(header.parents_by_level.expanded_iter()).all(
                |(expected_level_parents, header_level_parents)| {
                    if header_level_parents.len() != expected_level_parents.len() {
                        return false;
                    }
                    // Optimistic path where both arrays are identical also in terms of order
                    if header_level_parents == expected_level_parents {
                        return true;
                    }
                    HashSet::<&Hash>::from_iter(header_level_parents) == HashSet::<&Hash>::from_iter(expected_level_parents)
                },
            )
        {
            return Err(RuleError::UnexpectedIndirectParents(
                TwoDimVecDisplay(expected_block_parents.into()),
                TwoDimVecDisplay((&header.parents_by_level).into()),
            ));
        };
        Ok(())
    }

    pub fn check_bounded_merge_depth(&self, ctx: &mut HeaderProcessingContext) -> BlockProcessResult<()> {
        // Ashwa ORDER-DAG bounded-merge validation is authoritative.
        // Legacy legacy ordering red/blue classification no longer decides
        // bounded-merge acceptance for this header.

        // ASHWA_BOUNDED_MERGE_AUTHORITY_V1
        //
        // Keep the legacy depth values above for the still-unmigrated
        // pruning/selected-chain consumers. Independently calculate Ashwa
        // depth points from ORDER-DAG metadata and validate the canonical
        // ordered mergeset against the Ashwa merge-depth boundary.

        let candidate = self.ashwa_daa_candidate(ctx, ctx.header.as_ref()).ok_or_else(|| {
            RuleError::AshwaConsensusFailed(format!("missing Ashwa candidate metadata for bounded-merge validation: {}", ctx.hash))
        })?;

        let ashwa_merge_depth_root = crate::processes::ashwa::depth::calculate_depth_point(
            candidate.chain_parent,
            candidate.metrics.dag_score,
            ctx.pruning_point,
            self.depth_manager.merge_depth(),
            self.genesis.hash,
            |block| {
                self.ashwa_consensus_store
                    .get_data(block)
                    .map(|data| data.chain_parent)
                    .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
            },
            |block| {
                self.ashwa_metrics_store
                    .get_metrics(block)
                    .map(|metrics| metrics.dag_score)
                    .map_err(|error| format!("Ashwa DAG-score lookup {block}: {error:?}"))
            },
        )
        .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa merge-depth calculation for {}: {error}", ctx.hash)))?;

        let ashwa_finality_point = crate::processes::ashwa::depth::calculate_depth_point(
            candidate.chain_parent,
            candidate.metrics.dag_score,
            ctx.pruning_point,
            self.depth_manager.finality_depth(),
            self.genesis.hash,
            |block| {
                self.ashwa_consensus_store
                    .get_data(block)
                    .map(|data| data.chain_parent)
                    .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
            },
            |block| {
                self.ashwa_metrics_store
                    .get_metrics(block)
                    .map(|metrics| metrics.dag_score)
                    .map_err(|error| format!("Ashwa DAG-score lookup {block}: {error:?}"))
            },
        )
        .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa finality calculation for {}: {error}", ctx.hash)))?;

        let ordered_mergeset = ctx
            .ashwa_ordered_mergeset
            .as_ref()
            .ok_or_else(|| RuleError::AshwaConsensusFailed(format!("missing Ashwa ordered mergeset for {}", ctx.hash)))?;

        // Kosherizing set: ordered mergeset blocks whose Ashwa chain-parent
        // ancestry has already crossed the merge-depth root.
        let mut kosherizing_blocks = Vec::new();

        for block in ordered_mergeset.iter().copied() {
            if self.is_ashwa_chain_ancestor(ashwa_merge_depth_root, block)? {
                kosherizing_blocks.push(block);
            }
        }

        // A merge block is accepted when it is:
        // 1. On or before the merge-depth boundary; or
        // 2. On the Ashwa chain-parent path after that boundary; or
        // 3. An ancestor of a kosherizing block.
        //
        // This is the Ashwa ORDER-DAG analogue of the old bounded-merge
        // safety fence. It does not use legacy ordering blue/red classification.
        for block in ordered_mergeset.iter().copied() {
            let before_or_at_root = self.is_ashwa_chain_ancestor(block, ashwa_merge_depth_root)?;

            let after_root = self.is_ashwa_chain_ancestor(ashwa_merge_depth_root, block)?;

            if before_or_at_root || after_root {
                continue;
            }

            if !self.reachability_service.is_dag_ancestor_of_any(block, &mut kosherizing_blocks.iter().copied()) {
                return Err(RuleError::ViolatingBoundedMergeDepth);
            }
        }

        log::debug!(
            "ASHWA_BOUNDED_MERGE_AUTHORITY block={} \
             chain_parent={:?} dag_score={} merge_root={} finality_point={} \
             ordered_mergeset={} kosherizing={}",
            ctx.hash,
            candidate.chain_parent,
            candidate.metrics.dag_score,
            ashwa_merge_depth_root,
            ashwa_finality_point,
            ordered_mergeset.len(),
            kosherizing_blocks.len(),
        );

        // ASHWA_DEPTH_STORE_AUTHORITY_V2
        // These context fields are retained for existing storage consumers,
        // but now carry the canonical Ashwa merge-depth and finality points.
        ctx.merge_depth_root = Some(ashwa_merge_depth_root);
        ctx.finality_point = Some(ashwa_finality_point);
        Ok(())
    }

    fn is_ashwa_chain_ancestor(&self, ancestor: Hash, descendant: Hash) -> BlockProcessResult<bool> {
        crate::processes::ashwa::depth::is_chain_ancestor(ancestor, descendant, |block| {
            self.ashwa_consensus_store
                .get_data(block)
                .map(|data| data.chain_parent)
                .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
        })
        .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa chain-ancestry validation: {error}")))
    }
}
