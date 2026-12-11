//! Ashwa-native DAA window projection.
//!
//! This is a deterministic reference implementation intended for shadow
//! validation before live consensus activation.
//!
//! Semantics:
//! - Ashwa `dag_score` supplies the DAA eligibility threshold.
//! - Ashwa `cumulative_work` ranks sampled blocks. It represents work in
//!   the block's past, excluding that block's own work.
//! - Ashwa's persisted canonical ordered mergeset is traversed in reverse
//!   for backward traversal.
//! - DAA score increments for each eligible block in
//!   `[chain_parent] + canonical_mergeset`.
//!
//! Historical ancestry traversal is pruned only when the retained sample
//! heap is provably unbeatable using cumulative-work monotonicity. If the
//! bound is not strict, including equal-work hash ties, traversal continues
//! toward the genesis boundary rather than truncating the sample set.

use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashSet},
    error::Error,
    fmt,
};

use sahyadri_consensus_core::blockhash::BlockHashExtensions;
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use sahyadri_consensus_core::network::NetworkType;
use sahyadri_math::Uint256;
use crate::processes::ashwa::daa_asert::{asert_target, AsertParams};

use crate::model::ashwa_metrics::AshwaMetricsData;
use crate::model::stores::{
    ashwa_consensus::{AshwaConsensusStoreReader, DbAshwaConsensusStore},
    ashwa_metrics::{AshwaMetricsStoreReader, DbAshwaMetricsStore},
    ashwa_ordered_mergeset::{AshwaOrderedMergesetStoreReader, DbAshwaOrderedMergesetStore},
    headers::{DbHeadersStore, HeaderStoreReader},
};

/// Read-only source required by the Ashwa DAA reference engine.
///
/// The production adapter will be backed by:
/// - DbAshwaConsensusStore
/// - DbAshwaOrderedMergesetStore
/// - DbAshwaMetricsStore
/// - DbHeadersStore
///
/// `ordered_mergeset` must return the persisted canonical ORDER-DAG
/// mergeset in forward canonical order, excluding the block itself
/// and its chain parent.
pub trait AshwaDaaReader {
    fn get_chain_parent(&self, block: Hash) -> Result<Option<Hash>, StoreError>;

    fn get_ordered_mergeset(&self, block: Hash) -> Result<Vec<Hash>, StoreError>;

    fn get_metrics(&self, block: Hash) -> Result<AshwaMetricsData, StoreError>;

    fn get_daa_score(&self, block: Hash) -> Result<u64, StoreError>;

    /// Returns `(timestamp, compact_target_bits)`.
    fn get_header_time_and_bits(&self, block: Hash) -> Result<(u64, u32), StoreError>;
    /// Return an immutable cached traversal template for a historical segment.
    ///
    /// Implementations without a segment cache may keep the default behavior.
    fn get_cached_segment(
        &self,
        _key: &AshwaDaaSegmentCacheKey,
    ) -> Option<Arc<Mutex<AshwaDaaSegmentTemplate>>> {
        None
    }

    /// Store a prepared segment traversal template when the reader supports it.
    fn store_cached_segment(
        &self,
        _key: AshwaDaaSegmentCacheKey,
        _template: Arc<Mutex<AshwaDaaSegmentTemplate>>,
    ) {
    }

}

#[derive(Clone, Copy, Debug)]
pub struct AshwaDaaParams {
    pub genesis_hash: Hash,
    /// Number of sampled blocks retained in the difficulty window.
    pub window_size: usize,
    /// Number of DAA blocks represented by each sample interval.
    pub sample_rate: u64,
}

#[derive(Clone, Debug)]
pub struct AshwaDaaSample {
    pub hash: Hash,
    /// Work in this block's past. This deliberately excludes block_work.
    pub cumulative_work: sahyadri_consensus_core::BlueWorkType,
    pub timestamp: u64,
    pub bits: u32,
}

#[derive(Clone, Debug)]
pub struct AshwaDaaWindow {
    pub samples: Vec<AshwaDaaSample>,
    pub daa_score: u64,
    /// Non-DAA members of the candidate block's mergeset, including its
    /// chain parent when that parent is below the DAA threshold.
    pub mergeset_non_daa: HashSet<Hash>,
}

#[derive(Debug)]
pub enum AshwaDaaError {
    Store(StoreError),
    InvalidSampleRate,
    WindowSizeOverflow,
    DaaScoreOverflow,
    SampleIndexOverflow,
    MissingChainParent(Hash),
    ChainCycle(Hash),
    DuplicateMergesetBlock(Hash),
    DuplicatePastBlock(Hash),
    InsufficientDaaWindowSize(usize),
    HashrateWindowTooSmall(usize),
    EmptyTimestampRange,
    InvalidDifficultyParameters,
    CachePoisoned,
    PersistedDaaScoreMismatch { block: Hash, persisted: u64, calculated: u64 },
}

impl From<StoreError> for AshwaDaaError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

impl fmt::Display for AshwaDaaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "Ashwa DAA store error: {error}"),
            Self::InvalidSampleRate => write!(f, "Ashwa DAA sample rate must be non-zero"),
            Self::WindowSizeOverflow => write!(f, "Ashwa DAA full-window size overflow"),
            Self::DaaScoreOverflow => write!(f, "Ashwa DAA score overflow"),
            Self::SampleIndexOverflow => write!(f, "Ashwa DAA sample index overflow"),
            Self::MissingChainParent(hash) => {
                write!(f, "Ashwa chain parent missing for block {hash}")
            }
            Self::ChainCycle(hash) => {
                write!(f, "cycle detected in Ashwa chain-parent path at {hash}")
            }
            Self::DuplicateMergesetBlock(hash) => {
                write!(f, "duplicate or invalid Ashwa mergeset member {hash}")
            }
            Self::DuplicatePastBlock(hash) => {
                write!(f, "Ashwa chain traversal visited past block {hash} more than once")
            }
            Self::InsufficientDaaWindowSize(size) => {
                write!(f, "Ashwa DAA window reached ORIGIN with only {size} samples")
            }
            Self::HashrateWindowTooSmall(size) => {
                write!(f, "Ashwa hashrate window has {size} samples; 1000 required")
            }
            Self::EmptyTimestampRange => {
                write!(f, "Ashwa hashrate window has an empty timestamp range")
            }
            Self::InvalidDifficultyParameters => {
                write!(f, "invalid Ashwa difficulty parameters or window")
            }
            Self::CachePoisoned => {
                write!(f, "Ashwa DAA window cache lock was poisoned")
            }
            Self::PersistedDaaScoreMismatch { block, persisted, calculated } => {
                write!(f, "Ashwa DAA shadow mismatch for {block}: persisted={persisted}, calculated={calculated}")
            }
        }
    }
}

impl Error for AshwaDaaError {}

/// Equivalent threshold shape to the legacy sampled DAA window:
///
/// `max(dag_score, window_size * sample_rate) - window_size * sample_rate`
pub fn lowest_daa_dag_score(dag_score: u64, full_window_size: u64) -> u64 {
    dag_score.max(full_window_size) - full_window_size
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(dead_code)]
struct WorkKey {
    hash: Hash,
    cumulative_work: sahyadri_consensus_core::BlueWorkType,
}

impl Ord for WorkKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cumulative_work.cmp(&other.cumulative_work).then_with(|| self.hash.cmp(&other.hash))
    }
}

impl PartialOrd for WorkKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct HeapEntry {
    key: WorkKey,
    timestamp: u64,
    bits: u32,
}

impl PartialEq for HeapEntry {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for HeapEntry {}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key.cmp(&other.key)
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic Ashwa DAA reference builder.
pub struct AshwaDaaWindowBuilder;

impl AshwaDaaWindowBuilder {
    pub fn build<R: AshwaDaaReader>(reader: &R, block: Hash, params: AshwaDaaParams) -> Result<AshwaDaaWindow, AshwaDaaError> {
        // ASHWA_FAST_DAA_SCORE_V1: ASERT difficulty needs no sampled window.
        // daa_score = chain parent's score + 1 (the parent) + canonical mergeset size.
        let chain_parent = match reader.get_chain_parent(block)? {
            Some(parent) => parent,
            None if block == params.genesis_hash => {
                return Ok(AshwaDaaWindow { samples: Vec::new(), daa_score: reader.get_daa_score(block)?, mergeset_non_daa: HashSet::new() });
            }
            None => return Err(AshwaDaaError::MissingChainParent(block)),
        };
        if chain_parent.is_origin() {
            return Err(AshwaDaaError::InsufficientDaaWindowSize(0));
        }
        let parent_daa_score = reader.get_daa_score(chain_parent)?;
        let ordered_mergeset = reader.get_ordered_mergeset(block)?;
        let mut unique = HashSet::with_capacity(ordered_mergeset.len());
        for merge in &ordered_mergeset {
            if *merge == block || *merge == chain_parent || !unique.insert(*merge) {
                return Err(AshwaDaaError::DuplicateMergesetBlock(*merge));
            }
        }
        let added = u64::try_from(ordered_mergeset.len())
            .map_err(|_| AshwaDaaError::DaaScoreOverflow)?
            .checked_add(1)
            .ok_or(AshwaDaaError::DaaScoreOverflow)?;
        let daa_score = parent_daa_score.checked_add(added).ok_or(AshwaDaaError::DaaScoreOverflow)?;
        Ok(AshwaDaaWindow { samples: Vec::new(), daa_score, mergeset_non_daa: HashSet::new() })
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)]
    fn process_segment<R: AshwaDaaReader>(
        reader: &R,
        segment_block: Hash,
        chain_parent: Hash,
        full_window_size: u64,
        params: AshwaDaaParams,
        collect_non_daa: bool,
        heap: &mut BinaryHeap<Reverse<HeapEntry>>,
        seen_past_blocks: &mut HashSet<Hash>,
        non_daa: &mut HashSet<Hash>,
    ) -> Result<(u64, AshwaMetricsData), AshwaDaaError> {
        let cache_key = AshwaDaaSegmentCacheKey {
            segment_block,
            chain_parent,
            genesis_hash: params.genesis_hash,
            full_window_size,
        };

        let template = match reader.get_cached_segment(&cache_key) {
            Some(cached) => cached,
            None => {
                // Keep the original segment setup and validation order.
                let chain_parent_metrics = reader.get_metrics(chain_parent)?;
                let threshold =
                    lowest_daa_dag_score(chain_parent_metrics.dag_score, full_window_size);

                let parent_daa_score = reader.get_daa_score(chain_parent)?;
                let ordered_mergeset = reader.get_ordered_mergeset(segment_block)?;

                let mut unique_mergeset = HashSet::with_capacity(ordered_mergeset.len());

                for merge in &ordered_mergeset {
                    if *merge == segment_block
                        || *merge == chain_parent
                        || !unique_mergeset.insert(*merge)
                    {
                        return Err(AshwaDaaError::DuplicateMergesetBlock(*merge));
                    }
                }

                // Preserve canonical backward traversal:
                // selected chain parent, then reverse canonical mergeset.
                let mut traversal = Vec::with_capacity(ordered_mergeset.len() + 1);
                traversal.push(chain_parent);
                traversal.extend(ordered_mergeset.iter().rev().copied());

                let entries = traversal
                    .into_iter()
                    .map(|hash| AshwaDaaSegmentEntry {
                        hash,
                        metrics: if hash == chain_parent {
                            Some(chain_parent_metrics.clone())
                        } else {
                            None
                        },
                    })
                    .collect();

                let built = Arc::new(Mutex::new(AshwaDaaSegmentTemplate {
                    parent_daa_score,
                    threshold,
                    chain_parent_metrics,
                    entries,
                }));

                reader.store_cached_segment(cache_key, Arc::clone(&built));
                built
            }
        };

        let mut template = template.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        let threshold = template.threshold;
        let parent_daa_score = template.parent_daa_score;
        let chain_parent_metrics = template.chain_parent_metrics.clone();

        let mut daa_index = 0u64;

        for entry in template.entries.iter_mut() {
            // This check deliberately remains before the per-block metrics read.
            if !seen_past_blocks.insert(entry.hash) {
                return Err(AshwaDaaError::DuplicatePastBlock(entry.hash));
            }

            let metrics = match entry.metrics.as_ref() {
                Some(cached_metrics) => cached_metrics.clone(),
                None => {
                    let loaded = reader.get_metrics(entry.hash)?;
                    entry.metrics = Some(loaded.clone());
                    loaded
                }
            };

            if metrics.dag_score < threshold {
                if collect_non_daa {
                    non_daa.insert(entry.hash);
                }
                continue;
            }

            // Keep the original 1-based index and per-segment DAA-score offset.
            daa_index = daa_index.checked_add(1).ok_or(AshwaDaaError::SampleIndexOverflow)?;

            let sample_position = parent_daa_score
                .checked_add(daa_index)
                .ok_or(AshwaDaaError::DaaScoreOverflow)?;

            if sample_position.is_multiple_of(params.sample_rate) {
                Self::try_insert_sample(reader, entry.hash, metrics, params, heap)?;
            }
        }

        Ok((daa_index, chain_parent_metrics))
    }


    #[allow(dead_code)]
    fn try_insert_sample<R: AshwaDaaReader>(
        reader: &R,
        hash: Hash,
        metrics: AshwaMetricsData,
        params: AshwaDaaParams,
        heap: &mut BinaryHeap<Reverse<HeapEntry>>,
    ) -> Result<(), AshwaDaaError> {
        if params.window_size == 0 {
            return Ok(());
        }

        let key = WorkKey {
            hash,
            // Important: legacy blue_work represents work in the block's
            // past. Ashwa cumulative_work has the same exclusion semantics.
            // Do not use total_work_including_self() for this ordering.
            cumulative_work: metrics.cumulative_work,
        };

        let should_insert =
            if heap.len() < params.window_size { true } else { heap.peek().map(|Reverse(minimum)| key > minimum.key).unwrap_or(true) };

        if !should_insert {
            return Ok(());
        }

        let (timestamp, bits) = reader.get_header_time_and_bits(hash)?;

        if heap.len() == params.window_size {
            heap.pop();
        }

        heap.push(Reverse(HeapEntry { key, timestamp, bits }));

        Ok(())
    }
}

/// Production adapter over the actual RocksDB-backed Ashwa stores.
///
/// The DAA score is read from the persisted header field. In shadow mode this
/// lets the new engine compare its result with the currently persisted DAA
/// score produced by the legacy validation path.
#[derive(Clone)]
pub struct DbAshwaDaaReader {
    consensus_store: Arc<DbAshwaConsensusStore>,
    ordered_mergeset_store: Arc<DbAshwaOrderedMergesetStore>,
    metrics_store: Arc<DbAshwaMetricsStore>,
    headers_store: Arc<DbHeadersStore>,
}

impl DbAshwaDaaReader {
    pub fn new(
        consensus_store: Arc<DbAshwaConsensusStore>,
        ordered_mergeset_store: Arc<DbAshwaOrderedMergesetStore>,
        metrics_store: Arc<DbAshwaMetricsStore>,
        headers_store: Arc<DbHeadersStore>,
    ) -> Self {
        Self { consensus_store, ordered_mergeset_store, metrics_store, headers_store }
    }
}

impl AshwaDaaReader for DbAshwaDaaReader {
    fn get_chain_parent(&self, block: Hash) -> Result<Option<Hash>, StoreError> {
        Ok(self.consensus_store.get_data(block)?.chain_parent)
    }

    fn get_ordered_mergeset(&self, block: Hash) -> Result<Vec<Hash>, StoreError> {
        let mergeset = self.ordered_mergeset_store.get_ordered_mergeset(block)?;
        Ok(mergeset.as_ref().clone())
    }

    fn get_metrics(&self, block: Hash) -> Result<AshwaMetricsData, StoreError> {
        self.metrics_store.get_metrics(block)
    }

    fn get_daa_score(&self, block: Hash) -> Result<u64, StoreError> {
        self.headers_store.get_daa_score(block)
    }

    fn get_header_time_and_bits(&self, block: Hash) -> Result<(u64, u32), StoreError> {
        let header = self.headers_store.get_compact_header_data(block)?;
        Ok((header.timestamp, header.bits))
    }
}

#[derive(Default)]
struct AshwaDaaReadCacheEntry {
    chain_parent: Option<Option<Hash>>,
    ordered_mergeset: Option<Arc<Vec<Hash>>>,
    metrics: Option<AshwaMetricsData>,
    daa_score: Option<u64>,
    header_time_and_bits: Option<(u64, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AshwaDaaSegmentCacheKey {
    segment_block: Hash,
    chain_parent: Hash,
    genesis_hash: Hash,
    full_window_size: u64,
}

#[allow(dead_code)]
struct AshwaDaaSegmentEntry {
    hash: Hash,
    // Populated lazily, after the global duplicate check. This preserves
    // the reference builder's error ordering.
    metrics: Option<AshwaMetricsData>,
}

#[allow(dead_code)]
pub struct AshwaDaaSegmentTemplate {
    parent_daa_score: u64,
    threshold: u64,
    chain_parent_metrics: AshwaMetricsData,
    entries: Vec<AshwaDaaSegmentEntry>,
}

#[derive(Default)]
struct AshwaDaaReadCacheState {
    entries: std::collections::HashMap<Hash, Arc<Mutex<AshwaDaaReadCacheEntry>>>,
    insertion_order: std::collections::VecDeque<Hash>,
    segments: std::collections::HashMap<
        AshwaDaaSegmentCacheKey,
        Arc<Mutex<AshwaDaaSegmentTemplate>>,
    >,
    segment_insertion_order: std::collections::VecDeque<AshwaDaaSegmentCacheKey>,
}

/// Bounded read-through cache for immutable persisted Ashwa block records.
///
/// Only successful reads are cached. Large ORDER-DAG mergesets are excluded
/// from the cache to keep memory use bounded in high-fanout DAG histories.
#[derive(Clone)]
struct AshwaDaaReadThroughCache {
    capacity: usize,
    state: Arc<Mutex<AshwaDaaReadCacheState>>,
}

impl AshwaDaaReadThroughCache {
    const MAX_CACHED_MERGESET_ENTRIES: usize = 512;

    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Arc::new(Mutex::new(AshwaDaaReadCacheState::default())),
        }
    }

    const MAX_CACHED_SEGMENTS: usize = 512;
    const MAX_CACHED_SEGMENT_ENTRIES: usize = 513;

    fn get_segment(
        &self,
        key: &AshwaDaaSegmentCacheKey,
    ) -> Option<Arc<Mutex<AshwaDaaSegmentTemplate>>> {
        let state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        state.segments.get(key).cloned()
    }

    fn store_segment(
        &self,
        key: AshwaDaaSegmentCacheKey,
        template: Arc<Mutex<AshwaDaaSegmentTemplate>>,
    ) {
        if self.capacity == 0 {
            return;
        }

        let entry_count = template
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len();

        // Do not retain unusually large mergeset segments.
        if entry_count > Self::MAX_CACHED_SEGMENT_ENTRIES {
            return;
        }

        let capacity = self.capacity.min(Self::MAX_CACHED_SEGMENTS);
        if capacity == 0 {
            return;
        }

        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if state.segments.contains_key(&key) {
            return;
        }

        while state.segments.len() >= capacity {
            let Some(oldest) = state.segment_insertion_order.pop_front() else {
                break;
            };
            state.segments.remove(&oldest);
        }

        state.segment_insertion_order.push_back(key);
        state.segments.insert(key, template);
    }

    #[allow(dead_code)]
    fn segment_len(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        state.segments.len()
    }

    fn record(&self, block: Hash) -> Arc<Mutex<AshwaDaaReadCacheEntry>> {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(entry) = state.entries.get(&block) {
            return Arc::clone(entry);
        }

        let entry = Arc::new(Mutex::new(AshwaDaaReadCacheEntry::default()));

        if self.capacity > 0 {
            while state.entries.len() >= self.capacity {
                let Some(oldest) = state.insertion_order.pop_front() else {
                    break;
                };
                state.entries.remove(&oldest);
            }

            state.insertion_order.push_back(block);
            state.entries.insert(block, Arc::clone(&entry));
        }

        entry
    }
}

struct AshwaDaaCachedReader<'a, R: AshwaDaaReader> {
    base: &'a R,
    cache: &'a AshwaDaaReadThroughCache,
}

impl<R: AshwaDaaReader> AshwaDaaReader for AshwaDaaCachedReader<'_, R> {
    fn get_chain_parent(&self, block: Hash) -> Result<Option<Hash>, StoreError> {
        let record = self.cache.record(block);
        let mut entry = record.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(value) = entry.chain_parent {
            return Ok(value);
        }

        let value = self.base.get_chain_parent(block)?;
        entry.chain_parent = Some(value);
        Ok(value)
    }

    fn get_ordered_mergeset(&self, block: Hash) -> Result<Vec<Hash>, StoreError> {
        let record = self.cache.record(block);
        let mut entry = record.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(value) = entry.ordered_mergeset.as_ref() {
            return Ok(value.as_ref().clone());
        }

        let value = self.base.get_ordered_mergeset(block)?;

        if value.len() <= AshwaDaaReadThroughCache::MAX_CACHED_MERGESET_ENTRIES {
            entry.ordered_mergeset = Some(Arc::new(value.clone()));
        }

        Ok(value)
    }

    fn get_metrics(&self, block: Hash) -> Result<AshwaMetricsData, StoreError> {
        let record = self.cache.record(block);
        let mut entry = record.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(value) = entry.metrics.as_ref() {
            return Ok(value.clone());
        }

        let value = self.base.get_metrics(block)?;
        entry.metrics = Some(value.clone());
        Ok(value)
    }

    fn get_daa_score(&self, block: Hash) -> Result<u64, StoreError> {
        let record = self.cache.record(block);
        let mut entry = record.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(value) = entry.daa_score {
            return Ok(value);
        }

        let value = self.base.get_daa_score(block)?;
        entry.daa_score = Some(value);
        Ok(value)
    }

    fn get_header_time_and_bits(&self, block: Hash) -> Result<(u64, u32), StoreError> {
        let record = self.cache.record(block);
        let mut entry = record.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(value) = entry.header_time_and_bits {
            return Ok(value);
        }

        let value = self.base.get_header_time_and_bits(block)?;
        entry.header_time_and_bits = Some(value);
        Ok(value)
    }

    fn get_cached_segment(
        &self,
        key: &AshwaDaaSegmentCacheKey,
    ) -> Option<Arc<Mutex<AshwaDaaSegmentTemplate>>> {
        self.cache.get_segment(key)
    }

    fn store_cached_segment(
        &self,
        key: AshwaDaaSegmentCacheKey,
        template: Arc<Mutex<AshwaDaaSegmentTemplate>>,
    ) {
        self.cache.store_segment(key, template);
    }
}

/// Staged metadata for a candidate block that has not yet been persisted.
///
/// `ordered_mergeset` must be the canonical Ashwa ORDER-DAG order,
/// excluding the candidate itself and its chain parent.
#[derive(Clone)]
pub struct AshwaDaaCandidate {
    pub hash: Hash,
    pub chain_parent: Option<Hash>,
    pub ordered_mergeset: Vec<Hash>,
    pub metrics: AshwaMetricsData,
    pub timestamp: u64,
    pub bits: u32,

    /// Only required when the candidate itself is the genesis block.
    pub persisted_daa_score: Option<u64>,
}

struct AshwaDaaCandidateOverlayReader<'a, R: AshwaDaaReader> {
    base: &'a R,
    candidate: &'a AshwaDaaCandidate,
}

impl<R: AshwaDaaReader> AshwaDaaReader for AshwaDaaCandidateOverlayReader<'_, R> {
    fn get_chain_parent(&self, block: Hash) -> Result<Option<Hash>, StoreError> {
        if block == self.candidate.hash {
            Ok(self.candidate.chain_parent)
        } else {
            self.base.get_chain_parent(block)
        }
    }

    fn get_ordered_mergeset(&self, block: Hash) -> Result<Vec<Hash>, StoreError> {
        if block == self.candidate.hash {
            Ok(self.candidate.ordered_mergeset.clone())
        } else {
            self.base.get_ordered_mergeset(block)
        }
    }

    fn get_metrics(&self, block: Hash) -> Result<AshwaMetricsData, StoreError> {
        if block == self.candidate.hash {
            Ok(self.candidate.metrics.clone())
        } else {
            self.base.get_metrics(block)
        }
    }

    fn get_daa_score(&self, block: Hash) -> Result<u64, StoreError> {
        if block == self.candidate.hash {
            if let Some(score) = self.candidate.persisted_daa_score {
                return Ok(score);
            }
        }

        self.base.get_daa_score(block)
    }

    fn get_header_time_and_bits(&self, block: Hash) -> Result<(u64, u32), StoreError> {
        if block == self.candidate.hash {
            Ok((self.candidate.timestamp, self.candidate.bits))
        } else {
            self.base.get_header_time_and_bits(block)
        }
    }

    fn get_cached_segment(
        &self,
        key: &AshwaDaaSegmentCacheKey,
    ) -> Option<Arc<Mutex<AshwaDaaSegmentTemplate>>> {
        if key.segment_block == self.candidate.hash {
            None
        } else {
            self.base.get_cached_segment(key)
        }
    }

    fn store_cached_segment(
        &self,
        key: AshwaDaaSegmentCacheKey,
        template: Arc<Mutex<AshwaDaaSegmentTemplate>>,
    ) {
        if key.segment_block != self.candidate.hash {
            self.base.store_cached_segment(key, template);
        }
    }
}

/// Build a DAA window using staged candidate metadata plus persisted
/// historical Ashwa records. This avoids trying to read an unpersisted
/// candidate from RocksDB during header or virtual-state validation.
pub fn build_ashwa_candidate_daa_window<R: AshwaDaaReader>(
    reader: &R,
    candidate: &AshwaDaaCandidate,
    params: AshwaDaaParams,
) -> Result<AshwaDaaWindow, AshwaDaaError> {
    let overlay = AshwaDaaCandidateOverlayReader { base: reader, candidate };

    AshwaDaaWindowBuilder::build(&overlay, candidate.hash, params)
}

/// Difficulty parameters retained independently of the legacy manager.
#[derive(Clone, Copy)]
pub struct AshwaDifficultyParams {
    pub genesis_hash: Hash,
    pub genesis_bits: u32,
    /// Genesis timestamp (ms): fixed ASERT anchor, so no genesis header read is needed.
    pub anchor_timestamp: u64,
    /// Genesis daa_score: fixed ASERT anchor.
    pub anchor_daa_score: u64,
    pub max_difficulty_target: Uint256,
    pub min_window_size: usize,
    pub target_time_per_block: u64,
    pub sample_rate: u64,
    pub network_type: NetworkType,
}

pub const ASHWA_DAA_MIN_ACTIVATION_SAMPLES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct AshwaDaaCacheKey {
    block: Hash,
    genesis_hash: Hash,
    window_size: usize,
    sample_rate: u64,
}

#[derive(Default)]
struct AshwaDaaCacheState {
    entries: HashMap<AshwaDaaCacheKey, Arc<AshwaDaaWindow>>,
    insertion_order: VecDeque<AshwaDaaCacheKey>,
}

/// Bounded FIFO cache for immutable per-block Ashwa DAA windows.
///
/// Key includes all parameters that affect a window. This prevents accidental
/// reuse between difficulty, median-time or differently sampled windows.
#[derive(Clone)]
pub struct AshwaDaaWindowCache {
    capacity: usize,
    state: Arc<Mutex<AshwaDaaCacheState>>,
}

impl AshwaDaaWindowCache {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, state: Arc::new(Mutex::new(AshwaDaaCacheState::default())) }
    }

    pub fn get<R: AshwaDaaReader>(
        &self,
        reader: &R,
        block: Hash,
        params: AshwaDaaParams,
    ) -> Result<Arc<AshwaDaaWindow>, AshwaDaaError> {
        let key = AshwaDaaCacheKey {
            block,
            genesis_hash: params.genesis_hash,
            window_size: params.window_size,
            sample_rate: params.sample_rate,
        };

        {
            let state = self.state.lock().map_err(|_| AshwaDaaError::CachePoisoned)?;
            if let Some(window) = state.entries.get(&key) {
                return Ok(window.clone());
            }
        }

        // Build outside the lock. A concurrent builder may win the insertion;
        // in that case return the already-published immutable window.
        let built = Arc::new(AshwaDaaWindowBuilder::build(reader, block, params)?);

        if self.capacity == 0 {
            return Ok(built);
        }

        let mut state = self.state.lock().map_err(|_| AshwaDaaError::CachePoisoned)?;

        if let Some(existing) = state.entries.get(&key) {
            return Ok(existing.clone());
        }

        while state.entries.len() >= self.capacity {
            let Some(oldest) = state.insertion_order.pop_front() else {
                break;
            };
            state.entries.remove(&oldest);
        }

        state.insertion_order.push_back(key);
        state.entries.insert(key, built.clone());

        Ok(built)
    }

    pub fn len(&self) -> Result<usize, AshwaDaaError> {
        let state = self.state.lock().map_err(|_| AshwaDaaError::CachePoisoned)?;
        Ok(state.entries.len())
    }

    pub fn is_empty(&self) -> Result<bool, AshwaDaaError> {
        Ok(self.len()? == 0)
    }

    pub fn clear(&self) -> Result<(), AshwaDaaError> {
        let mut state = self.state.lock().map_err(|_| AshwaDaaError::CachePoisoned)?;
        state.entries.clear();
        state.insertion_order.clear();
        Ok(())
    }
}

/// Compare a newly calculated Ashwa DAA score against the persisted header
/// DAA score. This is the core shadow/differential verification hook.
pub fn verify_persisted_daa_score<R: AshwaDaaReader>(
    reader: &R,
    block: Hash,
    params: AshwaDaaParams,
) -> Result<AshwaDaaWindow, AshwaDaaError> {
    let calculated = AshwaDaaWindowBuilder::build(reader, block, params)?;
    let persisted = reader.get_daa_score(block)?;

    if calculated.daa_score != persisted {
        return Err(AshwaDaaError::PersistedDaaScoreMismatch { block, persisted, calculated: calculated.daa_score });
    }

    Ok(calculated)
}

/// Calculate the next compact difficulty bits using the existing Sahyadri
/// sampled-window target formula, but with Ashwa cumulative-work-ranked
/// samples.
///
/// This preserves:
/// - average target over all samples except the minimum-timestamp sample;
/// - measured timestamp span;
/// - target_time_per_block * sample_rate * remaining_sample_count;
/// - Testnet-only genesis difficulty floor;
/// - configured maximum target.
// ASHWA_ASERT_DIFFICULTY_V1
/// ASERT-style O(1) difficulty: depends only on the chain parent's
/// (timestamp, daa_score) and a fixed genesis anchor. No window scan.
const ASHWA_ASERT_TAU_MS: u64 = 30_000;

fn ashwa_asert_tau_ms() -> u64 {
    // Test-only experiment knob: compiled out of every non-test build.
    #[cfg(test)]
    if let Some(v) = std::env::var("SAHYADRI_TEST_ASERT_TAU_MS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0) {
        return v;
    }
    ASHWA_ASERT_TAU_MS
}

pub fn calculate_difficulty_bits<R: AshwaDaaReader>(
    reader: &R,
    block: Hash,
    _window: &AshwaDaaWindow,
    params: AshwaDifficultyParams,
) -> Result<u32, AshwaDaaError> {
    if params.target_time_per_block == 0 {
        return Err(AshwaDaaError::InvalidDifficultyParameters);
    }
    let chain_parent = reader.get_chain_parent(block)?.ok_or(AshwaDaaError::MissingChainParent(block))?;
    let (parent_timestamp, _) = reader.get_header_time_and_bits(chain_parent)?;
    let parent_daa_score = reader.get_daa_score(chain_parent)?;
    let anchor_timestamp = params.anchor_timestamp;
    let anchor_daa_score = params.anchor_daa_score;

    let asert = AsertParams {
        anchor_bits: params.genesis_bits,
        anchor_timestamp,
        anchor_daa_score,
        ideal_ms_per_block: params.target_time_per_block,
        tau_ms: ashwa_asert_tau_ms(),
        pow_limit: params.max_difficulty_target,
    };
    let mut target = asert_target(&asert, parent_timestamp, parent_daa_score);
    if params.network_type == NetworkType::Testnet {
        target = target.max(Uint256::from_compact_target_bits(params.genesis_bits));
    }
    Ok(target.compact_target_bits())
}

/// Preserve the existing sampled past-median-time rule:
/// average up to 11 timestamps nearest the center of the sorted window.
// ASHWA_CHAIN_PMT_V1
/// Past median time: median timestamp of up to 11 selected-chain ancestors
/// starting at the chain parent. Constant cost, no sampled window.
pub fn calculate_past_median_time<R: AshwaDaaReader>(reader: &R, block: Hash, _window: &AshwaDaaWindow) -> Result<u64, AshwaDaaError> {
    const PMT_CHAIN_SAMPLES: usize = 11;
    let Some(mut cursor) = reader.get_chain_parent(block)? else {
        return Ok(reader.get_header_time_and_bits(block)?.0);
    };
    let mut timestamps: Vec<u64> = Vec::with_capacity(PMT_CHAIN_SAMPLES);
    timestamps.push(reader.get_header_time_and_bits(cursor)?.0);
    while timestamps.len() < PMT_CHAIN_SAMPLES {
        let parent = match reader.get_chain_parent(cursor) {
            Ok(Some(parent)) => parent,
            Ok(None) | Err(StoreError::KeyNotFound(_)) => break,
            Err(error) => return Err(error.into()),
        };
        if parent.is_origin() {
            break;
        }
        match reader.get_header_time_and_bits(parent) {
            Ok((timestamp, _)) => timestamps.push(timestamp),
            Err(StoreError::KeyNotFound(_)) => break,
            Err(error) => return Err(error.into()),
        }
        cursor = parent;
    }
    timestamps.sort_unstable();
    Ok(timestamps[timestamps.len() / 2])
}

/// Network hashrate estimator equivalent in shape to the existing
/// 1,000-sample estimator, using Ashwa cumulative work.
pub fn estimate_network_hashes_per_second(window: &AshwaDaaWindow) -> Result<u64, AshwaDaaError> {
    const MIN_WINDOW_SIZE: usize = 1000;

    if window.samples.len() < MIN_WINDOW_SIZE {
        return Err(AshwaDaaError::HashrateWindowTooSmall(window.samples.len()));
    }

    let min_timestamp =
        window.samples.iter().map(|sample| sample.timestamp).min().ok_or(AshwaDaaError::InvalidDifficultyParameters)?;

    let max_timestamp =
        window.samples.iter().map(|sample| sample.timestamp).max().ok_or(AshwaDaaError::InvalidDifficultyParameters)?;

    if min_timestamp == max_timestamp {
        return Err(AshwaDaaError::EmptyTimestampRange);
    }

    // Header timestamps are milliseconds in the existing implementation.
    let duration_seconds = (max_timestamp - min_timestamp) / 1000;

    if duration_seconds == 0 {
        return Ok(0);
    }

    let minimum_work =
        window.samples.iter().map(|sample| sample.cumulative_work).min().ok_or(AshwaDaaError::InvalidDifficultyParameters)?;

    let maximum_work =
        window.samples.iter().map(|sample| sample.cumulative_work).max().ok_or(AshwaDaaError::InvalidDifficultyParameters)?;

    Ok(((maximum_work - minimum_work) / duration_seconds).as_u64())
}

/// Pure centered-frame timestamp calculation, shared by the production
/// reader-based method and deterministic unit tests.
pub fn calculate_past_median_time_from_window(window: &AshwaDaaWindow) -> Result<u64, AshwaDaaError> {
    if window.samples.is_empty() {
        return Err(AshwaDaaError::InvalidDifficultyParameters);
    }

    const AVERAGE_FRAME_SIZE: usize = 11;

    let mut timestamps: Vec<u64> = window.samples.iter().map(|sample| sample.timestamp).collect();

    timestamps.sort_unstable();

    let frame_size = timestamps.len().min(AVERAGE_FRAME_SIZE);
    let ending_index = (timestamps.len() + frame_size).div_ceil(2);
    let start_index = ending_index.saturating_sub(frame_size);

    let frame = &timestamps[start_index..ending_index];

    if frame.is_empty() {
        return Err(AshwaDaaError::InvalidDifficultyParameters);
    }

    let sum: u128 = frame.iter().map(|value| u128::from(*value)).sum();
    let count = frame.len() as u128;

    u64::try_from((sum + count / 2) / count).map_err(|_| AshwaDaaError::InvalidDifficultyParameters)
}

/// Build the contiguous Ashwa chain-parent/ORDER-DAG coverage for every
/// sampled member in a DAA window.
///
/// This is a shadow implementation. It is not yet a replacement for the
/// pruning-proof trusted-data format or its validation rules.
pub fn ashwa_consecutive_cover_for_window<R: AshwaDaaReader>(
    reader: &R,
    block: Hash,
    window: &AshwaDaaWindow,
    genesis_hash: Hash,
) -> Result<Vec<Hash>, AshwaDaaError> {
    let mut unvisited: HashSet<Hash> = window.samples.iter().map(|sample| sample.hash).collect();

    if unvisited.is_empty() {
        return Ok(Vec::new());
    }

    let mut cover = HashSet::new();
    let mut visited = HashSet::new();
    let mut cursor = block;

    while !unvisited.is_empty() {
        if cursor == genesis_hash || cursor.is_origin() {
            break;
        }

        if !visited.insert(cursor) {
            return Err(AshwaDaaError::ChainCycle(cursor));
        }

        let chain_parent = reader.get_chain_parent(cursor)?.ok_or(AshwaDaaError::MissingChainParent(cursor))?;

        let ordered_mergeset = reader.get_ordered_mergeset(cursor)?;
        let mut unique = HashSet::with_capacity(ordered_mergeset.len());

        for merge in &ordered_mergeset {
            if *merge == cursor || *merge == chain_parent || !unique.insert(*merge) {
                return Err(AshwaDaaError::DuplicateMergesetBlock(*merge));
            }
        }

        let mut segment = Vec::with_capacity(ordered_mergeset.len() + 1);
        segment.push(chain_parent);
        segment.extend(ordered_mergeset.iter().copied());

        for member in segment {
            if !member.is_origin() {
                cover.insert(member);
            }

            if unvisited.remove(&member) {
                if let Some(member_parent) = reader.get_chain_parent(member)? {
                    if !member_parent.is_origin() {
                        cover.insert(member_parent);
                    }
                }
            }
        }

        if unvisited.is_empty() {
            break;
        }

        if chain_parent == genesis_hash || chain_parent.is_origin() {
            break;
        }

        cursor = chain_parent;
    }

    if !unvisited.is_empty() {
        let reached = window.samples.len().saturating_sub(unvisited.len());
        return Err(AshwaDaaError::InsufficientDaaWindowSize(reached));
    }

    cover.retain(|hash| !hash.is_origin());
    Ok(cover.into_iter().collect())
}

/// Production-facing shadow engine. Constructed from real DB stores and
/// backed by a bounded 256-entry window cache in ConsensusServices.
#[derive(Clone)]
pub struct AshwaDaaEngine {
    reader: Arc<DbAshwaDaaReader>,
    cache: AshwaDaaWindowCache,
    read_cache: AshwaDaaReadThroughCache,
}

impl AshwaDaaEngine {
    pub fn new(reader: Arc<DbAshwaDaaReader>, cache_capacity: usize) -> Self {
        Self {
            reader,
            cache: AshwaDaaWindowCache::new(cache_capacity),
            read_cache: AshwaDaaReadThroughCache::new(4096),
        }
    }

    pub fn build_window(&self, block: Hash, params: AshwaDaaParams) -> Result<Arc<AshwaDaaWindow>, AshwaDaaError> {
        let cached_reader = AshwaDaaCachedReader {
            base: self.reader.as_ref(),
            cache: &self.read_cache,
        };
        self.cache.get(&cached_reader, block, params)
    }

    /// Build a DAA window for a candidate whose Ashwa metadata is staged
    /// in HeaderProcessingContext and has not yet been persisted.
    ///
    /// Historical blocks are read from RocksDB; only the candidate is
    /// resolved through the overlay reader.
    pub fn build_candidate_window(
        &self,
        candidate: &AshwaDaaCandidate,
        params: AshwaDaaParams,
    ) -> Result<Arc<AshwaDaaWindow>, AshwaDaaError> {
        let cached_reader = AshwaDaaCachedReader {
            base: self.reader.as_ref(),
            cache: &self.read_cache,
        };
        let overlay = AshwaDaaCandidateOverlayReader {
            base: &cached_reader,
            candidate,
        };

        self.cache.get(&overlay, candidate.hash, params)
    }

    // ASHWA_CANDIDATE_AWARE_DAA_V3
    /// Build a staged virtual candidate window without caching its
    /// synthetic hash as though it were a persisted block.
    pub fn build_candidate_window_uncached(
        &self,
        candidate: &AshwaDaaCandidate,
        params: AshwaDaaParams,
    ) -> Result<Arc<AshwaDaaWindow>, AshwaDaaError> {
        let cached_reader = AshwaDaaCachedReader {
            base: self.reader.as_ref(),
            cache: &self.read_cache,
        };
        let overlay = AshwaDaaCandidateOverlayReader {
            base: &cached_reader,
            candidate,
        };

        Ok(Arc::new(AshwaDaaWindowBuilder::build(&overlay, candidate.hash, params)?))
    }

    /// Calculate difficulty using the staged candidate overlay.
    /// Do not read an unpersisted candidate back from RocksDB.
    pub fn calculate_candidate_difficulty_bits(
        &self,
        candidate: &AshwaDaaCandidate,
        window: &AshwaDaaWindow,
        params: AshwaDifficultyParams,
    ) -> Result<u32, AshwaDaaError> {
        let overlay = AshwaDaaCandidateOverlayReader { base: self.reader.as_ref(), candidate };

        calculate_difficulty_bits(&overlay, candidate.hash, window, params)
    }

    /// Calculate PMT using the staged candidate overlay.
    pub fn calculate_candidate_past_median_time(
        &self,
        candidate: &AshwaDaaCandidate,
        window: &AshwaDaaWindow,
    ) -> Result<u64, AshwaDaaError> {
        let overlay = AshwaDaaCandidateOverlayReader { base: self.reader.as_ref(), candidate };

        calculate_past_median_time(&overlay, candidate.hash, window)
    }

    /// Construct the Ashwa contiguous coverage required by a sampled window.
    pub fn consecutive_cover_for_window(
        &self,
        block: Hash,
        window: &AshwaDaaWindow,
        genesis_hash: Hash,
    ) -> Result<Vec<Hash>, AshwaDaaError> {
        ashwa_consecutive_cover_for_window(self.reader.as_ref(), block, window, genesis_hash)
    }

    pub fn verify_persisted_daa_score(&self, block: Hash, params: AshwaDaaParams) -> Result<AshwaDaaWindow, AshwaDaaError> {
        verify_persisted_daa_score(self.reader.as_ref(), block, params)
    }

    pub fn calculate_difficulty_bits(
        &self,
        block: Hash,
        window: &AshwaDaaWindow,
        params: AshwaDifficultyParams,
    ) -> Result<u32, AshwaDaaError> {
        calculate_difficulty_bits(self.reader.as_ref(), block, window, params)
    }

    pub fn calculate_past_median_time(&self, block: Hash, window: &AshwaDaaWindow) -> Result<u64, AshwaDaaError> {
        calculate_past_median_time(self.reader.as_ref(), block, window)
    }

    pub fn estimate_network_hashes_per_second(&self, window: &AshwaDaaWindow) -> Result<u64, AshwaDaaError> {
        estimate_network_hashes_per_second(window)
    }

    /// ASHWA_CHAIN_HASHRATE_V1: work / time over the last `blocks` selected-chain blocks.
    pub fn estimate_network_hashes_per_second_from_chain(
        &self,
        start: Hash,
        blocks: usize,
        genesis_hash: Hash,
    ) -> Result<u64, AshwaDaaError> {
        if blocks < 2 {
            return Err(AshwaDaaError::HashrateWindowTooSmall(blocks));
        }
        let reader = self.reader.as_ref();
        let (newest_ts, _) = reader.get_header_time_and_bits(start)?;
        let newest_work = reader.get_metrics(start)?.cumulative_work;
        let mut cursor = start;
        let mut steps = 0usize;
        while steps < blocks && cursor != genesis_hash {
            match reader.get_chain_parent(cursor)? {
                Some(parent) if !parent.is_origin() => {
                    cursor = parent;
                    steps += 1;
                }
                _ => break,
            }
        }
        if steps < 2 {
            return Err(AshwaDaaError::HashrateWindowTooSmall(steps));
        }
        let (oldest_ts, _) = reader.get_header_time_and_bits(cursor)?;
        let oldest_work = reader.get_metrics(cursor)?.cumulative_work;
        let seconds = newest_ts.saturating_sub(oldest_ts) / 1000;
        if seconds == 0 {
            return Ok(0);
        }
        Ok(((newest_work - oldest_work) / seconds).as_u64())
    }

    pub fn cache(&self) -> &AshwaDaaWindowCache {
        &self.cache
    }
}

// LEGACY sampled-window tests disabled (superseded by daa_asert simulation tests)
#[cfg(any())]
mod tests {
    use super::*;
    use sahyadri_consensus_core::BlueWorkType;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockReader {
        parents: HashMap<Hash, Option<Hash>>,
        mergesets: HashMap<Hash, Vec<Hash>>,
        metrics: HashMap<Hash, AshwaMetricsData>,
        daa_scores: HashMap<Hash, u64>,
        headers: HashMap<Hash, (u64, u32)>,
    }

    impl MockReader {
        fn add_block(&mut self, hash: Hash, parent: Option<Hash>, metrics: AshwaMetricsData, daa_score: u64, timestamp: u64) {
            self.parents.insert(hash, parent);
            self.metrics.insert(hash, metrics);
            self.daa_scores.insert(hash, daa_score);
            self.headers.insert(hash, (timestamp, 0x207fffff));
        }

        fn missing(what: &str, hash: Hash) -> StoreError {
            StoreError::DataInconsistency(format!("mock {what} missing for {hash}"))
        }
    }

    impl AshwaDaaReader for MockReader {
        fn get_chain_parent(&self, block: Hash) -> Result<Option<Hash>, StoreError> {
            self.parents.get(&block).copied().ok_or_else(|| Self::missing("chain parent", block))
        }

        fn get_ordered_mergeset(&self, block: Hash) -> Result<Vec<Hash>, StoreError> {
            Ok(self.mergesets.get(&block).cloned().unwrap_or_default())
        }

        fn get_metrics(&self, block: Hash) -> Result<AshwaMetricsData, StoreError> {
            self.metrics.get(&block).copied().ok_or_else(|| Self::missing("metrics", block))
        }

        fn get_daa_score(&self, block: Hash) -> Result<u64, StoreError> {
            self.daa_scores.get(&block).copied().ok_or_else(|| Self::missing("DAA score", block))
        }

        fn get_header_time_and_bits(&self, block: Hash) -> Result<(u64, u32), StoreError> {
            self.headers.get(&block).copied().ok_or_else(|| Self::missing("header timing", block))
        }
    }

    fn metrics(dag_score: u64, cumulative_work: u64, block_work: u64) -> AshwaMetricsData {
        AshwaMetricsData {
            dag_score,
            cumulative_work: BlueWorkType::from_u64(cumulative_work),
            block_work: BlueWorkType::from_u64(block_work),
        }
    }

    fn params(genesis: Hash, window_size: usize, sample_rate: u64) -> AshwaDaaParams {
        AshwaDaaParams { genesis_hash: genesis, window_size, sample_rate }
    }

    #[test]
    fn linear_chain_builds_sampled_window_and_daa_score() {
        let genesis = Hash::from(9000u64);
        let a = Hash::from(1u64);
        let b = Hash::from(2u64);
        let c = Hash::from(3u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(a, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(b, Some(a), metrics(2, 10, 10), 2, 120);
        reader.add_block(c, Some(b), metrics(3, 20, 10), 3, 130);

        let window = AshwaDaaWindowBuilder::build(&reader, c, params(genesis, 2, 1)).unwrap();

        assert_eq!(window.daa_score, 3);
        assert!(window.mergeset_non_daa.is_empty());
        assert_eq!(window.samples.len(), 2);
        assert_eq!(window.samples[0].hash, b);
        assert_eq!(window.samples[1].hash, a);
    }

    #[test]
    fn cached_segment_projection_matches_reference_builder() {
        let genesis = Hash::from(9901u64);
        let chain_parent = Hash::from(91u64);
        let merge = Hash::from(92u64);
        let candidate = Hash::from(93u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(chain_parent, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(merge, Some(genesis), metrics(1, 0, 20), 1, 115);
        reader.add_block(candidate, Some(chain_parent), metrics(3, 30, 10), 3, 120);
        reader.mergesets.insert(candidate, vec![merge]);

        let p = params(genesis, 2, 2);

        let expected = AshwaDaaWindowBuilder::build(&reader, candidate, p).unwrap();

        let read_cache = AshwaDaaReadThroughCache::new(64);
        let cached_reader = AshwaDaaCachedReader {
            base: &reader,
            cache: &read_cache,
        };

        let first = AshwaDaaWindowBuilder::build(&cached_reader, candidate, p).unwrap();

        assert!(
            read_cache.segment_len() > 0,
            "the cached build should retain at least one segment template"
        );

        let second = AshwaDaaWindowBuilder::build(&cached_reader, candidate, p).unwrap();

        let sample_projection = |window: &AshwaDaaWindow| {
            window
                .samples
                .iter()
                .map(|sample| {
                    (
                        sample.hash,
                        sample.cumulative_work.clone(),
                        sample.timestamp,
                        sample.bits,
                    )
                })
                .collect::<Vec<_>>()
        };

        assert_eq!(first.daa_score, expected.daa_score);
        assert_eq!(second.daa_score, expected.daa_score);

        assert_eq!(
            sample_projection(&first),
            sample_projection(&expected),
            "first cached build must match the reference builder"
        );
        assert_eq!(
            sample_projection(&second),
            sample_projection(&expected),
            "reused segment templates must match the reference builder"
        );

        assert_eq!(first.mergeset_non_daa, expected.mergeset_non_daa);
        assert_eq!(second.mergeset_non_daa, expected.mergeset_non_daa);
    }

    #[test]
    fn parallel_mergeset_members_are_counted_and_sampled() {
        let genesis = Hash::from(9001u64);
        let a = Hash::from(11u64);
        let b = Hash::from(12u64);
        let c = Hash::from(13u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(a, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(b, Some(genesis), metrics(1, 0, 20), 1, 115);
        reader.add_block(c, Some(a), metrics(3, 30, 10), 3, 120);
        reader.mergesets.insert(c, vec![b]);

        let window = AshwaDaaWindowBuilder::build(&reader, c, params(genesis, 2, 1)).unwrap();

        assert_eq!(window.daa_score, 3);
        assert_eq!(window.samples.len(), 2);

        let sampled: HashSet<Hash> = window.samples.iter().map(|sample| sample.hash).collect();

        assert!(sampled.contains(&a));
        assert!(sampled.contains(&b));
    }

    #[test]
    fn sampling_uses_reverse_canonical_mergeset_order() {
        let genesis = Hash::from(9002u64);
        let chain_parent = Hash::from(21u64);
        let merge_a = Hash::from(22u64);
        let merge_b = Hash::from(23u64);
        let candidate = Hash::from(24u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(chain_parent, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(merge_a, Some(genesis), metrics(1, 0, 10), 1, 111);
        reader.add_block(merge_b, Some(genesis), metrics(1, 0, 10), 1, 112);
        reader.add_block(candidate, Some(chain_parent), metrics(4, 30, 10), 4, 120);

        // Canonical forward order is [merge_a, merge_b].
        // Backward traversal is [merge_b, merge_a].
        reader.mergesets.insert(candidate, vec![merge_a, merge_b]);

        let window = AshwaDaaWindowBuilder::build(&reader, candidate, params(genesis, 2, 2)).unwrap();

        assert_eq!(window.daa_score, 4);

        let sampled: HashSet<Hash> = window.samples.iter().map(|sample| sample.hash).collect();

        assert!(sampled.contains(&chain_parent));
        assert!(sampled.contains(&merge_a));
        assert!(!sampled.contains(&merge_b));
    }

    #[test]
    fn mergeset_size_does_not_evict_selected_chain_parent_from_daa_window() {
        let genesis = Hash::from(9003u64);
        let chain_parent = Hash::from(31u64);
        let merge = Hash::from(32u64);
        let candidate = Hash::from(33u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(chain_parent, Some(genesis), metrics(97, 0, 10), 50, 110);
        reader.add_block(merge, Some(genesis), metrics(90, 0, 10), 49, 111);
        reader.add_block(candidate, Some(chain_parent), metrics(99, 20, 10), 100, 120);
        reader.mergesets.insert(candidate, vec![merge]);

        // Candidate score includes the chain parent and one mergeset member.
        // The old candidate-anchored cutoff incorrectly discarded the parent.
        let window = AshwaDaaWindowBuilder::build(&reader, candidate, params(genesis, 1, 1)).unwrap();

        assert_eq!(window.daa_score, 51);
        assert_eq!(window.samples.len(), 1);
        assert_eq!(window.samples[0].hash, chain_parent);
        assert!(!window.mergeset_non_daa.contains(&chain_parent));
        assert!(window.mergeset_non_daa.contains(&merge));
    }

    #[test]
    fn zero_sample_rate_is_rejected() {
        let reader = MockReader::default();
        let result = AshwaDaaWindowBuilder::build(&reader, Hash::from(1u64), params(Hash::from(9004u64), 10, 0));

        assert!(matches!(result, Err(AshwaDaaError::InvalidSampleRate)));
    }

    #[test]
    fn genesis_chain_parent_still_counts_parallel_mergeset_members() {
        let genesis = Hash::from(9010u64);
        let merge_a = Hash::from(41u64);
        let merge_b = Hash::from(42u64);
        let candidate = Hash::from(43u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(merge_a, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(merge_b, Some(genesis), metrics(1, 0, 10), 1, 111);
        reader.add_block(candidate, Some(genesis), metrics(2, 20, 10), 2, 120);

        reader.mergesets.insert(candidate, vec![merge_a, merge_b]);

        let window = AshwaDaaWindowBuilder::build(&reader, candidate, params(genesis, 10, 1)).unwrap();

        // Genesis is excluded, both non-genesis parallel mergeset blocks count.
        assert_eq!(window.daa_score, 2);
        assert!(window.samples.is_empty());
        assert!(window.mergeset_non_daa.contains(&genesis));
    }

    #[test]
    fn shadow_score_verifier_accepts_match_and_rejects_mismatch() {
        let genesis = Hash::from(9011u64);
        let a = Hash::from(51u64);
        let b = Hash::from(52u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(a, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(b, Some(a), metrics(2, 10, 10), 2, 120);

        let p = params(genesis, 2, 1);

        let result = verify_persisted_daa_score(&reader, b, p).unwrap();

        assert_eq!(result.daa_score, 2);

        reader.daa_scores.insert(b, 99);

        assert!(matches!(
            verify_persisted_daa_score(&reader, b, p),
            Err(AshwaDaaError::PersistedDaaScoreMismatch {
                block,
                persisted: 99,
                calculated: 2,
            }) if block == b
        ));
    }

    #[test]
    fn bounded_cache_reuses_same_window_and_separates_parameters() {
        let genesis = Hash::from(9012u64);
        let a = Hash::from(61u64);
        let b = Hash::from(62u64);

        let mut reader = MockReader::default();

        reader.add_block(genesis, None, AshwaMetricsData::genesis(), 0, 100);
        reader.add_block(a, Some(genesis), metrics(1, 0, 10), 1, 110);
        reader.add_block(b, Some(a), metrics(2, 10, 10), 2, 120);

        let cache = AshwaDaaWindowCache::new(2);
        let p = params(genesis, 2, 1);

        let first = cache.get(&reader, b, p).unwrap();
        let second = cache.get(&reader, b, p).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.len().unwrap(), 1);

        let different = cache.get(&reader, b, params(genesis, 1, 1)).unwrap();

        assert!(!Arc::ptr_eq(&first, &different));
        assert_eq!(cache.len().unwrap(), 2);
    }

    #[test]
    fn ashwa_past_median_time_uses_centered_timestamp_frame() {
        let window = AshwaDaaWindow {
            samples: vec![
                AshwaDaaSample {
                    hash: Hash::from(71u64),
                    cumulative_work: BlueWorkType::from_u64(1),
                    timestamp: 100,
                    bits: 0x207fffff,
                },
                AshwaDaaSample {
                    hash: Hash::from(72u64),
                    cumulative_work: BlueWorkType::from_u64(2),
                    timestamp: 200,
                    bits: 0x207fffff,
                },
                AshwaDaaSample {
                    hash: Hash::from(73u64),
                    cumulative_work: BlueWorkType::from_u64(3),
                    timestamp: 300,
                    bits: 0x207fffff,
                },
            ],
            daa_score: 3,
            mergeset_non_daa: HashSet::new(),
        };

        let result = calculate_past_median_time_from_window(&window).unwrap();
        assert_eq!(result, 200);
    }

    #[test]
    fn hashrate_requires_minimum_window_size() {
        let window = AshwaDaaWindow { samples: vec![], daa_score: 0, mergeset_non_daa: HashSet::new() };

        assert!(matches!(estimate_network_hashes_per_second(&window), Err(AshwaDaaError::HashrateWindowTooSmall(0))));
    }
}

#[cfg(test)]
mod asert_wiring_tests {
    use super::*;
    use crate::processes::ashwa::daa_asert::asert_bits;
    use std::collections::HashMap;

    const T0: u64 = 1_000_000;
    const GENESIS_BITS: u32 = 0x1e0f_ffff;

    fn h(n: u64) -> Hash {
        Hash::from_u64_word(n)
    }

    #[derive(Default)]
    struct Chain {
        parent: HashMap<Hash, Hash>,
        header: HashMap<Hash, (u64, u32)>,
        daa: HashMap<Hash, u64>,
        mergeset: HashMap<Hash, Vec<Hash>>,
    }

    impl AshwaDaaReader for Chain {
        fn get_chain_parent(&self, block: Hash) -> Result<Option<Hash>, StoreError> {
            Ok(self.parent.get(&block).copied())
        }
        fn get_ordered_mergeset(&self, block: Hash) -> Result<Vec<Hash>, StoreError> {
            Ok(self.mergeset.get(&block).cloned().unwrap_or_default())
        }
        fn get_metrics(&self, _block: Hash) -> Result<AshwaMetricsData, StoreError> {
            unimplemented!("ASERT path must not read cumulative-work metrics")
        }
        fn get_daa_score(&self, block: Hash) -> Result<u64, StoreError> {
            Ok(*self.daa.get(&block).expect("daa score present"))
        }
        fn get_header_time_and_bits(&self, block: Hash) -> Result<(u64, u32), StoreError> {
            Ok(*self.header.get(&block).expect("header present"))
        }
    }

    /// Blocks h(0)=genesis .. h(n), plus candidate h(n+1) whose chain parent is h(n).
    fn chain(n: u64, spacing_ms: u64) -> Chain {
        let mut c = Chain::default();
        c.header.insert(h(0), (T0, GENESIS_BITS));
        c.daa.insert(h(0), 0);
        for i in 1..=n {
            c.parent.insert(h(i), h(i - 1));
            c.header.insert(h(i), (T0 + i * spacing_ms, GENESIS_BITS));
            c.daa.insert(h(i), i);
        }
        c.parent.insert(h(n + 1), h(n));
        c
    }

    fn params() -> AshwaDifficultyParams {
        AshwaDifficultyParams {
            genesis_hash: h(0),
            genesis_bits: GENESIS_BITS,
            anchor_timestamp: T0,
            anchor_daa_score: 0,
            max_difficulty_target: Uint256::from_compact_target_bits(GENESIS_BITS) << 8u32,
            min_window_size: ASHWA_DAA_MIN_ACTIVATION_SAMPLES,
            target_time_per_block: 1000,
            sample_rate: 1,
            network_type: NetworkType::Mainnet,
        }
    }

    fn empty_window() -> AshwaDaaWindow {
        AshwaDaaWindow { samples: Vec::new(), daa_score: 0, mergeset_non_daa: HashSet::new() }
    }

    fn bits_for(c: &Chain, n: u64, p: AshwaDifficultyParams) -> u32 {
        calculate_difficulty_bits(c, h(n + 1), &empty_window(), p).unwrap()
    }

    fn target(bits: u32) -> Uint256 {
        Uint256::from_compact_target_bits(bits)
    }

    #[test]
    fn on_schedule_chain_keeps_genesis_bits() {
        assert_eq!(bits_for(&chain(200, 1000), 200, params()), GENESIS_BITS);
    }

    #[test]
    fn first_block_after_genesis_needs_no_window() {
        assert_eq!(bits_for(&chain(0, 1000), 0, params()), GENESIS_BITS);
    }

    #[test]
    fn fast_chain_lowers_target_slow_chain_raises_it() {
        let p = params();
        let fast = bits_for(&chain(200, 500), 200, params());
        let slow = bits_for(&chain(200, 2000), 200, params());
        assert!(target(fast) < target(GENESIS_BITS));
        assert!(target(slow) > target(GENESIS_BITS));
        assert!(target(slow) <= p.max_difficulty_target);
    }

    #[test]
    fn long_stall_clamps_to_max_target() {
        let p = params();
        let bits = bits_for(&chain(5, 3_600_000), 5, params());
        assert_eq!(bits, p.max_difficulty_target.compact_target_bits());
    }

    #[test]
    fn testnet_floor_keeps_target_at_or_above_genesis() {
        let mut p = params();
        p.network_type = NetworkType::Testnet;
        let bits = bits_for(&chain(200, 500), 200, p);
        assert!(target(bits) >= target(GENESIS_BITS));
    }

    #[test]
    fn reader_path_matches_pure_function_and_is_deterministic() {
        let c = chain(77, 900);
        let a = AsertParams {
            anchor_bits: GENESIS_BITS,
            anchor_timestamp: T0,
            anchor_daa_score: 0,
            ideal_ms_per_block: 1000,
            tau_ms: ashwa_asert_tau_ms(),
            pow_limit: params().max_difficulty_target,
        };
        let expected = asert_bits(&a, T0 + 77 * 900, 77);
        assert_eq!(bits_for(&c, 77, params()), expected);
        assert_eq!(bits_for(&c, 77, params()), expected);
    }

    #[test]
    fn daa_score_is_parent_plus_one_plus_mergeset_size() {
        let mut c = chain(10, 1000);
        c.mergeset.insert(h(11), vec![h(100), h(101), h(102)]);
        let p = AshwaDaaParams { genesis_hash: h(0), window_size: 1000, sample_rate: 1 };
        let w = AshwaDaaWindowBuilder::build(&c, h(11), p).unwrap();
        assert_eq!(w.daa_score, 10 + 1 + 3);
        assert!(w.samples.is_empty());
        assert!(w.mergeset_non_daa.is_empty());
        assert_eq!(AshwaDaaWindowBuilder::build(&c, h(0), p).unwrap().daa_score, 0);
    }

    #[test]
    fn duplicate_mergeset_block_is_rejected() {
        let mut c = chain(10, 1000);
        c.mergeset.insert(h(11), vec![h(100), h(100)]);
        let p = AshwaDaaParams { genesis_hash: h(0), window_size: 1000, sample_rate: 1 };
        assert!(matches!(AshwaDaaWindowBuilder::build(&c, h(11), p), Err(AshwaDaaError::DuplicateMergesetBlock(_))));
    }

    #[test]
    fn pmt_is_median_of_eleven_chain_ancestors() {
        let w = empty_window();
        // candidate h(21): ancestors h(20)..h(10), median is h(15)
        assert_eq!(calculate_past_median_time(&chain(20, 1000), h(21), &w).unwrap(), T0 + 15_000);
        // short chain: ancestors h(3)..h(0), median index 2
        assert_eq!(calculate_past_median_time(&chain(3, 1000), h(4), &w).unwrap(), T0 + 2_000);
    }
}
