//! Bounded GOP/group-aware ring cache for MoQ Transport tracks.
//!
//! [`GroupCache`] stores published `(group_id, object_id)` objects indexed by group so that
//! relays can serve keyframe-aligned late-joiner catch-up (`FilterType::LatestGroup`) and
//! historical range queries (`FilterType::AbsoluteStart`, `FilterType::AbsoluteRange`, `FETCH`)
//! while strictly bounding memory usage by evicting the oldest complete groups first.

use std::collections::BTreeMap;

use crate::error::{MoqError, Result};
use crate::wire::MoqObject;

/// Configuration bounds for a [`GroupCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GroupCacheConfig {
    /// Maximum number of distinct groups retained simultaneously.
    pub max_groups: usize,
    /// Maximum number of objects retained within any single group.
    pub max_objects_per_group: usize,
    /// Maximum aggregate payload bytes retained across all cached groups.
    pub max_total_bytes: usize,
}

impl Default for GroupCacheConfig {
    fn default() -> Self {
        Self {
            max_groups: 8,
            max_objects_per_group: 512,
            max_total_bytes: 16 * 1024 * 1024,
        }
    }
}

impl GroupCacheConfig {
    /// Creates a [`GroupCacheConfig`] with default bounds (8 groups, 512 objects/group, 16 MiB).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum number of retained groups (must be `>= 1`).
    #[must_use]
    pub fn with_max_groups(mut self, max_groups: usize) -> Self {
        self.max_groups = max_groups;
        self
    }

    /// Sets the maximum number of objects retained per group (must be `>= 1`).
    #[must_use]
    pub fn with_max_objects_per_group(mut self, max_objects_per_group: usize) -> Self {
        self.max_objects_per_group = max_objects_per_group;
        self
    }

    /// Sets the maximum aggregate payload size in bytes across the entire cache (must be `>= 1`).
    #[must_use]
    pub fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.max_total_bytes = max_total_bytes;
        self
    }

    /// Validates all capacity bounds.
    pub fn validate(&self) -> Result<()> {
        if self.max_groups == 0 {
            return Err(MoqError::InvalidConfig(
                "GroupCacheConfig::max_groups must be at least 1",
            ));
        }
        if self.max_objects_per_group == 0 {
            return Err(MoqError::InvalidConfig(
                "GroupCacheConfig::max_objects_per_group must be at least 1",
            ));
        }
        if self.max_total_bytes == 0 {
            return Err(MoqError::InvalidConfig(
                "GroupCacheConfig::max_total_bytes must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Telemetry snapshot for a [`GroupCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheStats {
    /// Number of groups currently stored in the cache.
    pub groups_stored: usize,
    /// Total number of objects currently stored across all groups.
    pub objects_stored: usize,
    /// Total payload bytes currently stored across all objects.
    pub bytes_stored: usize,
    /// Cumulative number of whole groups evicted due to group or byte limits.
    pub groups_evicted: u64,
    /// Cumulative number of objects evicted (either via whole-group or per-group eviction).
    pub objects_evicted: u64,
    /// Highest `group_id` ever observed by this cache.
    pub largest_group: Option<u64>,
    /// Highest `(group_id, object_id)` ever observed by this cache.
    pub largest_location: Option<(u64, u64)>,
}

/// Bounded GOP/group-aware cache storing MoQ objects for a single track.
#[derive(Debug, Clone)]
pub struct GroupCache {
    config: GroupCacheConfig,
    groups: BTreeMap<u64, BTreeMap<u64, MoqObject>>,
    objects_stored: usize,
    bytes_stored: usize,
    groups_evicted: u64,
    objects_evicted: u64,
    largest_location: Option<(u64, u64)>,
}

impl GroupCache {
    /// Creates a new empty [`GroupCache`] with the provided configuration.
    pub fn new(config: GroupCacheConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            groups: BTreeMap::new(),
            objects_stored: 0,
            bytes_stored: 0,
            groups_evicted: 0,
            objects_evicted: 0,
            largest_location: None,
        })
    }

    /// Inserts a [`MoqObject`] into the cache, evicting oldest whole groups as needed
    /// to respect `max_groups` and `max_total_bytes`.
    ///
    /// Returns [`MoqError::PayloadTooLarge`] if the single object's payload exceeds
    /// `config.max_total_bytes`.
    pub fn insert(&mut self, object: MoqObject) -> Result<()> {
        let payload_len = object.payload.len();
        if payload_len > self.config.max_total_bytes {
            return Err(MoqError::PayloadTooLarge {
                size: payload_len,
                max: self.config.max_total_bytes,
            });
        }

        let group_id = object.group_id;
        let object_id = object.object_id;

        match self.largest_location {
            Some(prev) if (group_id, object_id) <= prev => {}
            _ => self.largest_location = Some((group_id, object_id)),
        }

        // Insert or replace the object in its group bucket.
        let group = self.groups.entry(group_id).or_default();
        if let Some(prev) = group.insert(object_id, object) {
            self.bytes_stored = self.bytes_stored.saturating_sub(prev.payload.len());
        } else {
            self.objects_stored += 1;
        }
        self.bytes_stored += payload_len;

        // Enforce per-group object limit by evicting the earliest object in that group.
        while group.len() > self.config.max_objects_per_group {
            if let Some((_, evicted)) = group.pop_first() {
                self.objects_stored = self.objects_stored.saturating_sub(1);
                self.bytes_stored = self.bytes_stored.saturating_sub(evicted.payload.len());
                self.objects_evicted += 1;
            }
        }

        // Enforce max_groups by evicting the oldest whole groups first.
        while self.groups.len() > self.config.max_groups {
            self.evict_oldest_group();
        }

        // Enforce max_total_bytes by evicting oldest whole groups while > 1 group exists,
        // and finally oldest objects inside the sole remaining group if necessary.
        while self.bytes_stored > self.config.max_total_bytes {
            if self.groups.len() > 1 {
                self.evict_oldest_group();
            } else if let Some((&only_gid, only_group)) = self.groups.iter_mut().next() {
                if only_group.len() <= 1 {
                    // Single object fits because payload_len <= max_total_bytes.
                    break;
                }
                if let Some((_, evicted)) = only_group.pop_first() {
                    self.objects_stored = self.objects_stored.saturating_sub(1);
                    self.bytes_stored = self.bytes_stored.saturating_sub(evicted.payload.len());
                    self.objects_evicted += 1;
                }
                if only_group.is_empty() {
                    self.groups.remove(&only_gid);
                    self.groups_evicted += 1;
                }
            } else {
                break;
            }
        }

        Ok(())
    }

    fn evict_oldest_group(&mut self) {
        if let Some((_, evicted_group)) = self.groups.pop_first() {
            let count = evicted_group.len();
            let bytes: usize = evicted_group.values().map(|o| o.payload.len()).sum();
            self.objects_stored = self.objects_stored.saturating_sub(count);
            self.bytes_stored = self.bytes_stored.saturating_sub(bytes);
            self.groups_evicted += 1;
            self.objects_evicted += count as u64;
        }
    }

    /// Looks up a specific cached object by `(group_id, object_id)`.
    #[must_use]
    pub fn get(&self, group_id: u64, object_id: u64) -> Option<&MoqObject> {
        self.groups.get(&group_id)?.get(&object_id)
    }

    /// Returns the highest `group_id` currently retained in the cache.
    #[must_use]
    pub fn latest_group_id(&self) -> Option<u64> {
        self.groups.keys().next_back().copied()
    }

    /// Returns the highest `(group_id, object_id)` ever observed by this cache.
    #[must_use]
    pub const fn largest_location(&self) -> Option<(u64, u64)> {
        self.largest_location
    }

    /// Returns all cached objects belonging to the latest group in ascending `object_id` order.
    #[must_use]
    pub fn latest_group_objects(&self) -> Vec<MoqObject> {
        let Some((_, group)) = self.groups.iter().next_back() else {
            return Vec::new();
        };
        group.values().cloned().collect()
    }

    /// Returns all cached objects from the newest group that contains `object_id == 0`
    /// (keyframe-aligned catch-up for late joiners).
    ///
    /// Falls back to [`Self::latest_group_objects`] if no retained group starts at object `0`.
    #[must_use]
    pub fn latest_keyframe_group_objects(&self) -> Vec<MoqObject> {
        for (_, group) in self.groups.iter().rev() {
            if group.contains_key(&0) {
                return group.values().cloned().collect();
            }
        }
        self.latest_group_objects()
    }

    /// Returns the cached object with the largest `(group_id, object_id)`.
    #[must_use]
    pub fn latest_object(&self) -> Option<MoqObject> {
        let (_, group) = self.groups.iter().next_back()?;
        group.values().next_back().cloned()
    }

    /// Returns all cached objects at or after `(start_group, start_object)` in ascending order.
    #[must_use]
    pub fn objects_from(&self, start_group: u64, start_object: u64) -> Vec<MoqObject> {
        let mut out = Vec::new();
        for (&gid, group) in self.groups.range(start_group..) {
            if gid == start_group {
                for (_, obj) in group.range(start_object..) {
                    out.push(obj.clone());
                }
            } else {
                out.extend(group.values().cloned());
            }
        }
        out
    }

    /// Returns all cached objects within the inclusive range
    /// `(start_group, start_object)..=(end_group, end_object)`.
    ///
    /// When `end_object` is `None`, all objects in `end_group` are included.
    #[must_use]
    pub fn objects_in_range(
        &self,
        start_group: u64,
        start_object: u64,
        end_group: u64,
        end_object: Option<u64>,
    ) -> Vec<MoqObject> {
        if start_group > end_group {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (&gid, group) in self.groups.range(start_group..=end_group) {
            for (&oid, obj) in group {
                if gid == start_group && oid < start_object {
                    continue;
                }
                if gid == end_group
                    && let Some(max_oid) = end_object
                    && oid > max_oid
                {
                    continue;
                }
                out.push(obj.clone());
            }
        }
        out
    }

    /// Returns current cache statistics and eviction counters.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            groups_stored: self.groups.len(),
            objects_stored: self.objects_stored,
            bytes_stored: self.bytes_stored,
            groups_evicted: self.groups_evicted,
            objects_evicted: self.objects_evicted,
            largest_group: self.largest_location.map(|(g, _)| g),
            largest_location: self.largest_location,
        }
    }

    /// Removes all cached objects while preserving cumulative eviction metrics.
    pub fn clear(&mut self) {
        self.groups.clear();
        self.objects_stored = 0;
        self.bytes_stored = 0;
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    fn obj(group: u64, object: u64, size: usize) -> MoqObject {
        MoqObject::new(1, group, 0, object, 128, Bytes::from(vec![0xAB; size]))
    }

    #[test]
    fn evicts_oldest_whole_groups_on_group_limit() {
        let mut cache = GroupCache::new(GroupCacheConfig::new().with_max_groups(2)).unwrap();

        cache.insert(obj(1, 0, 10)).unwrap();
        cache.insert(obj(1, 1, 10)).unwrap();
        cache.insert(obj(2, 0, 10)).unwrap();
        cache.insert(obj(2, 1, 10)).unwrap();
        // Adding group 3 must evict all of group 1.
        cache.insert(obj(3, 0, 10)).unwrap();

        assert!(cache.get(1, 0).is_none());
        assert!(cache.get(1, 1).is_none());
        assert!(cache.get(2, 0).is_some());
        assert!(cache.get(3, 0).is_some());

        let stats = cache.stats();
        assert_eq!(stats.groups_stored, 2);
        assert_eq!(stats.objects_stored, 3);
        assert_eq!(stats.bytes_stored, 30);
        assert_eq!(stats.groups_evicted, 1);
        assert_eq!(stats.objects_evicted, 2);
        assert_eq!(stats.largest_location, Some((3, 0)));
    }

    #[test]
    fn evicts_oldest_whole_groups_on_byte_budget() {
        let mut cache = GroupCache::new(
            GroupCacheConfig::new()
                .with_max_groups(10)
                .with_max_total_bytes(100),
        )
        .unwrap();

        cache.insert(obj(1, 0, 40)).unwrap();
        cache.insert(obj(1, 1, 30)).unwrap(); // total 70
        cache.insert(obj(2, 0, 50)).unwrap(); // would be 120 -> evict group 1 -> total 50

        assert!(cache.get(1, 0).is_none());
        assert!(cache.get(2, 0).is_some());
        assert_eq!(cache.stats().bytes_stored, 50);
        assert_eq!(cache.stats().groups_evicted, 1);

        // Single object larger than budget fails cleanly.
        assert!(matches!(
            cache.insert(obj(3, 0, 101)),
            Err(MoqError::PayloadTooLarge {
                size: 101,
                max: 100
            })
        ));
    }

    #[test]
    fn keyframe_aligned_catchup_skips_incomplete_head_group() {
        let mut cache = GroupCache::new(GroupCacheConfig::new()).unwrap();
        cache.insert(obj(10, 0, 16)).unwrap();
        cache.insert(obj(10, 1, 8)).unwrap();
        // Group 11 arrived out-of-order without object 0 yet.
        cache.insert(obj(11, 1, 8)).unwrap();

        let kf_group = cache.latest_keyframe_group_objects();
        assert_eq!(kf_group.len(), 2);
        assert_eq!(kf_group[0].location(), (10, 0));
        assert_eq!(kf_group[1].location(), (10, 1));

        // Once keyframe object 0 of group 11 arrives, late joiners get group 11.
        cache.insert(obj(11, 0, 16)).unwrap();
        let kf_group = cache.latest_keyframe_group_objects();
        assert_eq!(kf_group.len(), 2);
        assert_eq!(kf_group[0].location(), (11, 0));
        assert_eq!(kf_group[1].location(), (11, 1));
    }

    #[test]
    fn range_and_absolute_start_queries() {
        let mut cache = GroupCache::new(GroupCacheConfig::new()).unwrap();
        for g in 1..=3 {
            for o in 0..3 {
                cache.insert(obj(g, o, 4)).unwrap();
            }
        }

        let from = cache.objects_from(2, 1);
        let locs: Vec<(u64, u64)> = from.iter().map(MoqObject::location).collect();
        assert_eq!(locs, vec![(2, 1), (2, 2), (3, 0), (3, 1), (3, 2)]);

        let ranged = cache.objects_in_range(1, 2, 2, Some(1));
        let ranged_locs: Vec<(u64, u64)> = ranged.iter().map(MoqObject::location).collect();
        assert_eq!(ranged_locs, vec![(1, 2), (2, 0), (2, 1)]);
    }
}
