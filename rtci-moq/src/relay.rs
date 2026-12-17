//! Sans-I/O MoQ Transport pub/sub relay and per-peer session state machine.
//!
//! [`MoqRelay`] routes control messages and media objects between connected [`MoqSession`]
//! peers without performing any network I/O or ambient clock reads:
//!
//! * **Setup negotiation** (`CLIENT_SETUP` / `SERVER_SETUP`): negotiates the highest mutually
//!   supported draft version, records peer role, and enforces `MAX_SUBSCRIBE_ID` limits.
//! * **Namespace routing** (`ANNOUNCE` / `UNANNOUNCE`): maps track namespace prefixes to their
//!   publishing sessions and notifies subscribers via `SUBSCRIBE_DONE` on withdrawal or disconnect.
//! * **Subscription fan-out** (`SUBSCRIBE` / `UNSUBSCRIBE` / `FETCH`): routes published
//!   [`MoqObject`]s to every matching subscriber, rewriting `track_alias` per subscriber,
//!   serving late-joiner catch-up from each track's [`GroupCache`], ordering outbound delivery
//!   by MoQT priority (`0` = highest, `255` = lowest) and [`GroupOrder`], and dropping whole
//!   oldest low-priority groups under subscriber queue backpressure.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::cache::{GroupCache, GroupCacheConfig};
use crate::error::{MoqError, Result};
use crate::wire::{
    AnnounceError, AnnounceOk, ControlMessage, FilterType, FullTrackName, GroupOrder, MoqObject,
    Role, ServerSetup, SetupVersion, SubscribeDone, SubscribeError, SubscribeOk, TrackNamespace,
};

/// Opaque identifier assigned by the caller to each connected MoQ peer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Lifecycle state of a [`MoqSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionState {
    /// Connected, waiting for `CLIENT_SETUP` version negotiation.
    AwaitingSetup,
    /// Setup completed; control messages and objects may flow.
    Established,
    /// Peer sent `GOAWAY`; existing subscriptions drain gracefully.
    Draining,
    /// Session has been closed and removed.
    Closed,
}

/// Configuration for [`MoqRelay`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayConfig {
    /// Supported MoQT draft versions in descending server preference order.
    pub supported_versions: Vec<SetupVersion>,
    /// Initial `MAX_SUBSCRIBE_ID` limit advertised to peers in `SERVER_SETUP`.
    pub default_max_subscribe_id: u64,
    /// Default [`GroupCacheConfig`] applied to every cached track.
    pub cache_config: GroupCacheConfig,
    /// Maximum number of queued outbound objects per subscriber before group-drop backpressure kicks in.
    pub subscriber_queue_capacity: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            supported_versions: vec![
                SetupVersion::DRAFT_11,
                SetupVersion::DRAFT_10,
                SetupVersion::DRAFT_08,
                SetupVersion::DRAFT_07,
            ],
            default_max_subscribe_id: 1024,
            cache_config: GroupCacheConfig::default(),
            subscriber_queue_capacity: 256,
        }
    }
}

impl RelayConfig {
    /// Creates a [`RelayConfig`] with sensible production defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the supported MoQT draft versions in server preference order.
    #[must_use]
    pub fn with_supported_versions(mut self, versions: Vec<SetupVersion>) -> Self {
        self.supported_versions = versions;
        self
    }

    /// Sets the initial `MAX_SUBSCRIBE_ID` credit advertised to peers.
    #[must_use]
    pub fn with_default_max_subscribe_id(mut self, max_subscribe_id: u64) -> Self {
        self.default_max_subscribe_id = max_subscribe_id;
        self
    }

    /// Sets the per-track [`GroupCacheConfig`].
    #[must_use]
    pub fn with_cache_config(mut self, cache_config: GroupCacheConfig) -> Self {
        self.cache_config = cache_config;
        self
    }

    /// Sets the per-subscriber outbound queue capacity (in objects).
    #[must_use]
    pub fn with_subscriber_queue_capacity(mut self, capacity: usize) -> Self {
        self.subscriber_queue_capacity = capacity;
        self
    }

    /// Validates all configuration invariants.
    pub fn validate(&self) -> Result<()> {
        if self.supported_versions.is_empty() {
            return Err(MoqError::InvalidConfig(
                "RelayConfig::supported_versions must not be empty",
            ));
        }
        if self.subscriber_queue_capacity == 0 {
            return Err(MoqError::InvalidConfig(
                "RelayConfig::subscriber_queue_capacity must be at least 1",
            ));
        }
        self.cache_config.validate()
    }
}

/// Cumulative and point-in-time telemetry counters for a [`MoqRelay`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayStats {
    /// Number of currently registered sessions.
    pub active_sessions: usize,
    /// Number of currently announced namespaces across all publishers.
    pub announced_namespaces: usize,
    /// Number of active live subscriptions across all tracks.
    pub active_subscriptions: usize,
    /// Number of tracks with active [`GroupCache`] instances.
    pub cached_tracks: usize,
    /// Cumulative number of objects published into the relay.
    pub objects_published: u64,
    /// Cumulative number of live object fan-out deliveries enqueued to subscribers.
    pub objects_forwarded: u64,
    /// Cumulative number of objects served to subscribers from [`GroupCache`] (catch-up or `FETCH`).
    pub objects_delivered_from_cache: u64,
    /// Cumulative number of queued objects dropped due to subscriber queue congestion.
    pub objects_dropped_backpressure: u64,
    /// Cumulative number of whole groups dropped due to subscriber queue congestion.
    pub groups_dropped_backpressure: u64,
    /// Cumulative payload bytes published into the relay.
    pub bytes_published: u64,
    /// Cumulative payload bytes enqueued to subscribers.
    pub bytes_forwarded: u64,
}

#[derive(Debug, Clone)]
struct QueuedObject {
    object: MoqObject,
    /// Effective priority (`0` = highest, `255` = lowest).
    effective_priority: u8,
    group_order: GroupOrder,
    enqueue_seq: u64,
}

/// Per-peer MoQ Transport session state and bounded outbound queues.
#[derive(Debug, Clone)]
pub struct MoqSession {
    id: SessionId,
    state: SessionState,
    negotiated_version: Option<SetupVersion>,
    peer_role: Option<Role>,
    max_subscribe_id: u64,
    announced_namespaces: BTreeSet<TrackNamespace>,
    active_subscribe_ids: BTreeSet<u64>,
    outbound_control: VecDeque<ControlMessage>,
    outbound_objects: Vec<QueuedObject>,
    queue_capacity: usize,
    next_enqueue_seq: u64,
    dropped_objects: u64,
    dropped_groups: u64,
}

impl MoqSession {
    fn new(id: SessionId, max_subscribe_id: u64, queue_capacity: usize) -> Self {
        Self {
            id,
            state: SessionState::AwaitingSetup,
            negotiated_version: None,
            peer_role: None,
            max_subscribe_id,
            announced_namespaces: BTreeSet::new(),
            active_subscribe_ids: BTreeSet::new(),
            outbound_control: VecDeque::new(),
            outbound_objects: Vec::new(),
            queue_capacity,
            next_enqueue_seq: 0,
            dropped_objects: 0,
            dropped_groups: 0,
        }
    }

    /// Returns this session's identifier.
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// Returns the current [`SessionState`].
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Returns the negotiated [`SetupVersion`] once setup completes.
    #[must_use]
    pub const fn negotiated_version(&self) -> Option<SetupVersion> {
        self.negotiated_version
    }

    /// Returns the peer's advertised [`Role`] once setup completes.
    #[must_use]
    pub const fn peer_role(&self) -> Option<Role> {
        self.peer_role
    }

    /// Returns the active `MAX_SUBSCRIBE_ID` limit enforced for this session.
    #[must_use]
    pub const fn max_subscribe_id(&self) -> u64 {
        self.max_subscribe_id
    }

    /// Returns the number of queued outbound control messages waiting to be transmitted.
    #[must_use]
    pub fn pending_control_count(&self) -> usize {
        self.outbound_control.len()
    }

    /// Returns the number of queued outbound media objects waiting to be transmitted.
    #[must_use]
    pub fn pending_object_count(&self) -> usize {
        self.outbound_objects.len()
    }

    /// Cumulative objects dropped from this session's outbound queue due to backpressure.
    #[must_use]
    pub const fn dropped_objects(&self) -> u64 {
        self.dropped_objects
    }

    /// Cumulative whole groups dropped from this session's outbound queue due to backpressure.
    #[must_use]
    pub const fn dropped_groups(&self) -> u64 {
        self.dropped_groups
    }

    /// Pops the next outbound control message in FIFO order.
    pub fn poll_outbound_control(&mut self) -> Option<ControlMessage> {
        self.outbound_control.pop_front()
    }

    /// Drains all queued outbound control messages in FIFO order.
    pub fn drain_outbound_control(&mut self) -> Vec<ControlMessage> {
        self.outbound_control.drain(..).collect()
    }

    /// Pops the next outbound [`MoqObject`] according to MoQT priority (`0` = highest)
    /// and [`GroupOrder`].
    pub fn poll_outbound_object(&mut self) -> Option<MoqObject> {
        if self.outbound_objects.is_empty() {
            return None;
        }
        let mut best_idx = 0usize;
        for idx in 1..self.outbound_objects.len() {
            if is_higher_delivery_priority(
                &self.outbound_objects[idx],
                &self.outbound_objects[best_idx],
            ) {
                best_idx = idx;
            }
        }
        Some(self.outbound_objects.swap_remove(best_idx).object)
    }

    /// Drains all queued outbound objects in priority-and-group-order sequence.
    pub fn drain_outbound_objects(&mut self) -> Vec<MoqObject> {
        let mut out = Vec::with_capacity(self.outbound_objects.len());
        while let Some(obj) = self.poll_outbound_object() {
            out.push(obj);
        }
        out
    }

    /// Enqueues an outbound object, dropping the lowest-priority oldest whole group if the
    /// queue has reached `queue_capacity`.
    ///
    /// Returns `(objects_dropped, groups_dropped)` incurred by this enqueue.
    fn enqueue_object(
        &mut self,
        object: MoqObject,
        effective_priority: u8,
        group_order: GroupOrder,
    ) -> (u64, u64) {
        let mut dropped_objs = 0u64;
        let mut dropped_grps = 0u64;

        while self.outbound_objects.len() >= self.queue_capacity {
            // Find the victim group: lowest priority (highest numeric value), then smallest group_id.
            let Some(victim) = self
                .outbound_objects
                .iter()
                .max_by_key(|q| (q.effective_priority, u64::MAX - q.object.group_id))
                .map(|q| (q.object.track_alias, q.object.group_id))
            else {
                break;
            };

            let before = self.outbound_objects.len();
            self.outbound_objects
                .retain(|q| (q.object.track_alias, q.object.group_id) != victim);
            let removed = (before - self.outbound_objects.len()) as u64;
            if removed > 0 {
                dropped_objs += removed;
                dropped_grps += 1;
                self.dropped_objects += removed;
                self.dropped_groups += 1;
            } else {
                break;
            }
        }

        let seq = self.next_enqueue_seq;
        self.next_enqueue_seq = self.next_enqueue_seq.wrapping_add(1);
        self.outbound_objects.push(QueuedObject {
            object,
            effective_priority,
            group_order,
            enqueue_seq: seq,
        });

        (dropped_objs, dropped_grps)
    }
}

fn is_higher_delivery_priority(candidate: &QueuedObject, current_best: &QueuedObject) -> bool {
    if candidate.effective_priority != current_best.effective_priority {
        return candidate.effective_priority < current_best.effective_priority;
    }
    if candidate.object.track_alias == current_best.object.track_alias
        && candidate.object.group_id != current_best.object.group_id
    {
        return match candidate.group_order {
            GroupOrder::Descending => candidate.object.group_id > current_best.object.group_id,
            GroupOrder::Original | GroupOrder::Ascending => {
                candidate.object.group_id < current_best.object.group_id
            }
        };
    }
    if candidate.object.track_alias == current_best.object.track_alias
        && candidate.object.group_id == current_best.object.group_id
        && candidate.object.object_id != current_best.object.object_id
    {
        return candidate.object.object_id < current_best.object.object_id;
    }
    candidate.enqueue_seq < current_best.enqueue_seq
}

#[derive(Debug, Clone)]
struct ActiveSubscription {
    subscriber: SessionId,
    subscribe_id: u64,
    track_alias: u64,
    subscriber_priority: u8,
    group_order: GroupOrder,
    filter: FilterType,
    stream_count: u64,
}

/// Sans-I/O MoQ Transport pub/sub fan-out relay engine.
#[derive(Debug, Clone)]
pub struct MoqRelay {
    config: RelayConfig,
    sessions: BTreeMap<SessionId, MoqSession>,
    /// Exact announced namespace -> owning publisher session.
    announcements: BTreeMap<TrackNamespace, SessionId>,
    /// Per-track bounded group cache for late-joiner catch-up and `FETCH`.
    caches: BTreeMap<FullTrackName, GroupCache>,
    /// Per-track active subscriptions.
    subscriptions: BTreeMap<FullTrackName, Vec<ActiveSubscription>>,
    objects_published: u64,
    objects_forwarded: u64,
    objects_delivered_from_cache: u64,
    objects_dropped_backpressure: u64,
    groups_dropped_backpressure: u64,
    bytes_published: u64,
    bytes_forwarded: u64,
}

impl MoqRelay {
    /// Creates a new [`MoqRelay`] with the provided [`RelayConfig`].
    pub fn new(config: RelayConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            sessions: BTreeMap::new(),
            announcements: BTreeMap::new(),
            caches: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            objects_published: 0,
            objects_forwarded: 0,
            objects_delivered_from_cache: 0,
            objects_dropped_backpressure: 0,
            groups_dropped_backpressure: 0,
            bytes_published: 0,
            bytes_forwarded: 0,
        })
    }

    /// Registers a newly connected peer session (in [`SessionState::AwaitingSetup`]).
    pub fn add_session(&mut self, session_id: SessionId) -> Result<()> {
        if self.sessions.contains_key(&session_id) {
            return Err(MoqError::DuplicateSession(session_id.0));
        }
        let session = MoqSession::new(
            session_id,
            self.config.default_max_subscribe_id,
            self.config.subscriber_queue_capacity,
        );
        self.sessions.insert(session_id, session);
        Ok(())
    }

    /// Removes a disconnected session, withdrawing its announced namespaces (notifying
    /// affected subscribers with `SUBSCRIBE_DONE`) and canceling its own subscriptions.
    pub fn remove_session(&mut self, session_id: SessionId) -> Result<()> {
        let session = self
            .sessions
            .remove(&session_id)
            .ok_or(MoqError::UnknownSession(session_id.0))?;

        // Withdraw all namespaces announced by this publisher.
        for ns in session.announced_namespaces {
            if self.announcements.get(&ns) == Some(&session_id) {
                self.announcements.remove(&ns);
                self.notify_namespace_withdrawn(&ns, "publisher disconnected");
            }
        }

        // Remove all subscriptions owned by this session.
        for subs in self.subscriptions.values_mut() {
            subs.retain(|s| s.subscriber != session_id);
        }
        self.subscriptions.retain(|_, subs| !subs.is_empty());

        Ok(())
    }

    /// Decodes one wire control message from `bytes` and feeds it into [`Self::handle_control`].
    ///
    /// Returns the number of wire bytes consumed.
    pub fn handle_control_bytes(&mut self, session_id: SessionId, bytes: &[u8]) -> Result<usize> {
        let (msg, used) = ControlMessage::decode(bytes)?;
        self.handle_control(session_id, msg)?;
        Ok(used)
    }

    /// Processes an inbound [`ControlMessage`] received from `session_id`.
    pub fn handle_control(&mut self, session_id: SessionId, msg: ControlMessage) -> Result<()> {
        if !self.sessions.contains_key(&session_id) {
            return Err(MoqError::UnknownSession(session_id.0));
        }

        match msg {
            ControlMessage::ClientSetup(setup) => {
                let state = self.sessions[&session_id].state;
                if state != SessionState::AwaitingSetup {
                    return Err(MoqError::SessionNotReady {
                        session_id: session_id.0,
                        expected: "AwaitingSetup",
                    });
                }
                let selected = self
                    .config
                    .supported_versions
                    .iter()
                    .copied()
                    .find(|v| setup.supported_versions.contains(v))
                    .ok_or(MoqError::VersionNegotiationFailed)?;

                let session = self.sessions.get_mut(&session_id).expect("checked");
                session.negotiated_version = Some(selected);
                session.peer_role = Some(setup.role);
                session.state = SessionState::Established;
                let server_setup = ServerSetup::new(selected, Role::PubSub)
                    .with_max_subscribe_id(session.max_subscribe_id);
                session
                    .outbound_control
                    .push_back(ControlMessage::ServerSetup(server_setup));
                Ok(())
            }
            ControlMessage::Announce(announce) => {
                self.require_established(session_id)?;
                if let Some(role) = self.sessions[&session_id].peer_role
                    && !role.can_publish()
                {
                    let err_msg = AnnounceError::new(
                        announce.namespace,
                        0x01,
                        "session role does not allow publishing",
                    );
                    self.sessions
                        .get_mut(&session_id)
                        .expect("checked")
                        .outbound_control
                        .push_back(ControlMessage::AnnounceError(err_msg));
                    return Ok(());
                }
                if let Some(&owner) = self.announcements.get(&announce.namespace)
                    && owner != session_id
                {
                    let err_msg = AnnounceError::new(
                        announce.namespace,
                        0x02,
                        "namespace already announced by another publisher",
                    );
                    self.sessions
                        .get_mut(&session_id)
                        .expect("checked")
                        .outbound_control
                        .push_back(ControlMessage::AnnounceError(err_msg));
                    return Ok(());
                }
                self.announcements
                    .insert(announce.namespace.clone(), session_id);
                let session = self.sessions.get_mut(&session_id).expect("checked");
                session
                    .announced_namespaces
                    .insert(announce.namespace.clone());
                session
                    .outbound_control
                    .push_back(ControlMessage::AnnounceOk(AnnounceOk::new(
                        announce.namespace,
                    )));
                Ok(())
            }
            ControlMessage::Unannounce(unannounce) => {
                self.require_established(session_id)?;
                if self.announcements.get(&unannounce.namespace) != Some(&session_id) {
                    return Err(MoqError::NamespaceNotAnnounced);
                }
                self.announcements.remove(&unannounce.namespace);
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.announced_namespaces.remove(&unannounce.namespace);
                }
                self.notify_namespace_withdrawn(&unannounce.namespace, "namespace unannounced");
                Ok(())
            }
            ControlMessage::Subscribe(sub) => {
                self.require_established(session_id)?;
                let (role, max_id, already_used) = {
                    let s = &self.sessions[&session_id];
                    (
                        s.peer_role,
                        s.max_subscribe_id,
                        s.active_subscribe_ids.contains(&sub.subscribe_id),
                    )
                };
                if let Some(r) = role
                    && !r.can_subscribe()
                {
                    self.sessions
                        .get_mut(&session_id)
                        .expect("checked")
                        .outbound_control
                        .push_back(ControlMessage::SubscribeError(SubscribeError::new(
                            sub.subscribe_id,
                            0x01,
                            "session role does not allow subscribing",
                            sub.track_alias,
                        )));
                    return Ok(());
                }
                if sub.subscribe_id >= max_id {
                    return Err(MoqError::SubscribeIdExceeded {
                        subscribe_id: sub.subscribe_id,
                        max_subscribe_id: max_id,
                    });
                }
                if already_used {
                    return Err(MoqError::DuplicateSubscribeId(sub.subscribe_id));
                }

                // A track is subscribable if an active publisher announced a matching namespace
                // prefix OR the relay already holds cached objects for the track.
                let has_source = self.find_publisher_for(&sub.track.namespace).is_some()
                    || self.caches.contains_key(&sub.track);
                if !has_source {
                    self.sessions
                        .get_mut(&session_id)
                        .expect("checked")
                        .outbound_control
                        .push_back(ControlMessage::SubscribeError(SubscribeError::new(
                            sub.subscribe_id,
                            0x04,
                            "track namespace not announced",
                            sub.track_alias,
                        )));
                    return Ok(());
                }

                let largest = self
                    .caches
                    .get(&sub.track)
                    .and_then(GroupCache::largest_location);
                let mut ok = SubscribeOk::new(sub.subscribe_id, 0, sub.group_order);
                if let Some((g, o)) = largest {
                    ok = ok.with_largest(g, o);
                }

                let session = self.sessions.get_mut(&session_id).expect("checked");
                session.active_subscribe_ids.insert(sub.subscribe_id);
                session
                    .outbound_control
                    .push_back(ControlMessage::SubscribeOk(ok));

                // Perform late-joiner catch-up from GroupCache according to FilterType.
                let catchup = self.collect_catchup_objects(&sub.track, sub.filter);
                let mut stream_count = 0u64;
                if !catchup.is_empty() {
                    let mut groups_seen = BTreeSet::new();
                    let sub_session = self.sessions.get_mut(&session_id).expect("checked");
                    for obj in catchup {
                        groups_seen.insert((obj.group_id, obj.subgroup_id));
                        let rewritten = obj.with_track_alias(sub.track_alias);
                        let payload_len = rewritten.payload.len() as u64;
                        let effective_prio =
                            sub.subscriber_priority.min(rewritten.publisher_priority);
                        let (dropped_o, dropped_g) =
                            sub_session.enqueue_object(rewritten, effective_prio, sub.group_order);
                        self.objects_delivered_from_cache += 1;
                        self.bytes_forwarded += payload_len;
                        self.objects_dropped_backpressure += dropped_o;
                        self.groups_dropped_backpressure += dropped_g;
                    }
                    stream_count = groups_seen.len() as u64;
                }

                self.subscriptions
                    .entry(sub.track)
                    .or_default()
                    .push(ActiveSubscription {
                        subscriber: session_id,
                        subscribe_id: sub.subscribe_id,
                        track_alias: sub.track_alias,
                        subscriber_priority: sub.subscriber_priority,
                        group_order: sub.group_order,
                        filter: sub.filter,
                        stream_count,
                    });
                Ok(())
            }
            ControlMessage::Unsubscribe(unsub) => {
                self.require_established(session_id)?;
                let removed = self
                    .sessions
                    .get_mut(&session_id)
                    .expect("checked")
                    .active_subscribe_ids
                    .remove(&unsub.subscribe_id);
                if !removed {
                    return Err(MoqError::UnknownSubscription(unsub.subscribe_id));
                }
                for subs in self.subscriptions.values_mut() {
                    subs.retain(|s| {
                        !(s.subscriber == session_id && s.subscribe_id == unsub.subscribe_id)
                    });
                }
                self.subscriptions.retain(|_, subs| !subs.is_empty());
                Ok(())
            }
            ControlMessage::Fetch(fetch) => {
                self.require_established(session_id)?;
                let max_id = self.sessions[&session_id].max_subscribe_id;
                if fetch.subscribe_id >= max_id {
                    return Err(MoqError::SubscribeIdExceeded {
                        subscribe_id: fetch.subscribe_id,
                        max_subscribe_id: max_id,
                    });
                }
                let end_obj = if fetch.end_object == 0 {
                    None
                } else {
                    Some(fetch.end_object - 1)
                };
                let objects = self
                    .caches
                    .get(&fetch.track)
                    .map(|c| {
                        c.objects_in_range(
                            fetch.start_group,
                            fetch.start_object,
                            fetch.end_group,
                            end_obj,
                        )
                    })
                    .unwrap_or_default();

                let sub_session = self.sessions.get_mut(&session_id).expect("checked");
                for obj in objects {
                    let rewritten = obj.with_track_alias(fetch.subscribe_id);
                    let payload_len = rewritten.payload.len() as u64;
                    let effective_prio =
                        fetch.subscriber_priority.min(rewritten.publisher_priority);
                    let (dropped_o, dropped_g) =
                        sub_session.enqueue_object(rewritten, effective_prio, fetch.group_order);
                    self.objects_delivered_from_cache += 1;
                    self.bytes_forwarded += payload_len;
                    self.objects_dropped_backpressure += dropped_o;
                    self.groups_dropped_backpressure += dropped_g;
                }
                Ok(())
            }
            ControlMessage::MaxSubscribeId(max_msg) => {
                self.require_established(session_id)?;
                let session = self.sessions.get_mut(&session_id).expect("checked");
                if max_msg.subscribe_id > session.max_subscribe_id {
                    session.max_subscribe_id = max_msg.subscribe_id;
                }
                Ok(())
            }
            ControlMessage::GoAway(_) => {
                self.require_established(session_id)?;
                let session = self.sessions.get_mut(&session_id).expect("checked");
                session.state = SessionState::Draining;
                Ok(())
            }
            ControlMessage::ServerSetup(_)
            | ControlMessage::SubscribeOk(_)
            | ControlMessage::SubscribeError(_)
            | ControlMessage::AnnounceOk(_)
            | ControlMessage::AnnounceError(_)
            | ControlMessage::SubscribeDone(_) => {
                // Server-to-client responses are no-ops when echoed back to a relay.
                Ok(())
            }
        }
    }

    /// Publishes a [`MoqObject`] from `publisher` on `track`, storing it in the track's
    /// [`GroupCache`] and fanning it out to all matching active subscribers.
    ///
    /// Returns the number of subscribers that received the object.
    pub fn publish_object(
        &mut self,
        publisher: SessionId,
        track: &FullTrackName,
        object: MoqObject,
    ) -> Result<usize> {
        self.require_established(publisher)?;
        let owner = self
            .find_publisher_for(&track.namespace)
            .ok_or(MoqError::NamespaceNotAnnounced)?;
        if owner != publisher {
            return Err(MoqError::NamespaceNotAnnounced);
        }

        let payload_len = object.payload.len() as u64;
        self.objects_published += 1;
        self.bytes_published += payload_len;

        // Cache the object for late-joiner catch-up and FETCH.
        let cache = match self.caches.entry(track.clone()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(GroupCache::new(self.config.cache_config.clone())?)
            }
        };
        cache.insert(object.clone())?;

        // Fan out to matching subscribers.
        let mut delivered = 0usize;
        if let Some(subs) = self.subscriptions.get_mut(track) {
            for sub in subs.iter_mut() {
                if !sub.filter.matches_live(object.group_id, object.object_id) {
                    continue;
                }
                let Some(sub_session) = self.sessions.get_mut(&sub.subscriber) else {
                    continue;
                };
                let rewritten = object.with_track_alias(sub.track_alias);
                let effective_prio = sub.subscriber_priority.min(rewritten.publisher_priority);
                let (dropped_o, dropped_g) =
                    sub_session.enqueue_object(rewritten, effective_prio, sub.group_order);
                sub.stream_count += 1;
                delivered += 1;
                self.objects_forwarded += 1;
                self.bytes_forwarded += payload_len;
                self.objects_dropped_backpressure += dropped_o;
                self.groups_dropped_backpressure += dropped_g;
            }
        }

        Ok(delivered)
    }

    /// Pops the next outbound control message queued for `session_id`.
    pub fn poll_outbound_control(&mut self, session_id: SessionId) -> Option<ControlMessage> {
        self.sessions.get_mut(&session_id)?.poll_outbound_control()
    }

    /// Pops the next outbound [`MoqObject`] queued for `session_id` (ordered by priority and group order).
    pub fn poll_outbound_object(&mut self, session_id: SessionId) -> Option<MoqObject> {
        self.sessions.get_mut(&session_id)?.poll_outbound_object()
    }

    /// Returns a read-only reference to a registered [`MoqSession`].
    #[must_use]
    pub fn session(&self, session_id: SessionId) -> Option<&MoqSession> {
        self.sessions.get(&session_id)
    }

    /// Returns a read-only reference to a track's [`GroupCache`], if populated.
    #[must_use]
    pub fn track_cache(&self, track: &FullTrackName) -> Option<&GroupCache> {
        self.caches.get(track)
    }

    /// Returns a snapshot of relay telemetry counters.
    #[must_use]
    pub fn stats(&self) -> RelayStats {
        let active_subscriptions: usize = self.subscriptions.values().map(Vec::len).sum();
        RelayStats {
            active_sessions: self.sessions.len(),
            announced_namespaces: self.announcements.len(),
            active_subscriptions,
            cached_tracks: self.caches.len(),
            objects_published: self.objects_published,
            objects_forwarded: self.objects_forwarded,
            objects_delivered_from_cache: self.objects_delivered_from_cache,
            objects_dropped_backpressure: self.objects_dropped_backpressure,
            groups_dropped_backpressure: self.groups_dropped_backpressure,
            bytes_published: self.bytes_published,
            bytes_forwarded: self.bytes_forwarded,
        }
    }

    fn require_established(&self, session_id: SessionId) -> Result<()> {
        let session = self
            .sessions
            .get(&session_id)
            .ok_or(MoqError::UnknownSession(session_id.0))?;
        match session.state {
            SessionState::Established | SessionState::Draining => Ok(()),
            SessionState::AwaitingSetup | SessionState::Closed => Err(MoqError::SessionNotReady {
                session_id: session_id.0,
                expected: "Established",
            }),
        }
    }

    /// Longest-prefix match against announced namespaces.
    fn find_publisher_for(&self, namespace: &TrackNamespace) -> Option<SessionId> {
        self.announcements
            .iter()
            .filter(|(announced, _)| namespace.starts_with(announced))
            .max_by_key(|(announced, _)| announced.elements().len())
            .map(|(_, &sid)| sid)
    }

    fn collect_catchup_objects(&self, track: &FullTrackName, filter: FilterType) -> Vec<MoqObject> {
        let Some(cache) = self.caches.get(track) else {
            return Vec::new();
        };
        match filter {
            FilterType::LatestGroup => cache.latest_keyframe_group_objects(),
            FilterType::LatestObject => cache.latest_object().into_iter().collect(),
            FilterType::AbsoluteStart {
                start_group,
                start_object,
            } => cache.objects_from(start_group, start_object),
            FilterType::AbsoluteRange {
                start_group,
                start_object,
                end_group,
            } => cache.objects_in_range(start_group, start_object, end_group, None),
        }
    }

    fn notify_namespace_withdrawn(&mut self, namespace: &TrackNamespace, reason: &str) {
        let affected_tracks: Vec<FullTrackName> = self
            .subscriptions
            .keys()
            .filter(|t| t.namespace.starts_with(namespace))
            .cloned()
            .collect();

        for track in affected_tracks {
            if let Some(subs) = self.subscriptions.remove(&track) {
                for sub in subs {
                    if let Some(session) = self.sessions.get_mut(&sub.subscriber) {
                        session.active_subscribe_ids.remove(&sub.subscribe_id);
                        session
                            .outbound_control
                            .push_back(ControlMessage::SubscribeDone(SubscribeDone::new(
                                sub.subscribe_id,
                                0x02,
                                sub.stream_count,
                                reason,
                            )));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::wire::{Announce, ClientSetup, Fetch, Subscribe, Unannounce, Unsubscribe};

    fn setup_session(relay: &mut MoqRelay, id: SessionId, role: Role) {
        relay.add_session(id).unwrap();
        relay
            .handle_control(
                id,
                ControlMessage::ClientSetup(ClientSetup::new(
                    vec![SetupVersion::DRAFT_11, SetupVersion::DRAFT_07],
                    role,
                )),
            )
            .unwrap();
        match relay.poll_outbound_control(id) {
            Some(ControlMessage::ServerSetup(ss)) => {
                assert_eq!(ss.selected_version, SetupVersion::DRAFT_11);
            }
            other => panic!("expected ServerSetup, got {other:?}"),
        }
    }

    #[test]
    fn multi_publisher_multi_subscriber_fanout_and_late_joiner_catchup() {
        let mut relay = MoqRelay::new(RelayConfig::new()).unwrap();
        let pub1 = SessionId(1);
        let pub2 = SessionId(2);
        let sub_live = SessionId(10);
        let sub_late = SessionId(11);

        setup_session(&mut relay, pub1, Role::Publisher);
        setup_session(&mut relay, pub2, Role::Publisher);
        setup_session(&mut relay, sub_live, Role::Subscriber);
        setup_session(&mut relay, sub_late, Role::Subscriber);

        let ns1 = TrackNamespace::from_parts(["live", "room-1"]).unwrap();
        let ns2 = TrackNamespace::from_parts(["live", "room-2"]).unwrap();
        relay
            .handle_control(pub1, ControlMessage::Announce(Announce::new(ns1.clone())))
            .unwrap();
        relay
            .handle_control(pub2, ControlMessage::Announce(Announce::new(ns2.clone())))
            .unwrap();
        assert!(matches!(
            relay.poll_outbound_control(pub1),
            Some(ControlMessage::AnnounceOk(_))
        ));
        assert!(matches!(
            relay.poll_outbound_control(pub2),
            Some(ControlMessage::AnnounceOk(_))
        ));

        let video1 = FullTrackName::new(ns1.clone(), b"video");
        let video2 = FullTrackName::new(ns2, b"video");

        // Live subscriber subscribes to room-1 video with track_alias=42.
        relay
            .handle_control(
                sub_live,
                ControlMessage::Subscribe(
                    Subscribe::new(0, 42, video1.clone()).with_filter(FilterType::LatestGroup),
                ),
            )
            .unwrap();
        assert!(matches!(
            relay.poll_outbound_control(sub_live),
            Some(ControlMessage::SubscribeOk(_))
        ));

        // Publisher 1 publishes GOP 0 (keyframe + 2 deltas) and Publisher 2 publishes GOP 0.
        relay
            .publish_object(
                pub1,
                &video1,
                MoqObject::new(1, 0, 0, 0, 16, Bytes::from_static(b"r1-g0-kf")),
            )
            .unwrap();
        relay
            .publish_object(
                pub1,
                &video1,
                MoqObject::new(1, 0, 0, 1, 16, Bytes::from_static(b"r1-g0-d1")),
            )
            .unwrap();
        relay
            .publish_object(
                pub2,
                &video2,
                MoqObject::new(2, 0, 0, 0, 16, Bytes::from_static(b"r2-g0-kf")),
            )
            .unwrap();

        // sub_live received both room-1 objects rewritten to track_alias=42.
        let o0 = relay.poll_outbound_object(sub_live).unwrap();
        let o1 = relay.poll_outbound_object(sub_live).unwrap();
        assert_eq!(o0.track_alias, 42);
        assert_eq!(o0.payload, Bytes::from_static(b"r1-g0-kf"));
        assert_eq!(o1.track_alias, 42);
        assert_eq!(o1.payload, Bytes::from_static(b"r1-g0-d1"));
        assert!(relay.poll_outbound_object(sub_live).is_none());

        // Late joiner subscribes after GOP 0 was published and immediately receives catch-up!
        relay
            .handle_control(
                sub_late,
                ControlMessage::Subscribe(
                    Subscribe::new(5, 77, video1.clone()).with_filter(FilterType::LatestGroup),
                ),
            )
            .unwrap();
        match relay.poll_outbound_control(sub_late) {
            Some(ControlMessage::SubscribeOk(ok)) => {
                assert_eq!(ok.largest_group_object, Some((0, 1)));
            }
            other => panic!("expected SubscribeOk, got {other:?}"),
        }
        let c0 = relay.poll_outbound_object(sub_late).unwrap();
        let c1 = relay.poll_outbound_object(sub_late).unwrap();
        assert_eq!(c0.track_alias, 77);
        assert_eq!(c0.location(), (0, 0));
        assert_eq!(c1.track_alias, 77);
        assert_eq!(c1.location(), (0, 1));

        // Stats verify fan-out and cache catch-up counters.
        let stats = relay.stats();
        assert_eq!(stats.objects_published, 3);
        assert_eq!(stats.objects_forwarded, 2);
        assert_eq!(stats.objects_delivered_from_cache, 2);

        // Unannounce notifies remaining subscribers with SubscribeDone.
        relay
            .handle_control(pub1, ControlMessage::Unannounce(Unannounce::new(ns1)))
            .unwrap();
        assert!(matches!(
            relay.poll_outbound_control(sub_live),
            Some(ControlMessage::SubscribeDone(_))
        ));
        assert!(matches!(
            relay.poll_outbound_control(sub_late),
            Some(ControlMessage::SubscribeDone(_))
        ));
    }

    #[test]
    fn backpressure_drops_oldest_whole_group_and_respects_priority() {
        // Queue capacity of 3 objects per subscriber.
        let mut relay =
            MoqRelay::new(RelayConfig::new().with_subscriber_queue_capacity(3)).unwrap();
        let pub_id = SessionId(1);
        let sub_id = SessionId(2);
        setup_session(&mut relay, pub_id, Role::Publisher);
        setup_session(&mut relay, sub_id, Role::Subscriber);

        let ns = TrackNamespace::from_parts(["live"]).unwrap();
        relay
            .handle_control(pub_id, ControlMessage::Announce(Announce::new(ns.clone())))
            .unwrap();
        let video = FullTrackName::new(ns.clone(), b"video");
        let audio = FullTrackName::new(ns, b"audio");

        // Audio gets higher priority (10) than video (100).
        relay
            .handle_control(
                sub_id,
                ControlMessage::Subscribe(Subscribe::new(0, 10, audio.clone()).with_priority(10)),
            )
            .unwrap();
        relay
            .handle_control(
                sub_id,
                ControlMessage::Subscribe(
                    Subscribe::new(1, 20, video.clone())
                        .with_priority(100)
                        .with_group_order(GroupOrder::Descending),
                ),
            )
            .unwrap();

        // Fill queue with 2 video objects from group 1 and 1 audio object from group 1.
        relay
            .publish_object(
                pub_id,
                &video,
                MoqObject::new(1, 1, 0, 0, 100, Bytes::from_static(b"v-g1-0")),
            )
            .unwrap();
        relay
            .publish_object(
                pub_id,
                &video,
                MoqObject::new(1, 1, 0, 1, 100, Bytes::from_static(b"v-g1-1")),
            )
            .unwrap();
        relay
            .publish_object(
                pub_id,
                &audio,
                MoqObject::new(2, 1, 0, 0, 10, Bytes::from_static(b"a-g1-0")),
            )
            .unwrap();

        // 4th object triggers backpressure: video group 1 (priority 100, 2 objects) is dropped whole!
        relay
            .publish_object(
                pub_id,
                &video,
                MoqObject::new(1, 2, 0, 0, 100, Bytes::from_static(b"v-g2-0")),
            )
            .unwrap();

        let stats = relay.stats();
        assert_eq!(stats.groups_dropped_backpressure, 1);
        assert_eq!(stats.objects_dropped_backpressure, 2);

        // Polling must deliver higher-priority audio FIRST, then video group 2.
        let first = relay.poll_outbound_object(sub_id).unwrap();
        assert_eq!(first.track_alias, 10);
        assert_eq!(first.payload, Bytes::from_static(b"a-g1-0"));

        let second = relay.poll_outbound_object(sub_id).unwrap();
        assert_eq!(second.track_alias, 20);
        assert_eq!(second.location(), (2, 0));
        assert!(relay.poll_outbound_object(sub_id).is_none());
    }

    #[test]
    fn fetch_and_unsubscribe_flow() {
        let mut relay = MoqRelay::new(RelayConfig::new()).unwrap();
        let pub_id = SessionId(1);
        let sub_id = SessionId(2);
        setup_session(&mut relay, pub_id, Role::Publisher);
        setup_session(&mut relay, sub_id, Role::Subscriber);

        let ns = TrackNamespace::from_parts(["vod"]).unwrap();
        relay
            .handle_control(pub_id, ControlMessage::Announce(Announce::new(ns.clone())))
            .unwrap();
        let track = FullTrackName::new(ns, b"stream");

        for g in 0..3 {
            for o in 0..2 {
                relay
                    .publish_object(
                        pub_id,
                        &track,
                        MoqObject::new(1, g, 0, o, 64, Bytes::from(vec![g as u8, o as u8])),
                    )
                    .unwrap();
            }
        }

        // FETCH range (1, 0) through object < 1 in group 2 -> (1,0), (1,1), (2,0).
        relay
            .handle_control(
                sub_id,
                ControlMessage::Fetch(Fetch::new(10, track.clone(), 1, 0, 2, 1)),
            )
            .unwrap();
        let mut fetched = Vec::new();
        while let Some(obj) = relay.poll_outbound_object(sub_id) {
            fetched.push(obj.location());
        }
        assert_eq!(fetched, vec![(1, 0), (1, 1), (2, 0)]);

        // FETCH with end_object == 0 requests the entire end_group.
        relay
            .handle_control(
                sub_id,
                ControlMessage::Fetch(Fetch::new(12, track.clone(), 1, 0, 2, 0)),
            )
            .unwrap();
        let mut fetched_full = Vec::new();
        while let Some(obj) = relay.poll_outbound_object(sub_id) {
            fetched_full.push(obj.location());
        }
        assert_eq!(fetched_full, vec![(1, 0), (1, 1), (2, 0), (2, 1)]);

        // Subscribe then unsubscribe cleanly.
        relay
            .handle_control(
                sub_id,
                ControlMessage::Subscribe(
                    Subscribe::new(11, 50, track.clone()).with_filter(FilterType::LatestObject),
                ),
            )
            .unwrap();
        relay
            .handle_control(sub_id, ControlMessage::Unsubscribe(Unsubscribe::new(11)))
            .unwrap();
        assert_eq!(relay.stats().active_subscriptions, 0);
    }
}
