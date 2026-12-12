//! Multi-room, multi-publisher SFU routing state (`RoomManager`, `Room`).
//!
//! Organizes independent rooms with arbitrary numbers of simultaneous publishers, selective
//! per-subscriber track subscriptions, active-speaker detection, and multi-track BWE
//! allocation. Pure sans-I/O state machine with zero runtime or I/O dependencies.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use rtci::rtp;
use rtci::rtp::extension::audio_level_extension::AudioLevelExtension;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;

use crate::bwe::{
    BandwidthAllocator, BweAllocatorConfig, TrackAllocation, TrackOffer, TrackPriority,
};
use crate::layers::{Decision, Layer, LayerPolicy, LayerRates, SubscriberLayers};
use crate::rewrite::{CodecRewriter, StreamRewriter};
use crate::speaker::{ActiveSpeakerDetector, SpeakerChange, SpeakerConfig};

/// Unique room identifier.
pub type RoomId = String;
/// Unique participant identifier within a room.
pub type ParticipantId = String;
/// Unique published track identifier within a room.
pub type TrackId = String;

/// Configuration for a [`Room`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RoomConfig {
    /// Simulcast/SVC layer selection policy.
    pub layer_policy: LayerPolicy,
    /// RFC 6464 active-speaker detector configuration.
    pub speaker: SpeakerConfig,
    /// Multi-track bandwidth allocation configuration.
    pub bwe: BweAllocatorConfig,
}

/// Metadata for a track published by a participant in a [`Room`].
#[derive(Debug, Clone)]
pub struct PublishedTrack {
    /// Unique track identifier.
    pub track_id: TrackId,
    /// Owner participant ID.
    pub publisher_id: ParticipantId,
    /// Audio or video.
    pub kind: RtpCodecKind,
    /// RTP clock rate (e.g., `48_000` for Opus, `90_000` for video).
    pub clock_rate: u32,
    /// Codec-specific descriptor rewriter mode for subscribers of this track.
    pub codec_rewriter: CodecRewriter,
    /// Whether the publisher has muted this track.
    pub muted: bool,
}

/// Event produced by room state transitions.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RoomEvent {
    /// A participant joined the room.
    ParticipantJoined {
        /// Room identifier.
        room_id: RoomId,
        /// Joining participant ID.
        participant_id: ParticipantId,
    },
    /// A participant left the room.
    ParticipantLeft {
        /// Room identifier.
        room_id: RoomId,
        /// Leaving participant ID.
        participant_id: ParticipantId,
    },
    /// A track was published.
    TrackPublished {
        /// Room identifier.
        room_id: RoomId,
        /// Publisher ID.
        publisher_id: ParticipantId,
        /// Published track ID.
        track_id: TrackId,
        /// Media kind.
        kind: RtpCodecKind,
    },
    /// A track was unpublished.
    TrackUnpublished {
        /// Room identifier.
        room_id: RoomId,
        /// Publisher ID.
        publisher_id: ParticipantId,
        /// Unpublished track ID.
        track_id: TrackId,
    },
    /// Dominant active speaker changed.
    ActiveSpeakerChanged {
        /// Room identifier.
        room_id: RoomId,
        /// Updated speaker ranking.
        change: SpeakerChange,
    },
}

/// A rewritten RTP packet ready to be sent to a specific subscriber on a specific track.
#[derive(Debug, Clone)]
pub struct ForwardedPacket {
    /// Destination subscriber participant ID.
    pub subscriber_id: ParticipantId,
    /// Source published track ID.
    pub track_id: TrackId,
    /// Rewritten RTP packet.
    pub packet: rtp::Packet,
}

/// A PLI request generated when one or more subscribers need a keyframe for a track layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyframeRequest {
    /// Target publisher participant ID.
    pub publisher_id: ParticipantId,
    /// Target published track ID.
    pub track_id: TrackId,
    /// Target simulcast RID (`""` for single-layer).
    pub rid: String,
}

struct TrackState {
    meta: PublishedTrack,
    rates: LayerRates,
    announced_layers: Option<Vec<Layer>>,
}

struct Subscription {
    track_id: TrackId,
    priority: TrackPriority,
    paused_by_user: bool,
    paused_by_bwe: bool,
    layers: SubscriberLayers,
    rewriter: StreamRewriter,
}

struct ParticipantState {
    published: HashSet<TrackId>,
    subscriptions: HashMap<TrackId, Subscription>,
    bwe_estimate_bps: Option<f64>,
}

/// A single multi-publisher SFU room.
pub struct Room {
    id: RoomId,
    config: RoomConfig,
    participants: HashMap<ParticipantId, ParticipantState>,
    tracks: HashMap<TrackId, TrackState>,
    speaker: ActiveSpeakerDetector,
    allocator: BandwidthAllocator,
    events: Vec<RoomEvent>,
}

impl Room {
    /// Creates a new empty room with `id` and `config`.
    #[must_use]
    pub fn new(id: impl Into<RoomId>, config: RoomConfig) -> Self {
        Self {
            id: id.into(),
            config,
            participants: HashMap::new(),
            tracks: HashMap::new(),
            speaker: ActiveSpeakerDetector::new(config.speaker),
            allocator: BandwidthAllocator::new(config.bwe),
            events: Vec::new(),
        }
    }

    /// Room identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Drains all pending [`RoomEvent`]s.
    pub fn drain_events(&mut self) -> Vec<RoomEvent> {
        std::mem::take(&mut self.events)
    }

    /// Number of participants currently in the room.
    #[must_use]
    pub fn participant_count(&self) -> usize {
        self.participants.len()
    }

    /// Number of currently published tracks in the room.
    #[must_use]
    pub fn track_count(&self) -> usize {
        self.tracks.len()
    }

    /// Current dominant active speaker, if any.
    #[must_use]
    pub fn dominant_speaker(&self) -> Option<&str> {
        self.speaker.dominant()
    }

    /// Adds a participant to the room. Returns `false` if already present.
    pub fn join(&mut self, participant_id: impl Into<ParticipantId>) -> bool {
        let participant_id = participant_id.into();
        if self.participants.contains_key(&participant_id) {
            return false;
        }
        self.participants.insert(
            participant_id.clone(),
            ParticipantState {
                published: HashSet::new(),
                subscriptions: HashMap::new(),
                bwe_estimate_bps: None,
            },
        );
        self.events.push(RoomEvent::ParticipantJoined {
            room_id: self.id.clone(),
            participant_id,
        });
        true
    }

    /// Removes a participant, unpublishing all of their tracks and cancelling subscriptions.
    pub fn leave(&mut self, participant_id: &str, now: Instant) -> bool {
        let Some(state) = self.participants.remove(participant_id) else {
            return false;
        };
        for track_id in state.published {
            self.unpublish_inner(&track_id);
        }
        if let Some(change) = self.speaker.remove(participant_id, now) {
            self.events.push(RoomEvent::ActiveSpeakerChanged {
                room_id: self.id.clone(),
                change,
            });
        }
        self.events.push(RoomEvent::ParticipantLeft {
            room_id: self.id.clone(),
            participant_id: participant_id.to_owned(),
        });
        true
    }

    /// Publishes a track owned by `track.publisher_id`. Auto-joins the publisher if absent.
    pub fn publish_track(&mut self, track: PublishedTrack) {
        if !self.participants.contains_key(&track.publisher_id) {
            self.join(track.publisher_id.clone());
        }
        let track_id = track.track_id.clone();
        let publisher_id = track.publisher_id.clone();
        let kind = track.kind;
        if let Some(p) = self.participants.get_mut(&publisher_id) {
            p.published.insert(track_id.clone());
        }
        self.tracks.insert(
            track_id.clone(),
            TrackState {
                meta: track,
                rates: LayerRates::default(),
                announced_layers: None,
            },
        );
        self.events.push(RoomEvent::TrackPublished {
            room_id: self.id.clone(),
            publisher_id,
            track_id,
            kind,
        });
    }

    /// Unpublishes `track_id` and removes every subscription to it.
    pub fn unpublish_track(&mut self, track_id: &str) -> bool {
        self.unpublish_inner(track_id)
    }

    fn unpublish_inner(&mut self, track_id: &str) -> bool {
        let Some(removed) = self.tracks.remove(track_id) else {
            return false;
        };
        if let Some(p) = self.participants.get_mut(&removed.meta.publisher_id) {
            p.published.remove(track_id);
        }
        for p in self.participants.values_mut() {
            p.subscriptions.remove(track_id);
        }
        self.events.push(RoomEvent::TrackUnpublished {
            room_id: self.id.clone(),
            publisher_id: removed.meta.publisher_id,
            track_id: removed.meta.track_id,
        });
        true
    }

    /// Sets or clears mute state on a published track.
    pub fn set_track_muted(&mut self, track_id: &str, muted: bool) -> bool {
        let Some(track) = self.tracks.get_mut(track_id) else {
            return false;
        };
        track.meta.muted = muted;
        true
    }

    /// Announces explicit simulcast layer bitrates (e.g. from Video Layers Allocation) for a track.
    pub fn set_track_layers(&mut self, track_id: &str, mut layers: Vec<Layer>) -> bool {
        let Some(track) = self.tracks.get_mut(track_id) else {
            return false;
        };
        layers.sort_by(|a, b| a.bitrate_bps.total_cmp(&b.bitrate_bps));
        track.announced_layers = Some(layers);
        true
    }

    /// Subscribes `subscriber_id` to `track_id` with `priority`.
    pub fn subscribe(
        &mut self,
        subscriber_id: &str,
        track_id: &str,
        priority: TrackPriority,
    ) -> bool {
        let Some(track) = self.tracks.get(track_id) else {
            return false;
        };
        let clock_rate = track.meta.clock_rate;
        let codec = track.meta.codec_rewriter;
        let Some(sub) = self.participants.get_mut(subscriber_id) else {
            return false;
        };
        sub.subscriptions.insert(
            track_id.to_owned(),
            Subscription {
                track_id: track_id.to_owned(),
                priority,
                paused_by_user: false,
                paused_by_bwe: false,
                layers: SubscriberLayers::default(),
                rewriter: StreamRewriter::with_codec(clock_rate, codec),
            },
        );
        true
    }

    /// Unsubscribes `subscriber_id` from `track_id`.
    pub fn unsubscribe(&mut self, subscriber_id: &str, track_id: &str) -> bool {
        self.participants
            .get_mut(subscriber_id)
            .is_some_and(|p| p.subscriptions.remove(track_id).is_some())
    }

    /// Pauses or resumes a subscriber's subscription to `track_id`.
    pub fn set_subscription_paused(
        &mut self,
        subscriber_id: &str,
        track_id: &str,
        paused: bool,
    ) -> bool {
        let Some(sub) = self
            .participants
            .get_mut(subscriber_id)
            .and_then(|p| p.subscriptions.get_mut(track_id))
        else {
            return false;
        };
        sub.paused_by_user = paused;
        true
    }

    /// Pins or unpins a manual simulcast RID for a subscriber's subscription.
    pub fn set_subscription_layer(
        &mut self,
        subscriber_id: &str,
        track_id: &str,
        rid: Option<String>,
    ) -> bool {
        let Some(sub) = self
            .participants
            .get_mut(subscriber_id)
            .and_then(|p| p.subscriptions.get_mut(track_id))
        else {
            return false;
        };
        sub.layers.set_manual(rid);
        true
    }

    /// Updates a subscriber's GCC bandwidth estimate (`target_bitrate_bps`) and recomputes
    /// multi-track layer allocations across all of their subscribed video tracks.
    pub fn update_subscriber_bwe(
        &mut self,
        subscriber_id: &str,
        now: Instant,
        estimate_bps: f64,
    ) -> Vec<TrackAllocation> {
        let dominant = self.speaker.dominant().map(str::to_owned);
        let offers: Vec<TrackOffer> = {
            let Some(p) = self.participants.get_mut(subscriber_id) else {
                return Vec::new();
            };
            p.bwe_estimate_bps = Some(estimate_bps);
            p.subscriptions
                .values()
                .filter(|s| !s.paused_by_user)
                .filter_map(|s| {
                    let track = self.tracks.get_mut(&s.track_id)?;
                    if track.meta.kind != RtpCodecKind::Video {
                        return None;
                    }
                    let layers = track_layers(track, now, self.config.layer_policy.window);
                    let mut priority = s.priority;
                    if dominant.as_deref() == Some(track.meta.publisher_id.as_str())
                        && priority == TrackPriority::Normal
                    {
                        priority = TrackPriority::ActiveSpeaker;
                    }
                    Some(TrackOffer {
                        track_id: s.track_id.clone(),
                        priority,
                        layers,
                        manual_rid: s.layers.manual().map(str::to_owned),
                    })
                })
                .collect()
        };

        let allocations = self.allocator.allocate(estimate_bps, &offers);
        if let Some(p) = self.participants.get_mut(subscriber_id) {
            for alloc in &allocations {
                if let Some(sub) = p.subscriptions.get_mut(&alloc.track_id) {
                    sub.paused_by_bwe = alloc.paused;
                    if let Some(track) = self.tracks.get_mut(&alloc.track_id) {
                        let layers = track_layers(track, now, self.config.layer_policy.window);
                        sub.layers.update(
                            now,
                            &layers,
                            if alloc.paused {
                                None
                            } else {
                                Some(
                                    alloc.allocated_bps
                                        / self.config.layer_policy.headroom.max(0.1),
                                )
                            },
                            &self.config.layer_policy,
                        );
                    }
                }
            }
        }
        allocations
    }

    /// Feeds an audio-level extension sample for `participant_id` (RFC 6464).
    pub fn observe_audio_level(
        &mut self,
        participant_id: &str,
        ext: AudioLevelExtension,
        now: Instant,
    ) {
        if let Some(change) = self.speaker.observe(participant_id, ext, now) {
            self.events.push(RoomEvent::ActiveSpeakerChanged {
                room_id: self.id.clone(),
                change,
            });
        }
    }

    /// Routes an inbound RTP packet from `track_id` (`rid` is `""` for non-simulcast) to all
    /// subscribed participants, returning rewritten [`ForwardedPacket`]s and any deduplicated
    /// [`KeyframeRequest`]s.
    pub fn ingest_rtp(
        &mut self,
        now: Instant,
        track_id: &str,
        rid: &str,
        keyframe_start: bool,
        packet: &rtp::Packet,
    ) -> (Vec<ForwardedPacket>, Vec<KeyframeRequest>) {
        let Some(track) = self.tracks.get_mut(track_id) else {
            return (Vec::new(), Vec::new());
        };
        if track.meta.muted {
            return (Vec::new(), Vec::new());
        }
        let kind = track.meta.kind;
        let publisher_id = track.meta.publisher_id.clone();
        track.rates.record(now, rid, packet.payload.len());
        let layers = track_layers(track, now, self.config.layer_policy.window);

        let mut forwarded = Vec::new();
        let mut wanted_rids: HashSet<String> = HashSet::new();
        for (sub_id, participant) in &mut self.participants {
            let Some(sub) = participant.subscriptions.get_mut(track_id) else {
                continue;
            };
            if sub.paused_by_user || sub.paused_by_bwe {
                continue;
            }
            if kind == RtpCodecKind::Audio {
                let mut out = packet.clone();
                if sub.rewriter.source() != Some(packet.header.ssrc) {
                    sub.rewriter.switch(now, &mut out);
                } else if !sub.rewriter.rewrite(now, &mut out) {
                    continue;
                }
                forwarded.push(ForwardedPacket {
                    subscriber_id: sub_id.clone(),
                    track_id: track_id.to_owned(),
                    packet: out,
                });
                continue;
            }

            // Video: ensure target is initialized when layers arrive for the first time.
            if sub.layers.target().is_none() {
                sub.layers.update(
                    now,
                    &layers,
                    participant.bwe_estimate_bps,
                    &self.config.layer_policy,
                );
            }
            match sub.layers.on_packet(rid, keyframe_start) {
                Decision::Switch => {
                    let mut out = packet.clone();
                    sub.rewriter.switch(now, &mut out);
                    forwarded.push(ForwardedPacket {
                        subscriber_id: sub_id.clone(),
                        track_id: track_id.to_owned(),
                        packet: out,
                    });
                }
                Decision::Forward => {
                    let mut out = packet.clone();
                    if sub.rewriter.rewrite(now, &mut out) {
                        forwarded.push(ForwardedPacket {
                            subscriber_id: sub_id.clone(),
                            track_id: track_id.to_owned(),
                            packet: out,
                        });
                    }
                }
                Decision::Drop => {}
            }
            if let Some(target_rid) = sub.layers.keyframe_wanted(now, &self.config.layer_policy) {
                wanted_rids.insert(target_rid);
            }
        }

        let plis = wanted_rids
            .into_iter()
            .map(|r| KeyframeRequest {
                publisher_id: publisher_id.clone(),
                track_id: track_id.to_owned(),
                rid: r,
            })
            .collect();
        (forwarded, plis)
    }

    /// Periodic tick (expires silent active speakers).
    pub fn tick(&mut self, now: Instant) {
        if let Some(change) = self.speaker.tick(now) {
            self.events.push(RoomEvent::ActiveSpeakerChanged {
                room_id: self.id.clone(),
                change,
            });
        }
    }
}

fn track_layers(track: &mut TrackState, now: Instant, window: std::time::Duration) -> Vec<Layer> {
    if let Some(ref announced) = track.announced_layers {
        return announced.clone();
    }
    let mut layers: Vec<Layer> = track
        .rates
        .rates(now, window)
        .into_iter()
        .map(|(rid, bitrate_bps)| Layer { rid, bitrate_bps })
        .collect();
    layers.sort_by(|a, b| a.bitrate_bps.total_cmp(&b.bitrate_bps));
    layers
}

/// Manages multiple independent [`Room`]s.
#[derive(Default)]
pub struct RoomManager {
    default_config: RoomConfig,
    rooms: HashMap<RoomId, Room>,
}

impl RoomManager {
    /// Creates a new manager using `default_config` for newly created rooms.
    #[must_use]
    pub fn new(default_config: RoomConfig) -> Self {
        Self {
            default_config,
            rooms: HashMap::new(),
        }
    }

    /// Gets or creates the room with `room_id`.
    pub fn room_mut(&mut self, room_id: impl Into<RoomId>) -> &mut Room {
        let id = room_id.into();
        let cfg = self.default_config;
        self.rooms
            .entry(id.clone())
            .or_insert_with(|| Room::new(id, cfg))
    }

    /// Borrows an existing room by ID.
    #[must_use]
    pub fn room(&self, room_id: &str) -> Option<&Room> {
        self.rooms.get(room_id)
    }

    /// Removes an empty or finished room.
    pub fn remove_room(&mut self, room_id: &str) -> Option<Room> {
        self.rooms.remove(room_id)
    }

    /// Lists all active room IDs.
    #[must_use]
    pub fn room_ids(&self) -> Vec<&str> {
        self.rooms.keys().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn multi_publisher_room_selective_subscription_and_bwe_allocation() {
        let t0 = Instant::now();
        let mut mgr = RoomManager::new(RoomConfig::default());
        let room = mgr.room_mut("standup");

        room.join("alice");
        room.join("bob");
        room.join("carol");

        room.publish_track(PublishedTrack {
            track_id: "alice-vid".into(),
            publisher_id: "alice".into(),
            kind: RtpCodecKind::Video,
            clock_rate: 90_000,
            codec_rewriter: CodecRewriter::None,
            muted: false,
        });
        room.publish_track(PublishedTrack {
            track_id: "bob-vid".into(),
            publisher_id: "bob".into(),
            kind: RtpCodecKind::Video,
            clock_rate: 90_000,
            codec_rewriter: CodecRewriter::None,
            muted: false,
        });

        let layers = vec![
            Layer {
                rid: "q".into(),
                bitrate_bps: 150_000.0,
            },
            Layer {
                rid: "f".into(),
                bitrate_bps: 1_200_000.0,
            },
        ];
        room.set_track_layers("alice-vid", layers.clone());
        room.set_track_layers("bob-vid", layers);

        assert!(room.subscribe("carol", "alice-vid", TrackPriority::Pinned));
        assert!(room.subscribe("carol", "bob-vid", TrackPriority::Background));

        // Tight BWE pauses bob-vid while keeping pinned alice-vid on "q".
        let allocs = room.update_subscriber_bwe("carol", t0, 260_000.0);
        let alice_alloc = allocs.iter().find(|a| a.track_id == "alice-vid").unwrap();
        let bob_alloc = allocs.iter().find(|a| a.track_id == "bob-vid").unwrap();
        assert_eq!(alice_alloc.selected_rid.as_deref(), Some("q"));
        assert!(bob_alloc.paused);

        let pkt = rtp::Packet {
            header: rtp::header::Header {
                ssrc: 1001,
                sequence_number: 1,
                timestamp: 3000,
                ..Default::default()
            },
            payload: Bytes::from_static(&[1, 2, 3, 4]),
        };
        let (fwd, _) = room.ingest_rtp(t0, "alice-vid", "q", true, &pkt);
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].subscriber_id, "carol");

        // Bob's paused video is not forwarded to Carol.
        let (fwd_bob, _) = room.ingest_rtp(t0, "bob-vid", "q", true, &pkt);
        assert!(fwd_bob.is_empty());
    }
}
