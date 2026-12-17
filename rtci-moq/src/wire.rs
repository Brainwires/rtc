//! IETF Media over QUIC Transport (`draft-ietf-moq-transport`) wire codec.
//!
//! Implements deterministic, bounds-checked encoding and decoding for:
//!
//! * **Control stream messages** (`[type: varint][length: varint][body]`), including
//!   [`ClientSetup`], [`ServerSetup`], [`Announce`], [`AnnounceOk`], [`AnnounceError`],
//!   [`Unannounce`], [`Subscribe`], [`SubscribeOk`], [`SubscribeError`], [`Unsubscribe`],
//!   [`SubscribeDone`], [`Fetch`], [`GoAway`], and [`MaxSubscribeId`].
//! * **Subgroup data stream framing** ([`SubgroupHeader`] + [`ObjectHeader`] + payload)
//!   and **Object datagram framing** ([`MoqObject::encode_datagram`] / [`MoqObject::decode_datagram`]).
//!
//! Every decoder validates declared lengths, UTF-8 validity, namespace tuple bounds, and
//! maximum payload sizes so untrusted peer bytes never cause panics or unbounded allocations.

use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;

use crate::error::{MoqError, Result};
use crate::varint::{
    decode_bytes, decode_u8_cursor, decode_varint_cursor, encode_bytes, encode_varint,
};

/// Wire message type codes from `draft-ietf-moq-transport`.
pub mod message_type {
    /// `CLIENT_SETUP` control message type.
    pub const CLIENT_SETUP: u64 = 0x40;
    /// `SERVER_SETUP` control message type.
    pub const SERVER_SETUP: u64 = 0x41;
    /// `SUBSCRIBE` control message type.
    pub const SUBSCRIBE: u64 = 0x03;
    /// `SUBSCRIBE_OK` control message type.
    pub const SUBSCRIBE_OK: u64 = 0x04;
    /// `SUBSCRIBE_ERROR` control message type.
    pub const SUBSCRIBE_ERROR: u64 = 0x05;
    /// `ANNOUNCE` control message type.
    pub const ANNOUNCE: u64 = 0x06;
    /// `ANNOUNCE_OK` control message type.
    pub const ANNOUNCE_OK: u64 = 0x07;
    /// `ANNOUNCE_ERROR` control message type.
    pub const ANNOUNCE_ERROR: u64 = 0x08;
    /// `UNANNOUNCE` control message type.
    pub const UNANNOUNCE: u64 = 0x09;
    /// `UNSUBSCRIBE` control message type.
    pub const UNSUBSCRIBE: u64 = 0x0A;
    /// `SUBSCRIBE_DONE` control message type.
    pub const SUBSCRIBE_DONE: u64 = 0x0B;
    /// `GOAWAY` control message type.
    pub const GOAWAY: u64 = 0x10;
    /// `MAX_SUBSCRIBE_ID` control message type.
    pub const MAX_SUBSCRIBE_ID: u64 = 0x15;
    /// `FETCH` control message type.
    pub const FETCH: u64 = 0x16;
}

/// Wire data stream and datagram header type codes.
pub mod stream_type {
    /// Unidirectional `OBJECT_DATAGRAM` payload type.
    pub const OBJECT_DATAGRAM: u64 = 0x01;
    /// Unidirectional `OBJECT_DATAGRAM_STATUS` (zero-length payload with explicit status).
    pub const OBJECT_DATAGRAM_STATUS: u64 = 0x02;
    /// Unidirectional `SUBGROUP_HEADER` stream type.
    pub const SUBGROUP_HEADER: u64 = 0x04;
}

/// Setup parameter identifiers.
pub mod setup_param {
    /// Endpoint role (`Publisher`, `Subscriber`, or `PubSub`).
    pub const ROLE: u64 = 0x00;
    /// Optional WebTransport/QUIC URI path (client setup only).
    pub const PATH: u64 = 0x01;
    /// Maximum subscribe identifier the sender will accept.
    pub const MAX_SUBSCRIBE_ID: u64 = 0x02;
}

/// Maximum number of tuple elements in a [`TrackNamespace`] (per `draft-ietf-moq-transport`).
pub const MAX_NAMESPACE_TUPLE_ELEMENTS: usize = 32;

/// Maximum single byte-string length in control messages (256 KiB).
pub const MAX_CONTROL_FIELD_BYTES: usize = 256 * 1024;

/// Maximum encoded control message body length accepted by [`ControlMessage::decode`] (1 MiB).
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum number of parameters accepted in a single message.
pub const MAX_PARAMETERS: usize = 64;

/// Maximum object payload accepted by default decoders (16 MiB).
pub const MAX_OBJECT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// MoQ Transport draft version identifier negotiated in `CLIENT_SETUP` / `SERVER_SETUP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SetupVersion(pub u64);

impl SetupVersion {
    /// `draft-ietf-moq-transport-07`.
    pub const DRAFT_07: Self = Self(0xff00_0007);
    /// `draft-ietf-moq-transport-08`.
    pub const DRAFT_08: Self = Self(0xff00_0008);
    /// `draft-ietf-moq-transport-10`.
    pub const DRAFT_10: Self = Self(0xff00_000a);
    /// `draft-ietf-moq-transport-11`.
    pub const DRAFT_11: Self = Self(0xff00_000b);

    /// Returns the raw numeric version code.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SetupVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08x}", self.0)
    }
}

/// Endpoint role advertised during MoQ Transport setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Role {
    /// Endpoint only publishes tracks.
    Publisher = 0x01,
    /// Endpoint only subscribes to tracks.
    Subscriber = 0x02,
    /// Endpoint acts as both publisher and subscriber (e.g., a relay or bidirectional peer).
    PubSub = 0x03,
}

impl Role {
    /// Converts a wire integer into a [`Role`].
    pub fn from_u64(raw: u64) -> Result<Self> {
        match raw {
            0x01 => Ok(Self::Publisher),
            0x02 => Ok(Self::Subscriber),
            0x03 => Ok(Self::PubSub),
            other => Err(MoqError::InvalidRole(other)),
        }
    }

    /// Returns the wire integer representation.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    /// Returns `true` if this role permits publishing tracks.
    #[must_use]
    pub const fn can_publish(self) -> bool {
        matches!(self, Self::Publisher | Self::PubSub)
    }

    /// Returns `true` if this role permits subscribing to tracks.
    #[must_use]
    pub const fn can_subscribe(self) -> bool {
        matches!(self, Self::Subscriber | Self::PubSub)
    }
}

/// Tuple of opaque byte slices naming a MoQ track namespace (1..=32 elements).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TrackNamespace {
    elements: Vec<Vec<u8>>,
}

impl TrackNamespace {
    /// Creates a new [`TrackNamespace`] from raw byte tuple elements.
    ///
    /// Returns [`MoqError::InvalidNamespace`] if `elements` is empty or exceeds
    /// [`MAX_NAMESPACE_TUPLE_ELEMENTS`].
    pub fn new(elements: Vec<Vec<u8>>) -> Result<Self> {
        if elements.is_empty() {
            return Err(MoqError::InvalidNamespace(
                "track namespace must contain at least one element",
            ));
        }
        if elements.len() > MAX_NAMESPACE_TUPLE_ELEMENTS {
            return Err(MoqError::InvalidNamespace(
                "track namespace exceeds maximum of 32 tuple elements",
            ));
        }
        Ok(Self { elements })
    }

    /// Creates a [`TrackNamespace`] from UTF-8 string parts (e.g., `["live", "room-42"]`).
    pub fn from_parts<I, S>(parts: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let elements = parts.into_iter().map(|s| s.as_ref().to_vec()).collect();
        Self::new(elements)
    }

    /// Returns the tuple elements of this namespace.
    #[must_use]
    pub fn elements(&self) -> &[Vec<u8>] {
        &self.elements
    }

    /// Returns `true` if `self` begins with every tuple element of `prefix`.
    #[must_use]
    pub fn starts_with(&self, prefix: &Self) -> bool {
        self.elements.len() >= prefix.elements.len()
            && self
                .elements
                .iter()
                .zip(prefix.elements.iter())
                .all(|(a, b)| a == b)
    }

    /// Encodes the namespace tuple as `[count: varint]([len: varint][bytes])*`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        encode_varint(self.elements.len() as u64, out)?;
        for elem in &self.elements {
            encode_bytes(elem, out)?;
        }
        Ok(())
    }

    /// Decodes a namespace tuple from `cursor`.
    pub fn decode(cursor: &mut &[u8]) -> Result<Self> {
        let count_u64 = decode_varint_cursor(cursor)?;
        let count = usize::try_from(count_u64).map_err(|_| {
            MoqError::InvalidNamespace("track namespace element count overflows usize")
        })?;
        if count == 0 {
            return Err(MoqError::InvalidNamespace(
                "track namespace must contain at least one element",
            ));
        }
        if count > MAX_NAMESPACE_TUPLE_ELEMENTS {
            return Err(MoqError::InvalidNamespace(
                "track namespace exceeds maximum of 32 tuple elements",
            ));
        }
        let mut elements = Vec::with_capacity(count);
        for _ in 0..count {
            let elem = decode_bytes(cursor, MAX_CONTROL_FIELD_BYTES)?;
            elements.push(elem.to_vec());
        }
        Ok(Self { elements })
    }
}

impl fmt::Display for TrackNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, elem) in self.elements.iter().enumerate() {
            if idx > 0 {
                f.write_str("/")?;
            }
            match std::str::from_utf8(elem) {
                Ok(s) => f.write_str(s)?,
                Err(_) => {
                    f.write_str("0x")?;
                    for b in elem {
                        write!(f, "{b:02x}")?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Full track identifier combining a [`TrackNamespace`] and an opaque track name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FullTrackName {
    /// Track namespace tuple.
    pub namespace: TrackNamespace,
    /// Opaque track name bytes (commonly UTF-8 such as `"video"` or `"audio"`).
    pub name: Vec<u8>,
}

impl FullTrackName {
    /// Constructs a new [`FullTrackName`].
    #[must_use]
    pub fn new(namespace: TrackNamespace, name: impl Into<Vec<u8>>) -> Self {
        Self {
            namespace,
            name: name.into(),
        }
    }

    /// Convenience constructor taking namespace string segments and a track name.
    pub fn from_str_parts<I, S>(namespace_parts: I, name: impl AsRef<[u8]>) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        Ok(Self {
            namespace: TrackNamespace::from_parts(namespace_parts)?,
            name: name.as_ref().to_vec(),
        })
    }

    /// Encodes `namespace` followed by length-prefixed `name`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        self.namespace.encode(out)?;
        encode_bytes(&self.name, out)
    }

    /// Decodes a [`FullTrackName`] from `cursor`.
    pub fn decode(cursor: &mut &[u8]) -> Result<Self> {
        let namespace = TrackNamespace::decode(cursor)?;
        let name = decode_bytes(cursor, MAX_CONTROL_FIELD_BYTES)?.to_vec();
        Ok(Self { namespace, name })
    }
}

impl fmt::Display for FullTrackName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.namespace)?;
        match std::str::from_utf8(&self.name) {
            Ok(s) => f.write_str(s),
            Err(_) => {
                f.write_str("0x")?;
                for b in &self.name {
                    write!(f, "{b:02x}")?;
                }
                Ok(())
            }
        }
    }
}

/// Generic key-value setup parameter carried in `CLIENT_SETUP` or `SERVER_SETUP`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetupParameter {
    /// Parameter type identifier.
    pub id: u64,
    /// Raw parameter value bytes.
    pub value: Vec<u8>,
}

impl SetupParameter {
    /// Creates a new setup parameter.
    #[must_use]
    pub fn new(id: u64, value: impl Into<Vec<u8>>) -> Self {
        Self {
            id,
            value: value.into(),
        }
    }
}

/// Version-specific key-value parameter carried on `SUBSCRIBE`, `ANNOUNCE`, `FETCH`, etc.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionSpecificParameter {
    /// Parameter type identifier (e.g., `0x02` for Authorization Info).
    pub id: u64,
    /// Raw parameter value bytes.
    pub value: Vec<u8>,
}

impl VersionSpecificParameter {
    /// Creates a new version-specific parameter.
    #[must_use]
    pub fn new(id: u64, value: impl Into<Vec<u8>>) -> Self {
        Self {
            id,
            value: value.into(),
        }
    }
}

/// Group delivery order requested by a subscriber or chosen by a publisher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GroupOrder {
    /// Preserve the publisher's default delivery order (`0x00`).
    Original = 0x00,
    /// Deliver older groups first (`0x01`, ascending group ID).
    Ascending = 0x01,
    /// Deliver newer groups first (`0x02`, descending group ID — lowest latency).
    Descending = 0x02,
}

impl GroupOrder {
    /// Converts a wire byte into a [`GroupOrder`].
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0x00 => Ok(Self::Original),
            0x01 => Ok(Self::Ascending),
            0x02 => Ok(Self::Descending),
            other => Err(MoqError::InvalidGroupOrder(other)),
        }
    }

    /// Returns the wire byte representation.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Subscription starting point / range filter in `SUBSCRIBE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FilterType {
    /// Catch up from the beginning of the latest available group (`0x01`).
    LatestGroup,
    /// Start at the latest published object (`0x02`).
    LatestObject,
    /// Start at an explicit `(start_group, start_object)` and continue live (`0x03`).
    AbsoluteStart {
        /// First group identifier to deliver.
        start_group: u64,
        /// First object identifier within `start_group` to deliver.
        start_object: u64,
    },
    /// Deliver a bounded inclusive range starting at `(start_group, start_object)` through `end_group` (`0x04`).
    AbsoluteRange {
        /// First group identifier to deliver.
        start_group: u64,
        /// First object identifier within `start_group`.
        start_object: u64,
        /// Final group identifier (inclusive).
        end_group: u64,
    },
}

impl FilterType {
    /// Returns `true` if an object at `(group_id, object_id)` falls within this filter's live range.
    #[must_use]
    pub fn matches_live(&self, group_id: u64, object_id: u64) -> bool {
        match *self {
            Self::LatestGroup | Self::LatestObject => true,
            Self::AbsoluteStart {
                start_group,
                start_object,
            } => (group_id, object_id) >= (start_group, start_object),
            Self::AbsoluteRange {
                start_group,
                start_object,
                end_group,
            } => (group_id, object_id) >= (start_group, start_object) && group_id <= end_group,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match *self {
            Self::LatestGroup => {
                encode_varint(0x01, out)?;
            }
            Self::LatestObject => {
                encode_varint(0x02, out)?;
            }
            Self::AbsoluteStart {
                start_group,
                start_object,
            } => {
                encode_varint(0x03, out)?;
                encode_varint(start_group, out)?;
                encode_varint(start_object, out)?;
            }
            Self::AbsoluteRange {
                start_group,
                start_object,
                end_group,
            } => {
                encode_varint(0x04, out)?;
                encode_varint(start_group, out)?;
                encode_varint(start_object, out)?;
                encode_varint(end_group, out)?;
            }
        }
        Ok(())
    }

    fn decode(cursor: &mut &[u8]) -> Result<Self> {
        match decode_varint_cursor(cursor)? {
            0x01 => Ok(Self::LatestGroup),
            0x02 => Ok(Self::LatestObject),
            0x03 => {
                let start_group = decode_varint_cursor(cursor)?;
                let start_object = decode_varint_cursor(cursor)?;
                Ok(Self::AbsoluteStart {
                    start_group,
                    start_object,
                })
            }
            0x04 => {
                let start_group = decode_varint_cursor(cursor)?;
                let start_object = decode_varint_cursor(cursor)?;
                let end_group = decode_varint_cursor(cursor)?;
                Ok(Self::AbsoluteRange {
                    start_group,
                    start_object,
                    end_group,
                })
            }
            other => Err(MoqError::InvalidFilterType(other)),
        }
    }
}

/// Object status indicator for MoQ data streams and datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObjectStatus {
    /// Normal media object carrying payload bytes (`0x00`).
    Normal = 0x00,
    /// Object ID does not exist within the group (`0x01`).
    ObjectDoesNotExist = 0x01,
    /// Group ID does not exist (`0x02`).
    GroupDoesNotExist = 0x02,
    /// No further objects exist in this group (`0x03`).
    EndOfGroup = 0x03,
    /// No further objects or groups exist in this track (`0x04`).
    EndOfTrackAndGroup = 0x04,
}

impl ObjectStatus {
    /// Converts a wire integer into an [`ObjectStatus`].
    pub fn from_u64(raw: u64) -> Result<Self> {
        match raw {
            0x00 => Ok(Self::Normal),
            0x01 => Ok(Self::ObjectDoesNotExist),
            0x02 => Ok(Self::GroupDoesNotExist),
            0x03 => Ok(Self::EndOfGroup),
            0x04 => Ok(Self::EndOfTrackAndGroup),
            other => Err(MoqError::InvalidObjectStatus(other)),
        }
    }

    /// Returns the wire integer value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

/// `CLIENT_SETUP` control message (`0x40`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientSetup {
    /// MoQT draft versions offered by the client in preference order.
    pub supported_versions: Vec<SetupVersion>,
    /// Client endpoint role.
    pub role: Role,
    /// Optional URI path when connecting over raw QUIC.
    pub path: Option<String>,
    /// Optional `MAX_SUBSCRIBE_ID` parameter advertised by the client.
    pub max_subscribe_id: Option<u64>,
    /// Any additional extension setup parameters.
    pub extra_params: Vec<SetupParameter>,
}

impl ClientSetup {
    /// Creates a new `CLIENT_SETUP` message.
    #[must_use]
    pub fn new(supported_versions: Vec<SetupVersion>, role: Role) -> Self {
        Self {
            supported_versions,
            role,
            path: None,
            max_subscribe_id: None,
            extra_params: Vec::new(),
        }
    }

    /// Sets the optional QUIC URI path parameter.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Sets the `MAX_SUBSCRIBE_ID` setup parameter.
    #[must_use]
    pub fn with_max_subscribe_id(mut self, max_subscribe_id: u64) -> Self {
        self.max_subscribe_id = Some(max_subscribe_id);
        self
    }

    /// Appends an additional setup parameter.
    #[must_use]
    pub fn with_extra_param(mut self, param: SetupParameter) -> Self {
        self.extra_params.push(param);
        self
    }
}

/// `SERVER_SETUP` control message (`0x41`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerSetup {
    /// Draft version selected by the server from the client's offered list.
    pub selected_version: SetupVersion,
    /// Server endpoint role.
    pub role: Role,
    /// Optional `MAX_SUBSCRIBE_ID` parameter advertised by the server.
    pub max_subscribe_id: Option<u64>,
    /// Any additional extension setup parameters.
    pub extra_params: Vec<SetupParameter>,
}

impl ServerSetup {
    /// Creates a new `SERVER_SETUP` message.
    #[must_use]
    pub fn new(selected_version: SetupVersion, role: Role) -> Self {
        Self {
            selected_version,
            role,
            max_subscribe_id: None,
            extra_params: Vec::new(),
        }
    }

    /// Sets the `MAX_SUBSCRIBE_ID` setup parameter.
    #[must_use]
    pub fn with_max_subscribe_id(mut self, max_subscribe_id: u64) -> Self {
        self.max_subscribe_id = Some(max_subscribe_id);
        self
    }

    /// Appends an additional setup parameter.
    #[must_use]
    pub fn with_extra_param(mut self, param: SetupParameter) -> Self {
        self.extra_params.push(param);
        self
    }
}

/// `ANNOUNCE` control message (`0x06`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Announce {
    /// Track namespace being announced by the publisher.
    pub namespace: TrackNamespace,
    /// Optional version-specific parameters (such as authorization tokens).
    pub params: Vec<VersionSpecificParameter>,
}

impl Announce {
    /// Creates a new `ANNOUNCE` message for `namespace`.
    #[must_use]
    pub fn new(namespace: TrackNamespace) -> Self {
        Self {
            namespace,
            params: Vec::new(),
        }
    }

    /// Appends a version-specific parameter.
    #[must_use]
    pub fn with_param(mut self, param: VersionSpecificParameter) -> Self {
        self.params.push(param);
        self
    }
}

/// `ANNOUNCE_OK` control message (`0x07`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnnounceOk {
    /// Namespace acknowledged by the peer.
    pub namespace: TrackNamespace,
}

impl AnnounceOk {
    /// Creates a new `ANNOUNCE_OK` message.
    #[must_use]
    pub fn new(namespace: TrackNamespace) -> Self {
        Self { namespace }
    }
}

/// `ANNOUNCE_ERROR` control message (`0x08`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnnounceError {
    /// Namespace that was rejected.
    pub namespace: TrackNamespace,
    /// Protocol or application error code.
    pub error_code: u64,
    /// Human-readable UTF-8 diagnostic phrase.
    pub reason_phrase: String,
}

impl AnnounceError {
    /// Creates a new `ANNOUNCE_ERROR` message.
    #[must_use]
    pub fn new(
        namespace: TrackNamespace,
        error_code: u64,
        reason_phrase: impl Into<String>,
    ) -> Self {
        Self {
            namespace,
            error_code,
            reason_phrase: reason_phrase.into(),
        }
    }
}

/// `UNANNOUNCE` control message (`0x09`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unannounce {
    /// Namespace being withdrawn by the publisher.
    pub namespace: TrackNamespace,
}

impl Unannounce {
    /// Creates a new `UNANNOUNCE` message.
    #[must_use]
    pub fn new(namespace: TrackNamespace) -> Self {
        Self { namespace }
    }
}

/// `SUBSCRIBE` control message (`0x03`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Subscribe {
    /// Unique subscription identifier assigned by the subscriber.
    pub subscribe_id: u64,
    /// Track alias chosen by the subscriber for data stream headers.
    pub track_alias: u64,
    /// Full track name being subscribed to.
    pub track: FullTrackName,
    /// Subscriber priority (`0` = highest priority, `255` = lowest).
    pub subscriber_priority: u8,
    /// Requested group delivery order.
    pub group_order: GroupOrder,
    /// Starting position / range filter.
    pub filter: FilterType,
    /// Optional version-specific parameters.
    pub params: Vec<VersionSpecificParameter>,
}

impl Subscribe {
    /// Creates a new `SUBSCRIBE` request with default priority (`128`) and [`GroupOrder::Original`].
    #[must_use]
    pub fn new(subscribe_id: u64, track_alias: u64, track: FullTrackName) -> Self {
        Self {
            subscribe_id,
            track_alias,
            track,
            subscriber_priority: 128,
            group_order: GroupOrder::Original,
            filter: FilterType::LatestGroup,
            params: Vec::new(),
        }
    }

    /// Sets the subscriber priority (`0` = highest, `255` = lowest).
    #[must_use]
    pub fn with_priority(mut self, priority: u8) -> Self {
        self.subscriber_priority = priority;
        self
    }

    /// Sets the requested [`GroupOrder`].
    #[must_use]
    pub fn with_group_order(mut self, group_order: GroupOrder) -> Self {
        self.group_order = group_order;
        self
    }

    /// Sets the [`FilterType`] for catch-up and live matching.
    #[must_use]
    pub fn with_filter(mut self, filter: FilterType) -> Self {
        self.filter = filter;
        self
    }

    /// Appends a version-specific parameter.
    #[must_use]
    pub fn with_param(mut self, param: VersionSpecificParameter) -> Self {
        self.params.push(param);
        self
    }
}

/// `SUBSCRIBE_OK` control message (`0x04`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscribeOk {
    /// Subscription identifier being acknowledged.
    pub subscribe_id: u64,
    /// Subscription lifetime in milliseconds (`0` = no expiry).
    pub expires_ms: u64,
    /// Effective group delivery order.
    pub group_order: GroupOrder,
    /// Largest `(group_id, object_id)` known to the publisher/relay when content exists.
    pub largest_group_object: Option<(u64, u64)>,
    /// Optional version-specific parameters.
    pub params: Vec<VersionSpecificParameter>,
}

impl SubscribeOk {
    /// Creates a new `SUBSCRIBE_OK` message.
    #[must_use]
    pub fn new(subscribe_id: u64, expires_ms: u64, group_order: GroupOrder) -> Self {
        Self {
            subscribe_id,
            expires_ms,
            group_order,
            largest_group_object: None,
            params: Vec::new(),
        }
    }

    /// Attaches the largest known `(group_id, object_id)` to the response.
    #[must_use]
    pub fn with_largest(mut self, group_id: u64, object_id: u64) -> Self {
        self.largest_group_object = Some((group_id, object_id));
        self
    }

    /// Appends a version-specific parameter.
    #[must_use]
    pub fn with_param(mut self, param: VersionSpecificParameter) -> Self {
        self.params.push(param);
        self
    }
}

/// `SUBSCRIBE_ERROR` control message (`0x05`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscribeError {
    /// Subscription identifier that failed.
    pub subscribe_id: u64,
    /// Protocol or application error code.
    pub error_code: u64,
    /// Human-readable UTF-8 diagnostic phrase.
    pub reason_phrase: String,
    /// Track alias from the rejected request.
    pub track_alias: u64,
}

impl SubscribeError {
    /// Creates a new `SUBSCRIBE_ERROR` message.
    #[must_use]
    pub fn new(
        subscribe_id: u64,
        error_code: u64,
        reason_phrase: impl Into<String>,
        track_alias: u64,
    ) -> Self {
        Self {
            subscribe_id,
            error_code,
            reason_phrase: reason_phrase.into(),
            track_alias,
        }
    }
}

/// `UNSUBSCRIBE` control message (`0x0A`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unsubscribe {
    /// Subscription identifier to cancel.
    pub subscribe_id: u64,
}

impl Unsubscribe {
    /// Creates a new `UNSUBSCRIBE` message.
    #[must_use]
    pub fn new(subscribe_id: u64) -> Self {
        Self { subscribe_id }
    }
}

/// `SUBSCRIBE_DONE` control message (`0x0B`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscribeDone {
    /// Subscription identifier being terminated.
    pub subscribe_id: u64,
    /// Completion status code (e.g., `0x00` = unsubscribed, `0x02` = track ended).
    pub status_code: u64,
    /// Total number of unidirectional data streams opened for this subscription.
    pub stream_count: u64,
    /// Human-readable UTF-8 reason phrase.
    pub reason_phrase: String,
}

impl SubscribeDone {
    /// Creates a new `SUBSCRIBE_DONE` message.
    #[must_use]
    pub fn new(
        subscribe_id: u64,
        status_code: u64,
        stream_count: u64,
        reason_phrase: impl Into<String>,
    ) -> Self {
        Self {
            subscribe_id,
            status_code,
            stream_count,
            reason_phrase: reason_phrase.into(),
        }
    }
}

/// `FETCH` control message (`0x16`) requesting historical objects from cache/origin.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Fetch {
    /// Request identifier (shared ID space with `subscribe_id`).
    pub subscribe_id: u64,
    /// Track to fetch objects from.
    pub track: FullTrackName,
    /// Subscriber priority (`0` = highest, `255` = lowest).
    pub subscriber_priority: u8,
    /// Requested group delivery order.
    pub group_order: GroupOrder,
    /// Starting group identifier (inclusive).
    pub start_group: u64,
    /// Starting object identifier within `start_group` (inclusive).
    pub start_object: u64,
    /// Ending group identifier (inclusive).
    pub end_group: u64,
    /// Ending object identifier within `end_group` per `draft-ietf-moq-transport`:
    /// `0` requests the entire `end_group`; a non-zero value `N` requests objects with
    /// `object_id < N` (i.e., `0..=N - 1`).
    pub end_object: u64,
    /// Optional version-specific parameters.
    pub params: Vec<VersionSpecificParameter>,
}

impl Fetch {
    /// Creates a new `FETCH` request for the inclusive range `(start_group, start_object)..=(end_group, end_object)`.
    #[must_use]
    pub fn new(
        subscribe_id: u64,
        track: FullTrackName,
        start_group: u64,
        start_object: u64,
        end_group: u64,
        end_object: u64,
    ) -> Self {
        Self {
            subscribe_id,
            track,
            subscriber_priority: 128,
            group_order: GroupOrder::Ascending,
            start_group,
            start_object,
            end_group,
            end_object,
            params: Vec::new(),
        }
    }

    /// Sets the subscriber priority.
    #[must_use]
    pub fn with_priority(mut self, priority: u8) -> Self {
        self.subscriber_priority = priority;
        self
    }

    /// Sets the requested [`GroupOrder`].
    #[must_use]
    pub fn with_group_order(mut self, group_order: GroupOrder) -> Self {
        self.group_order = group_order;
        self
    }

    /// Appends a version-specific parameter.
    #[must_use]
    pub fn with_param(mut self, param: VersionSpecificParameter) -> Self {
        self.params.push(param);
        self
    }
}

/// `GOAWAY` control message (`0x10`) signaling graceful session migration/drain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GoAway {
    /// Optional URI of the replacement MoQ relay/server (empty if none).
    pub new_session_uri: String,
}

impl GoAway {
    /// Creates a new `GOAWAY` message.
    #[must_use]
    pub fn new(new_session_uri: impl Into<String>) -> Self {
        Self {
            new_session_uri: new_session_uri.into(),
        }
    }
}

/// `MAX_SUBSCRIBE_ID` control message (`0x15`) raising the peer's subscription ID credit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MaxSubscribeId {
    /// New maximum subscribe identifier allowed.
    pub subscribe_id: u64,
}

impl MaxSubscribeId {
    /// Creates a new `MAX_SUBSCRIBE_ID` message.
    #[must_use]
    pub fn new(subscribe_id: u64) -> Self {
        Self { subscribe_id }
    }
}

/// All MoQ Transport control stream messages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ControlMessage {
    /// Client session handshake (`0x40`).
    ClientSetup(ClientSetup),
    /// Server session handshake (`0x41`).
    ServerSetup(ServerSetup),
    /// Subscribe to a live or cached track (`0x03`).
    Subscribe(Subscribe),
    /// Positive acknowledgement for `SUBSCRIBE` (`0x04`).
    SubscribeOk(SubscribeOk),
    /// Negative acknowledgement for `SUBSCRIBE` (`0x05`).
    SubscribeError(SubscribeError),
    /// Announce availability of a track namespace (`0x06`).
    Announce(Announce),
    /// Positive acknowledgement for `ANNOUNCE` (`0x07`).
    AnnounceOk(AnnounceOk),
    /// Negative acknowledgement for `ANNOUNCE` (`0x08`).
    AnnounceError(AnnounceError),
    /// Withdraw a previously announced track namespace (`0x09`).
    Unannounce(Unannounce),
    /// Cancel an active subscription (`0x0A`).
    Unsubscribe(Unsubscribe),
    /// Notify subscriber that a subscription has terminated (`0x0B`).
    SubscribeDone(SubscribeDone),
    /// Fetch a historical range of objects (`0x16`).
    Fetch(Fetch),
    /// Graceful session drain/redirect (`0x10`).
    GoAway(GoAway),
    /// Flow-control update for maximum subscribe ID (`0x15`).
    MaxSubscribeId(MaxSubscribeId),
}

impl ControlMessage {
    /// Returns the wire message type identifier for this control message.
    #[must_use]
    pub const fn message_type(&self) -> u64 {
        match self {
            Self::ClientSetup(_) => message_type::CLIENT_SETUP,
            Self::ServerSetup(_) => message_type::SERVER_SETUP,
            Self::Subscribe(_) => message_type::SUBSCRIBE,
            Self::SubscribeOk(_) => message_type::SUBSCRIBE_OK,
            Self::SubscribeError(_) => message_type::SUBSCRIBE_ERROR,
            Self::Announce(_) => message_type::ANNOUNCE,
            Self::AnnounceOk(_) => message_type::ANNOUNCE_OK,
            Self::AnnounceError(_) => message_type::ANNOUNCE_ERROR,
            Self::Unannounce(_) => message_type::UNANNOUNCE,
            Self::Unsubscribe(_) => message_type::UNSUBSCRIBE,
            Self::SubscribeDone(_) => message_type::SUBSCRIBE_DONE,
            Self::Fetch(_) => message_type::FETCH,
            Self::GoAway(_) => message_type::GOAWAY,
            Self::MaxSubscribeId(_) => message_type::MAX_SUBSCRIBE_ID,
        }
    }

    /// Encodes this control message as `[type: varint][length: varint][body]` into `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut body = Vec::new();
        self.encode_body(&mut body)?;
        if body.len() > MAX_CONTROL_MESSAGE_BYTES {
            return Err(MoqError::PayloadTooLarge {
                size: body.len(),
                max: MAX_CONTROL_MESSAGE_BYTES,
            });
        }
        encode_varint(self.message_type(), out)?;
        encode_varint(body.len() as u64, out)?;
        out.extend_from_slice(&body);
        Ok(())
    }

    /// Convenience helper returning the encoded wire bytes as a fresh `Vec<u8>`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    /// Decodes a single length-framed control message from `input`.
    ///
    /// Returns `(message, bytes_consumed)`. If `input` contains a partial message,
    /// returns [`MoqError::UnexpectedEof`] so the caller can buffer more stream bytes.
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let start_len = input.len();
        let mut cursor = input;
        let msg_type = decode_varint_cursor(&mut cursor)?;
        let body_len_u64 = decode_varint_cursor(&mut cursor)?;
        let body_len = usize::try_from(body_len_u64).map_err(|_| MoqError::PayloadTooLarge {
            size: usize::MAX,
            max: MAX_CONTROL_MESSAGE_BYTES,
        })?;
        if body_len > MAX_CONTROL_MESSAGE_BYTES {
            return Err(MoqError::PayloadTooLarge {
                size: body_len,
                max: MAX_CONTROL_MESSAGE_BYTES,
            });
        }
        if cursor.len() < body_len {
            return Err(MoqError::UnexpectedEof {
                needed: body_len,
                available: cursor.len(),
            });
        }
        let (body, rest) = cursor.split_at(body_len);
        let msg = Self::decode_body(msg_type, body)?;
        let consumed = start_len - rest.len();
        Ok((msg, consumed))
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::ClientSetup(m) => {
                encode_varint(m.supported_versions.len() as u64, out)?;
                for ver in &m.supported_versions {
                    encode_varint(ver.0, out)?;
                }
                let mut params: Vec<SetupParameter> = Vec::with_capacity(3 + m.extra_params.len());
                let mut role_val = Vec::new();
                encode_varint(m.role.as_u64(), &mut role_val)?;
                params.push(SetupParameter::new(setup_param::ROLE, role_val));
                if let Some(path) = &m.path {
                    params.push(SetupParameter::new(setup_param::PATH, path.as_bytes()));
                }
                if let Some(max_id) = m.max_subscribe_id {
                    let mut val = Vec::new();
                    encode_varint(max_id, &mut val)?;
                    params.push(SetupParameter::new(setup_param::MAX_SUBSCRIBE_ID, val));
                }
                for p in &m.extra_params {
                    if p.id == setup_param::ROLE
                        || p.id == setup_param::PATH
                        || p.id == setup_param::MAX_SUBSCRIBE_ID
                    {
                        return Err(MoqError::DuplicateParameter(p.id));
                    }
                    params.push(p.clone());
                }
                encode_setup_params(&params, out)?;
            }
            Self::ServerSetup(m) => {
                encode_varint(m.selected_version.0, out)?;
                let mut params: Vec<SetupParameter> = Vec::with_capacity(2 + m.extra_params.len());
                let mut role_val = Vec::new();
                encode_varint(m.role.as_u64(), &mut role_val)?;
                params.push(SetupParameter::new(setup_param::ROLE, role_val));
                if let Some(max_id) = m.max_subscribe_id {
                    let mut val = Vec::new();
                    encode_varint(max_id, &mut val)?;
                    params.push(SetupParameter::new(setup_param::MAX_SUBSCRIBE_ID, val));
                }
                for p in &m.extra_params {
                    if p.id == setup_param::ROLE || p.id == setup_param::MAX_SUBSCRIBE_ID {
                        return Err(MoqError::DuplicateParameter(p.id));
                    }
                    params.push(p.clone());
                }
                encode_setup_params(&params, out)?;
            }
            Self::Subscribe(m) => {
                encode_varint(m.subscribe_id, out)?;
                encode_varint(m.track_alias, out)?;
                m.track.encode(out)?;
                out.push(m.subscriber_priority);
                out.push(m.group_order.as_u8());
                m.filter.encode(out)?;
                encode_version_params(&m.params, out)?;
            }
            Self::SubscribeOk(m) => {
                encode_varint(m.subscribe_id, out)?;
                encode_varint(m.expires_ms, out)?;
                out.push(m.group_order.as_u8());
                match m.largest_group_object {
                    Some((group_id, object_id)) => {
                        out.push(1);
                        encode_varint(group_id, out)?;
                        encode_varint(object_id, out)?;
                    }
                    None => {
                        out.push(0);
                    }
                }
                encode_version_params(&m.params, out)?;
            }
            Self::SubscribeError(m) => {
                encode_varint(m.subscribe_id, out)?;
                encode_varint(m.error_code, out)?;
                encode_bytes(m.reason_phrase.as_bytes(), out)?;
                encode_varint(m.track_alias, out)?;
            }
            Self::Announce(m) => {
                m.namespace.encode(out)?;
                encode_version_params(&m.params, out)?;
            }
            Self::AnnounceOk(m) => {
                m.namespace.encode(out)?;
            }
            Self::AnnounceError(m) => {
                m.namespace.encode(out)?;
                encode_varint(m.error_code, out)?;
                encode_bytes(m.reason_phrase.as_bytes(), out)?;
            }
            Self::Unannounce(m) => {
                m.namespace.encode(out)?;
            }
            Self::Unsubscribe(m) => {
                encode_varint(m.subscribe_id, out)?;
            }
            Self::SubscribeDone(m) => {
                encode_varint(m.subscribe_id, out)?;
                encode_varint(m.status_code, out)?;
                encode_varint(m.stream_count, out)?;
                encode_bytes(m.reason_phrase.as_bytes(), out)?;
            }
            Self::Fetch(m) => {
                encode_varint(m.subscribe_id, out)?;
                m.track.encode(out)?;
                out.push(m.subscriber_priority);
                out.push(m.group_order.as_u8());
                encode_varint(m.start_group, out)?;
                encode_varint(m.start_object, out)?;
                encode_varint(m.end_group, out)?;
                encode_varint(m.end_object, out)?;
                encode_version_params(&m.params, out)?;
            }
            Self::GoAway(m) => {
                encode_bytes(m.new_session_uri.as_bytes(), out)?;
            }
            Self::MaxSubscribeId(m) => {
                encode_varint(m.subscribe_id, out)?;
            }
        }
        Ok(())
    }

    fn decode_body(msg_type: u64, body: &[u8]) -> Result<Self> {
        let declared = body.len();
        let mut cursor = body;
        let msg = match msg_type {
            message_type::CLIENT_SETUP => {
                let ver_count_u64 = decode_varint_cursor(&mut cursor)?;
                let ver_count =
                    usize::try_from(ver_count_u64).map_err(|_| MoqError::PayloadTooLarge {
                        size: usize::MAX,
                        max: MAX_PARAMETERS,
                    })?;
                if ver_count == 0 || ver_count > MAX_PARAMETERS {
                    return Err(MoqError::InvalidParameter {
                        id: 0,
                        reason: "supported_versions count must be in 1..=64",
                    });
                }
                let mut supported_versions = Vec::with_capacity(ver_count);
                for _ in 0..ver_count {
                    supported_versions.push(SetupVersion(decode_varint_cursor(&mut cursor)?));
                }
                let raw_params = decode_setup_params(&mut cursor)?;
                let mut role: Option<Role> = None;
                let mut path: Option<String> = None;
                let mut max_subscribe_id: Option<u64> = None;
                let mut extra_params = Vec::new();
                for p in raw_params {
                    match p.id {
                        setup_param::ROLE => {
                            let mut val_cur = p.value.as_slice();
                            let r = decode_varint_cursor(&mut val_cur)?;
                            if !val_cur.is_empty() {
                                return Err(MoqError::InvalidParameter {
                                    id: setup_param::ROLE,
                                    reason: "trailing bytes in ROLE parameter",
                                });
                            }
                            role = Some(Role::from_u64(r)?);
                        }
                        setup_param::PATH => {
                            let s =
                                std::str::from_utf8(&p.value).map_err(|_| MoqError::InvalidUtf8)?;
                            path = Some(s.to_owned());
                        }
                        setup_param::MAX_SUBSCRIBE_ID => {
                            let mut val_cur = p.value.as_slice();
                            let max_id = decode_varint_cursor(&mut val_cur)?;
                            if !val_cur.is_empty() {
                                return Err(MoqError::InvalidParameter {
                                    id: setup_param::MAX_SUBSCRIBE_ID,
                                    reason: "trailing bytes in MAX_SUBSCRIBE_ID parameter",
                                });
                            }
                            max_subscribe_id = Some(max_id);
                        }
                        _ => extra_params.push(p),
                    }
                }
                let role = role.ok_or(MoqError::InvalidParameter {
                    id: setup_param::ROLE,
                    reason: "missing mandatory ROLE parameter in CLIENT_SETUP",
                })?;
                Self::ClientSetup(ClientSetup {
                    supported_versions,
                    role,
                    path,
                    max_subscribe_id,
                    extra_params,
                })
            }
            message_type::SERVER_SETUP => {
                let selected_version = SetupVersion(decode_varint_cursor(&mut cursor)?);
                let raw_params = decode_setup_params(&mut cursor)?;
                let mut role: Option<Role> = None;
                let mut max_subscribe_id: Option<u64> = None;
                let mut extra_params = Vec::new();
                for p in raw_params {
                    match p.id {
                        setup_param::ROLE => {
                            let mut val_cur = p.value.as_slice();
                            let r = decode_varint_cursor(&mut val_cur)?;
                            if !val_cur.is_empty() {
                                return Err(MoqError::InvalidParameter {
                                    id: setup_param::ROLE,
                                    reason: "trailing bytes in ROLE parameter",
                                });
                            }
                            role = Some(Role::from_u64(r)?);
                        }
                        setup_param::PATH => {
                            return Err(MoqError::InvalidParameter {
                                id: setup_param::PATH,
                                reason: "PATH parameter is not permitted in SERVER_SETUP",
                            });
                        }
                        setup_param::MAX_SUBSCRIBE_ID => {
                            let mut val_cur = p.value.as_slice();
                            let max_id = decode_varint_cursor(&mut val_cur)?;
                            if !val_cur.is_empty() {
                                return Err(MoqError::InvalidParameter {
                                    id: setup_param::MAX_SUBSCRIBE_ID,
                                    reason: "trailing bytes in MAX_SUBSCRIBE_ID parameter",
                                });
                            }
                            max_subscribe_id = Some(max_id);
                        }
                        _ => extra_params.push(p),
                    }
                }
                let role = role.ok_or(MoqError::InvalidParameter {
                    id: setup_param::ROLE,
                    reason: "missing mandatory ROLE parameter in SERVER_SETUP",
                })?;
                Self::ServerSetup(ServerSetup {
                    selected_version,
                    role,
                    max_subscribe_id,
                    extra_params,
                })
            }
            message_type::SUBSCRIBE => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                let track_alias = decode_varint_cursor(&mut cursor)?;
                let track = FullTrackName::decode(&mut cursor)?;
                let subscriber_priority = decode_u8_cursor(&mut cursor)?;
                let group_order = GroupOrder::from_u8(decode_u8_cursor(&mut cursor)?)?;
                let filter = FilterType::decode(&mut cursor)?;
                let params = decode_version_params(&mut cursor)?;
                Self::Subscribe(Subscribe {
                    subscribe_id,
                    track_alias,
                    track,
                    subscriber_priority,
                    group_order,
                    filter,
                    params,
                })
            }
            message_type::SUBSCRIBE_OK => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                let expires_ms = decode_varint_cursor(&mut cursor)?;
                let group_order = GroupOrder::from_u8(decode_u8_cursor(&mut cursor)?)?;
                let content_exists = decode_u8_cursor(&mut cursor)?;
                let largest_group_object = match content_exists {
                    0 => None,
                    1 => {
                        let g = decode_varint_cursor(&mut cursor)?;
                        let o = decode_varint_cursor(&mut cursor)?;
                        Some((g, o))
                    }
                    _ => {
                        return Err(MoqError::InvalidParameter {
                            id: message_type::SUBSCRIBE_OK,
                            reason: "content_exists flag must be 0 or 1",
                        });
                    }
                };
                let params = decode_version_params(&mut cursor)?;
                Self::SubscribeOk(SubscribeOk {
                    subscribe_id,
                    expires_ms,
                    group_order,
                    largest_group_object,
                    params,
                })
            }
            message_type::SUBSCRIBE_ERROR => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                let error_code = decode_varint_cursor(&mut cursor)?;
                let reason_phrase = decode_utf8(&mut cursor)?;
                let track_alias = decode_varint_cursor(&mut cursor)?;
                Self::SubscribeError(SubscribeError {
                    subscribe_id,
                    error_code,
                    reason_phrase,
                    track_alias,
                })
            }
            message_type::ANNOUNCE => {
                let namespace = TrackNamespace::decode(&mut cursor)?;
                let params = decode_version_params(&mut cursor)?;
                Self::Announce(Announce { namespace, params })
            }
            message_type::ANNOUNCE_OK => {
                let namespace = TrackNamespace::decode(&mut cursor)?;
                Self::AnnounceOk(AnnounceOk { namespace })
            }
            message_type::ANNOUNCE_ERROR => {
                let namespace = TrackNamespace::decode(&mut cursor)?;
                let error_code = decode_varint_cursor(&mut cursor)?;
                let reason_phrase = decode_utf8(&mut cursor)?;
                Self::AnnounceError(AnnounceError {
                    namespace,
                    error_code,
                    reason_phrase,
                })
            }
            message_type::UNANNOUNCE => {
                let namespace = TrackNamespace::decode(&mut cursor)?;
                Self::Unannounce(Unannounce { namespace })
            }
            message_type::UNSUBSCRIBE => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                Self::Unsubscribe(Unsubscribe { subscribe_id })
            }
            message_type::SUBSCRIBE_DONE => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                let status_code = decode_varint_cursor(&mut cursor)?;
                let stream_count = decode_varint_cursor(&mut cursor)?;
                let reason_phrase = decode_utf8(&mut cursor)?;
                Self::SubscribeDone(SubscribeDone {
                    subscribe_id,
                    status_code,
                    stream_count,
                    reason_phrase,
                })
            }
            message_type::FETCH => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                let track = FullTrackName::decode(&mut cursor)?;
                let subscriber_priority = decode_u8_cursor(&mut cursor)?;
                let group_order = GroupOrder::from_u8(decode_u8_cursor(&mut cursor)?)?;
                let start_group = decode_varint_cursor(&mut cursor)?;
                let start_object = decode_varint_cursor(&mut cursor)?;
                let end_group = decode_varint_cursor(&mut cursor)?;
                let end_object = decode_varint_cursor(&mut cursor)?;
                let params = decode_version_params(&mut cursor)?;
                Self::Fetch(Fetch {
                    subscribe_id,
                    track,
                    subscriber_priority,
                    group_order,
                    start_group,
                    start_object,
                    end_group,
                    end_object,
                    params,
                })
            }
            message_type::GOAWAY => {
                let new_session_uri = decode_utf8(&mut cursor)?;
                Self::GoAway(GoAway { new_session_uri })
            }
            message_type::MAX_SUBSCRIBE_ID => {
                let subscribe_id = decode_varint_cursor(&mut cursor)?;
                Self::MaxSubscribeId(MaxSubscribeId { subscribe_id })
            }
            other => return Err(MoqError::UnknownMessageType(other)),
        };

        if !cursor.is_empty() {
            return Err(MoqError::LengthMismatch {
                declared,
                actual: declared - cursor.len(),
            });
        }
        Ok(msg)
    }
}

/// Unidirectional subgroup data stream header (`SUBGROUP_HEADER`, type `0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SubgroupHeader {
    /// Track alias negotiated in `SUBSCRIBE`.
    pub track_alias: u64,
    /// Group identifier (typically one GOP / keyframe boundary).
    pub group_id: u64,
    /// Subgroup identifier within the group (for independent QUIC streams / SVC layers).
    pub subgroup_id: u64,
    /// Publisher priority (`0` = highest priority, `255` = lowest).
    pub publisher_priority: u8,
}

impl SubgroupHeader {
    /// Creates a new [`SubgroupHeader`].
    #[must_use]
    pub const fn new(
        track_alias: u64,
        group_id: u64,
        subgroup_id: u64,
        publisher_priority: u8,
    ) -> Self {
        Self {
            track_alias,
            group_id,
            subgroup_id,
            publisher_priority,
        }
    }

    /// Encodes the subgroup header onto `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        encode_varint(stream_type::SUBGROUP_HEADER, out)?;
        encode_varint(self.track_alias, out)?;
        encode_varint(self.group_id, out)?;
        encode_varint(self.subgroup_id, out)?;
        out.push(self.publisher_priority);
        Ok(())
    }

    /// Decodes a [`SubgroupHeader`] from the beginning of `input`.
    ///
    /// Returns `(header, bytes_consumed)`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let start_len = input.len();
        let mut cursor = input;
        let kind = decode_varint_cursor(&mut cursor)?;
        if kind != stream_type::SUBGROUP_HEADER {
            return Err(MoqError::UnknownStreamHeaderType(kind));
        }
        let track_alias = decode_varint_cursor(&mut cursor)?;
        let group_id = decode_varint_cursor(&mut cursor)?;
        let subgroup_id = decode_varint_cursor(&mut cursor)?;
        let publisher_priority = decode_u8_cursor(&mut cursor)?;
        Ok((
            Self {
                track_alias,
                group_id,
                subgroup_id,
                publisher_priority,
            },
            start_len - cursor.len(),
        ))
    }
}

/// Per-object header carried inside a subgroup data stream.
///
/// Per `draft-ietf-moq-transport`, when `payload_len > 0`, `status` is implicitly
/// [`ObjectStatus::Normal`] and not written on the wire; when `payload_len == 0`,
/// `status` is encoded explicitly as a trailing varint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ObjectHeader {
    /// Monotonically increasing object identifier within its group.
    pub object_id: u64,
    /// Payload byte length immediately following this header.
    pub payload_len: usize,
    /// Object status (`Normal` when `payload_len > 0`).
    pub status: ObjectStatus,
}

impl ObjectHeader {
    /// Creates a normal object header carrying `payload_len` bytes.
    #[must_use]
    pub const fn normal(object_id: u64, payload_len: usize) -> Self {
        Self {
            object_id,
            payload_len,
            status: ObjectStatus::Normal,
        }
    }

    /// Creates a zero-length status-only object header (e.g., `EndOfGroup`).
    #[must_use]
    pub const fn status_only(object_id: u64, status: ObjectStatus) -> Self {
        Self {
            object_id,
            payload_len: 0,
            status,
        }
    }

    /// Encodes the object header onto `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.payload_len > 0 && self.status != ObjectStatus::Normal {
            return Err(MoqError::InvalidObjectStatus(self.status.as_u64()));
        }
        encode_varint(self.object_id, out)?;
        encode_varint(self.payload_len as u64, out)?;
        if self.payload_len == 0 {
            encode_varint(self.status.as_u64(), out)?;
        }
        Ok(())
    }

    /// Decodes an [`ObjectHeader`] from `input`.
    ///
    /// Returns `(header, bytes_consumed)`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let start_len = input.len();
        let mut cursor = input;
        let object_id = decode_varint_cursor(&mut cursor)?;
        let payload_len_u64 = decode_varint_cursor(&mut cursor)?;
        let payload_len =
            usize::try_from(payload_len_u64).map_err(|_| MoqError::PayloadTooLarge {
                size: usize::MAX,
                max: MAX_OBJECT_PAYLOAD_BYTES,
            })?;
        if payload_len > MAX_OBJECT_PAYLOAD_BYTES {
            return Err(MoqError::PayloadTooLarge {
                size: payload_len,
                max: MAX_OBJECT_PAYLOAD_BYTES,
            });
        }
        let status = if payload_len == 0 {
            ObjectStatus::from_u64(decode_varint_cursor(&mut cursor)?)?
        } else {
            ObjectStatus::Normal
        };
        Ok((
            Self {
                object_id,
                payload_len,
                status,
            },
            start_len - cursor.len(),
        ))
    }
}

/// Complete self-contained MoQ media object exchanged through caches, relays,
/// subgroup streams, and QUIC datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MoqObject {
    /// Track alias negotiated for the session/subscription.
    pub track_alias: u64,
    /// Group identifier (typically aligned to video keyframes / GOPs).
    pub group_id: u64,
    /// Subgroup identifier within the group.
    pub subgroup_id: u64,
    /// Object identifier within the group (`0` is the first/keyframe object).
    pub object_id: u64,
    /// Publisher priority (`0` = highest priority, `255` = lowest).
    pub publisher_priority: u8,
    /// Object status (`Normal` for media payloads).
    pub status: ObjectStatus,
    /// Zero-copy shared media payload bytes.
    pub payload: Bytes,
}

impl MoqObject {
    /// Creates a new normal media [`MoqObject`].
    #[must_use]
    pub fn new(
        track_alias: u64,
        group_id: u64,
        subgroup_id: u64,
        object_id: u64,
        publisher_priority: u8,
        payload: impl Into<Bytes>,
    ) -> Self {
        Self {
            track_alias,
            group_id,
            subgroup_id,
            object_id,
            publisher_priority,
            status: ObjectStatus::Normal,
            payload: payload.into(),
        }
    }

    /// Creates a zero-length status-only [`MoqObject`] (e.g., `EndOfGroup`).
    #[must_use]
    pub fn with_status(
        track_alias: u64,
        group_id: u64,
        subgroup_id: u64,
        object_id: u64,
        publisher_priority: u8,
        status: ObjectStatus,
    ) -> Self {
        Self {
            track_alias,
            group_id,
            subgroup_id,
            object_id,
            publisher_priority,
            status,
            payload: Bytes::new(),
        }
    }

    /// Returns a clone of this object rewritten with a subscriber's `track_alias`.
    #[must_use]
    pub fn with_track_alias(&self, track_alias: u64) -> Self {
        let mut cloned = self.clone();
        cloned.track_alias = track_alias;
        cloned
    }

    /// Returns the `(group_id, object_id)` coordinates of this object.
    #[must_use]
    pub const fn location(&self) -> (u64, u64) {
        (self.group_id, self.object_id)
    }

    /// Encodes this object as a standalone QUIC datagram (`OBJECT_DATAGRAM` / `OBJECT_DATAGRAM_STATUS`).
    pub fn encode_datagram(&self, out: &mut Vec<u8>) -> Result<()> {
        if !self.payload.is_empty() && self.status != ObjectStatus::Normal {
            return Err(MoqError::InvalidObjectStatus(self.status.as_u64()));
        }
        if self.payload.is_empty() && self.status != ObjectStatus::Normal {
            encode_varint(stream_type::OBJECT_DATAGRAM_STATUS, out)?;
            encode_varint(self.track_alias, out)?;
            encode_varint(self.group_id, out)?;
            encode_varint(self.object_id, out)?;
            out.push(self.publisher_priority);
            encode_varint(self.status.as_u64(), out)?;
        } else {
            encode_varint(stream_type::OBJECT_DATAGRAM, out)?;
            encode_varint(self.track_alias, out)?;
            encode_varint(self.group_id, out)?;
            encode_varint(self.object_id, out)?;
            out.push(self.publisher_priority);
            encode_bytes(&self.payload, out)?;
        }
        Ok(())
    }

    /// Decodes a standalone QUIC datagram (`OBJECT_DATAGRAM` or `OBJECT_DATAGRAM_STATUS`).
    ///
    /// Returns `(object, bytes_consumed)`. Datagrams do not carry a subgroup ID, so
    /// `subgroup_id` is set to `0`.
    pub fn decode_datagram(input: &[u8]) -> Result<(Self, usize)> {
        let start_len = input.len();
        let mut cursor = input;
        let kind = decode_varint_cursor(&mut cursor)?;
        match kind {
            stream_type::OBJECT_DATAGRAM => {
                let track_alias = decode_varint_cursor(&mut cursor)?;
                let group_id = decode_varint_cursor(&mut cursor)?;
                let object_id = decode_varint_cursor(&mut cursor)?;
                let publisher_priority = decode_u8_cursor(&mut cursor)?;
                let payload_slice = decode_bytes(&mut cursor, MAX_OBJECT_PAYLOAD_BYTES)?;
                Ok((
                    Self {
                        track_alias,
                        group_id,
                        subgroup_id: 0,
                        object_id,
                        publisher_priority,
                        status: ObjectStatus::Normal,
                        payload: Bytes::copy_from_slice(payload_slice),
                    },
                    start_len - cursor.len(),
                ))
            }
            stream_type::OBJECT_DATAGRAM_STATUS => {
                let track_alias = decode_varint_cursor(&mut cursor)?;
                let group_id = decode_varint_cursor(&mut cursor)?;
                let object_id = decode_varint_cursor(&mut cursor)?;
                let publisher_priority = decode_u8_cursor(&mut cursor)?;
                let status = ObjectStatus::from_u64(decode_varint_cursor(&mut cursor)?)?;
                Ok((
                    Self {
                        track_alias,
                        group_id,
                        subgroup_id: 0,
                        object_id,
                        publisher_priority,
                        status,
                        payload: Bytes::new(),
                    },
                    start_len - cursor.len(),
                ))
            }
            other => Err(MoqError::UnknownStreamHeaderType(other)),
        }
    }

    /// Encodes a non-empty slice of objects belonging to the same `(track_alias, group_id, subgroup_id)`
    /// as a unidirectional MoQT subgroup stream (`SubgroupHeader` followed by `(ObjectHeader, payload)*`).
    pub fn encode_subgroup_stream(objects: &[Self], out: &mut Vec<u8>) -> Result<()> {
        let Some(first) = objects.first() else {
            return Err(MoqError::InconsistentSubgroup(
                "subgroup stream requires at least one object",
            ));
        };
        let header = SubgroupHeader::new(
            first.track_alias,
            first.group_id,
            first.subgroup_id,
            first.publisher_priority,
        );
        header.encode(out)?;

        for obj in objects {
            if obj.track_alias != header.track_alias
                || obj.group_id != header.group_id
                || obj.subgroup_id != header.subgroup_id
            {
                return Err(MoqError::InconsistentSubgroup(
                    "all objects in a subgroup stream must share track_alias, group_id, and subgroup_id",
                ));
            }
            let obj_hdr = if obj.payload.is_empty() {
                ObjectHeader::status_only(obj.object_id, obj.status)
            } else {
                if obj.status != ObjectStatus::Normal {
                    return Err(MoqError::InvalidObjectStatus(obj.status.as_u64()));
                }
                ObjectHeader::normal(obj.object_id, obj.payload.len())
            };
            obj_hdr.encode(out)?;
            out.extend_from_slice(&obj.payload);
        }
        Ok(())
    }

    /// Decodes a complete unidirectional MoQT subgroup stream into its [`MoqObject`] sequence.
    pub fn decode_subgroup_stream(input: &[u8]) -> Result<Vec<Self>> {
        let (header, header_used) = SubgroupHeader::decode(input)?;
        let mut cursor = &input[header_used..];
        let mut objects = Vec::new();
        while !cursor.is_empty() {
            let (obj_hdr, used) = ObjectHeader::decode(cursor)?;
            cursor = &cursor[used..];
            if cursor.len() < obj_hdr.payload_len {
                return Err(MoqError::UnexpectedEof {
                    needed: obj_hdr.payload_len,
                    available: cursor.len(),
                });
            }
            let (payload_slice, rest) = cursor.split_at(obj_hdr.payload_len);
            cursor = rest;
            objects.push(Self {
                track_alias: header.track_alias,
                group_id: header.group_id,
                subgroup_id: header.subgroup_id,
                object_id: obj_hdr.object_id,
                publisher_priority: header.publisher_priority,
                status: obj_hdr.status,
                payload: Bytes::copy_from_slice(payload_slice),
            });
        }
        Ok(objects)
    }
}

fn encode_setup_params(params: &[SetupParameter], out: &mut Vec<u8>) -> Result<()> {
    encode_varint(params.len() as u64, out)?;
    let mut seen = BTreeSet::new();
    for p in params {
        if !seen.insert(p.id) {
            return Err(MoqError::DuplicateParameter(p.id));
        }
        encode_varint(p.id, out)?;
        encode_bytes(&p.value, out)?;
    }
    Ok(())
}

fn decode_setup_params(cursor: &mut &[u8]) -> Result<Vec<SetupParameter>> {
    let count_u64 = decode_varint_cursor(cursor)?;
    let count = usize::try_from(count_u64).map_err(|_| MoqError::PayloadTooLarge {
        size: usize::MAX,
        max: MAX_PARAMETERS,
    })?;
    if count > MAX_PARAMETERS {
        return Err(MoqError::PayloadTooLarge {
            size: count,
            max: MAX_PARAMETERS,
        });
    }
    let mut seen = BTreeSet::new();
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        let id = decode_varint_cursor(cursor)?;
        if !seen.insert(id) {
            return Err(MoqError::DuplicateParameter(id));
        }
        let val = decode_bytes(cursor, MAX_CONTROL_FIELD_BYTES)?;
        params.push(SetupParameter {
            id,
            value: val.to_vec(),
        });
    }
    Ok(params)
}

fn encode_version_params(params: &[VersionSpecificParameter], out: &mut Vec<u8>) -> Result<()> {
    encode_varint(params.len() as u64, out)?;
    for p in params {
        encode_varint(p.id, out)?;
        encode_bytes(&p.value, out)?;
    }
    Ok(())
}

fn decode_version_params(cursor: &mut &[u8]) -> Result<Vec<VersionSpecificParameter>> {
    let count_u64 = decode_varint_cursor(cursor)?;
    let count = usize::try_from(count_u64).map_err(|_| MoqError::PayloadTooLarge {
        size: usize::MAX,
        max: MAX_PARAMETERS,
    })?;
    if count > MAX_PARAMETERS {
        return Err(MoqError::PayloadTooLarge {
            size: count,
            max: MAX_PARAMETERS,
        });
    }
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        let id = decode_varint_cursor(cursor)?;
        let val = decode_bytes(cursor, MAX_CONTROL_FIELD_BYTES)?;
        params.push(VersionSpecificParameter {
            id,
            value: val.to_vec(),
        });
    }
    Ok(params)
}

fn decode_utf8(cursor: &mut &[u8]) -> Result<String> {
    let bytes = decode_bytes(cursor, MAX_CONTROL_FIELD_BYTES)?;
    let s = std::str::from_utf8(bytes).map_err(|_| MoqError::InvalidUtf8)?;
    Ok(s.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_namespace() -> TrackNamespace {
        TrackNamespace::from_parts(["live", "broadcast", "room-42"]).unwrap()
    }

    fn sample_track() -> FullTrackName {
        FullTrackName::new(sample_namespace(), b"video-hd")
    }

    #[test]
    fn all_control_messages_roundtrip_deterministically() {
        let messages = vec![
            ControlMessage::ClientSetup(
                ClientSetup::new(
                    vec![SetupVersion::DRAFT_11, SetupVersion::DRAFT_07],
                    Role::PubSub,
                )
                .with_path("/moq")
                .with_max_subscribe_id(512)
                .with_extra_param(SetupParameter::new(0x42, b"custom")),
            ),
            ControlMessage::ServerSetup(
                ServerSetup::new(SetupVersion::DRAFT_11, Role::PubSub).with_max_subscribe_id(1024),
            ),
            ControlMessage::Announce(
                Announce::new(sample_namespace())
                    .with_param(VersionSpecificParameter::new(0x02, b"bearer-token")),
            ),
            ControlMessage::AnnounceOk(AnnounceOk::new(sample_namespace())),
            ControlMessage::AnnounceError(AnnounceError::new(
                sample_namespace(),
                403,
                "namespace forbidden",
            )),
            ControlMessage::Unannounce(Unannounce::new(sample_namespace())),
            ControlMessage::Subscribe(
                Subscribe::new(7, 99, sample_track())
                    .with_priority(16)
                    .with_group_order(GroupOrder::Descending)
                    .with_filter(FilterType::LatestGroup)
                    .with_param(VersionSpecificParameter::new(0x02, b"sub-auth")),
            ),
            ControlMessage::Subscribe(
                Subscribe::new(8, 100, sample_track()).with_filter(FilterType::LatestObject),
            ),
            ControlMessage::Subscribe(Subscribe::new(9, 101, sample_track()).with_filter(
                FilterType::AbsoluteStart {
                    start_group: 12,
                    start_object: 3,
                },
            )),
            ControlMessage::Subscribe(Subscribe::new(10, 102, sample_track()).with_filter(
                FilterType::AbsoluteRange {
                    start_group: 5,
                    start_object: 0,
                    end_group: 20,
                },
            )),
            ControlMessage::SubscribeOk(
                SubscribeOk::new(7, 30_000, GroupOrder::Descending).with_largest(42, 15),
            ),
            ControlMessage::SubscribeOk(SubscribeOk::new(8, 0, GroupOrder::Ascending)),
            ControlMessage::SubscribeError(SubscribeError::new(7, 404, "track not found", 99)),
            ControlMessage::Unsubscribe(Unsubscribe::new(7)),
            ControlMessage::SubscribeDone(SubscribeDone::new(7, 2, 14, "publisher ended")),
            ControlMessage::Fetch(
                Fetch::new(11, sample_track(), 1, 0, 4, 25)
                    .with_priority(64)
                    .with_group_order(GroupOrder::Ascending),
            ),
            ControlMessage::GoAway(GoAway::new("https://relay-2.example.com/moq")),
            ControlMessage::MaxSubscribeId(MaxSubscribeId::new(4096)),
        ];

        // Concatenate all messages onto a single stream buffer and verify sequential framing.
        let mut stream = Vec::new();
        for msg in &messages {
            let encoded = msg.to_bytes().unwrap();
            let (decoded, used) = ControlMessage::decode(&encoded).unwrap();
            assert_eq!(used, encoded.len());
            assert_eq!(&decoded, msg);
            stream.extend_from_slice(&encoded);
        }

        let mut offset = 0;
        let mut decoded_all = Vec::new();
        while offset < stream.len() {
            let (msg, used) = ControlMessage::decode(&stream[offset..]).unwrap();
            decoded_all.push(msg);
            offset += used;
        }
        assert_eq!(decoded_all, messages);
    }

    #[test]
    fn subgroup_stream_and_datagram_roundtrip() {
        let objects = vec![
            MoqObject::new(7, 10, 0, 0, 16, Bytes::from_static(b"keyframe-payload")),
            MoqObject::new(7, 10, 0, 1, 16, Bytes::from_static(b"delta-1")),
            MoqObject::with_status(7, 10, 0, 2, 16, ObjectStatus::EndOfGroup),
        ];

        let mut stream = Vec::new();
        MoqObject::encode_subgroup_stream(&objects, &mut stream).unwrap();
        let decoded = MoqObject::decode_subgroup_stream(&stream).unwrap();
        assert_eq!(decoded, objects);

        // Datagram roundtrip for both normal payload and status-only object.
        for obj in &objects {
            let mut dgram = Vec::new();
            obj.encode_datagram(&mut dgram).unwrap();
            let (dec, used) = MoqObject::decode_datagram(&dgram).unwrap();
            assert_eq!(used, dgram.len());
            assert_eq!(dec, *obj);
        }
    }

    #[test]
    fn truncated_and_malformed_inputs_never_panic() {
        let msg = ControlMessage::Subscribe(Subscribe::new(1, 2, sample_track()).with_filter(
            FilterType::AbsoluteRange {
                start_group: 1,
                start_object: 0,
                end_group: 5,
            },
        ));
        let wire = msg.to_bytes().unwrap();
        // Every strict prefix must return UnexpectedEof.
        for cut in 0..wire.len() {
            let res = ControlMessage::decode(&wire[..cut]);
            assert!(
                matches!(res, Err(MoqError::UnexpectedEof { .. })),
                "prefix len {cut} returned {res:?}"
            );
        }

        // Unknown message type.
        let mut bad_type = Vec::new();
        encode_varint(0x3F, &mut bad_type).unwrap();
        encode_varint(0, &mut bad_type).unwrap();
        assert_eq!(
            ControlMessage::decode(&bad_type),
            Err(MoqError::UnknownMessageType(0x3F))
        );

        // Trailing garbage inside declared length causes LengthMismatch.
        let mut trailing = Vec::new();
        encode_varint(message_type::UNSUBSCRIBE, &mut trailing).unwrap();
        encode_varint(2, &mut trailing).unwrap();
        trailing.extend_from_slice(&[0x05, 0xFF]);
        assert_eq!(
            ControlMessage::decode(&trailing),
            Err(MoqError::LengthMismatch {
                declared: 2,
                actual: 1
            })
        );

        // Empty namespace rejected.
        assert!(matches!(
            TrackNamespace::new(vec![]),
            Err(MoqError::InvalidNamespace(_))
        ));
        // Over-long namespace (> 32 elements) rejected.
        let too_many = (0..=MAX_NAMESPACE_TUPLE_ELEMENTS)
            .map(|i| vec![i as u8])
            .collect();
        assert!(matches!(
            TrackNamespace::new(too_many),
            Err(MoqError::InvalidNamespace(_))
        ));

        // Invalid UTF-8 in GoAway URI rejected.
        let mut bad_utf8 = Vec::new();
        encode_varint(message_type::GOAWAY, &mut bad_utf8).unwrap();
        encode_varint(3, &mut bad_utf8).unwrap();
        bad_utf8.extend_from_slice(&[2, 0xFF, 0xFE]);
        assert_eq!(
            ControlMessage::decode(&bad_utf8),
            Err(MoqError::InvalidUtf8)
        );

        // Subgroup header mismatch rejected.
        assert!(matches!(
            SubgroupHeader::decode(&[0x09, 1, 2, 3, 4]),
            Err(MoqError::UnknownStreamHeaderType(0x09))
        ));
    }

    #[test]
    fn namespace_prefix_matching() {
        let root = TrackNamespace::from_parts(["live"]).unwrap();
        let room = TrackNamespace::from_parts(["live", "room-1"]).unwrap();
        let cam = TrackNamespace::from_parts(["live", "room-1", "cam-a"]).unwrap();
        let other = TrackNamespace::from_parts(["vod", "room-1"]).unwrap();

        assert!(cam.starts_with(&root));
        assert!(cam.starts_with(&room));
        assert!(cam.starts_with(&cam));
        assert!(!room.starts_with(&cam));
        assert!(!cam.starts_with(&other));
        assert_eq!(cam.to_string(), "live/room-1/cam-a");
    }
}
