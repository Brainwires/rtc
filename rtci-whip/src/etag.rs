//! Strong entity-tags and `If-Match` (RFC 9110 sections 8.8.3 and 13.1.1).
//!
//! A WHIP / WHEP session that supports ICE restarts names its ICE session with a strong
//! entity-tag: the initial one in the `ETag` of the `201 Created`, a new one in the `200 OK` of
//! each restart (RFC 9725 section 4.3.1). A client's PATCH carries `If-Match`: the tag of the ICE
//! session it trickles to, or `*` for a restart. The session answers a PATCH without `If-Match`
//! with `428 Precondition Required` and one whose tags do not match with `412 Precondition
//! Failed`.

use http::HeaderMap;

/// A strong entity-tag: its opaque value, without the quotes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityTag(String);

impl EntityTag {
    /// A tag of `value` (the characters between the quotes). `None` when `value` holds a
    /// character an entity-tag cannot (RFC 9110 section 8.8.3: `etagc = %x21 / %x23-7E /
    /// obs-text`; no quote, no space, no control).
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        value
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
            .then_some(Self(value))
    }

    /// The opaque value.
    pub fn value(&self) -> &str {
        &self.0
    }

    /// The header form: the value in double quotes.
    pub fn header_value(&self) -> String {
        format!("\"{}\"", self.0)
    }

    /// Reads one strong entity-tag (`"value"`). A weak one (`W/"value"`) is refused: RFC 9725
    /// asks for strong tags, and `If-Match` compares strongly (RFC 9110 section 13.1.1).
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let inner = text.strip_prefix('"')?.strip_suffix('"')?;
        Self::new(inner)
    }

    /// The `ETag` of a response, if it has one that parses.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        headers
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(Self::parse)
    }
}

impl std::fmt::Display for EntityTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.header_value())
    }
}

/// What a request's `If-Match` says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IfMatch {
    /// No `If-Match` field.
    Missing,
    /// `If-Match: *`: any current representation. RFC 9725 section 4.3.3 writes the restart's
    /// field as `"*"` (with quotes) in its figure 4; both forms are read as this.
    Any,
    /// One or more entity-tags. A weak tag never matches (strong comparison).
    Tags(Vec<EntityTag>),
    /// A field that does not parse as either.
    Invalid,
}

impl IfMatch {
    /// Reads the `If-Match` fields of a request (several fields are one comma-separated list,
    /// RFC 9110 section 5.3).
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let mut fields = headers.get_all(http::header::IF_MATCH).iter().peekable();
        if fields.peek().is_none() {
            return Self::Missing;
        }
        let mut tags = vec![];
        for field in fields {
            let Ok(text) = field.to_str() else {
                return Self::Invalid;
            };
            for item in text.split(',').map(str::trim).filter(|i| !i.is_empty()) {
                if item == "*" || item == "\"*\"" {
                    return Self::Any;
                }
                if item.starts_with("W/") {
                    // A weak tag is well formed but never matches strongly.
                    continue;
                }
                match EntityTag::parse(item) {
                    Some(tag) => tags.push(tag),
                    None => return Self::Invalid,
                }
            }
        }
        Self::Tags(tags)
    }

    /// Whether the condition holds for a resource whose current tag is `current` (RFC 9110
    /// section 13.1.1: `*` holds when there is a current representation; a list holds when one
    /// of its tags matches strongly). `Missing` and `Invalid` do not hold.
    pub fn holds(&self, current: &EntityTag) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|t| t == current),
            Self::Missing | Self::Invalid => false,
        }
    }
}
