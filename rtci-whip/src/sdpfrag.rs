//! The `application/trickle-ice-sdpfrag` body (RFC 8840 section 9), as WHIP and WHEP carry it in
//! PATCH requests and ICE restart responses (RFC 9725 section 4.3).
//!
//! ```text
//! a=ice-options:trickle ice2          <- session level: ICE options, credentials,
//! a=group:BUNDLE 0 1                     ice-lite, the BUNDLE group, end-of-candidates
//! m=audio 9 UDP/TLS/RTP/SAVPF 111     <- a pseudo m= line per section whose candidates change
//! a=mid:0                             <- names the real section (RFC 8840 section 4.4)
//! a=ice-ufrag:EsAw                       credentials here when the description had them here
//! a=ice-pwd:P2uYro0UCOQ4zxjKXaWCBui1
//! a=candidate:1387637174 1 udp 2122260223 192.0.2.1 61764 typ host
//! a=end-of-candidates
//! ```
//!
//! Lines before the first `m=` line are session level, the others belong to the pseudo media
//! section above them. A receiver ignores the content of a pseudo `m=` line (RFC 8840 section
//! 4.4) and every attribute it does not know (section 9.2: "An Agent MUST ignore any received
//! unknown extension-attribute-fields"). Attribute names of the earlier grammars are compared
//! without case (section 9.2).

use std::fmt;

/// The default pseudo `m=` line content when the real one is not known (RFC 8840 section 4.4:
/// media `audio`, port 9, proto `RTP/AVP`, format `0`).
pub const DEFAULT_PSEUDO_MEDIA: &str = "audio 9 RTP/AVP 0";

/// A trickle ICE SDP fragment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SdpFrag {
    /// `a=ice-lite` at session level.
    pub ice_lite: bool,
    /// Session-level `a=ice-ufrag`.
    pub ice_ufrag: Option<String>,
    /// Session-level `a=ice-pwd`.
    pub ice_pwd: Option<String>,
    /// `a=ice-options` (`trickle ice2`, ...).
    pub ice_options: Option<String>,
    /// `a=ice-pacing` (milliseconds, as written).
    pub ice_pacing: Option<String>,
    /// Session-level `a=end-of-candidates`: the end of all trickling (RFC 8840 section 4.4).
    pub end_of_candidates: bool,
    /// `a=group:BUNDLE` and its identification tags.
    pub bundle: Option<Vec<String>>,
    /// The pseudo media sections, in order.
    pub media: Vec<FragMedia>,
}

/// One pseudo media section of a fragment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FragMedia {
    /// The `m=` line's content after `m=` (ignored by a receiver).
    pub media_line: String,
    /// `a=mid`: the section of the offer or answer the candidates are for.
    pub mid: Option<String>,
    /// Media-level `a=ice-ufrag`.
    pub ice_ufrag: Option<String>,
    /// Media-level `a=ice-pwd`.
    pub ice_pwd: Option<String>,
    /// The candidates, each the attribute value as SDP writes it: `candidate:1 1 udp ...` (the
    /// form `RTCIceCandidateInit.candidate` takes).
    pub candidates: Vec<String>,
    /// Media-level `a=end-of-candidates`: the end of trickling for this section.
    pub end_of_candidates: bool,
}

/// Why a body is not a trickle ICE SDP fragment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SdpFragError {
    /// The body is not UTF-8.
    #[error("the fragment is not UTF-8")]
    NotUtf8,
    /// A line is not `<letter>=<value>`.
    #[error("line {0} is not an SDP line")]
    NotAnSdpLine(usize),
    /// A line type the grammar does not allow (only `a=` and `m=`).
    #[error("line {0}: only a= and m= lines are allowed in a trickle-ice-sdpfrag")]
    UnexpectedLine(usize),
    /// A media-level attribute (`mid`, `candidate`) before the first `m=` line.
    #[error("line {0}: a media-level attribute before the first m= line")]
    MediaAttributeAtSessionLevel(usize),
    /// A pseudo media section without `a=mid` (RFC 8840 section 4.4: "Agents MUST include a
    /// pseudo "m=" line and an identification tag in a "mid" attribute for every "m=" line
    /// whose candidate list they intend to update").
    #[error("pseudo media section {0} has no a=mid")]
    MissingMid(usize),
}

impl SdpFrag {
    /// Reads a fragment. Line endings are CRLF or LF.
    ///
    /// # Errors
    ///
    /// [`SdpFragError`]: not UTF-8, a line that is not SDP or not allowed, a media-level
    /// attribute at session level, a pseudo media section with candidates and no `a=mid`.
    pub fn parse(body: &[u8]) -> Result<Self, SdpFragError> {
        let text = std::str::from_utf8(body).map_err(|_| SdpFragError::NotUtf8)?;
        let mut frag = Self::default();
        for (index, raw) in text.split('\n').enumerate() {
            let number = index + 1;
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.trim().is_empty() {
                continue;
            }
            let (kind, value) = line
                .split_once('=')
                .filter(|(k, _)| k.len() == 1)
                .ok_or(SdpFragError::NotAnSdpLine(number))?;
            match kind {
                "m" => frag.media.push(FragMedia {
                    media_line: value.to_owned(),
                    ..Default::default()
                }),
                "a" => frag.attribute(number, value)?,
                _ => return Err(SdpFragError::UnexpectedLine(number)),
            }
        }
        for (index, media) in frag.media.iter().enumerate() {
            let updates = !media.candidates.is_empty() || media.end_of_candidates;
            if media.mid.is_none() && updates {
                return Err(SdpFragError::MissingMid(index));
            }
        }
        Ok(frag)
    }

    fn attribute(&mut self, number: usize, value: &str) -> Result<(), SdpFragError> {
        let (name, arg) = match value.split_once(':') {
            Some((n, a)) => (n, Some(a)),
            None => (value, None),
        };
        let name = name.to_ascii_lowercase();
        let arg_owned = || arg.unwrap_or("").to_owned();
        match self.media.last_mut() {
            None => match name.as_str() {
                "ice-lite" => self.ice_lite = true,
                "ice-ufrag" => self.ice_ufrag = Some(arg_owned()),
                "ice-pwd" => self.ice_pwd = Some(arg_owned()),
                "ice-options" => self.ice_options = Some(arg_owned()),
                "ice-pacing" => self.ice_pacing = Some(arg_owned()),
                "end-of-candidates" => self.end_of_candidates = true,
                "group" => {
                    let arg = arg.unwrap_or("");
                    let mut words = arg.split_ascii_whitespace();
                    if words
                        .next()
                        .is_some_and(|s| s.eq_ignore_ascii_case("BUNDLE"))
                    {
                        self.bundle = Some(words.map(str::to_owned).collect());
                    }
                }
                "mid" | "candidate" | "remote-candidates" => {
                    return Err(SdpFragError::MediaAttributeAtSessionLevel(number));
                }
                _ => {}
            },
            Some(media) => match name.as_str() {
                "mid" => media.mid = Some(arg_owned()),
                "ice-ufrag" => media.ice_ufrag = Some(arg_owned()),
                "ice-pwd" => media.ice_pwd = Some(arg_owned()),
                "candidate" => media
                    .candidates
                    .push(format!("candidate:{}", arg.unwrap_or(""))),
                "end-of-candidates" => media.end_of_candidates = true,
                _ => {}
            },
        }
        Ok(())
    }

    /// The ICE credentials the fragment carries: the session-level ones, else the first media
    /// section's. `None` when it carries none.
    pub fn credentials(&self) -> Option<(&str, &str)> {
        if let (Some(u), Some(p)) = (&self.ice_ufrag, &self.ice_pwd) {
            return Some((u, p));
        }
        self.media
            .iter()
            .find_map(|m| match (&m.ice_ufrag, &m.ice_pwd) {
                (Some(u), Some(p)) => Some((u.as_str(), p.as_str())),
                _ => None,
            })
    }

    /// Whether the fragment starts an ICE restart against an ICE session whose remote
    /// credentials are `ufrag` / `pwd`: it carries credentials and they differ (RFC 9725
    /// section 4.3.3: a session "receiving updated "ice-pwd" and "ice-ufrag" attributes MUST
    /// consider the request as performing an ICE restart"). A fragment without credentials is
    /// a trickle (RFC 8840 requires them in every body; this reader is lenient).
    pub fn is_restart(&self, ufrag: &str, pwd: &str) -> bool {
        self.credentials()
            .is_some_and(|(u, p)| u != ufrag || p != pwd)
    }

    /// Every candidate with the `mid` of its section, in order.
    pub fn candidates(&self) -> impl Iterator<Item = (Option<&str>, &str)> {
        self.media.iter().flat_map(|m| {
            m.candidates
                .iter()
                .map(move |c| (m.mid.as_deref(), c.as_str()))
        })
    }

    /// Whether the fragment ends the candidates of section `mid`: a session-level
    /// `a=end-of-candidates`, or one in that section.
    pub fn ends_candidates(&self, mid: &str) -> bool {
        self.end_of_candidates
            || self
                .media
                .iter()
                .any(|m| m.end_of_candidates && m.mid.as_deref() == Some(mid))
    }

    /// A fragment for trickling or restarting on one BUNDLE group (what WHIP and WHEP send: "the
    /// SDP fragment will contain only the offerer-tagged "m=" line of the bundle group", RFC
    /// 9725 section 4.3.2): the credentials and the candidates in the section `mid`, under a
    /// pseudo `m=` line `media_line` (the real one when known, else
    /// [`DEFAULT_PSEUDO_MEDIA`]).
    pub fn for_section(
        mid: impl Into<String>,
        media_line: impl Into<String>,
        ufrag: impl Into<String>,
        pwd: impl Into<String>,
        candidates: Vec<String>,
        end_of_candidates: bool,
    ) -> Self {
        let media_line = media_line.into();
        Self {
            media: vec![FragMedia {
                media_line: if media_line.is_empty() {
                    DEFAULT_PSEUDO_MEDIA.to_owned()
                } else {
                    media_line
                },
                mid: Some(mid.into()),
                ice_ufrag: Some(ufrag.into()),
                ice_pwd: Some(pwd.into()),
                candidates: candidates
                    .into_iter()
                    .map(|c| {
                        let c = c.strip_prefix("a=").unwrap_or(&c);
                        if c.starts_with("candidate:") {
                            c.to_owned()
                        } else {
                            format!("candidate:{c}")
                        }
                    })
                    .collect(),
                end_of_candidates,
            }],
            ..Default::default()
        }
    }

    /// The body, CRLF line endings, session level first.
    pub fn to_body(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for SdpFrag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ice_lite {
            write!(f, "a=ice-lite\r\n")?;
        }
        if let Some(options) = &self.ice_options {
            write!(f, "a=ice-options:{options}\r\n")?;
        }
        if let Some(pacing) = &self.ice_pacing {
            write!(f, "a=ice-pacing:{pacing}\r\n")?;
        }
        if let Some(bundle) = &self.bundle {
            write!(f, "a=group:BUNDLE")?;
            for mid in bundle {
                write!(f, " {mid}")?;
            }
            write!(f, "\r\n")?;
        }
        if let Some(ufrag) = &self.ice_ufrag {
            write!(f, "a=ice-ufrag:{ufrag}\r\n")?;
        }
        if let Some(pwd) = &self.ice_pwd {
            write!(f, "a=ice-pwd:{pwd}\r\n")?;
        }
        if self.end_of_candidates {
            write!(f, "a=end-of-candidates\r\n")?;
        }
        for media in &self.media {
            let line = if media.media_line.is_empty() {
                DEFAULT_PSEUDO_MEDIA
            } else {
                &media.media_line
            };
            write!(f, "m={line}\r\n")?;
            if let Some(mid) = &media.mid {
                write!(f, "a=mid:{mid}\r\n")?;
            }
            if let Some(ufrag) = &media.ice_ufrag {
                write!(f, "a=ice-ufrag:{ufrag}\r\n")?;
            }
            if let Some(pwd) = &media.ice_pwd {
                write!(f, "a=ice-pwd:{pwd}\r\n")?;
            }
            for candidate in &media.candidates {
                write!(f, "a={candidate}\r\n")?;
            }
            if media.end_of_candidates {
                write!(f, "a=end-of-candidates\r\n")?;
            }
        }
        Ok(())
    }
}
