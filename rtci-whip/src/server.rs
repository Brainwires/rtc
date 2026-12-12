//! The server side: a WHIP or WHEP endpoint and the sessions it creates.
//!
//! [`Endpoint::parse`] reads a request. What the protocol answers without the application (a
//! CORS preflight, `HEAD` discovery, `GET`, a wrong method or media type, a missing or refused
//! bearer token, a malformed body) comes back as the response to send; the rest as a
//! [`ServerRequest`] for the application, which answers with the builders of [`Endpoint`]:
//!
//! ```
//! use bytes::Bytes;
//! use rtci_whip::Protocol;
//! use rtci_whip::etag::EntityTag;
//! use rtci_whip::server::{Endpoint, PatchKind, ServerRequest};
//!
//! let endpoint = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/");
//! # let request = http::Request::post("/whip").body(Bytes::new()).unwrap();
//! let response = match endpoint.parse(&request) {
//!     Err(response) => response,
//!     Ok(ServerRequest::Offer { offer }) => {
//!         // ... the engine answers `offer` ...
//!         # let answer = String::new();
//!         let etag = EntityTag::new("ice-1").unwrap();
//!         endpoint.created("abc", &answer, Some(&etag))
//!     }
//!     Ok(ServerRequest::Patch { session, if_match, fragment }) => {
//!         // ... look `session` up: its remote ICE credentials and its tag ...
//!         # let (ufrag, pwd, etag) = ("u", "p", EntityTag::new("ice-1").unwrap());
//!         match endpoint.patch_kind(&fragment, &if_match, ufrag, pwd, &etag) {
//!             Err(response) => response,
//!             Ok(PatchKind::Trickle) => endpoint.trickled(),
//!             Ok(PatchKind::Restart) => endpoint.unprocessable("no ICE restarts here"),
//!             Ok(_) => endpoint.unprocessable("unsupported patch"),
//!         }
//!     }
//!     Ok(ServerRequest::Answer { .. }) => endpoint.unprocessable("no counter-offer pending"),
//!     Ok(ServerRequest::Delete { .. }) => endpoint.deleted(),
//!     Ok(_) => endpoint.unprocessable("unsupported request"),
//! };
//! # let _ = response;
//! ```

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};

use crate::etag::{EntityTag, IfMatch};
use crate::link::{IceServer, Link};
use crate::sdpfrag::SdpFrag;
use crate::{
    APPLICATION_SDP, APPLICATION_TRICKLE_ICE_SDPFRAG, Protocol, WHEP_PROFILE_URN, has_content_type,
    looks_like_sdp,
};

/// Decides whether a bearer token may use the endpoint (RFC 9725 section 4.7.1, RFC 6750
/// section 2.1). Given the token, without the `Bearer ` prefix.
pub type BearerAuth = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// A WHIP or WHEP endpoint: its URL path, the path its sessions live under, and what it gives
/// clients.
#[derive(Clone)]
pub struct Endpoint {
    protocol: Protocol,
    path: String,
    session_prefix: String,
    ice_servers: Vec<IceServer>,
    extensions: Vec<Link>,
    auth: Option<BearerAuth>,
    cors_origin: Option<String>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("protocol", &self.protocol)
            .field("path", &self.path)
            .field("session_prefix", &self.session_prefix)
            .field("ice_servers", &self.ice_servers.len())
            .field("extensions", &self.extensions)
            .field("auth", &self.auth.is_some())
            .field("cors_origin", &self.cors_origin)
            .finish()
    }
}

/// A request the application answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerRequest {
    /// `POST` to the endpoint with an SDP offer (RFC 9725 section 4.2, draft-ietf-wish-whep-05
    /// section 4.3). Answer with [`Endpoint::created`] (or, WHEP, [`Endpoint::counter_offer`],
    /// [`Endpoint::not_live`]).
    Offer {
        /// The offer.
        offer: String,
    },
    /// `PATCH` to a session with an `application/trickle-ice-sdpfrag` body (RFC 9725 section
    /// 4.3.1). [`Endpoint::patch_kind`] tells a trickle from a restart and checks `If-Match`.
    Patch {
        /// The session id: the path after the session prefix.
        session: String,
        /// The request's `If-Match`.
        if_match: IfMatch,
        /// The fragment.
        fragment: SdpFrag,
    },
    /// WHEP: `PATCH` to a session with an `application/sdp` answer to the endpoint's
    /// counter-offer (draft-ietf-wish-whep-05 section 4.3.2). [`Endpoint::answered`] when one was
    /// pending, else [`Endpoint::unprocessable`] (section 4.5.1: "MUST reject an
    /// "application/sdp" PATCH with "422 Unprocessable Content"").
    Answer {
        /// The session id.
        session: String,
        /// The answer.
        answer: String,
    },
    /// `DELETE` of a session (RFC 9725 section 4.2). Any `If-Match` is ignored (section 4.3.1:
    /// "WHIP sessions MUST ignore any entity-tag value sent by the WHIP client when ICE session
    /// matching is not required, as in the HTTP DELETE request").
    Delete {
        /// The session id.
        session: String,
    },
}

/// What a PATCH does to the ICE session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatchKind {
    /// New candidates for the current ICE session: answer [`Endpoint::trickled`].
    Trickle,
    /// New ICE credentials: an ICE restart; answer [`Endpoint::restarted`], or
    /// [`Endpoint::unprocessable`] when restarts are not supported (RFC 9725 section 4.3.1:
    /// "If the WHIP session supports either Trickle ICE or ICE restarts, but not both, it MUST
    /// return a "422 Unprocessable Content" error response for the HTTP PATCH requests that are
    /// not supported").
    Restart,
}

impl Endpoint {
    /// An endpoint of `protocol` at `path` whose sessions are `<session_prefix><id>`. CORS
    /// answers any origin (`Access-Control-Allow-Origin: *`) until
    /// [`with_cors_origin`](Self::with_cors_origin) says otherwise.
    pub fn new(
        protocol: Protocol,
        path: impl Into<String>,
        session_prefix: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            path: path.into(),
            session_prefix: session_prefix.into(),
            ice_servers: vec![],
            extensions: vec![],
            auth: None,
            cors_origin: Some("*".to_owned()),
        }
    }

    /// The STUN / TURN servers given in the `201 Created` (RFC 9725 section 4.6).
    #[must_use]
    pub fn with_ice_servers(mut self, ice_servers: Vec<IceServer>) -> Self {
        self.ice_servers = ice_servers;
        self
    }

    /// The protocol extensions advertised in the `201 Created` (RFC 9725 section 4.9): one
    /// `Link` each, its `rel` the extension URN.
    #[must_use]
    pub fn with_extensions(mut self, extensions: Vec<Link>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Requires a bearer token that `auth` accepts on every request but the CORS preflight
    /// (RFC 9725 section 4.7.1).
    #[must_use]
    pub fn with_bearer_auth(mut self, auth: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        self.auth = Some(Arc::new(auth));
        self
    }

    /// The `Access-Control-Allow-Origin` every response carries; `None` writes no CORS fields.
    #[must_use]
    pub fn with_cors_origin(mut self, origin: Option<String>) -> Self {
        self.cors_origin = origin;
        self
    }

    /// The protocol.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The session URL path of session `id` (what `Location` carries).
    pub fn session_path(&self, id: &str) -> String {
        format!("{}{id}", self.session_prefix)
    }

    /// The session id a path names, when it is under the session prefix.
    pub fn session_id<'a>(&self, path: &'a str) -> Option<&'a str> {
        path.strip_prefix(self.session_prefix.as_str())
            .filter(|id| !id.is_empty() && !id.contains('/'))
    }

    /// Reads a request. `Err` is a response to send as it is: an error, or a request the
    /// endpoint answers itself.
    ///
    /// * `OPTIONS` (the endpoint or a session): `200 OK` with `Accept-Post: application/sdp` and
    ///   the CORS fields (RFC 9725 section 4.2: "The WHIP endpoints MUST support OPTIONS
    ///   requests"; the token is not asked for, section 4.7.1: "except the preflight OPTIONS
    ///   requests for CORS").
    /// * A missing or refused bearer token: `401 Unauthorized` with `WWW-Authenticate: Bearer`
    ///   (RFC 6750 section 3).
    /// * `GET`: `204 No Content` (RFC 9725 section 4.1: "MUST return a 2xx successful response
    ///   with no content when a GET request is received").
    /// * WHEP `HEAD` of the endpoint: `200 OK`, `Content-Type: application/sdp` and
    ///   `Link: <urn:ietf:params:whep>; rel="profile"`, no body (draft-ietf-wish-whep-05 section
    ///   4.2). WHIP `HEAD`: as `GET` without a body.
    /// * `POST` to the endpoint whose `Content-Type` is not `application/sdp`: `415 Unsupported
    ///   Media Type` (draft-ietf-wish-whep-05 section 4.3.5 MUST; RFC 9725 section 4.2 "an
    ///   appropriate 4xx"); a body that is not an SDP description: `400 Bad Request`.
    /// * `PATCH` of a session whose `Content-Type` is neither `application/trickle-ice-sdpfrag`
    ///   nor (WHEP) `application/sdp`: `415`; a fragment that does not parse: `400`.
    /// * A path that is neither the endpoint nor a session: `404 Not Found`; a method the path
    ///   does not take: `405 Method Not Allowed` with `Allow`.
    // A response is the one value the caller sends either way.
    #[allow(clippy::result_large_err)]
    pub fn parse<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<ServerRequest, Response<Bytes>> {
        let path = request.uri().path();
        let session = self.session_id(path);
        let on_endpoint = path == self.path;
        if !on_endpoint && session.is_none() {
            return Err(self.status(StatusCode::NOT_FOUND));
        }
        let method = request.method();
        if method == Method::OPTIONS {
            return Err(self.options());
        }
        if let Some(auth) = &self.auth {
            let token = request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(bearer_token);
            if !token.is_some_and(|t| auth(t)) {
                let mut response = self.status(StatusCode::UNAUTHORIZED);
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                return Err(response);
            }
        }
        let body = request.body().as_ref();
        if method == Method::GET {
            return Err(self.status(StatusCode::NO_CONTENT));
        }
        if method == Method::HEAD {
            if on_endpoint && self.protocol == Protocol::Whep {
                let mut response = self.status(StatusCode::OK);
                let headers = response.headers_mut();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(APPLICATION_SDP),
                );
                if let Ok(link) =
                    HeaderValue::from_str(&Link::new(WHEP_PROFILE_URN, "profile").value())
                {
                    headers.insert(header::LINK, link);
                }
                return Err(response);
            }
            return Err(self.status(StatusCode::NO_CONTENT));
        }
        if on_endpoint {
            if method != Method::POST {
                return Err(self.not_allowed("OPTIONS, GET, HEAD, POST"));
            }
            if !has_content_type(request.headers(), APPLICATION_SDP) {
                return Err(self.status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
            }
            let Some(offer) = looks_like_sdp(body) else {
                return Err(self.status(StatusCode::BAD_REQUEST));
            };
            return Ok(ServerRequest::Offer {
                offer: offer.to_owned(),
            });
        }
        let session = session.unwrap_or_default().to_owned();
        if method == Method::DELETE {
            return Ok(ServerRequest::Delete { session });
        }
        if method != Method::PATCH {
            return Err(self.not_allowed("OPTIONS, GET, HEAD, PATCH, DELETE"));
        }
        if has_content_type(request.headers(), APPLICATION_TRICKLE_ICE_SDPFRAG) {
            let Ok(fragment) = SdpFrag::parse(body) else {
                return Err(self.status(StatusCode::BAD_REQUEST));
            };
            return Ok(ServerRequest::Patch {
                session,
                if_match: IfMatch::from_headers(request.headers()),
                fragment,
            });
        }
        if self.protocol == Protocol::Whep && has_content_type(request.headers(), APPLICATION_SDP) {
            let Some(answer) = looks_like_sdp(body) else {
                return Err(self.status(StatusCode::BAD_REQUEST));
            };
            return Ok(ServerRequest::Answer {
                session,
                answer: answer.to_owned(),
            });
        }
        Err(self.status(StatusCode::UNSUPPORTED_MEDIA_TYPE))
    }

    /// Decides what a PATCH of a session whose remote ICE credentials are `ufrag` / `pwd`
    /// and whose current tag is `etag` does, and checks its precondition (RFC 9725 section
    /// 4.3.1: "with a "428 Precondition Required" response for a missing entity-tag and a "412
    /// Precondition Failed" response for a non-matching entity-tag"). A restart is a
    /// fragment with other credentials (section 4.3.3); its `If-Match` is `*` (or the current
    /// tag).
    // A response is the one value the caller sends either way.
    #[allow(clippy::result_large_err)]
    pub fn patch_kind(
        &self,
        fragment: &SdpFrag,
        if_match: &IfMatch,
        ufrag: &str,
        pwd: &str,
        etag: &EntityTag,
    ) -> Result<PatchKind, Response<Bytes>> {
        match if_match {
            IfMatch::Missing => return Err(self.status(StatusCode::PRECONDITION_REQUIRED)),
            IfMatch::Invalid => return Err(self.status(StatusCode::BAD_REQUEST)),
            _ if !if_match.holds(etag) => {
                return Err(self.status(StatusCode::PRECONDITION_FAILED));
            }
            _ => {}
        }
        Ok(if fragment.is_restart(ufrag, pwd) {
            PatchKind::Restart
        } else {
            PatchKind::Trickle
        })
    }

    /// `201 Created` for a new session `id`: the answer as `application/sdp`, `Location`, the
    /// ICE session's `ETag` (RFC 9725 section 4.3.1: "The initial value of the entity-tag
    /// identifying the initial ICE session MUST be returned in an ETag header field in the "201
    /// Created" response"), one `Link` per ICE server and per extension.
    pub fn created(&self, id: &str, answer: &str, etag: Option<&EntityTag>) -> Response<Bytes> {
        let mut response = self.with_body(
            StatusCode::CREATED,
            APPLICATION_SDP,
            Bytes::from(answer.to_owned()),
        );
        self.session_fields(&mut response, id, etag);
        response
    }

    /// WHEP `406 Not Acceptable` with the endpoint's own offer as `application/sdp` and the
    /// `Location` of the session that its answer creates (draft-ietf-wish-whep-05 section
    /// 4.3.2). The player answers with a PATCH ([`ServerRequest::Answer`]).
    pub fn counter_offer(
        &self,
        id: &str,
        offer: &str,
        etag: Option<&EntityTag>,
    ) -> Response<Bytes> {
        let mut response = self.with_body(
            StatusCode::NOT_ACCEPTABLE,
            APPLICATION_SDP,
            Bytes::from(offer.to_owned()),
        );
        self.session_fields(&mut response, id, etag);
        response
    }

    /// `204 No Content` for the answer to a counter-offer (draft-ietf-wish-whep-05 section
    /// 4.3.2: "The WHEP endpoint MUST return a "204 No Content" response").
    pub fn answered(&self) -> Response<Bytes> {
        self.status(StatusCode::NO_CONTENT)
    }

    /// `204 No Content` for a trickle PATCH, without a body or an `ETag` (RFC 9725 section
    /// 4.3.2: "it MUST return a "204 No Content" response without a body and MUST NOT include
    /// an ETag header").
    pub fn trickled(&self) -> Response<Bytes> {
        self.status(StatusCode::NO_CONTENT)
    }

    /// `200 OK` for an ICE restart: the session's new ICE credentials and candidates as
    /// `application/trickle-ice-sdpfrag` and the new ICE session's `ETag` (RFC 9725 section
    /// 4.3.3: it "SHALL return a "200 OK" with an "application/trickle-ice-sdpfrag" body
    /// containing the new ICE username fragment and password ... MUST contain the new
    /// entity-tag").
    pub fn restarted(&self, fragment: &SdpFrag, etag: &EntityTag) -> Response<Bytes> {
        let mut response = self.with_body(
            StatusCode::OK,
            APPLICATION_TRICKLE_ICE_SDPFRAG,
            Bytes::from(fragment.to_body()),
        );
        if let Ok(value) = HeaderValue::from_str(&etag.header_value()) {
            response.headers_mut().insert(header::ETAG, value);
        }
        response
    }

    /// `200 OK` for a `DELETE`.
    pub fn deleted(&self) -> Response<Bytes> {
        self.status(StatusCode::OK)
    }

    /// `404 Not Found`: no such session.
    pub fn not_found(&self) -> Response<Bytes> {
        self.status(StatusCode::NOT_FOUND)
    }

    /// `400 Bad Request` with `reason` as a problem details object (RFC 9457; RFC 9725 section
    /// 4.1: endpoints "could convey finer-grained error information by a problem details json
    /// object").
    pub fn bad_request(&self, reason: &str) -> Response<Bytes> {
        self.problem(StatusCode::BAD_REQUEST, reason)
    }

    /// `422 Unprocessable Content` with `reason` as problem details: an offer the endpoint
    /// cannot take whole (RFC 9725 sections 4.4.2, 4.4.3), a PATCH it does not support (section
    /// 4.3.1), an answer with no counter-offer pending (draft-ietf-wish-whep-05 section 4.5.1).
    pub fn unprocessable(&self, reason: &str) -> Response<Bytes> {
        self.problem(StatusCode::UNPROCESSABLE_ENTITY, reason)
    }

    /// WHEP `409 Conflict` with `Retry-After`: the stream is not live yet
    /// (draft-ietf-wish-whep-05 section 4.3.9: the endpoint "SHALL return a "409 Conflict"
    /// response ... with a "Retry-After" header field").
    pub fn not_live(&self, retry_after_seconds: u32) -> Response<Bytes> {
        let mut response = self.status(StatusCode::CONFLICT);
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_seconds));
        response
    }

    /// `503 Service Unavailable` with `Retry-After` (RFC 9725 section 4.5).
    pub fn unavailable(&self, retry_after_seconds: u32) -> Response<Bytes> {
        let mut response = self.status(StatusCode::SERVICE_UNAVAILABLE);
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_seconds));
        response
    }

    /// `307 Temporary Redirect` to another endpoint (RFC 9725 section 4.5: "the preferred method
    /// for performing load balancing is via the "307 Temporary Redirect" response status code").
    pub fn redirect(&self, location: &str) -> Response<Bytes> {
        let mut response = self.status(StatusCode::TEMPORARY_REDIRECT);
        if let Ok(value) = HeaderValue::from_str(location) {
            response.headers_mut().insert(header::LOCATION, value);
        }
        response
    }

    /// A response of `status` without a body, with the CORS fields.
    pub fn status(&self, status: StatusCode) -> Response<Bytes> {
        let mut response = Response::new(Bytes::new());
        *response.status_mut() = status;
        self.cors(&mut response);
        response
    }

    fn problem(&self, status: StatusCode, reason: &str) -> Response<Bytes> {
        let detail = reason.replace('\\', "\\\\").replace('"', "\\\"");
        let body = format!(
            "{{\"type\":\"about:blank\",\"title\":\"{}\",\"detail\":\"{detail}\"}}",
            status.canonical_reason().unwrap_or("")
        );
        self.with_body(status, "application/problem+json", Bytes::from(body))
    }

    fn with_body(
        &self,
        status: StatusCode,
        content_type: &'static str,
        body: Bytes,
    ) -> Response<Bytes> {
        let mut response = Response::new(body);
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        self.cors(&mut response);
        response
    }

    fn session_fields(&self, response: &mut Response<Bytes>, id: &str, etag: Option<&EntityTag>) {
        let headers = response.headers_mut();
        if let Ok(location) = HeaderValue::from_str(&self.session_path(id)) {
            headers.insert(header::LOCATION, location);
        }
        if let Some(etag) = etag
            && let Ok(value) = HeaderValue::from_str(&etag.header_value())
        {
            headers.insert(header::ETAG, value);
        }
        for server in &self.ice_servers {
            if let Ok(value) = HeaderValue::from_str(&server.link_value()) {
                headers.append(header::LINK, value);
            }
        }
        for extension in &self.extensions {
            if let Ok(value) = HeaderValue::from_str(&extension.value()) {
                headers.append(header::LINK, value);
            }
        }
    }

    fn options(&self) -> Response<Bytes> {
        let mut response = self.status(StatusCode::OK);
        let headers = response.headers_mut();
        headers.insert("accept-post", HeaderValue::from_static(APPLICATION_SDP));
        headers.insert(
            "accept-patch",
            HeaderValue::from_static(if self.protocol == Protocol::Whep {
                "application/trickle-ice-sdpfrag, application/sdp"
            } else {
                APPLICATION_TRICKLE_ICE_SDPFRAG
            }),
        );
        if self.cors_origin.is_some() {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("OPTIONS, GET, HEAD, POST, PATCH, DELETE"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Authorization, Content-Type, If-Match"),
            );
        }
        response
    }

    fn not_allowed(&self, allow: &'static str) -> Response<Bytes> {
        let mut response = self.status(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(allow));
        response
    }

    fn cors(&self, response: &mut Response<Bytes>) {
        let Some(origin) = &self.cors_origin else {
            return;
        };
        let headers = response.headers_mut();
        if let Ok(value) = HeaderValue::from_str(origin) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        }
        // A cross-origin page reads these only when they are exposed (Fetch, CORS-safelisted
        // response fields do not include them).
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(
                "Location, ETag, Link, Retry-After, Accept-Post, Accept-Patch",
            ),
        );
    }
}

/// The token of an `Authorization: Bearer <token>` field (the scheme without case, RFC 9110
/// section 11.1).
pub fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}
