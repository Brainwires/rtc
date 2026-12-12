//! The client side: a WHIP client or a WHEP player.
//!
//! [`Client::offer_request`] builds the POST; [`Client::read_offer_response`] reads what came
//! back into a [`Session`] (or a redirect, a counter-offer, a wait). The session builds the
//! PATCH and DELETE requests and keeps the entity-tag of the ICE session current.
//!
//! The client follows RFC 9725 section 4.3.2 for trickling: candidates gathered before the
//! `201 Created` are buffered and sent in one PATCH once it arrives; [`Session`] keeps no
//! buffer itself, the application does.

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use std::time::Duration;
use url::Url;

use crate::etag::EntityTag;
use crate::link::{IceServer, Link};
use crate::sdpfrag::SdpFrag;
use crate::{
    APPLICATION_SDP, APPLICATION_TRICKLE_ICE_SDPFRAG, ICE_SERVER_REL, Protocol, has_content_type,
    looks_like_sdp,
};

/// What went wrong reading a response.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// A status the step does not expect. Its generic meaning applies (RFC 9725 section 4.1:
    /// clients "MUST be able to handle all applicable status codes by gracefully falling back
    /// to the generic n00 semantics").
    #[error("unexpected status {0}")]
    Status(StatusCode),
    /// A `201 Created` or `406` counter-offer without a `Location`.
    #[error("no Location in the response")]
    MissingLocation,
    /// A `Location` that is not a URL relative to the endpoint.
    #[error("the Location is not a URL: {0}")]
    BadLocation(String),
    /// The body is not of the media type the step expects, or does not parse.
    #[error("the response body is not {0}")]
    BadBody(&'static str),
    /// A request could not be built (an endpoint URL or token an HTTP field cannot carry).
    #[error("the request cannot be built: {0}")]
    Request(String),
}

/// The outcome of the offer POST.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum OfferOutcome {
    /// `201 Created`: the session exists, its answer is in [`Session::answer`].
    Created(Session),
    /// WHEP `406 Not Acceptable` with the endpoint's own offer (draft-ietf-wish-whep-05 section
    /// 4.3.2): answer it with [`Session::answer_request`]. The session is in
    /// [`Session::counter_offer`].
    CounterOffer(Session),
    /// `307` / `308`: POST the same offer to this endpoint instead (RFC 9725 section 4.5:
    /// clients "SHALL support HTTP redirections").
    Redirect(Url),
    /// `409 Conflict` (WHEP: the stream is not live) or `503 Service Unavailable`: try again,
    /// not before the `Retry-After` when there is one (draft-ietf-wish-whep-05 section 4.3.9:
    /// "MUST NOT send a new request before the time indicated").
    RetryAfter(Option<Duration>),
}

/// A WHIP client or WHEP player of one endpoint.
#[derive(Debug, Clone)]
pub struct Client {
    protocol: Protocol,
    endpoint: Url,
    token: Option<String>,
}

impl Client {
    /// A client of the endpoint at `endpoint`, with a bearer token or none (RFC 9725 section
    /// 4.7.1: "In case the WHIP client is not configured to use a bearer token, the HTTP
    /// Authorization header field MUST NOT be sent in any request").
    pub fn new(protocol: Protocol, endpoint: Url, token: Option<String>) -> Self {
        Self {
            protocol,
            endpoint,
            token,
        }
    }

    /// The endpoint URL.
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// The same client on another endpoint (after [`OfferOutcome::Redirect`]).
    #[must_use]
    pub fn redirected(&self, endpoint: Url) -> Self {
        Self {
            endpoint,
            ..self.clone()
        }
    }

    /// The POST of `offer` to the endpoint, `Content-Type: application/sdp`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Request`] when the token cannot be a header value.
    pub fn offer_request(&self, offer: &str) -> Result<Request<Bytes>, ClientError> {
        request(
            http::Method::POST,
            &self.endpoint,
            self.token.as_deref(),
            Some(APPLICATION_SDP),
            None,
            Bytes::from(offer.to_owned()),
        )
    }

    /// Reads the response to [`offer_request`](Self::offer_request).
    ///
    /// # Errors
    ///
    /// [`ClientError::Status`] for any other status (a 4xx, a 5xx without retry); a missing
    /// `Location` or SDP body in a `201` or a WHEP `406`. A `406` without an SDP offer is a
    /// plain error (draft-ietf-wish-whep-05 section 4.3.3: it "MUST NOT be interpreted as a
    /// counter-offer").
    pub fn read_offer_response<B: AsRef<[u8]>>(
        &self,
        response: &Response<B>,
    ) -> Result<OfferOutcome, ClientError> {
        let status = response.status();
        let headers = response.headers();
        match status {
            StatusCode::CREATED => Ok(OfferOutcome::Created(self.session(response, false)?)),
            StatusCode::NOT_ACCEPTABLE
                if self.protocol == Protocol::Whep
                    && has_content_type(headers, APPLICATION_SDP)
                    && looks_like_sdp(response.body().as_ref()).is_some() =>
            {
                Ok(OfferOutcome::CounterOffer(self.session(response, true)?))
            }
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => {
                let location = location(headers).ok_or(ClientError::MissingLocation)?;
                let url = self
                    .endpoint
                    .join(location)
                    .map_err(|_| ClientError::BadLocation(location.to_owned()))?;
                Ok(OfferOutcome::Redirect(url))
            }
            StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE => {
                Ok(OfferOutcome::RetryAfter(retry_after(headers)))
            }
            other => Err(ClientError::Status(other)),
        }
    }

    fn session<B: AsRef<[u8]>>(
        &self,
        response: &Response<B>,
        counter: bool,
    ) -> Result<Session, ClientError> {
        let headers = response.headers();
        let location = location(headers).ok_or(ClientError::MissingLocation)?;
        let url = self
            .endpoint
            .join(location)
            .map_err(|_| ClientError::BadLocation(location.to_owned()))?;
        if !has_content_type(headers, APPLICATION_SDP) {
            return Err(ClientError::BadBody(APPLICATION_SDP));
        }
        let sdp = looks_like_sdp(response.body().as_ref())
            .ok_or(ClientError::BadBody(APPLICATION_SDP))?
            .to_owned();
        let links = Link::from_headers(headers);
        let ice_servers = IceServer::from_links(&links);
        let extensions = links
            .into_iter()
            .filter(|l| !l.has_rel(ICE_SERVER_REL))
            .collect();
        let (answer, counter_offer) = if counter {
            (None, Some(sdp))
        } else {
            (Some(sdp), None)
        };
        Ok(Session {
            url,
            token: self.token.clone(),
            etag: EntityTag::from_headers(headers),
            answer,
            counter_offer,
            ice_servers,
            extensions,
        })
    }
}

/// A session the endpoint created.
#[derive(Debug, Clone)]
pub struct Session {
    /// The session URL (the `Location`, resolved against the endpoint URL).
    pub url: Url,
    token: Option<String>,
    /// The entity-tag of the current ICE session: from the `201 Created`, then from each
    /// restart's `200 OK`.
    pub etag: Option<EntityTag>,
    /// The endpoint's answer (a `201 Created`).
    pub answer: Option<String>,
    /// WHEP: the endpoint's counter-offer (a `406`), to answer with
    /// [`answer_request`](Self::answer_request).
    pub counter_offer: Option<String>,
    /// The STUN / TURN servers the endpoint gave (RFC 9725 section 4.6).
    pub ice_servers: Vec<IceServer>,
    /// The other `Link`s: the protocol extensions (RFC 9725 section 4.9), unknown ones
    /// included (a client "MUST ignore any Link target attribute with an unknown rel"; they
    /// are kept here for the application to ignore).
    pub extensions: Vec<Link>,
}

impl Session {
    /// A trickle PATCH of `fragment` (candidates under the current credentials), `If-Match`
    /// the current entity-tag (RFC 9725 section 4.3.2: clients "that support Trickle ICE MUST
    /// make use of entity-tags and conditional requests"). Without a tag (the endpoint gave
    /// none) no `If-Match` is sent.
    ///
    /// # Errors
    ///
    /// [`ClientError::Request`] when a field cannot be carried.
    pub fn trickle_request(&self, fragment: &SdpFrag) -> Result<Request<Bytes>, ClientError> {
        let etag = self.etag.as_ref().map(EntityTag::header_value);
        self.patch(fragment, etag.as_deref())
    }

    /// An ICE restart PATCH of `fragment` (new credentials and candidates), `If-Match: "*"` as
    /// RFC 9725 section 4.3.3 writes it ("MUST contain an If-Match header field with a
    /// field-value of "*"").
    ///
    /// # Errors
    ///
    /// [`ClientError::Request`] when a field cannot be carried.
    pub fn restart_request(&self, fragment: &SdpFrag) -> Result<Request<Bytes>, ClientError> {
        self.patch(fragment, Some("\"*\""))
    }

    fn patch(
        &self,
        fragment: &SdpFrag,
        if_match: Option<&str>,
    ) -> Result<Request<Bytes>, ClientError> {
        request(
            http::Method::PATCH,
            &self.url,
            self.token.as_deref(),
            Some(APPLICATION_TRICKLE_ICE_SDPFRAG),
            if_match,
            Bytes::from(fragment.to_body()),
        )
    }

    /// Reads the response to a trickle PATCH: `204 No Content`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Status`] for anything else (`412`: the ICE session moved on; `428`;
    /// `422`: trickle not supported).
    pub fn read_trickle_response<B>(&self, response: &Response<B>) -> Result<(), ClientError> {
        match response.status() {
            s if s.is_success() => Ok(()),
            other => Err(ClientError::Status(other)),
        }
    }

    /// Reads the response to a restart PATCH: `200 OK` with the endpoint's new ICE
    /// credentials and candidates, and a new `ETag` that this session now carries.
    ///
    /// # Errors
    ///
    /// [`ClientError::Status`] for another status (the endpoint keeps the previous ICE session,
    /// RFC 9725 section 4.3.3); [`ClientError::BadBody`] for a body that is not a fragment.
    pub fn read_restart_response<B: AsRef<[u8]>>(
        &mut self,
        response: &Response<B>,
    ) -> Result<SdpFrag, ClientError> {
        if response.status() != StatusCode::OK {
            return Err(ClientError::Status(response.status()));
        }
        if !has_content_type(response.headers(), APPLICATION_TRICKLE_ICE_SDPFRAG) {
            return Err(ClientError::BadBody(APPLICATION_TRICKLE_ICE_SDPFRAG));
        }
        let fragment = SdpFrag::parse(response.body().as_ref())
            .map_err(|_| ClientError::BadBody(APPLICATION_TRICKLE_ICE_SDPFRAG))?;
        if let Some(etag) = EntityTag::from_headers(response.headers()) {
            self.etag = Some(etag);
        }
        Ok(fragment)
    }

    /// WHEP: the PATCH of the player's `answer` to the endpoint's counter-offer
    /// (draft-ietf-wish-whep-05 section 4.3.2), `Content-Type: application/sdp`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Request`] when a field cannot be carried.
    pub fn answer_request(&self, answer: &str) -> Result<Request<Bytes>, ClientError> {
        request(
            http::Method::PATCH,
            &self.url,
            self.token.as_deref(),
            Some(APPLICATION_SDP),
            None,
            Bytes::from(answer.to_owned()),
        )
    }

    /// The DELETE that ends the session (RFC 9725 section 4.2), without `If-Match` (section
    /// 4.3.1: clients "SHOULD NOT use entity-tag validation when matching a specific ICE
    /// session is not required, for example, when initiating a DELETE request").
    ///
    /// # Errors
    ///
    /// [`ClientError::Request`] when a field cannot be carried.
    pub fn delete_request(&self) -> Result<Request<Bytes>, ClientError> {
        request(
            http::Method::DELETE,
            &self.url,
            self.token.as_deref(),
            None,
            None,
            Bytes::new(),
        )
    }
}

fn request(
    method: http::Method,
    url: &Url,
    token: Option<&str>,
    content_type: Option<&'static str>,
    if_match: Option<&str>,
    body: Bytes,
) -> Result<Request<Bytes>, ClientError> {
    let mut builder = Request::builder().method(method).uri(url.as_str());
    if let Some(token) = token {
        let value = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| ClientError::Request(e.to_string()))?;
        builder = builder.header(header::AUTHORIZATION, value);
    }
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    if let Some(if_match) = if_match {
        builder = builder.header(header::IF_MATCH, if_match);
    }
    builder
        .body(body)
        .map_err(|e| ClientError::Request(e.to_string()))
}

fn location(headers: &http::HeaderMap) -> Option<&str> {
    headers.get(header::LOCATION).and_then(|v| v.to_str().ok())
}

/// `Retry-After` in seconds (RFC 9110 section 10.2.3). An HTTP-date is not read: `None`.
fn retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}
