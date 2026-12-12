//! The SFU's HTTP side: WHIP at `/whip`, WHEP at `/whep`, sessions under `/whip/session/<id>`
//! and `/whep/session/<id>`, through `rtci-whip`'s framework-free endpoint. Any HTTP stack can
//! carry it: the binary hands it axum's requests.

use std::time::Instant;

use bytes::Bytes;
use http::{Request, Response};
use rtci_whip::Protocol;
use rtci_whip::link::IceServer;
use rtci_whip::server::{Endpoint, PatchKind, ServerRequest};

use crate::sfu::{Role, Sfu, SfuError};

/// How long a WHEP player waits before it asks again while nothing is live (draft-ietf-wish-whep-05
/// section 4.3.9).
pub const RETRY_AFTER_SECONDS: u32 = 1;

/// The WHIP and WHEP endpoints.
#[derive(Debug, Clone)]
pub struct SfuHttp {
    whip: Endpoint,
    whep: Endpoint,
}

impl SfuHttp {
    /// The two endpoints, with the ICE servers they give clients and the bearer token they ask
    /// for (none: open).
    pub fn new(ice_servers: Vec<IceServer>, token: Option<String>) -> Self {
        let mut whip = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/")
            .with_ice_servers(ice_servers.clone());
        let mut whep =
            Endpoint::new(Protocol::Whep, "/whep", "/whep/session/").with_ice_servers(ice_servers);
        if let Some(token) = token {
            let t = token.clone();
            whip = whip.with_bearer_auth(move |given| given == t);
            whep = whep.with_bearer_auth(move |given| given == token);
        }
        Self { whip, whep }
    }

    /// Answers `request` on `sfu` at `now`.
    pub fn handle<B: AsRef<[u8]>>(
        &self,
        sfu: &mut Sfu,
        now: Instant,
        request: &Request<B>,
    ) -> Response<Bytes> {
        let (endpoint, role) = if request.uri().path().starts_with("/whep") {
            (&self.whep, Role::Subscriber)
        } else {
            (&self.whip, Role::Publisher)
        };
        match endpoint.parse(request) {
            Err(response) => response,
            Ok(ServerRequest::Offer { offer }) => {
                let created = match role {
                    Role::Publisher => sfu.publish(now, &offer),
                    Role::Subscriber => sfu.subscribe(now, &offer),
                };
                match created {
                    Ok(c) => endpoint.created(&c.id, &c.answer, Some(&c.etag)),
                    Err(SfuError::NotLive) => endpoint.not_live(RETRY_AFTER_SECONDS),
                    Err(SfuError::PublisherLive) => endpoint.status(http::StatusCode::CONFLICT),
                    Err(e @ SfuError::BadOffer(_)) => endpoint.bad_request(&e.to_string()),
                    // RFC 9725 section 4.4.3: rather than a partly accepted session, a 422.
                    Err(e) => endpoint.unprocessable(&e.to_string()),
                }
            }
            Ok(ServerRequest::Patch {
                session,
                if_match,
                fragment,
            }) => {
                if sfu.role(&session) != Some(role) {
                    return endpoint.not_found();
                }
                let Some((ufrag, pwd, etag)) = sfu.ice_session(&session) else {
                    return endpoint.not_found();
                };
                let etag = etag.clone();
                let (ufrag, pwd) = (ufrag.to_owned(), pwd.to_owned());
                match endpoint.patch_kind(&fragment, &if_match, &ufrag, &pwd, &etag) {
                    Err(response) => response,
                    Ok(PatchKind::Trickle) => {
                        sfu.trickle(now, &session, &fragment);
                        endpoint.trickled()
                    }
                    // RFC 9725 section 4.3.1: a session that supports one of the two answers
                    // the other 422.
                    Ok(PatchKind::Restart) => {
                        endpoint.unprocessable("this SFU takes trickle ICE, not ICE restarts")
                    }
                    Ok(_) => endpoint.unprocessable("unsupported PATCH kind"),
                }
            }
            Ok(ServerRequest::Answer { .. }) => {
                endpoint.unprocessable("this SFU sends no counter-offers")
            }
            Ok(ServerRequest::Delete { session }) => {
                if sfu.role(&session) == Some(role) && sfu.delete(now, &session) {
                    endpoint.deleted()
                } else {
                    endpoint.not_found()
                }
            }
            Ok(_) => endpoint.unprocessable("unsupported request"),
        }
    }
}
