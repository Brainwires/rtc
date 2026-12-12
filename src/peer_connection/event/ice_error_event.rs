//! ICE error event types.
//!
//! Contains error information emitted when ICE candidate gathering fails.

/// ICE candidate gathering error event.
///
/// This event provides detailed information about errors that occur during
/// ICE candidate gathering, such as STUN/TURN server failures, network issues,
/// or permission problems.
///
/// # Fields
///
/// - `address` - Host candidate's related address (may be empty)
/// - `port` - Host candidate's related port
/// - `url` - STUN or TURN URL that caused the error
/// - `error_code` - Numeric error code
/// - `error_text` - Human-readable error description
///
/// # Common Error Codes
///
/// - `701` - STUN/TURN server unreachable
/// - `702` - TURN authentication failed
/// - `703` - TURN allocation failed
/// - `710` - Network permission denied
///
/// # Examples
///
/// ```
/// use rtci::peer_connection::event::RTCPeerConnectionEvent;
///
/// # fn handle_event(event: RTCPeerConnectionEvent) {
/// match event {
///     RTCPeerConnectionEvent::OnIceCandidateErrorEvent(error) => {
///         eprintln!(
///             "ICE gathering error {}: {} (URL: {})",
///             error.error_code, error.error_text, error.url
///         );
///         
///         // Handle specific error codes
///         match error.error_code {
///             701 => eprintln!("STUN/TURN server unreachable"),
///             702 => eprintln!("TURN authentication failed - check credentials"),
///             _ => {}
///         }
///     }
///     _ => {}
/// }
/// # }
/// ```
///
/// # Specification
///
/// See [RTCPeerConnectionIceErrorEvent](https://www.w3.org/TR/webrtc/#rtcpeerconnectioniceerrorevent)
#[derive(Default, Clone, Debug)]
#[non_exhaustive]
pub struct RTCPeerConnectionIceErrorEvent {
    /// Host candidate's related address.
    ///
    /// The address from which the host ICE candidate was gathered (may be empty).
    pub address: String,

    /// Host candidate's related port.
    ///
    /// The port from which the host ICE candidate was gathered.
    pub port: u16,

    /// STUN or TURN URL that caused the error.
    ///
    /// The URL of the server that was being contacted when the error occurred.
    pub url: String,

    /// Numeric STUN error code.
    ///
    /// A numeric error code in the range 300-699 per RFC 8489 §14.8.
    pub error_code: u16,

    /// Human-readable error description.
    ///
    /// Textual description of the error that occurred.
    pub error_text: String,

    /// The id of the ICE transport whose gathering failed. Not a W3C member. The application
    /// may set it when it reports the error; left `None`, the connection fills it with the
    /// transport one of whose local candidates has `address`, or else the default transport.
    pub ice_transport: Option<crate::peer_connection::transport::RTCTransportId>,
}

impl RTCPeerConnectionIceErrorEvent {
    /// Creates an empty `RTCPeerConnectionIceErrorEvent` (all defaults).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`Self::address`].
    pub fn with_address(mut self, address: impl Into<String>) -> Self {
        self.address = address.into();
        self
    }

    /// Sets [`Self::port`].
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets [`Self::url`].
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    /// Sets [`Self::error_code`].
    pub fn with_error_code(mut self, error_code: u16) -> Self {
        self.error_code = error_code;
        self
    }

    /// Sets [`Self::error_text`].
    pub fn with_error_text(mut self, error_text: impl Into<String>) -> Self {
        self.error_text = error_text.into();
        self
    }

    /// Sets [`Self::ice_transport`].
    pub fn with_ice_transport(
        mut self,
        ice_transport: crate::peer_connection::transport::RTCTransportId,
    ) -> Self {
        self.ice_transport = Some(ice_transport);
        self
    }
}
