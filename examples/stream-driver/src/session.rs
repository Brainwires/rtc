//! High-level peer session facade (feature `peer`): composes [`PeerDriver`], [`PerfectNegotiation`],
//! and a channel-driven driver loop into a single drop-in session handle.
//!
//! Applications hand [`PeerSession::new`] a [`PeerDriver`] and a [`SessionConfig`] (polite or
//! impolite role) and receive `(PeerSession, PeerSessionHandle, PeerSessionEvents)`:
//!
//! - [`PeerSession::spawn`] / [`PeerSession::run`] drives the sockets, timers, ICE gathering,
//!   and automatic W3C perfect negotiation on the driver's [`Runtime`](crate::runtime::Runtime).
//! - [`PeerSessionHandle`] exposes high-level signaling (`apply_remote_description`,
//!   `add_remote_candidate`), DataChannel helpers (`create_data_channel`, `send_data_channel`,
//!   `send_data_channel_text`), stats (`stats`), graceful shutdown (`shutdown`), and full
//!   escape hatches (`with_pc`, `with_driver`).
//! - [`PeerSessionEvents`] delivers causally ordered [`SessionEvent`]s — `LocalDescription` is
//!   always emitted before any `LocalCandidate` gathered after it.

use crate::negotiation::PerfectNegotiation;
use crate::peer::{PeerDriver, PeerDriverEvent};
use crate::runtime::JoinHandle;
use crate::task::{DEFAULT_STEP_WAIT, TaskEnded};
use bytes::BytesMut;
use futures_core::Stream;
use rtci::Error as RtcError;
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::event::{
    RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent, RTCTrackEventInit,
};
use rtci::peer_connection::message::TaggedRTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::sansio::Protocol;
use rtci::statistics::StatsSelector;
use rtci::statistics::report::RTCStatsReport;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

/// Configuration for [`PeerSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfig {
    /// Whether this side is the *polite* peer in W3C perfect negotiation (rolls back its
    /// pending offer on glare rather than ignoring the remote offer).
    pub polite: bool,
    /// Maximum wait per driver step when idle (defaults to [`DEFAULT_STEP_WAIT`]).
    pub step_wait: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            polite: false,
            step_wait: DEFAULT_STEP_WAIT,
        }
    }
}

impl SessionConfig {
    /// Creates a [`SessionConfig`] with the given politeness role and default step wait.
    #[must_use]
    pub fn new(polite: bool) -> Self {
        Self {
            polite,
            step_wait: DEFAULT_STEP_WAIT,
        }
    }

    /// Sets the maximum idle wait per driver step.
    #[must_use]
    pub fn with_step_wait(mut self, wait: Duration) -> Self {
        self.step_wait = wait;
        self
    }
}

/// Errors returned by [`PeerSessionHandle`] operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// The session loop has already ended.
    #[error("the peer session has ended")]
    Ended,
    /// The underlying `rtci` peer connection returned an error.
    #[error(transparent)]
    Rtc(#[from] RtcError),
}

impl From<TaskEnded> for SessionError {
    fn from(_: TaskEnded) -> Self {
        Self::Ended
    }
}

/// Events emitted by [`PeerSession`] in causal order.
#[non_exhaustive]
pub enum SessionEvent {
    /// A local SDP offer or answer to transmit over the application's signaling channel.
    LocalDescription(RTCSessionDescription),
    /// A local ICE candidate (or empty end-of-candidates marker) to trickle to the peer.
    LocalCandidate(RTCIceCandidateInit),
    /// Connection state transition.
    ConnectionState(RTCPeerConnectionState),
    /// A DataChannel opened (either locally created or peer-initiated).
    DataChannelOpen(RTCDataChannelId),
    /// A DataChannel closed.
    DataChannelClose(RTCDataChannelId),
    /// A remote media track opened.
    TrackOpen(RTCTrackEventInit),
    /// Any other raw [`RTCPeerConnectionEvent`].
    Connection(Box<RTCPeerConnectionEvent>),
    /// A driver-level event (mDNS, interface changes, etc.).
    Driver(PeerDriverEvent),
    /// Inbound RTP, RTCP, or DataChannel application message.
    Message(TaggedRTCMessage),
    /// Automatic negotiation (`OnNegotiationNeededEvent`) failed.
    NegotiationError(String),
    /// A driver step failed; the loop continues running.
    StepFailed(String),
    /// The session loop has terminated cleanly.
    Ended,
}

impl fmt::Debug for SessionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalDescription(d) => f
                .debug_tuple("LocalDescription")
                .field(&d.sdp_type)
                .finish(),
            Self::LocalCandidate(c) => f.debug_tuple("LocalCandidate").field(&c.candidate).finish(),
            Self::ConnectionState(s) => f.debug_tuple("ConnectionState").field(s).finish(),
            Self::DataChannelOpen(id) => f.debug_tuple("DataChannelOpen").field(id).finish(),
            Self::DataChannelClose(id) => f.debug_tuple("DataChannelClose").field(id).finish(),
            Self::TrackOpen(init) => f.debug_tuple("TrackOpen").field(init).finish(),
            Self::Connection(ev) => f.debug_tuple("Connection").field(ev).finish(),
            Self::Driver(ev) => f.debug_tuple("Driver").field(ev).finish(),
            Self::Message(_) => f.write_str("Message(..)"),
            Self::NegotiationError(e) => f.debug_tuple("NegotiationError").field(e).finish(),
            Self::StepFailed(e) => f.debug_tuple("StepFailed").field(e).finish(),
            Self::Ended => f.write_str("Ended"),
        }
    }
}

type SessionCall = Box<dyn FnOnce(&mut PeerDriver, &mut PerfectNegotiation) + Send>;

enum Command {
    Call(SessionCall),
    Shutdown(Duration, async_channel::Sender<()>),
}

/// The background driver loop owning the [`PeerDriver`] and [`PerfectNegotiation`] state.
pub struct PeerSession {
    driver: Box<PeerDriver>,
    negotiation: PerfectNegotiation,
    commands: Pin<Box<async_channel::Receiver<Command>>>,
    events: async_channel::Sender<SessionEvent>,
    wait: Duration,
}

impl fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSession")
            .field("polite", &self.negotiation.polite())
            .finish_non_exhaustive()
    }
}

/// Cloneable command handle for controlling a running [`PeerSession`].
#[derive(Clone)]
pub struct PeerSessionHandle {
    commands: async_channel::Sender<Command>,
}

impl fmt::Debug for PeerSessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSessionHandle").finish_non_exhaustive()
    }
}

/// Ordered event receiver for a [`PeerSession`].
#[derive(Debug, Clone)]
pub struct PeerSessionEvents {
    events: async_channel::Receiver<SessionEvent>,
}

enum Woke {
    Stepped(rtci::Result<()>),
    Command(Option<Command>),
}

impl PeerSession {
    /// Creates a new [`PeerSession`] alongside its [`PeerSessionHandle`] and
    /// [`PeerSessionEvents`] channel.
    pub fn new(
        driver: PeerDriver,
        config: SessionConfig,
    ) -> (Self, PeerSessionHandle, PeerSessionEvents) {
        let (commands_tx, commands_rx) = async_channel::unbounded();
        let (events_tx, events_rx) = async_channel::unbounded();
        (
            Self {
                driver: Box::new(driver),
                negotiation: PerfectNegotiation::new(config.polite),
                commands: Box::pin(commands_rx),
                events: events_tx,
                wait: config.step_wait,
            },
            PeerSessionHandle {
                commands: commands_tx,
            },
            PeerSessionEvents { events: events_rx },
        )
    }

    /// Spawns the session loop onto the driver's configured [`Runtime`](crate::runtime::Runtime).
    pub fn spawn(self) -> Box<dyn JoinHandle> {
        let runtime = self.driver.runtime().clone();
        runtime.spawn(Box::pin(self.run()))
    }

    /// Drives the session loop until [`PeerSessionHandle::shutdown`] or until all handles drop.
    pub async fn run(mut self) {
        let mut flushed = false;
        loop {
            let woke = {
                let wait = self.wait;
                let driver = &mut self.driver;
                let mut step = std::pin::pin!(async move {
                    if flushed {
                        driver.step_flushed(wait).await
                    } else {
                        driver.step(wait).await
                    }
                });
                let commands = &mut self.commands;
                std::future::poll_fn(|cx| {
                    if let Poll::Ready(command) = commands.as_mut().poll_next(cx) {
                        return Poll::Ready(Woke::Command(command));
                    }
                    step.as_mut().poll(cx).map(Woke::Stepped)
                })
                .await
            };

            match woke {
                Woke::Stepped(Ok(())) => flushed = true,
                Woke::Stepped(Err(e)) => {
                    flushed = false;
                    self.emit(SessionEvent::StepFailed(e.to_string()));
                }
                Woke::Command(Some(Command::Call(call))) => {
                    call(&mut self.driver, &mut self.negotiation);
                    self.driver.note_progress();
                    flushed = true;
                    if let Err(e) = self.driver.flush() {
                        flushed = false;
                        self.emit(SessionEvent::StepFailed(e.to_string()));
                    }
                }
                Woke::Command(Some(Command::Shutdown(linger, done))) => {
                    let _ = self.driver.shutdown(linger).await;
                    let _ = self.drain();
                    self.emit(SessionEvent::Ended);
                    let _ = done.try_send(());
                    return;
                }
                Woke::Command(None) => {
                    let _ = self.driver.shutdown(Duration::ZERO).await;
                    let _ = self.drain();
                    self.emit(SessionEvent::Ended);
                    return;
                }
            }

            if self.drain() {
                flushed = false;
            }
        }
    }

    fn drain(&mut self) -> bool {
        let mut needs_flush = false;
        while let Some(event) = self.driver.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnNegotiationNeededEvent => {
                    let now = self.driver.runtime().now();
                    match self
                        .negotiation
                        .on_negotiation_needed(self.driver.pc_mut(), now)
                    {
                        Ok(Some(offer)) => {
                            needs_flush = true;
                            self.driver.note_progress();
                            self.emit(SessionEvent::LocalDescription(offer));
                        }
                        Ok(None) => {}
                        Err(e) => self.emit(SessionEvent::NegotiationError(e.to_string())),
                    }
                }
                RTCPeerConnectionEvent::OnIceCandidateEvent(ice_ev) => {
                    let init = match ice_ev.candidate {
                        Some(c) if c.end_of_candidates => RTCIceCandidateInit::default(),
                        Some(c) => match c.to_json() {
                            Ok(json) => json,
                            Err(e) => {
                                self.emit(SessionEvent::StepFailed(e.to_string()));
                                continue;
                            }
                        },
                        None => RTCIceCandidateInit::default(),
                    };
                    self.emit(SessionEvent::LocalCandidate(init));
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    self.emit(SessionEvent::ConnectionState(state));
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    self.emit(SessionEvent::DataChannelOpen(id));
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                    self.emit(SessionEvent::DataChannelClose(id));
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    self.emit(SessionEvent::TrackOpen(init));
                }
                other => {
                    self.emit(SessionEvent::Connection(Box::new(other)));
                }
            }
        }
        while let Some(event) = self.driver.poll_driver_event() {
            self.emit(SessionEvent::Driver(event));
        }
        while let Some(message) = self.driver.pc_mut().poll_read() {
            needs_flush = true;
            self.emit(SessionEvent::Message(message));
        }
        needs_flush
    }

    fn emit(&self, event: SessionEvent) {
        let _ = self.events.try_send(event);
    }
}

impl PeerSessionHandle {
    fn send_call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut PeerDriver, &mut PerfectNegotiation) -> R + Send + 'static,
    ) -> Result<async_channel::Receiver<R>, TaskEnded> {
        let (tx, rx) = async_channel::bounded(1);
        let call: SessionCall = Box::new(move |driver, negotiation| {
            let _ = tx.try_send(f(driver, negotiation));
        });
        self.commands
            .try_send(Command::Call(call))
            .map_err(|_| TaskEnded)?;
        Ok(rx)
    }

    /// Runs `f` with mutable access to the underlying [`PeerDriver`].
    ///
    /// # Errors
    ///
    /// Returns [`TaskEnded`] if the session loop has already exited.
    pub async fn with_driver<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut PeerDriver) -> R + Send + 'static,
    ) -> Result<R, TaskEnded> {
        self.send_call(move |driver, _| f(driver))?
            .recv()
            .await
            .map_err(|_| TaskEnded)
    }

    /// Runs `f` with mutable access to the underlying [`RTCPeerConnection`].
    ///
    /// # Errors
    ///
    /// Returns [`TaskEnded`] if the session loop has already exited.
    pub async fn with_pc<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut RTCPeerConnection) -> R + Send + 'static,
    ) -> Result<R, TaskEnded> {
        self.with_driver(move |driver| f(driver.pc_mut())).await
    }

    /// Applies a remote SDP offer or answer via [`PerfectNegotiation`].
    ///
    /// Returns `Ok(Some(answer))` when a remote offer was accepted and answered, or
    /// `Ok(None)` when applying an answer or ignoring a colliding offer as the impolite peer.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Ended`] if the session ended, or [`SessionError::Rtc`] if
    /// applying the description or creating the answer failed.
    pub async fn apply_remote_description(
        &self,
        description: RTCSessionDescription,
    ) -> Result<Option<RTCSessionDescription>, SessionError> {
        let rx = self.send_call(move |driver, neg| {
            let now = driver.runtime().now();
            neg.on_remote_description(driver.pc_mut(), now, description)
        })?;
        rx.recv()
            .await
            .map_err(|_| SessionError::Ended)?
            .map_err(Into::into)
    }

    /// Applies a remote ICE candidate via [`PerfectNegotiation`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Ended`] if the session ended, or [`SessionError::Rtc`] if the
    /// candidate was refused (candidates belonging to an ignored colliding offer are dropped).
    pub async fn add_remote_candidate(
        &self,
        candidate: RTCIceCandidateInit,
    ) -> Result<(), SessionError> {
        let rx =
            self.send_call(move |driver, neg| neg.on_remote_candidate(driver.pc_mut(), candidate))?;
        rx.recv()
            .await
            .map_err(|_| SessionError::Ended)?
            .map_err(Into::into)
    }

    /// Creates a DataChannel on the underlying peer connection and returns its ID.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session ended or creating the channel failed.
    pub async fn create_data_channel(
        &self,
        label: impl Into<String>,
        init: Option<RTCDataChannelInit>,
    ) -> Result<RTCDataChannelId, SessionError> {
        let label = label.into();
        self.with_pc(move |pc| pc.create_data_channel(&label, init).map(|dc| dc.id()))
            .await
            .map_err(SessionError::from)?
            .map_err(SessionError::from)
    }

    /// Sends binary data on a DataChannel.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session ended, the channel does not exist, or sending
    /// failed.
    pub async fn send_data_channel(
        &self,
        id: RTCDataChannelId,
        data: BytesMut,
    ) -> Result<(), SessionError> {
        self.with_driver(move |driver| {
            let now = driver.runtime().now();
            let mut dc = driver
                .pc_mut()
                .data_channel(id)
                .ok_or(RtcError::ErrDataChannelNotExisted)?;
            dc.send(now, data)
        })
        .await
        .map_err(SessionError::from)?
        .map_err(SessionError::from)
    }

    /// Sends UTF-8 text on a DataChannel.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session ended, the channel does not exist, or sending
    /// failed.
    pub async fn send_data_channel_text(
        &self,
        id: RTCDataChannelId,
        text: impl Into<String>,
    ) -> Result<(), SessionError> {
        let text = text.into();
        self.with_driver(move |driver| {
            let now = driver.runtime().now();
            let mut dc = driver
                .pc_mut()
                .data_channel(id)
                .ok_or(RtcError::ErrDataChannelNotExisted)?;
            dc.send_text(now, text)
        })
        .await
        .map_err(SessionError::from)?
        .map_err(SessionError::from)
    }

    /// Collects a snapshot of WebRTC statistics at the runtime's current instant.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Ended`] if the session has ended.
    pub async fn stats(&self, selector: StatsSelector) -> Result<RTCStatsReport, SessionError> {
        self.with_driver(move |driver| {
            let now = driver.runtime().now();
            driver.pc_mut().get_stats(now, selector)
        })
        .await
        .map_err(SessionError::from)
    }

    /// Returns the number of offer/answer glare collisions handled by [`PerfectNegotiation`].
    ///
    /// # Errors
    ///
    /// Returns [`TaskEnded`] if the session has ended.
    pub async fn collisions(&self) -> Result<u64, TaskEnded> {
        self.send_call(|_, neg| neg.collisions())?
            .recv()
            .await
            .map_err(|_| TaskEnded)
    }

    /// Gracefully shuts down the session (waiting up to `linger` for TURN/mDNS goodbyes).
    ///
    /// # Errors
    ///
    /// Returns [`TaskEnded`] if the session had already ended.
    pub async fn shutdown(&self, linger: Duration) -> Result<(), TaskEnded> {
        let (tx, rx) = async_channel::bounded(1);
        self.commands
            .try_send(Command::Shutdown(linger, tx))
            .map_err(|_| TaskEnded)?;
        let _ = rx.recv().await;
        Ok(())
    }

    /// Blocking variant of [`Self::shutdown`] for non-async threads.
    ///
    /// # Errors
    ///
    /// Returns [`TaskEnded`] if the session had already ended.
    pub fn shutdown_blocking(&self, linger: Duration) -> Result<(), TaskEnded> {
        let (tx, rx) = async_channel::bounded(1);
        self.commands
            .try_send(Command::Shutdown(linger, tx))
            .map_err(|_| TaskEnded)?;
        let _ = rx.recv_blocking();
        Ok(())
    }
}

impl PeerSessionEvents {
    /// Awaits the next [`SessionEvent`]; returns `None` once the session has ended and all
    /// buffered events have been drained.
    pub async fn recv(&self) -> Option<SessionEvent> {
        self.events.recv().await.ok()
    }

    /// Blocking variant of [`Self::recv`] for non-async threads.
    pub fn recv_blocking(&self) -> Option<SessionEvent> {
        self.events.recv_blocking().ok()
    }

    /// Non-blocking poll for the next buffered [`SessionEvent`].
    pub fn try_recv(&self) -> Option<SessionEvent> {
        self.events.try_recv().ok()
    }
}

#[cfg(all(test, feature = "runtime-mock"))]
mod tests {
    use super::*;
    use crate::peer::PeerDriverConfig;
    use crate::runtime::{MockRuntime, Runtime};
    use rtci::peer_connection::RTCPeerConnectionBuilder;
    use rtci::peer_connection::message::RTCMessage;
    use std::net::IpAddr;
    use std::sync::Arc;

    #[test]
    fn peer_session_connects_two_peers_with_perfect_negotiation_over_mock_runtime() {
        let rt = Arc::new(MockRuntime::deterministic(42));
        let rt_clone = rt.clone();
        rt.clone().run(async move {
            let now = rt_clone.now();
            let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
            let ip_b: IpAddr = "10.0.0.2".parse().unwrap();

            let pc_a = RTCPeerConnectionBuilder::new().build(now).unwrap();
            let pc_b = RTCPeerConnectionBuilder::new().build(now).unwrap();

            let drv_a =
                PeerDriver::with_runtime(rt_clone.clone(), pc_a, PeerDriverConfig::on(vec![ip_a]));
            let drv_b =
                PeerDriver::with_runtime(rt_clone.clone(), pc_b, PeerDriverConfig::on(vec![ip_b]));

            let (sess_a, handle_a, events_a) = PeerSession::new(drv_a, SessionConfig::new(false));
            let (sess_b, handle_b, events_b) = PeerSession::new(drv_b, SessionConfig::new(true));
            let _join_a = sess_a.spawn();
            let _join_b = sess_b.spawn();

            // Both sides create a DataChannel simultaneously -> triggers glare!
            let dc_a = handle_a.create_data_channel("from-a", None).await.unwrap();
            let _dc_b = handle_b.create_data_channel("from-b", None).await.unwrap();

            // Bridge signaling between A and B.
            let h_a_for_b = handle_a.clone();
            let h_b_for_a = handle_b.clone();

            let (got_msg_tx, got_msg_rx) = async_channel::bounded(1);
            let a_loop = rt_clone.spawn(Box::pin(async move {
                while let Some(ev) = events_a.recv().await {
                    match ev {
                        SessionEvent::LocalDescription(desc) => {
                            if let Ok(Some(ans)) = h_b_for_a.apply_remote_description(desc).await {
                                let _ = handle_a.apply_remote_description(ans).await;
                            }
                        }
                        SessionEvent::LocalCandidate(cand) => {
                            let _ = h_b_for_a.add_remote_candidate(cand).await;
                        }
                        SessionEvent::DataChannelOpen(id) if id == dc_a => {
                            let _ = handle_a.send_data_channel_text(dc_a, "hello-session").await;
                        }
                        SessionEvent::Ended => break,
                        _ => {}
                    }
                }
            }));

            let b_loop = rt_clone.spawn(Box::pin(async move {
                while let Some(ev) = events_b.recv().await {
                    match ev {
                        SessionEvent::LocalDescription(desc) => {
                            if let Ok(Some(ans)) = h_a_for_b.apply_remote_description(desc).await {
                                let _ = handle_b.apply_remote_description(ans).await;
                            }
                        }
                        SessionEvent::LocalCandidate(cand) => {
                            let _ = h_a_for_b.add_remote_candidate(cand).await;
                        }
                        SessionEvent::Message(msg) => {
                            if let RTCMessage::DataChannelMessage(_, dc_msg) = msg.message
                                && dc_msg.data.as_ref() == b"hello-session"
                            {
                                let _ = got_msg_tx.try_send(());
                                let _ = h_a_for_b.shutdown(Duration::ZERO).await;
                                let _ = handle_b.shutdown(Duration::ZERO).await;
                                break;
                            }
                        }
                        SessionEvent::Ended => break,
                        _ => {}
                    }
                }
            }));

            got_msg_rx
                .recv()
                .await
                .expect("message delivered through PeerSession");
            drop(a_loop);
            drop(b_loop);
        });
    }
}
