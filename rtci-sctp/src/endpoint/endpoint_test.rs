use super::*;
use crate::association::Event;
use crate::error::{Error, Result};

use crate::AssociationError;
use crate::association::state::{AckMode, AssociationState};
use crate::association::stream::{ReliabilityType, Stream};
use crate::chunk::chunk_abort::ChunkAbort;
use crate::chunk::chunk_cookie_echo::ChunkCookieEcho;
use crate::chunk::chunk_error::ChunkError;
use crate::chunk::chunk_forward_tsn::ChunkForwardTsn;
use crate::chunk::chunk_heartbeat::ChunkHeartbeat;
use crate::chunk::chunk_init::ChunkInit;
use crate::chunk::chunk_payload_data::{ChunkPayloadData, PayloadProtocolIdentifier};
use crate::chunk::chunk_reconfig::ChunkReconfig;
use crate::chunk::chunk_selective_ack::{ChunkSelectiveAck, GapAckBlock};
use crate::chunk::chunk_shutdown::ChunkShutdown;
use crate::chunk::chunk_shutdown_ack::ChunkShutdownAck;
use crate::chunk::chunk_shutdown_complete::ChunkShutdownComplete;
use crate::chunk::{
    ErrorCause, ErrorCauseCode, ErrorCauseProtocolViolation, INVALID_STREAM_IDENTIFIER,
    PROTOCOL_VIOLATION, UNRECOGNIZED_CHUNK_TYPE,
};
use crate::packet::{CommonHeader, Packet, PacketChunk, PacketChunks};
use crate::param::param_outgoing_reset_request::ParamOutgoingResetRequest;
use crate::param::param_reconfig_response::ParamReconfigResponse;
use assert_matches::assert_matches;
use lazy_static::lazy_static;
use log::{info, trace};
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use std::ops::RangeFrom;
use std::str::FromStr;
use std::sync::Mutex;
use std::{cmp, mem, net::UdpSocket, time::Duration};

lazy_static! {
    pub static ref SERVER_PORTS: Mutex<RangeFrom<u16>> = Mutex::new(4433..);
    pub static ref CLIENT_PORTS: Mutex<RangeFrom<u16>> = Mutex::new(44433..);
}

fn min_opt<T: Ord>(x: Option<T>, y: Option<T>) -> Option<T> {
    match (x, y) {
        (Some(x), Some(y)) => Some(cmp::min(x, y)),
        (Some(x), _) => Some(x),
        (_, Some(y)) => Some(y),
        _ => None,
    }
}

/// The maximum of datagrams TestEndpoint will produce via `poll_transmit`
const MAX_DATAGRAMS: usize = 10;

fn split_transmit(transmit: TransportMessage<Payload>) -> Vec<TransportMessage<Payload>> {
    let mut transmits = Vec::new();
    if let Payload::RawEncode(contents) = transmit.message {
        for content in contents {
            transmits.push(TransportMessage {
                now: transmit.now,
                transport: transmit.transport,
                message: Payload::RawEncode(vec![content]),
            });
        }
    }

    transmits
}

pub fn client_config() -> ClientConfig {
    ClientConfig::new(TransportConfig::default())
}

pub fn server_config() -> ServerConfig {
    ServerConfig::new(TransportConfig::default())
}

struct TestEndpoint {
    endpoint: Endpoint,
    addr: SocketAddr,
    socket: Option<UdpSocket>,
    timeout: Option<Instant>,
    outbound: VecDeque<TransportMessage<Payload>>,
    delayed: VecDeque<TransportMessage<Payload>>,
    inbound: VecDeque<(Instant, Option<EcnCodepoint>, Bytes)>,
    accepted: Option<AssociationHandle>,
    associations: HashMap<AssociationHandle, Association>,
    conn_events: HashMap<AssociationHandle, VecDeque<AssociationEvent>>,
}

impl TestEndpoint {
    fn new(endpoint: Endpoint, addr: SocketAddr) -> Self {
        let socket = UdpSocket::bind(addr).expect("failed to bind UDP socket");
        socket
            .set_read_timeout(Some(Duration::new(0, 10_000_000)))
            .unwrap();

        Self {
            endpoint,
            addr,
            socket: Some(socket),
            timeout: None,
            outbound: VecDeque::new(),
            delayed: VecDeque::new(),
            inbound: VecDeque::new(),
            accepted: None,
            associations: HashMap::default(),
            conn_events: HashMap::default(),
        }
    }

    pub fn drive(&mut self, now: Instant, remote: SocketAddr) {
        if let Some(ref socket) = self.socket {
            loop {
                let mut buf = [0; 8192];
                if socket.recv_from(&mut buf).is_err() {
                    break;
                }
            }
        }

        while self.inbound.front().is_some_and(|x| x.0 <= now) {
            let (recv_time, ecn, packet) = self.inbound.pop_front().unwrap();
            if let Some((ch, event)) = self.endpoint.handle(recv_time, remote, ecn, packet) {
                match event {
                    DatagramEvent::NewAssociation(conn) => {
                        self.associations.insert(ch, conn);
                        self.accepted = Some(ch);
                    }
                    DatagramEvent::AssociationEvent(event) => {
                        self.conn_events.entry(ch).or_default().push_back(event);
                    }
                }
            }
        }

        let mut endpoint_events: Vec<(AssociationHandle, EndpointEvent)> = vec![];
        for (ch, conn) in self.associations.iter_mut() {
            if self.timeout.is_some_and(|x| x <= now) {
                self.timeout = None;
                conn.handle_timeout(now);
            }

            for (_, mut events) in self.conn_events.drain() {
                for event in events.drain(..) {
                    conn.handle_event(event);
                }
            }

            while let Some(event) = conn.poll_endpoint_event() {
                endpoint_events.push((*ch, event));
            }

            while let Some(x) = conn.poll_transmit(now) {
                self.outbound.extend(split_transmit(x));
            }
            self.timeout = conn.poll_timeout();
        }

        for (ch, event) in endpoint_events {
            self.handle_event(ch, event);
        }
    }

    pub fn next_wakeup(&self) -> Option<Instant> {
        let next_inbound = self.inbound.front().map(|x| x.0);
        min_opt(self.timeout, next_inbound)
    }

    fn is_idle(&self) -> bool {
        self.associations.values().all(|x| x.is_idle())
    }

    pub fn delay_outbound(&mut self) {
        assert!(self.delayed.is_empty());
        mem::swap(&mut self.delayed, &mut self.outbound);
    }

    pub fn finish_delay(&mut self) {
        self.outbound.extend(self.delayed.drain(..));
    }

    pub fn assert_accept(&mut self) -> AssociationHandle {
        self.accepted.take().expect("server didn't connect")
    }
}

impl ::std::ops::Deref for TestEndpoint {
    type Target = Endpoint;
    fn deref(&self) -> &Endpoint {
        &self.endpoint
    }
}

impl ::std::ops::DerefMut for TestEndpoint {
    fn deref_mut(&mut self) -> &mut Endpoint {
        &mut self.endpoint
    }
}

struct Pair {
    server: TestEndpoint,
    client: TestEndpoint,
    time: Instant,
    latency: Duration, // One-way
}

impl Pair {
    pub fn new(endpoint_config: EndpointConfig, server_config: ServerConfig) -> Self {
        let endpoint_config = Arc::new(endpoint_config);
        let server_addr = SocketAddr::new(
            Ipv6Addr::LOCALHOST.into(),
            SERVER_PORTS.lock().unwrap().next().unwrap(),
        );
        let client_addr = SocketAddr::new(
            Ipv6Addr::LOCALHOST.into(),
            CLIENT_PORTS.lock().unwrap().next().unwrap(),
        );

        let server = Endpoint::new(
            server_addr,
            TransportProtocol::UDP,
            Arc::clone(&endpoint_config),
            Some(Arc::new(server_config)),
        );
        let client = Endpoint::new(client_addr, TransportProtocol::UDP, endpoint_config, None);

        Pair::new_from_endpoint(client, server, client_addr, server_addr)
    }

    pub fn new_from_endpoint(
        client: Endpoint,
        server: Endpoint,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Self {
        Self {
            server: TestEndpoint::new(server, server_addr),
            client: TestEndpoint::new(client, client_addr),
            time: Instant::now(),
            latency: Duration::new(0, 0),
        }
    }

    /// Returns whether the association is not idle
    pub fn step(&mut self) -> bool {
        self.drive_client();
        self.drive_server();
        if self.client.is_idle() && self.server.is_idle() {
            return false;
        }

        let client_t = self.client.next_wakeup();
        let server_t = self.server.next_wakeup();
        match min_opt(client_t, server_t) {
            Some(t) if Some(t) == client_t => {
                if t != self.time {
                    self.time = self.time.max(t);
                    trace!("advancing to {:?} for client", self.time);
                }
                true
            }
            Some(t) if Some(t) == server_t => {
                if t != self.time {
                    self.time = self.time.max(t);
                    trace!("advancing to {:?} for server", self.time);
                }
                true
            }
            Some(_) => unreachable!(),
            None => false,
        }
    }

    /// Advance time until both associations are idle
    pub fn drive(&mut self) {
        while self.step() {}
    }

    pub fn drive_client(&mut self) {
        self.client.drive(self.time, self.server.addr);
        for x in self.client.outbound.drain(..) {
            if let Payload::RawEncode(contents) = x.message {
                for content in contents {
                    if let Some(ref socket) = self.client.socket {
                        socket.send_to(&content, x.transport.peer_addr).unwrap();
                    }
                    if self.server.addr == x.transport.peer_addr {
                        self.server.inbound.push_back((
                            self.time + self.latency,
                            x.transport.ecn,
                            content,
                        ));
                    }
                }
            }
        }
    }

    pub fn drive_server(&mut self) {
        self.server.drive(self.time, self.client.addr);
        for x in self.server.outbound.drain(..) {
            if let Payload::RawEncode(contents) = x.message {
                for content in contents {
                    if let Some(ref socket) = self.server.socket {
                        socket.send_to(&content, x.transport.peer_addr).unwrap();
                    }
                    if self.client.addr == x.transport.peer_addr {
                        self.client.inbound.push_back((
                            self.time + self.latency,
                            x.transport.ecn,
                            content,
                        ));
                    }
                }
            }
        }
    }

    pub fn connect(&mut self) -> (AssociationHandle, AssociationHandle) {
        self.connect_with(client_config())
    }

    pub fn connect_with(&mut self, config: ClientConfig) -> (AssociationHandle, AssociationHandle) {
        info!("connecting");
        let client_ch = self.begin_connect(config);
        self.drive();
        let server_ch = self.server.assert_accept();
        self.finish_connect(client_ch, server_ch);
        (client_ch, server_ch)
    }

    /// Just start connecting the client
    pub fn begin_connect(&mut self, config: ClientConfig) -> AssociationHandle {
        let (client_ch, client_conn) = self
            .client
            .connect(self.time, config, self.server.addr)
            .unwrap();
        self.client.associations.insert(client_ch, client_conn);
        client_ch
    }

    fn finish_connect(&mut self, client_ch: AssociationHandle, server_ch: AssociationHandle) {
        assert_matches!(
            self.client_conn_mut(client_ch).poll(),
            Some(Event::Connected)
        );

        assert_matches!(
            self.server_conn_mut(server_ch).poll(),
            Some(Event::Connected)
        );
    }

    pub fn client_conn_mut(&mut self, ch: AssociationHandle) -> &mut Association {
        self.client.associations.get_mut(&ch).unwrap()
    }

    pub fn client_stream(&mut self, ch: AssociationHandle, si: u16) -> Result<Stream<'_>> {
        self.client_conn_mut(ch).stream(si)
    }

    pub fn server_conn_mut(&mut self, ch: AssociationHandle) -> &mut Association {
        self.server.associations.get_mut(&ch).unwrap()
    }

    pub fn server_stream(&mut self, ch: AssociationHandle, si: u16) -> Result<Stream<'_>> {
        self.server_conn_mut(ch).stream(si)
    }
}

impl Default for Pair {
    fn default() -> Self {
        Pair::new(Default::default(), server_config())
    }
}

fn create_association_pair(
    ack_mode: AckMode,
    recv_buf_size: u32,
) -> Result<(Pair, AssociationHandle, AssociationHandle)> {
    let mut pair = Pair::new(
        EndpointConfig::default(),
        ServerConfig {
            transport: Arc::new(if recv_buf_size > 0 {
                TransportConfig::default().with_max_receive_buffer_size(recv_buf_size)
            } else {
                TransportConfig::default()
            }),
            ..Default::default()
        },
    );
    let (client_ch, server_ch) = pair.connect_with(ClientConfig {
        transport: Arc::new(if recv_buf_size > 0 {
            TransportConfig::default().with_max_receive_buffer_size(recv_buf_size)
        } else {
            TransportConfig::default()
        }),
    });
    pair.client_conn_mut(client_ch).ack_mode = ack_mode;
    pair.server_conn_mut(server_ch).ack_mode = ack_mode;
    Ok((pair, client_ch, server_ch))
}

fn establish_session_pair(
    pair: &mut Pair,
    client_ch: AssociationHandle,
    server_ch: AssociationHandle,
    si: u16,
) -> Result<()> {
    let hello_msg = Bytes::from_static(b"Hello");
    let _ = pair
        .client_conn_mut(client_ch)
        .open_stream(si, PayloadProtocolIdentifier::Binary)?;
    let now = pair.time;
    let _ = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &hello_msg,
        PayloadProtocolIdentifier::Dcep,
    )?;
    pair.drive();

    {
        let s1 = pair.server_conn_mut(server_ch).accept_stream().unwrap();
        assert_eq!(si, s1.stream_identifier, "si should match");
    }
    pair.drive();

    let mut buf = vec![0u8; 1024];
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let n = chunks.read(&mut buf)?;

    assert_eq!(n, hello_msg.len(), "received data must be 3 bytes");

    assert_eq!(
        chunks.ppi,
        PayloadProtocolIdentifier::Dcep,
        "unexpected ppi"
    );

    assert_eq!(&buf[..n], &hello_msg, "received data mismatch");
    pair.drive();

    Ok(())
}

fn close_association_pair(
    _pair: &mut Pair,
    _client_ch: AssociationHandle,
    _server_ch: AssociationHandle,
    _si: u16,
) {
    /*TODO:
    // Close client
    tokio::spawn(async move {
        client.close().await?;
        let _ = handshake0ch_tx.send(()).await;
        let _ = closed_rx0.recv().await;

        Result::<()>::Ok(())
    });

    // Close server
    tokio::spawn(async move {
        server.close().await?;
        let _ = handshake1ch_tx.send(()).await;
        let _ = closed_rx1.recv().await;

        Result::<()>::Ok(())
    });
    */
}

#[test]
fn test_assoc_reliable_simple() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let msg: Bytes = Bytes::from_static(b"ABC");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n, "unexpected length of received data");
    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(msg.len(), a.buffered_amount(), "incorrect bufferedAmount");
    }

    pair.drive();

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    assert_eq!(n, msg.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

/// Same as `test_assoc_reliable_simple`, but through `write_chunk`, which
/// yields zero-copy refcounted slices of the caller's `Bytes`.
#[test]
fn test_assoc_reliable_write_chunk() -> Result<()> {
    let si: u16 = 1;
    let msg: Bytes = Bytes::from_static(b"WRITE_CHUNK");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        let now = pair.time;
        let mut s = pair.client_stream(client_ch, si)?;
        s.set_default_payload_type(PayloadProtocolIdentifier::Binary)?;
        let n = s.write_chunk(now, &msg)?;
        assert_eq!(msg.len(), n, "unexpected length of written data");
    }

    pair.drive();

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    assert_eq!(
        chunks.len(),
        msg.len(),
        "unexpected length of received data"
    );
    assert_eq!(
        chunks.ppi,
        PayloadProtocolIdentifier::Binary,
        "unexpected ppi"
    );
    let mut buf = vec![0u8; msg.len()];
    assert_eq!(chunks.read(&mut buf)?, msg.len());
    assert_eq!(&buf[..], &msg[..], "data should match");

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reliable_ordered_reordered() -> Result<()> {
    // let _guard = subscribe();

    let si: u16 = 2;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.delay_outbound(); // Delay it

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.finish_delay(); // Reorder it

    pair.drive();

    let mut buf = vec![0u8; 2000];

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        0,
        "unexpected received data"
    );

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reliable_ordered_fragmented_then_defragmented() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 3;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }
    let mut sbufl = vec![0u8; 2000];
    for (i, b) in sbufl.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        false,
        ReliabilityType::Reliable,
        0,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        false,
        ReliabilityType::Reliable,
        0,
    )?;

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbufl.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbufl.len(), n, "unexpected length of received data");

    pair.drive();

    let mut rbuf = vec![0u8; 2000];
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut rbuf)?;
    assert_eq!(n, sbufl.len(), "unexpected length of received data");
    assert_eq!(&rbuf[..n], &sbufl, "unexpected received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reliable_unordered_fragmented_then_defragmented() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 4;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }
    let mut sbufl = vec![0u8; 2000];
    for (i, b) in sbufl.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Reliable,
        0,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Reliable,
        0,
    )?;

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbufl.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbufl.len(), n, "unexpected length of received data");

    pair.drive();

    let mut rbuf = vec![0u8; 2000];
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut rbuf)?;
    assert_eq!(n, sbufl.len(), "unexpected length of received data");
    assert_eq!(&rbuf[..n], &sbufl, "unexpected received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reliable_unordered_ordered() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 5;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Reliable,
        0,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Reliable,
        0,
    )?;

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.delay_outbound(); // Delay it

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.finish_delay(); // Reorder it

    pair.drive();

    let mut buf = vec![0u8; 2000];

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        0,
        "unexpected received data"
    );

    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reliable_retransmission() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 6;
    let msg1: Bytes = Bytes::from_static(b"ABC");
    let msg2: Bytes = Bytes::from_static(b"DEFG");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    {
        let a = pair.client_conn_mut(client_ch);
        a.rto_mgr.set_rto(100, true);
    }

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg1,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg1.len(), n, "unexpected length of received data");
    pair.drive_client(); // send data to server
    pair.server.inbound.clear(); // Lose it
    debug!("dropping packet");

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg2,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg2.len(), n, "unexpected length of received data");

    pair.drive();

    let mut buf = vec![0u8; 32];

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, msg1.len(), "unexpected length of received data");
    assert_eq!(&buf[..n], &msg1, "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, msg2.len(), "unexpected length of received data");
    assert_eq!(&buf[..n], &msg2, "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reliable_short_buffer() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let msg: Bytes = Bytes::from_static(b"Hello");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n, "unexpected length of received data");
    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(msg.len(), a.buffered_amount(), "incorrect bufferedAmount");
    }

    pair.drive();

    let mut buf = vec![0u8; 3];
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let result = chunks.read(&mut buf);
    assert!(result.is_err(), "expected error to be io.ErrShortBuffer");
    if let Err(err) = result {
        assert_eq!(
            Error::ErrShortBuffer,
            err,
            "expected error to be io.ErrShortBuffer"
        );
    }

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_unreliable_rexmit_ordered_no_fragment() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // When we set the reliability value to 0 [times], then it will cause
    // the chunk to be abandoned immediately after the first transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?; // doesn't matter

    //br.drop_next_nwrites(0, 1).await; // drop the first packet (second one should be sacked)

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.drive_client(); // send data to server
    pair.server.inbound.clear(); // Lose it
    debug!("dropping packet");

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");

    debug!("flush_buffers");
    pair.drive();

    let mut buf = vec![0u8; 2000];

    debug!("read_sctp");
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    debug!("process");
    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_forward_tsn_stream_map_populated_then_cleared() -> Result<()> {
    // Regression guard for the incremental forward-TSN stream map. Exercises
    // both halves of the new logic that the association-level unit tests can't
    // reach on their own:
    //   1. Population: an *ordered* message following a skipped (abandoned) one
    //      is only delivered if the FORWARD-TSN carried the skipped stream
    //      sequence number, i.e. the map was populated by the C2 loop.
    //   2. Clear: once the FORWARD-TSN is acknowledged and the window closes,
    //      the map must be emptied (the C1 / C3-else clear paths), otherwise a
    //      stale stream sequence would be re-reported on later FORWARD-TSNs.
    let si: u16 = 1;
    let sbuf = vec![0u8; 1000];

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // Ordered stream; reliability 0 abandons a chunk after its first (here,
    // lost) transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?;

    // Send ordered ssn=0 and lose it in flight -> it becomes abandoned.
    let mut m0 = sbuf.clone();
    m0[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(m0),
        PayloadProtocolIdentifier::Binary,
    )?;
    pair.drive_client();
    pair.server.inbound.clear(); // drop ssn=0

    // Send ordered ssn=1. The FORWARD-TSN generated for the abandoned ssn=0
    // must report the stream sequence so the receiver releases ssn=1.
    let mut m1 = sbuf.clone();
    m1[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(m1),
        PayloadProtocolIdentifier::Binary,
    )?;
    pair.drive();

    // (1) Population check: the receiver skipped ssn=0 and delivered ssn=1.
    // For an ordered stream this delivery is impossible unless the FORWARD-TSN
    // carried the stream/SSN pair, so this proves the map was populated.
    let mut buf = vec![0u8; 2000];
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "receiver must skip abandoned ssn=0 and deliver ordered ssn=1"
    );

    // (2) Clear check: the FORWARD-TSN has been acknowledged and the window has
    // closed, so the sender's stream map must be empty.
    pair.drive();
    assert!(
        pair.client_conn_mut(client_ch)
            .fwd_tsn_stream_map_is_empty(),
        "forward-TSN stream map must be cleared once the window closes"
    );

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_unreliable_rexmit_ordered_fragment() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let mut sbuf = vec![0u8; 2000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        // lock RTO value at 100 [msec]
        let a = pair.client_conn_mut(client_ch);
        a.rto_mgr.set_rto(100, true);
    }
    // When we set the reliability value to 0 [times], then it will cause
    // the chunk to be abandoned immediately after the first transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?; // doesn't matter

    //br.drop_next_nwrites(0, 1).await; // drop the first packet (second one should be sacked)

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.drive_client(); // send data to server
    pair.server.inbound.clear(); // Lose it

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");

    //log::debug!("flush_buffers");
    pair.drive();

    let mut buf = vec![0u8; 2000];

    //log::debug!("read_sctp");
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    //log::debug!("process");
    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_unreliable_rexmit_unordered_no_fragment() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 2;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // When we set the reliability value to 0 [times], then it will cause
    // the chunk to be abandoned immediately after the first transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(true, ReliabilityType::Rexmit, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(true, ReliabilityType::Rexmit, 0)?; // doesn't matter

    //br.drop_next_nwrites(0, 1).await; // drop the first packet (second one should be sacked)

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.drive_client(); // send data to server
    pair.server.inbound.clear(); // Lose it

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");

    //log::debug!("flush_buffers");
    pair.drive();

    let mut buf = vec![0u8; 2000];

    //log::debug!("read_sctp");
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    //log::debug!("process");
    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_unreliable_rexmit_unordered_fragment() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let mut sbuf = vec![0u8; 2000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // When we set the reliability value to 0 [times], then it will cause
    // the chunk to be abandoned immediately after the first transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(true, ReliabilityType::Rexmit, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(true, ReliabilityType::Rexmit, 0)?; // doesn't matter

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.outbound.clear();
    //debug!("outbound len={}", pair.client.outbound.len());

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");

    pair.drive();

    let mut buf = vec![0u8; 2000];

    //log::debug!("read_sctp");
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    //log::debug!("process");
    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
        assert_eq!(
            0,
            q.unordered_len(),
            "should be nothing in the unordered queue"
        );
        assert_eq!(
            0,
            q.unordered_chunks_len(),
            "should be nothing in the unorderedChunks list"
        );
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

/// `ReliabilityType::Timed` is the policy `maxPacketLifeTime` maps onto, and it is
/// supposed to bound how old a message can be when it reaches the peer.
///
/// It did not: the lifetime was measured from `c.since`, which is reassigned when
/// the chunk leaves the pending queue and is given a TSN. Time the message spent
/// waiting for a congestion window was therefore invisible to the policy, so the
/// message went out however stale it was, with a freshly reset lifetime.
#[test]
fn test_assoc_timed_reliability_bounds_time_spent_in_pending_queue() -> Result<()> {
    let si: u16 = 7;
    // maxPacketLifeTime = 100 ms.
    let lifetime_ms: u32 = 100;
    let stall = Duration::from_secs(1);

    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;

    // Shrink the congestion window so exactly one message fits in flight. The
    // second write then has to wait in the pending queue behind the first: new DATA
    // goes out only while less than cwnd is outstanding (RFC 9260 6.1 B).
    pair.client_conn_mut(client_ch).cwnd = 1000;

    // Message 0 leaves immediately and occupies the whole window.
    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;

    // Message 1 is blocked behind it.
    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;

    // Drive only the sender: message 0 goes on the wire, message 1 stays pending.
    // The peer is deliberately not driven, so nothing is acknowledged and the
    // window stays shut for as long as we like.
    pair.drive_client();
    assert!(
        pair.client_conn_mut(client_ch).buffered_amount() >= sbuf.len(),
        "message 1 should still be waiting in the pending queue"
    );

    // The stall lasts ten times the configured lifetime.
    pair.time += stall;

    // The stall clears and both sides run to completion.
    pair.drive();

    let mut buf = vec![0u8; 2000];
    let mut received = vec![];
    while let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
        chunks.read(&mut buf)?;
        received.push(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]));
    }

    // Message 1 outlived its lifetime while queued and must be abandoned;
    // message 0 was already in flight when the stall began and must survive.
    // Asserting the whole vector also catches a fix that drops everything.
    assert_eq!(
        received,
        vec![0],
        "message 1 waited {stall:?} in the pending queue with maxPacketLifeTime={lifetime_ms}ms \
         and must have been abandoned, while message 0 must still arrive"
    );
    assert_eq!(
        0,
        pair.client_conn_mut(client_ch).buffered_amount(),
        "abandoning the expired message must release its buffered bytes"
    );

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

/// The expired-message path pops a whole fragment run, which is the part that
/// interacts with `PendingQueue`'s selected-queue state. A single-chunk message
/// never exercises it, so this drives a message large enough to fragment and
/// then checks that the queue is still usable afterwards.
#[test]
fn test_assoc_timed_reliability_abandons_a_whole_fragmented_message() -> Result<()> {
    let si: u16 = 8;
    let lifetime_ms: u32 = 100;
    let stall = Duration::from_secs(1);

    let small = Bytes::from(vec![0xAAu8; 1000]);
    // Comfortably over max_payload_size_for_mtu(INITIAL_MTU), so this fragments.
    let large = Bytes::from(vec![0xBBu8; 4000]);
    let tail = Bytes::from(vec![0xCCu8; 700]);

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;

    pair.client_conn_mut(client_ch).cwnd = 1200;

    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &small,
        PayloadProtocolIdentifier::Binary,
    )?;

    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &large,
        PayloadProtocolIdentifier::Binary,
    )?;

    pair.drive_client();
    assert!(
        pair.client_conn_mut(client_ch).buffered_amount() >= large.len(),
        "the fragmented message should still be waiting in the pending queue"
    );

    pair.time += stall;
    pair.drive();

    // A message that is still usable after the stall must get through, which is
    // only possible if abandoning the fragment run left the queue consistent.
    let now = pair.time;
    pair.client_stream(client_ch, si)?
        .write_sctp(now, &tail, PayloadProtocolIdentifier::Binary)?;
    pair.drive();

    let mut buf = vec![0u8; 8000];
    let mut lengths = vec![];
    while let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
        let n = chunks.len();
        chunks.read(&mut buf)?;
        lengths.push(n);
    }

    assert_eq!(
        lengths,
        vec![small.len(), tail.len()],
        "the fragmented message must be abandoned whole, and the queue must keep working"
    );
    assert_eq!(
        0,
        pair.client_conn_mut(client_ch).buffered_amount(),
        "abandoning a fragmented message must release every fragment's bytes"
    );

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

/// Under timed reliability the sender must stop transmitting a message once its
/// lifetime has expired. It does not: `abandoned` is only ever recomputed inside
/// `check_partial_reliability_status`, which never runs between the first
/// transmission and the T3 timeout, so the expired chunk still looks live when
/// `mark_all_to_retrasmit` inspects it.
#[test]
fn test_assoc_timed_reliability_does_not_retransmit_after_lifetime() -> Result<()> {
    let si: u16 = 9;
    let lifetime_ms: u32 = 100;
    let msg = Bytes::from_static(b"expires long before T3 can fire");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;

    // Ignore whatever the handshake delivered.
    pair.server_conn_mut(server_ch).stats.reset();

    let now = pair.time;
    pair.client_stream(client_ch, si)?
        .write_sctp(now, &msg, PayloadProtocolIdentifier::Binary)?;

    // Transmit once, then lose it on the wire: the peer never sees it, and never
    // acknowledges it, so the retransmission timer is left to run.
    pair.drive_client();
    pair.server.inbound.clear();
    assert_eq!(
        0,
        pair.server_conn_mut(server_ch).stats.get_num_datas(),
        "the first transmission must have been lost for this test to mean anything"
    );

    // Well past the lifetime, still short of the one-second T3.
    pair.time += Duration::from_millis(500);
    pair.drive_client();

    // Let T3 fire, then deliver whatever the sender produced.
    pair.time += Duration::from_millis(1500);
    pair.drive_client();
    pair.drive_server();

    let redelivered = pair.server_conn_mut(server_ch).stats.get_num_datas();
    assert_eq!(
        0, redelivered,
        "a message whose maxPacketLifeTime is {lifetime_ms}ms expired at t+{lifetime_ms}ms and \
         must not be transmitted again, but the peer received it {redelivered} more time(s) \
         at t+2000ms"
    );

    Ok(())
}

/// The same defect on the fast-retransmit leg: three duplicate SACKs put the
/// sender into fast recovery, and the expired chunk is retransmitted because its
/// `abandoned` flag has not been recomputed since it was first sent.
#[test]
fn test_assoc_timed_reliability_does_not_fast_retransmit_after_lifetime() -> Result<()> {
    let si: u16 = 10;
    let lifetime_ms: u32 = 10;

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    pair.client_stream(client_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        true,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;

    let body = |tag: u32| {
        let mut v = vec![0u8; 200];
        v[0..4].copy_from_slice(&tag.to_be_bytes());
        Bytes::from(v)
    };

    // Message 0 goes out and is lost.
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &body(0),
        PayloadProtocolIdentifier::Binary,
    )?;
    pair.drive_client();
    pair.server.inbound.clear();

    // Its 10 ms lifetime is long gone.
    pair.time += Duration::from_millis(50);

    // Three more messages, each delivered and SACKed separately, so the peer
    // reports the gap three times and the sender enters fast recovery.
    for tag in 1..=3u32 {
        let now = pair.time;
        pair.client_stream(client_ch, si)?.write_sctp(
            now,
            &body(tag),
            PayloadProtocolIdentifier::Binary,
        )?;
        pair.drive_client();
        pair.drive_server();
        pair.drive_client();
        pair.time += Duration::from_millis(1);
    }

    pair.drive_server();

    let mut buf = vec![0u8; 1000];
    let mut got = vec![];
    while let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
        chunks.read(&mut buf)?;
        got.push(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]));
    }

    assert_eq!(
        vec![1, 2, 3],
        got,
        "message 0 expired at t+{lifetime_ms}ms and must not be fast-retransmitted, \
         while the three fresh messages must still arrive"
    );
    assert_eq!(
        0,
        pair.client_conn_mut(client_ch).stats.get_num_fast_retrans(),
        "no fast retransmission should have been issued for an expired message"
    );

    Ok(())
}

/// Refusing to retransmit is only half of the contract: the association must also
/// make progress. On an ordered stream the peer cannot deliver anything behind the
/// expired message until a ForwardTSN tells it to skip, so the sender has to notice
/// the expiry on the same T3 that decided not to retransmit — not on the next,
/// backed-off one.
#[test]
fn test_assoc_timed_reliability_forwards_past_expired_without_extra_backoff() -> Result<()> {
    let si: u16 = 11;
    let lifetime_ms: u32 = 100;
    let stale = Bytes::from_static(b"AAAA");
    let fresh = Bytes::from_static(b"BBBBBBBB");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // Ordered, so the peer is head-of-line blocked behind the expired message.
    pair.client_stream(client_ch, si)?.set_reliability_params(
        false,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        false,
        ReliabilityType::Timed,
        lifetime_ms,
    )?;

    let t0 = pair.time;
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &stale,
        PayloadProtocolIdentifier::Binary,
    )?;
    pair.drive_client();
    pair.server.inbound.clear(); // lost on the wire, and never acknowledged

    // Long past its lifetime, queue a message that is still worth delivering.
    pair.time += Duration::from_millis(200);
    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &fresh,
        PayloadProtocolIdentifier::Binary,
    )?;

    let mut buf = vec![0u8; 64];
    let mut delivered = None;
    for _ in 0..400 {
        pair.time += Duration::from_millis(25);
        pair.drive_client();
        pair.drive_server();
        if let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
            let n = chunks.len();
            chunks.read(&mut buf)?;
            delivered = Some((n, pair.time.duration_since(t0)));
            break;
        }
    }

    let (len, at) = delivered.expect("the fresh message must eventually be delivered");
    assert_eq!(
        fresh.len(),
        len,
        "the expired message must not be delivered; only the fresh one may be"
    );
    assert_eq!(
        1,
        pair.client_conn_mut(client_ch).stats.get_num_t3timeouts(),
        "the ForwardTSN that unblocks the stream must be sent by the T3 that skipped \
         the expired message, not by the next one; the fresh message arrived at {at:?}"
    );

    Ok(())
}

#[test]
fn test_assoc_timed_reliability_stops_retransmission() -> Result<()> {
    for unordered in [false, true] {
        for size in [32, 2000, 12000] {
            let si = 9;
            let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
            establish_session_pair(&mut pair, client_ch, server_ch, si)?;
            pair.client_stream(client_ch, si)?.set_reliability_params(
                unordered,
                ReliabilityType::Timed,
                100,
            )?;
            pair.server_stream(server_ch, si)?.set_reliability_params(
                unordered,
                ReliabilityType::Timed,
                100,
            )?;
            let now = pair.time;
            pair.client_stream(client_ch, si)?.write_sctp(
                now,
                &Bytes::from(vec![0x55; size]),
                PayloadProtocolIdentifier::Binary,
            )?;
            pair.drive_client();
            assert!(!pair.server.inbound.is_empty());
            pair.server.inbound.clear(); // Lose the first transmission.
            pair.server_conn_mut(server_ch).stats.reset();

            pair.time += Duration::from_millis(500);
            pair.drive_client();
            pair.time += Duration::from_millis(1500);
            pair.drive_client();
            let mut forwards = 0;
            for (_, _, raw) in &pair.server.inbound {
                for c in Packet::unmarshal(raw)?.chunks {
                    assert!(
                        !c.as_any().is::<ChunkPayloadData>(),
                        "expired DATA was retransmitted: unordered={unordered}, size={size}"
                    );
                    forwards += usize::from(c.as_any().is::<ChunkForwardTsn>());
                }
            }
            assert!(
                forwards > 0,
                "the receiver must be able to skip the message"
            );
            pair.drive_server();
            pair.drive_client();
            assert_eq!(0, pair.server_conn_mut(server_ch).stats.get_num_datas());
            assert_eq!(0, pair.client_stream(client_ch, si)?.buffered_amount()?);
            assert!(pair.client_conn_mut(client_ch).is_idle());

            let now = pair.time;
            let next = Bytes::from_static(b"still useful");
            pair.client_stream(client_ch, si)?.write_sctp(
                now,
                &next,
                PayloadProtocolIdentifier::Binary,
            )?;
            pair.drive();
            let received = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
            let mut buf = vec![0; received.len()];
            received.read(&mut buf)?;
            assert_eq!(next.as_ref(), buf);
        }
    }
    Ok(())
}

#[test]
fn test_assoc_timed_reliability_does_not_stall_shutdown() -> Result<()> {
    let si: u16 = 21;
    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;
    pair.client_stream(client_ch, si)?.set_reliability_params(
        false,
        ReliabilityType::Timed,
        100,
    )?;
    pair.server_stream(server_ch, si)?.set_reliability_params(
        false,
        ReliabilityType::Timed,
        100,
    )?;

    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from_static(b"last message, lost on the wire"),
        PayloadProtocolIdentifier::Binary,
    )?;
    pair.drive_client();
    pair.server.inbound.clear(); // lost, and it expires while outstanding

    pair.time += Duration::from_millis(300);
    pair.client_conn_mut(client_ch).shutdown()?;

    for _ in 0..120 {
        pair.drive_client();
        pair.drive_server();
        pair.drive_client();
        pair.time += Duration::from_millis(50);
    }

    let state = pair.client_conn_mut(client_ch).state();
    assert_ne!(
        AssociationState::ShutdownPending,
        state,
        "the shutdown sequence stalled: a message abandoned while winding down is neither \
         retransmitted nor skipped with a ForwardTSN, so the in-flight queue never empties"
    );

    Ok(())
}

#[test]
fn test_assoc_unreliable_rexmit_timed_ordered() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 3;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // When we set the reliability value to 0 [times], then it will cause
    // the chunk to be abandoned immediately after the first transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(false, ReliabilityType::Timed, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(false, ReliabilityType::Timed, 0)?; // doesn't matter

    //br.drop_next_nwrites(0, 1).await; // drop the first packet (second one should be sacked)

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.outbound.clear();

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");

    //log::debug!("flush_buffers");
    pair.drive();

    let mut buf = vec![0u8; 2000];

    //log::debug!("read_sctp");
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    //log::debug!("process");
    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_unreliable_rexmit_timed_unordered() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 3;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // When we set the reliability value to 0 [times], then it will cause
    // the chunk to be abandoned immediately after the first transmission.
    pair.client_stream(client_ch, si)?
        .set_reliability_params(true, ReliabilityType::Timed, 0)?;
    pair.server_stream(server_ch, si)?
        .set_reliability_params(true, ReliabilityType::Timed, 0)?; // doesn't matter

    //br.drop_next_nwrites(0, 1).await; // drop the first packet (second one should be sacked)

    sbuf[0..4].copy_from_slice(&0u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.outbound.clear();

    sbuf[0..4].copy_from_slice(&1u32.to_be_bytes());
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");

    //log::debug!("flush_buffers");
    pair.drive();

    let mut buf = vec![0u8; 2000];

    //log::debug!("read_sctp");
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let (n, ppi) = (chunks.len(), chunks.ppi);
    chunks.read(&mut buf)?;
    assert_eq!(n, sbuf.len(), "unexpected length of received data");
    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
    assert_eq!(
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        1,
        "unexpected received data"
    );

    //log::debug!("process");
    pair.drive();

    {
        let q = &pair
            .client_conn_mut(client_ch)
            .streams
            .get(&si)
            .unwrap()
            .reassembly_queue;
        assert!(!q.is_readable(), "should no longer be readable");
        assert_eq!(
            0,
            q.unordered_len(),
            "should be nothing in the unordered queue"
        );
        assert_eq!(
            0,
            q.unordered_chunks_len(),
            "should be nothing in the unorderedChunks list"
        );
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

// TestAssocT1InitTimer and TestAssocT1CookieTimer are
// `handshake_retransmission_test.rs::an_unanswered_init_is_sent_max_init_retransmits_times_then_the_setup_fails`
// and `..._cookie_echo_is_sent_max_init_retransmits_times_then_the_setup_fails`.
//TODO: TestAssocT3RtxTimer

// test_assoc_congestion_control_fast_retransmission is in association_flow_test.rs.

#[test]
fn test_assoc_congestion_control_congestion_avoidance() -> Result<()> {
    //let _guard = subscribe();

    let max_receive_buffer_size: u32 = 64 * 1024;
    let si: u16 = 6;
    let n_packets_to_send: u32 = 2000;

    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) =
        create_association_pair(AckMode::Normal, max_receive_buffer_size)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // The initial ssthresh is the peer's whole window, which a sender held back by that
    // same window never grows past (RFC 9260 7.2.1: cwnd grows only when it is in full
    // use). A lower threshold lets slow start hand over to congestion avoidance here.
    let ssthresh: u32 = 16 * 1024;
    {
        let a = pair.client_conn_mut(client_ch);
        a.ssthresh = ssthresh;
        // This test reads the window at the end, when nothing is outstanding: Max.Burst
        // (RFC 9260 6.1 D) would have brought it down to four packets by then.
        a.max_burst = None;
        a.stats.reset();
        pair.server_conn_mut(server_ch).stats.reset();
    }

    for i in 0..n_packets_to_send {
        sbuf[0..4].copy_from_slice(&i.to_be_bytes());
        let now = pair.time;
        let n = pair.client_stream(client_ch, si)?.write_sctp(
            now,
            &Bytes::from(sbuf.clone()),
            PayloadProtocolIdentifier::Binary,
        )?;
        assert_eq!(sbuf.len(), n, "unexpected length of received data");
    }
    pair.drive_client();
    //debug!("pair.drive_client() done");

    let mut rbuf = vec![0u8; 3000];

    // Repeat calling br.Tick() until the buffered amount becomes 0
    let mut n_packets_received = 0u32;
    while pair.client_conn_mut(client_ch).buffered_amount() > 0
        && n_packets_received < n_packets_to_send
    {
        /*println!("timestamp: {:?}", pair.time);
        println!(
            "buffered_amount {}, pair.server.inbound {}, n_packets_received {}, n_packets_to_send {}",
            pair.client_conn_mut(client_ch).buffered_amount(),
            pair.server.inbound.len(),
            n_packets_received,
            n_packets_to_send
        );*/

        pair.step();

        while let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
            let (n, ppi) = (chunks.len(), chunks.ppi);
            chunks.read(&mut rbuf)?;
            assert_eq!(sbuf.len(), n, "unexpected length of received data");
            assert_eq!(
                n_packets_received,
                u32::from_be_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]),
                "unexpected length of received data"
            );
            assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

            n_packets_received += 1;
        }

        //pair.drive_client();
    }

    pair.drive();
    //println!("timestamp: {:?}", pair.time);

    assert_eq!(
        n_packets_received, n_packets_to_send,
        "unexpected num of packets received"
    );

    {
        let a = pair.client_conn_mut(client_ch);

        assert!(!a.in_fast_recovery, "should not be in fast-recovery");
        assert!(
            a.cwnd > a.ssthresh,
            "should be in congestion avoidance mode"
        );
        assert_eq!(
            ssthresh, a.ssthresh,
            "no loss: the slow start threshold is as it was set"
        );

        debug!("nSACKs      : {}", a.stats.get_num_sacks());
        debug!("nT3Timeouts: {}", a.stats.get_num_t3timeouts());

        assert!(
            a.stats.get_num_sacks() <= n_packets_to_send as u64 / 2,
            "too many sacks"
        );
        assert_eq!(0, a.stats.get_num_t3timeouts(), "should be no retransmit");
    }
    {
        assert_eq!(
            0,
            pair.server_conn_mut(server_ch)
                .streams
                .get(&si)
                .unwrap()
                .get_num_bytes_in_reassembly_queue(),
            "reassembly queue should be empty"
        );

        let b = pair.server_conn_mut(server_ch);

        debug!("nDATAs      : {}", b.stats.get_num_datas());

        assert_eq!(
            n_packets_to_send as u64,
            b.stats.get_num_datas(),
            "packet count mismatch"
        );
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_congestion_control_slow_reader() -> Result<()> {
    //let _guard = subscribe();

    let max_receive_buffer_size: u32 = 64 * 1024;
    let si: u16 = 6;
    let n_packets_to_send: u32 = 130;

    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) =
        create_association_pair(AckMode::Normal, max_receive_buffer_size)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    for i in 0..n_packets_to_send {
        sbuf[0..4].copy_from_slice(&i.to_be_bytes());
        let now = pair.time;
        let n = pair.client_stream(client_ch, si)?.write_sctp(
            now,
            &Bytes::from(sbuf.clone()),
            PayloadProtocolIdentifier::Binary,
        )?;
        assert_eq!(sbuf.len(), n, "unexpected length of received data");
    }
    pair.drive_client();

    let mut rbuf = vec![0u8; 3000];

    // 1. First forward packets to receiver until it advertises a_rwnd 0 (RFC 9260 6.2: silly
    //    window avoidance advertises 0 with less than a full chunk free, and from then on new
    //    DATA above the largest TSN is dropped, so the space left may never be used up)
    // 2. Wait until the sender's cwnd becomes 1*MTU (RTO occurred)
    // 3. Stat reading a1's data
    // Bounded in steps and in virtual time, so that a stall fails instead of hanging.
    let mut n_packets_received = 0u32;
    let mut has_rtoed = false;
    let start = pair.time;
    let mut steps = 0u32;
    while pair.client_conn_mut(client_ch).buffered_amount() > 0
        && n_packets_received < n_packets_to_send
    {
        steps += 1;
        assert!(
            steps < 1_000_000 && pair.time < start + Duration::from_secs(300),
            "stalled: {n_packets_received} of {n_packets_to_send} read after {:?} and {steps} steps",
            pair.time - start
        );
        /*println!(
            "buffered_amount {}, pair.server.inbound {}, n_packets_received {}, n_packets_to_send {}",
            pair.client_conn_mut(client_ch).buffered_amount(),
            pair.server.inbound.len(),
            n_packets_received,
            n_packets_to_send
        );*/

        if !has_rtoed {
            let rwnd = pair.server_conn_mut(server_ch).last_advertised_window();
            let cwnd = pair.client_conn_mut(client_ch).cwnd;
            let cmtu = pair.client_conn_mut(client_ch).mtu;
            if cwnd > cmtu || rwnd > 0 {
                // Do not read until the receiver has advertised a_rwnd 0
                pair.step();
                continue;
            }

            has_rtoed = true;
        }

        while let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
            let (n, ppi) = (chunks.len(), chunks.ppi);
            chunks.read(&mut rbuf)?;
            assert_eq!(sbuf.len(), n, "unexpected length of received data");
            assert_eq!(
                n_packets_received,
                u32::from_be_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]),
                "unexpected length of received data"
            );
            assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

            n_packets_received += 1;
        }

        pair.step();
    }

    pair.drive();

    assert_eq!(
        n_packets_received, n_packets_to_send,
        "unexpected num of packets received"
    );
    assert_eq!(
        0,
        pair.server_conn_mut(server_ch)
            .streams
            .get(&si)
            .unwrap()
            .get_num_bytes_in_reassembly_queue(),
        "reassembly queue should be empty"
    );

    {
        let a = pair.client_conn_mut(client_ch);
        debug!("nSACKs      : {}", a.stats.get_num_sacks());
    }
    {
        let b = pair.server_conn_mut(server_ch);
        debug!("nDATAs      : {}", b.stats.get_num_datas());
        debug!("nAckTimeouts: {}", b.stats.get_num_ack_timeouts());
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_delayed_ack() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 6;
    let mut sbuf = vec![0u8; 1000];
    let mut rbuf = vec![0u8; 1500];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::AlwaysDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        pair.client_conn_mut(client_ch).stats.reset();
        pair.server_conn_mut(server_ch).stats.reset();
    }

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from(sbuf.clone()),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(sbuf.len(), n, "unexpected length of received data");
    pair.drive_client();

    // Repeat calling br.Tick() until the buffered amount becomes 0
    let since = pair.time;
    let mut n_packets_received = 0;
    while pair.client_conn_mut(client_ch).buffered_amount() > 0 {
        pair.step();

        while let Some(chunks) = pair.server_stream(server_ch, si)?.read_sctp()? {
            let (n, ppi) = (chunks.len(), chunks.ppi);
            chunks.read(&mut rbuf)?;
            assert_eq!(sbuf.len(), n, "unexpected length of received data");
            assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");

            n_packets_received += 1;
        }
    }
    let delay = (pair.time.duration_since(since).as_millis() as f64) / 1000.0;
    debug!("received in {} seconds", delay);
    assert!(delay >= 0.2, "should be >= 200msec");

    pair.drive();

    assert_eq!(n_packets_received, 1, "unexpected num of packets received");
    assert_eq!(
        0,
        pair.server_conn_mut(server_ch)
            .streams
            .get(&si)
            .unwrap()
            .get_num_bytes_in_reassembly_queue(),
        "reassembly queue should be empty"
    );

    let a_num_sacks = {
        let a = pair.client_conn_mut(client_ch);
        debug!("nSACKs      : {}", a.stats.get_num_sacks());
        assert_eq!(0, a.stats.get_num_t3timeouts(), "should be no retransmit");
        a.stats.get_num_sacks()
    };

    {
        let b = pair.server_conn_mut(server_ch);

        debug!("nDATAs      : {}", b.stats.get_num_datas());
        debug!("nAckTimeouts: {}", b.stats.get_num_ack_timeouts());

        assert_eq!(1, b.stats.get_num_datas(), "DATA chunk count mismatch");
        assert_eq!(
            a_num_sacks,
            b.stats.get_num_datas(),
            "sack count should be equal to the number of data chunks"
        );
        assert_eq!(
            1,
            b.stats.get_num_ack_timeouts(),
            "ackTimeout count mismatch"
        );
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reset_close_one_way() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let msg: Bytes = Bytes::from_static(b"ABC");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n, "unexpected length of received data");
    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(msg.len(), a.buffered_amount(), "incorrect bufferedAmount");
    }
    pair.step();

    let mut buf = vec![0u8; 32];

    while pair.server_stream(server_ch, si).is_ok() {
        debug!("s1.read_sctp begin");
        match pair.server_stream(server_ch, si)?.read_sctp() {
            Ok(chunks_opt) => {
                if let Some(chunks) = chunks_opt {
                    let (n, ppi) = (chunks.len(), chunks.ppi);
                    chunks.read(&mut buf)?;
                    debug!("s1.read_sctp done with {:?}", &buf[..n]);
                    assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
                    assert_eq!(n, msg.len(), "unexpected length of received data");
                }

                debug!("s0.close");
                let now = pair.time;
                pair.client_stream(client_ch, si)?.stop(now)?; // send reset

                pair.step();
            }
            Err(err) => {
                debug!("s1.read_sctp err {:?}", err);
                break;
            }
        }
    }

    pair.drive();

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_reset_close_both_ways() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;
    let msg: Bytes = Bytes::from_static(b"ABC");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(0, a.buffered_amount(), "incorrect bufferedAmount");
    }

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n, "unexpected length of received data");
    {
        let a = pair.client_conn_mut(client_ch);
        assert_eq!(msg.len(), a.buffered_amount(), "incorrect bufferedAmount");
    }
    pair.step();

    let mut buf = vec![0u8; 32];

    while pair.server_stream(server_ch, si).is_ok() || pair.client_stream(client_ch, si).is_ok() {
        if pair.server_stream(server_ch, si).is_ok() {
            debug!("s1.read_sctp begin");
            match pair.server_stream(server_ch, si)?.read_sctp() {
                Ok(chunks_opt) => {
                    if let Some(chunks) = chunks_opt {
                        let (n, ppi) = (chunks.len(), chunks.ppi);
                        chunks.read(&mut buf)?;
                        debug!("s1.read_sctp done with {:?}", &buf[..n]);
                        assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
                        assert_eq!(n, msg.len(), "unexpected length of received data");
                    }
                }
                Err(err) => {
                    debug!("s1.read_sctp err {:?}", err);
                    break;
                }
            }
        }

        if pair.client_stream(client_ch, si).is_ok() {
            debug!("s0.read_sctp begin");
            match pair.client_stream(client_ch, si)?.read_sctp() {
                Ok(chunks_opt) => {
                    if let Some(chunks) = chunks_opt {
                        let (n, ppi) = (chunks.len(), chunks.ppi);
                        chunks.read(&mut buf)?;
                        debug!("s0.read_sctp done with {:?}", &buf[..n]);
                        assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
                        assert_eq!(n, msg.len(), "unexpected length of received data");
                    }
                }
                Err(err) => {
                    debug!("s0.read_sctp err {:?}", err);
                    break;
                }
            }
        }

        if pair.client_stream(client_ch, si).is_ok() {
            let now = pair.time;
            pair.client_stream(client_ch, si)?.stop(now)?; // send reset
        }
        if pair.server_stream(server_ch, si).is_ok() {
            let now = pair.time;
            pair.server_stream(server_ch, si)?.stop(now)?; // send reset
        }

        pair.step();
    }

    pair.drive();

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_assoc_abort() -> Result<()> {
    //let _guard = subscribe();

    let si: u16 = 1;

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let transmit = {
        let abort = ChunkAbort {
            error_causes: vec![ErrorCauseProtocolViolation {
                code: PROTOCOL_VIOLATION,
                ..Default::default()
            }],
            tag_reflected: false,
        };

        let packet = pair
            .client_conn_mut(client_ch)
            .create_packet(PacketChunks::single(abort))
            .marshal()?;

        TransportMessage {
            now: pair.time,
            transport: TransportContext {
                local_addr: pair.client.addr,
                peer_addr: pair.server.addr,
                ecn: None,
                transport_protocol: Default::default(),
            },
            message: Payload::RawEncode(vec![packet]),
        }
    };

    // Both associations are established
    assert_eq!(
        AssociationState::Established,
        pair.client_conn_mut(client_ch).state()
    );
    assert_eq!(
        AssociationState::Established,
        pair.server_conn_mut(server_ch).state()
    );

    debug!("send ChunkAbort");
    pair.client.outbound.push_back(transmit);

    pair.drive();

    // The receiving association should be closed because it got an ABORT
    assert_eq!(
        AssociationState::Established,
        pair.client_conn_mut(client_ch).state()
    );
    assert_eq!(
        AssociationState::Closed,
        pair.server_conn_mut(server_ch).state()
    );

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

/// Wraps `chunks`, built by the client association, into a datagram addressed to the server.
fn client_chunks_transmit(
    pair: &mut Pair,
    client_ch: AssociationHandle,
    chunks: impl Into<PacketChunks>,
) -> Result<TransportMessage<Payload>> {
    let packet = pair
        .client_conn_mut(client_ch)
        .create_packet(chunks)
        .marshal()?;

    Ok(TransportMessage {
        now: pair.time,
        transport: TransportContext {
            local_addr: pair.client.addr,
            peer_addr: pair.server.addr,
            ecn: None,
            transport_protocol: Default::default(),
        },
        message: Payload::RawEncode(vec![packet]),
    })
}

/// An ERROR chunk with the error causes a peer commonly reports, including one this
/// implementation does not know.
fn error_chunk() -> ChunkError {
    ChunkError {
        error_causes: vec![
            // Stream Identifier 5, reserved
            ErrorCause {
                code: INVALID_STREAM_IDENTIFIER,
                raw: Bytes::from_static(&[0x00, 0x05, 0x00, 0x00]),
            },
            // The unrecognized chunk: type 0xc1, no flags, length 4
            ErrorCause {
                code: UNRECOGNIZED_CHUNK_TYPE,
                raw: Bytes::from_static(&[0xc1, 0x00, 0x00, 0x04]),
            },
            ErrorCause {
                code: ErrorCauseCode::from(0x0100),
                ..Default::default()
            },
        ],
    }
}

/// RFC 9260 §3.3.10 (RFC 4960 §3.3.10): "An Operation Error is not considered fatal in and of
/// itself". Receiving an ERROR chunk must leave the association established and usable.
#[test]
fn test_assoc_error_chunk_is_not_fatal() -> Result<()> {
    let si: u16 = 1;
    let msg: Bytes = Bytes::from_static(b"still established");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    debug!("send ChunkError");
    let transmit =
        client_chunks_transmit(&mut pair, client_ch, PacketChunks::single(error_chunk()))?;
    pair.client.outbound.push_back(transmit);

    pair.drive();

    assert_eq!(
        AssociationState::Established,
        pair.client_conn_mut(client_ch).state()
    );
    assert_eq!(
        AssociationState::Established,
        pair.server_conn_mut(server_ch).state(),
        "an ERROR chunk must not close the association"
    );

    // The association still carries data in both directions.
    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n, "unexpected length of written data");
    pair.drive();

    let mut buf = vec![0u8; 1024];
    let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
    let n = chunks.read(&mut buf)?;
    assert_eq!(&buf[..n], &msg[..], "received data mismatch");

    let now = pair.time;
    let n = pair.server_stream(server_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n, "unexpected length of written data");
    pair.drive();

    let chunks = pair.client_stream(client_ch, si)?.read_sctp()?.unwrap();
    let n = chunks.read(&mut buf)?;
    assert_eq!(&buf[..n], &msg[..], "received data mismatch");

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

/// The chunks bundled after an ERROR chunk are still processed, so an ABORT that follows one in
/// the same packet still ends the association.
#[test]
fn test_assoc_abort_bundled_after_error_chunk() -> Result<()> {
    let si: u16 = 1;

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;

    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let abort = ChunkAbort {
        error_causes: vec![ErrorCauseProtocolViolation {
            code: PROTOCOL_VIOLATION,
            ..Default::default()
        }],
        tag_reflected: false,
    };

    debug!("send ChunkError + ChunkAbort");
    let transmit = client_chunks_transmit(
        &mut pair,
        client_ch,
        PacketChunks::Two(PacketChunk::from(error_chunk()), PacketChunk::from(abort)),
    )?;
    pair.client.outbound.push_back(transmit);

    pair.drive();

    assert_eq!(
        AssociationState::Established,
        pair.client_conn_mut(client_ch).state()
    );
    assert_eq!(
        AssociationState::Closed,
        pair.server_conn_mut(server_ch).state(),
        "the ABORT after the ERROR chunk must close the association"
    );

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

#[test]
fn test_association_handle_packet_before_init() -> Result<()> {
    //let _guard = subscribe();

    let tests = vec![
        (
            "InitAck",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkInit {
                    is_ack: true,
                    initiate_tag: 1,
                    num_inbound_streams: 1,
                    num_outbound_streams: 1,
                    advertised_receiver_window_credit: 1500,
                    ..Default::default()
                }),
            },
        ),
        (
            "Abort",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkAbort::default()),
            },
        ),
        (
            "CoockeEcho",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkCookieEcho::default()),
            },
        ),
        (
            "HeartBeat",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkHeartbeat::default()),
            },
        ),
        (
            "PayloadData",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkPayloadData::default()),
            },
        ),
        (
            "Sack",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkSelectiveAck {
                    cumulative_tsn_ack: 1000,
                    advertised_receiver_window_credit: 1500,
                    gap_ack_blocks: vec![GapAckBlock {
                        start: 100,
                        end: 200,
                    }],
                    ..Default::default()
                }),
            },
        ),
        (
            "Reconfig",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkReconfig {
                    param_a: Some(Box::new(ParamOutgoingResetRequest::default())),
                    param_b: Some(Box::new(ParamReconfigResponse::default())),
                }),
            },
        ),
        (
            "ForwardTSN",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkForwardTsn {
                    new_cumulative_tsn: 100,
                    ..Default::default()
                }),
            },
        ),
        (
            "Error",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkError::default()),
            },
        ),
        (
            "Shutdown",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkShutdown::default()),
            },
        ),
        (
            "ShutdownAck",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkShutdownAck),
            },
        ),
        (
            "ShutdownComplete",
            Packet {
                common_header: CommonHeader {
                    source_port: 1,
                    destination_port: 1,
                    verification_tag: 0,
                },
                chunks: PacketChunks::single(ChunkShutdownComplete::default()),
            },
        ),
    ];

    let remote = SocketAddr::from_str("0.0.0.0:0").unwrap();
    let local = SocketAddr::from_str("0.0.0.0:0").unwrap();

    for (name, packet) in tests {
        debug!("testing {}", name);

        //let (a_conn, charlie_conn) = pipe();
        let config = Arc::new(TransportConfig::default());
        let mut a = Association::new(
            None,
            config,
            1400,
            0,
            remote,
            local,
            TransportProtocol::UDP,
            Instant::now(),
            crate::util::RandomSource::default(),
        );

        let packet = packet.marshal()?;
        a.handle_event(AssociationEvent(AssociationEventInner::Datagram(
            TransportMessage {
                now: Instant::now(),
                transport: TransportContext {
                    local_addr: local,
                    peer_addr: remote,
                    ecn: None,
                    transport_protocol: Default::default(),
                },
                message: Payload::RawEncode(vec![packet]),
            },
        )));

        a.close(AssociationError::LocallyClosed)?;
    }

    Ok(())
}

// This test reproduces an issue related to having regular messages (regular acks) which keep
// rescheduling the T3RTX timer before it can ever fire.
#[test]
fn test_old_rtx_on_regular_acks() -> Result<()> {
    let si: u16 = 6;
    let mut sbuf = vec![0u8; 1000];
    for (i, b) in sbuf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::Normal, 0)?;
    pair.latency = Duration::from_millis(500);
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // Send 20 packet at a regular interval that is < RTO
    for i in 0..20u32 {
        //println!("sending packet {}", i);
        sbuf[0..4].copy_from_slice(&i.to_be_bytes());
        let now = pair.time;
        let n = pair.client_stream(client_ch, si)?.write_sctp(
            now,
            &Bytes::from(sbuf.clone()),
            PayloadProtocolIdentifier::Binary,
        )?;
        assert_eq!(sbuf.len(), n, "unexpected length of received data");
        pair.client.drive(pair.time, pair.server.addr);

        // drop a few transmits
        if (5..10).contains(&i) {
            pair.client.outbound.clear();
        }

        pair.drive_client();
        pair.drive_server();
        pair.time += Duration::from_millis(500);
    }

    // What was lost is recovered one packet per round trip after the timeout (RFC 9260
    // 7.2.3), not in one burst: run until it is.
    pair.drive();

    let mut buf = vec![0u8; 3000];

    // All packets must readable correctly
    for i in 0..20 {
        {
            let q = &pair
                .server_conn_mut(server_ch)
                .streams
                .get(&si)
                .unwrap()
                .reassembly_queue;
            //println!("q.is_readable()={}", q.is_readable());
            assert!(q.is_readable(), "should be readable at {}", i);
        }

        let chunks = pair.server_stream(server_ch, si)?.read_sctp()?.unwrap();
        let (n, ppi) = (chunks.len(), chunks.ppi);
        chunks.read(&mut buf)?;
        assert_eq!(n, sbuf.len(), "unexpected length of received data");
        assert_eq!(ppi, PayloadProtocolIdentifier::Binary, "unexpected ppi");
        assert_eq!(
            u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            i,
            "unexpected received data"
        );
    }

    close_association_pair(&mut pair, client_ch, server_ch, si);

    Ok(())
}

// test_stats, test_association_shutdown and test_association_shutdown_during_write, which
// needed sockets and tokio here, are in association_flow_test.rs.

use crate::association::stream::StreamEvent;

/// Deliver every queued inbound packet to the server ONE AT A TIME, and after
/// each one poll association events and drain every `Readable` stream
/// immediately — exactly what `rtci`'s SCTP handler does
/// (rtc-0.20.3/src/peer_connection/handler/sctp.rs: `Event::Stream(Readable)`
/// => `while let Some(chunks) = stream.read_sctp()?`). This models the most
/// attentive application possible: it cannot read any sooner than this.
fn deliver_to_server_rtc_style(
    pair: &mut Pair,
    server_ch: AssociationHandle,
) -> (Vec<Vec<u8>>, Vec<String>) {
    let mut delivered: Vec<Vec<u8>> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let client_addr = pair.client.addr;

    while let Some((recv_time, ecn, packet)) = pair.server.inbound.pop_front() {
        if let Some((ch, event)) = pair
            .server
            .endpoint
            .handle(recv_time, client_addr, ecn, packet)
        {
            match event {
                DatagramEvent::NewAssociation(conn) => {
                    pair.server.associations.insert(ch, conn);
                }
                DatagramEvent::AssociationEvent(event) => {
                    if let Some(conn) = pair.server.associations.get_mut(&ch) {
                        conn.handle_event(event);
                    }
                }
            }
        }

        let conn = pair.server.associations.get_mut(&server_ch).unwrap();
        let mut readable: Vec<u16> = Vec::new();
        while let Some(event) = conn.poll() {
            if let Event::Stream(StreamEvent::Readable { id }) = event {
                readable.push(id);
            }
        }
        for id in readable {
            match conn.stream(id) {
                Ok(mut s) => loop {
                    match s.read_sctp() {
                        Ok(Some(chunks)) => {
                            let mut buf = vec![0u8; 256 * 1024];
                            match chunks.read(&mut buf) {
                                Ok(n) => delivered.push(buf[..n].to_vec()),
                                Err(e) => errors.push(format!("chunks.read: {e}")),
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            errors.push(format!("read_sctp(si={id}): {e}"));
                            break;
                        }
                    }
                },
                Err(e) => errors.push(format!("stream(si={id}): {e}")),
            }
        }
    }
    (delivered, errors)
}

/// webrtc-rs/webrtc#816 in the 0.20.x rewrite — the case the rewrite DOES fix.
///
/// A peer writes a message and immediately resets the stream (what a data
/// channel close does). rtci-sctp emits that as two packets, DATA first; the
/// application drains on the `Readable` event from the first packet before the
/// RECONFIG in the second is ever processed. Under webrtc-sctp 0.13.0 the same
/// sequence lost the data, because `read_sctp` returned EOF on `read_shutdown`
/// without draining the reassembly queue — the bug KPS patches.
///
/// PASSES on rtci-sctp 0.20.3. See the `kps_repro_816_*` tests for the two
/// orderings that still lose the data.
#[test]
fn kps_816_write_then_reset_delivered_in_order_survives() -> Result<()> {
    let si: u16 = 1;
    let msg: Vec<u8> = b"payload-that-must-survive-the-reset".to_vec();

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let now = pair.time;
    // Write and reset with no server read in between.
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg.clone().into(),
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n);
    let now = pair.time;
    pair.client_stream(client_ch, si)?.stop(now)?; // RFC 6525 outgoing reset

    // Flush the client's packets into the server's inbound queue, then feed
    // them to the server the way a real rtc application would consume them.
    pair.drive_client();

    // MECHANISM CHECK: how many packets carry the write+reset, and does the
    // reset actually get applied? If the reset landed in a later packet than
    // the DATA, the application would have drained in between and the test
    // would prove nothing.
    let n_packets = pair.server.inbound.len();
    let (delivered, errors) = deliver_to_server_rtc_style(&mut pair, server_ch);
    let stream_after = pair.server_conn_mut(server_ch).stream(si).is_ok();

    println!("inbound packets carrying write+reset = {n_packets}");
    println!("server still has stream {si} afterwards = {stream_after}");
    println!("delivered = {delivered:?}");
    println!("errors    = {errors:?}");
    assert_eq!(
        2, n_packets,
        "rtci-sctp gathers control chunks into their own packet, so write+reset \
         is two packets"
    );
    assert!(
        !stream_after,
        "mechanism not exercised: the incoming reset was never applied \
         (the stream is still registered on the receiver)"
    );
    assert_eq!(
        vec![msg],
        delivered,
        "data written before a stream reset was lost at the receiver (errors: {errors:?})"
    );
    Ok(())
}

/// webrtc-rs/webrtc#816 in the 0.20.x rewrite — the case that actually bit KPS.
///
/// The peer that writes-then-closes is `pion` (a Go WebRTC stack), and pion
/// bundles the RECONFIG with the DATA it is resetting: one SCTP packet,
/// `sender_last_tsn` == the TSN of the DATA chunk in the same packet. RFC 6525
/// then applies the reset in the same `handle()` call that delivered the data,
/// so "drain on Readable" gives the application no window at all.
///
/// rtci-sctp never emits that packet itself (control chunks are gathered into a
/// separate packet from DATA), so it is crafted here.
#[test]
fn kps_repro_816_bundled_data_and_reset_must_not_lose_data() -> Result<()> {
    let si: u16 = 1;
    let msg = Bytes::from_static(b"payload-that-must-survive-the-bundled-reset");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    // Build one packet: DATA(tsn) + RECONFIG(sender_last_tsn = tsn) — pion's
    // write-then-close on a data channel.
    // The request carries the client's next request sequence number: any other is
    // answered "Bad Sequence Number" (RFC 6525 5.2.1).
    let (vtag, tsn, rsn, sport, dport) = {
        let a = pair.client_conn_mut(client_ch);
        (
            a.peer_verification_tag,
            a.my_next_tsn,
            a.my_next_rsn,
            a.source_port,
            a.destination_port,
        )
    };
    let packet = Packet {
        common_header: CommonHeader {
            source_port: sport,
            destination_port: dport,
            verification_tag: vtag,
        },
        chunks: PacketChunks::Two(
            PacketChunk::from(ChunkPayloadData {
                beginning_fragment: true,
                ending_fragment: true,
                tsn,
                stream_identifier: si,
                stream_sequence_number: 1, // 0 was the DCEP hello in establish_session_pair
                payload_type: PayloadProtocolIdentifier::Binary,
                user_data: msg.clone(),
                ..Default::default()
            }),
            PacketChunk::from(ChunkReconfig {
                param_a: Some(Box::new(ParamOutgoingResetRequest {
                    reconfig_request_sequence_number: rsn,
                    reconfig_response_sequence_number: 0,
                    sender_last_tsn: tsn,
                    stream_identifiers: vec![si],
                })),
                ..Default::default()
            }),
        ),
    };
    pair.server
        .inbound
        .push_back((pair.time, None, packet.marshal()?));

    let n_packets = pair.server.inbound.len();
    let (delivered, errors) = deliver_to_server_rtc_style(&mut pair, server_ch);
    let stream_after = pair.server_conn_mut(server_ch).stream(si).is_ok();

    println!("inbound packets = {n_packets}");
    println!("server still has stream {si} afterwards = {stream_after}");
    println!(
        "delivered = {:?}",
        delivered
            .iter()
            .map(|d| String::from_utf8_lossy(d).to_string())
            .collect::<Vec<_>>()
    );
    println!("errors    = {errors:?}");

    assert_eq!(
        1, n_packets,
        "mechanism: DATA and RECONFIG must share one packet"
    );
    assert!(
        !stream_after,
        "mechanism not exercised: the bundled reset was never applied"
    );
    assert_eq!(
        vec![msg.to_vec()],
        delivered,
        "data bundled with the stream reset was lost at the receiver (errors: {errors:?})"
    );
    Ok(())
}

/// The mirror of `kps_repro_816_bundled_data_and_reset_must_not_lose_data`: the same two
/// chunks with the RE-CONFIG first, which is the order RFC 9260 6.10 asks of a sender
/// (control chunks before DATA). The reset names the DATA that follows it as the sender's
/// last TSN, so it is deferred (RFC 6525 5.2.2 E2), the DATA is delivered to the stream as
/// it was, and the reset is applied once the application has read it.
#[test]
fn a_reset_bundled_ahead_of_its_data_must_not_lose_data() -> Result<()> {
    let si: u16 = 1;
    let msg = Bytes::from_static(b"payload-that-follows-its-reset-in-the-packet");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let (vtag, tsn, rsn, sport, dport) = {
        let a = pair.client_conn_mut(client_ch);
        (
            a.peer_verification_tag,
            a.my_next_tsn,
            a.my_next_rsn,
            a.source_port,
            a.destination_port,
        )
    };
    let packet = Packet {
        common_header: CommonHeader {
            source_port: sport,
            destination_port: dport,
            verification_tag: vtag,
        },
        chunks: PacketChunks::Two(
            PacketChunk::from(ChunkReconfig {
                param_a: Some(Box::new(ParamOutgoingResetRequest {
                    reconfig_request_sequence_number: rsn,
                    reconfig_response_sequence_number: 0,
                    sender_last_tsn: tsn,
                    stream_identifiers: vec![si],
                })),
                ..Default::default()
            }),
            PacketChunk::from(ChunkPayloadData {
                beginning_fragment: true,
                ending_fragment: true,
                tsn,
                stream_identifier: si,
                stream_sequence_number: 1, // 0 was the DCEP hello in establish_session_pair
                payload_type: PayloadProtocolIdentifier::Binary,
                user_data: msg.clone(),
                ..Default::default()
            }),
        ),
    };
    pair.server
        .inbound
        .push_back((pair.time, None, packet.marshal()?));

    let (delivered, errors) = deliver_to_server_rtc_style(&mut pair, server_ch);
    assert_eq!(
        vec![msg.to_vec()],
        delivered,
        "data that follows its stream reset in the packet was lost (errors: {errors:?})"
    );
    let server = pair.server_conn_mut(server_ch);
    assert!(server.stream(si).is_err(), "the reset was never applied");
    Ok(())
}

/// webrtc-rs/webrtc#816 in the 0.20.x rewrite — no crafted packet needed.
///
/// rtci-sctp emits the write-then-close as two packets (control chunks are
/// gathered separately from DATA). Deliver them in the other order — which any
/// network may do, and which is the order a sender that gathers its control
/// queue first would produce anyway. The RECONFIG arrives with
/// `sender_last_tsn` ahead of `peer_last_tsn`, so it is deferred
/// (`ReconfigResult::InProgress`) and stored. When the DATA then arrives,
/// `handle_data` -> `handle_peer_last_tsn_and_acknowledgement` retries the
/// stored request *in the same `handle()` call*, unregistering the stream
/// before the application is ever handed the `Readable` event for the data
/// that came in with it.
#[test]
fn kps_repro_816_reordered_reset_before_data_must_not_lose_data() -> Result<()> {
    let si: u16 = 1;
    let msg = Bytes::from_static(b"payload-that-must-survive-the-reordered-reset");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let now = pair.time;
    let n = pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &msg,
        PayloadProtocolIdentifier::Binary,
    )?;
    assert_eq!(msg.len(), n);
    let now = pair.time;
    pair.client_stream(client_ch, si)?.stop(now)?;

    pair.drive_client();
    let n_packets = pair.server.inbound.len();
    assert_eq!(
        2, n_packets,
        "expected DATA and RECONFIG in separate packets"
    );

    // Swap the two packets: RECONFIG first, DATA second.
    let mut pkts: Vec<_> = pair.server.inbound.drain(..).collect();
    pkts.reverse();
    pair.server.inbound.extend(pkts);

    let (delivered, errors) = deliver_to_server_rtc_style(&mut pair, server_ch);
    let stream_after = pair.server_conn_mut(server_ch).stream(si).is_ok();

    println!("server still has stream {si} afterwards = {stream_after}");
    println!(
        "delivered = {:?}",
        delivered
            .iter()
            .map(|d| String::from_utf8_lossy(d).to_string())
            .collect::<Vec<_>>()
    );
    println!("errors    = {errors:?}");

    assert!(
        !stream_after,
        "mechanism not exercised: the deferred reset was never applied"
    );
    assert_eq!(
        vec![msg.to_vec()],
        delivered,
        "data lost when the stream reset was processed ahead of the data it resets \
         (errors: {errors:?})"
    );
    Ok(())
}

/// The reset is what gets deferred, not the unregistration — so the two
/// invariants that shape has to keep:
///
///   * `Association::close()` still clears every stream, including one holding
///     unread data. Nothing will ever drain it, so deferring there would leak.
///   * a reset held back for an undrained stream is answered In Progress and
///     performed once the application takes the data, without waiting for the
///     peer to retransmit its RECONFIG.
#[test]
fn kps_816_close_unregisters_streams_holding_unread_data() -> Result<()> {
    let si: u16 = 1;
    let msg = Bytes::from_static(b"never collected");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let now = pair.time;
    pair.client_stream(client_ch, si)?
        .write_sctp(now, &msg, PayloadProtocolIdentifier::Binary)?;
    pair.drive_client();
    let _ = deliver_to_server_rtc_style_no_read(&mut pair, server_ch);

    {
        let a = pair.server_conn_mut(server_ch);
        assert!(
            a.streams
                .get(&si)
                .is_some_and(|s| s.reassembly_queue.is_readable()),
            "precondition: the server is holding a message the application never read"
        );
        a.close(AssociationError::LocallyClosed)?;
        assert!(
            a.streams.is_empty(),
            "close() must unregister every stream; deferring on unread data would leak \
             a stream nothing can ever drain"
        );
    }
    Ok(())
}

/// Deliver the queued packets without draining any stream — the application
/// simply never reads.
fn deliver_to_server_rtc_style_no_read(pair: &mut Pair, server_ch: AssociationHandle) -> usize {
    let client_addr = pair.client.addr;
    let mut n = 0;
    while let Some((recv_time, ecn, packet)) = pair.server.inbound.pop_front() {
        if let Some((ch, event)) = pair
            .server
            .endpoint
            .handle(recv_time, client_addr, ecn, packet)
        {
            match event {
                DatagramEvent::NewAssociation(conn) => {
                    pair.server.associations.insert(ch, conn);
                }
                DatagramEvent::AssociationEvent(event) => {
                    if let Some(conn) = pair.server.associations.get_mut(&ch) {
                        conn.handle_event(event);
                    }
                }
            }
        }
        let conn = pair.server.associations.get_mut(&server_ch).unwrap();
        while conn.poll().is_some() {}
        n += 1;
    }
    n
}

#[test]
fn kps_816_deferred_reset_completes_when_the_application_drains() -> Result<()> {
    let si: u16 = 1;
    let msg = Bytes::from_static(b"collected late");

    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;

    let now = pair.time;
    pair.client_stream(client_ch, si)?
        .write_sctp(now, &msg, PayloadProtocolIdentifier::Binary)?;
    let now = pair.time;
    pair.client_stream(client_ch, si)?.stop(now)?;
    pair.drive_client();

    // Reset ahead of the data, and the application does not read: the reset must
    // be held, not performed.
    let mut pkts: Vec<_> = pair.server.inbound.drain(..).collect();
    pkts.reverse();
    pair.server.inbound.extend(pkts);
    deliver_to_server_rtc_style_no_read(&mut pair, server_ch);

    assert!(
        pair.server_conn_mut(server_ch).stream(si).is_ok(),
        "the reset must be deferred while the application still has data to collect"
    );

    // Now the application collects it — and that alone must complete the reset,
    // with no RECONFIG retransmission from the peer.
    let mut buf = vec![0u8; 64];
    let chunks = pair
        .server_stream(server_ch, si)?
        .read_sctp()?
        .expect("the held data must still be there");
    let n = chunks.read(&mut buf)?;
    assert_eq!(&buf[..n], &msg[..], "the held data must be intact");

    // read_sctp retries the deferred request as the queue runs dry.
    let _ = pair
        .server_stream(server_ch, si)
        .and_then(|mut s| s.read_sctp());
    assert!(
        pair.server_conn_mut(server_ch).stream(si).is_err(),
        "once drained, the deferred reset must be performed"
    );
    Ok(())
}

/// `abort()` ends the association at once (RFC 9260 §9.1): the local side is closed, and the ABORT
/// it sends carries a "User-Initiated Abort" cause, so the peer closes its side too instead of
/// treating the chunk as an error. Each stream reports the loss as the association closing
/// under it (`AssociationClosed`, not the `Reset` of a stream's own close), which is what fails
/// and then closes data channels above.
#[test]
fn test_abort_closes_both_sides() -> Result<()> {
    let si: u16 = 1;
    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    pair.client_conn_mut(client_ch).abort()?;
    assert!(pair.client_conn_mut(client_ch).is_closed());

    pair.drive_client();
    pair.drive_server();

    let server = pair.server_conn_mut(server_ch);
    assert!(server.is_closed(), "the peer closes on the ABORT");
    let mut lost = vec![];
    while let Some(event) = server.poll() {
        if let Event::AssociationLost { reason, id } = event {
            lost.push((reason, id));
        }
    }
    assert_eq!(vec![(AssociationError::AssociationClosed, si)], lost);

    // Idempotent: the association is already closed.
    pair.client_conn_mut(client_ch).abort()?;
    Ok(())
}

/// `bytes_dequeued` counts application bytes once they leave the send queue (first
/// transmission), before the peer acknowledges them; the empty-message placeholder byte is
/// not application data.
#[test]
fn test_bytes_dequeued_counts_on_transmission() -> Result<()> {
    let si: u16 = 1;
    let (mut pair, client_ch, server_ch) = create_association_pair(AckMode::NoDelay, 0)?;
    establish_session_pair(&mut pair, client_ch, server_ch, si)?;
    let before = pair.client_stream(client_ch, si)?.bytes_dequeued()?;

    let now = pair.time;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from_static(b"hello"),
        PayloadProtocolIdentifier::Binary,
    )?;
    pair.client_stream(client_ch, si)?.write_sctp(
        now,
        &Bytes::from_static(b"\0"),
        PayloadProtocolIdentifier::BinaryEmpty,
    )?;
    assert_eq!(
        before,
        pair.client_stream(client_ch, si)?.bytes_dequeued()?,
        "still queued"
    );

    pair.drive_client();
    assert_eq!(
        before + 5,
        pair.client_stream(client_ch, si)?.bytes_dequeued()?,
        "transmitted"
    );
    Ok(())
}

/// An INIT the peer retransmits because its INIT ACK was lost (RFC 9260 5.1 C) must reach the
/// association the first INIT started. On an endpoint that holds one association at a time
/// (WebRTC: one per DTLS transport) a retransmitted INIT taken for a new association is
/// refused by `concurrent_associations`, and the handshake never completes.
#[test]
fn test_retransmitted_init_reaches_its_association() {
    let mut server_config = server_config();
    server_config.concurrent_associations(1);
    let mut pair = Pair::new(EndpointConfig::default(), server_config);

    let client_ch = pair.begin_connect(client_config());

    // INIT out, the server answers with an INIT ACK that is lost on the wire.
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    assert_eq!(pair.server.associations.len(), 1);
    assert!(
        !pair.client.inbound.is_empty(),
        "the server should have answered the INIT"
    );
    pair.client.inbound.clear(); // Lose the INIT ACK.

    // The client's T1-init timer fires (after the initial RTO) and sends the INIT again;
    // bounded so that a broken build fails instead of retransmitting until it gives up.
    for _ in 0..1000 {
        if !pair.step() {
            break;
        }
    }

    assert!(
        pair.server.accepted.is_none(),
        "the retransmitted INIT started a second association"
    );
    assert_eq!(pair.server.associations.len(), 1);
    // Both sides connected (the client's first event is `Connected`, not a failed handshake).
    pair.finish_connect(client_ch, server_ch);
}
