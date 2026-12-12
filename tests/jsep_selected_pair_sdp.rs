//! What later descriptions say of the candidate pair ICE selected, between two `rtci` peers on
//! a simulated UDP network in virtual time (RFC 8839 sections 4.2.1.2, 4.3.4, 4.4.1.2.2,
//! 4.4.1.3, 4.4.2, 5.1 and 5.2; RFC 8445 section 8.2; RFC 9429 section 5.8).

use anyhow::{Result, bail};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, CandidateServerReflexiveConfig, RTCIceCandidate,
    RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const STEP: Duration = Duration::from_secs(5);

struct Peer {
    pc: RTCPeerConnection,
    /// The addresses this peer receives on.
    addrs: Vec<SocketAddr>,
    connected: bool,
    channel_open: bool,
    negotiation_needed: usize,
}

impl Peer {
    fn new(addrs: &[&str], lite: bool) -> Result<Self> {
        Self::with_settings(
            addrs,
            SettingEngineBuilder::new().ice(|s| s.with_lite(lite)),
        )
    }

    fn with_settings(addrs: &[&str], settings: SettingEngineBuilder) -> Result<Self> {
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(settings.build())
            .build(Instant::now())?;
        Ok(Self {
            pc,
            addrs: addrs.iter().map(|a| a.parse()).collect::<Result<_, _>>()?,
            connected: false,
            channel_open: false,
            negotiation_needed: 0,
        })
    }
}

fn host(addr: &SocketAddr) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: addr.ip().to_string(),
            port: addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    Ok(RTCIceCandidate::from(&candidate).to_json()?)
}

/// A server-reflexive candidate at an address nothing is delivered to: the default candidate
/// of a description (RFC 8839 section 4.2.1.2 prefers it to a host one), never the pair ICE
/// selects.
fn unreachable_srflx(base: &SocketAddr) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateServerReflexiveConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "198.51.100.7".to_owned(),
            port: 6000,
            component: 1,
            ..Default::default()
        },
        rel_addr: base.ip().to_string(),
        rel_port: base.port(),
        ..Default::default()
    }
    .new_candidate_server_reflexive()?;
    Ok(RTCIceCandidate::from(&candidate).to_json()?)
}

struct World {
    peers: Vec<Peer>,
    now: Instant,
}

impl World {
    fn run(&mut self, what: &str, done: impl Fn(&[Peer]) -> bool) -> Result<()> {
        let start = self.now;
        loop {
            let mut in_flight = Vec::new();
            for peer in self.peers.iter_mut() {
                while let Some(msg) = peer.pc.poll_write() {
                    in_flight.push((
                        msg.transport.local_addr,
                        msg.transport.peer_addr,
                        msg.message,
                    ));
                }
            }
            let delivered = !in_flight.is_empty();
            for (from, to, data) in in_flight {
                let Some(peer) = self.peers.iter_mut().find(|p| p.addrs.contains(&to)) else {
                    continue;
                };
                let _ = peer.pc.handle_read(TaggedBytesMut {
                    now: self.now,
                    transport: TransportContext {
                        local_addr: to,
                        peer_addr: from,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: data,
                });
            }
            for peer in self.peers.iter_mut() {
                while let Some(event) = peer.pc.poll_event() {
                    match event {
                        RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                            if state == RTCPeerConnectionState::Failed {
                                bail!("{what}: a peer's connection failed");
                            }
                            peer.connected = state == RTCPeerConnectionState::Connected;
                        }
                        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) => {
                            peer.channel_open = true
                        }
                        RTCPeerConnectionEvent::OnNegotiationNeededEvent => {
                            peer.negotiation_needed += 1
                        }
                        _ => {}
                    }
                }
                while peer.pc.poll_read().is_some() {}
            }
            if done(&self.peers) {
                return Ok(());
            }
            if delivered {
                continue;
            }
            if self.now.duration_since(start) >= STEP {
                bail!("{what}: not done after {STEP:?} of virtual time");
            }
            let next = self
                .peers
                .iter_mut()
                .filter_map(|p| p.pc.poll_timeout())
                .min()
                .unwrap_or(self.now + Duration::from_millis(50));
            self.now = next.max(self.now + Duration::from_millis(1));
            for peer in self.peers.iter_mut() {
                let _ = peer.pc.handle_timeout(self.now);
            }
        }
    }

    /// Peer 0 offers a data channel, peer 1 answers; then each one's `candidates` go to its
    /// own agent and to the other peer.
    fn negotiate(&mut self, candidates: [Vec<RTCIceCandidateInit>; 2]) -> Result<()> {
        let now = self.now;
        self.peers[0].pc.create_data_channel("pair", None)?;
        let offer = self.peers[0].pc.create_offer(None)?;
        self.peers[0].pc.set_local_description(now, offer.clone())?;
        self.peers[1].pc.set_remote_description(now, offer)?;
        let answer = self.peers[1].pc.create_answer(None)?;
        self.peers[1]
            .pc
            .set_local_description(now, answer.clone())?;
        self.peers[0].pc.set_remote_description(now, answer)?;
        // What the exchange itself raised (the data channel asked for negotiation) is not
        // counted.
        for peer in self.peers.iter_mut() {
            while peer.pc.poll_event().is_some() {}
            peer.negotiation_needed = 0;
        }
        for (i, list) in candidates.into_iter().enumerate() {
            for candidate in list {
                self.peers[i].pc.add_local_candidate(candidate.clone())?;
                self.peers[1 - i].pc.add_remote_candidate(candidate)?;
            }
        }
        Ok(())
    }
}

/// The values of the `a=<attribute>:` lines of `sdp`.
fn attributes<'a>(sdp: &'a str, attribute: &str) -> Vec<&'a str> {
    let prefix = format!("a={attribute}:");
    sdp.lines()
        .filter_map(|line| line.strip_prefix(prefix.as_str()))
        .collect()
}

/// The port of the first `m=` line and the address of the first media-level `c=` line.
fn destination(sdp: &str) -> (String, String) {
    let port = sdp
        .lines()
        .find_map(|l| l.strip_prefix("m="))
        .and_then(|m| m.split(' ').nth(1))
        .expect("an m= line")
        .to_owned();
    let address = sdp
        .split("\r\nm=")
        .nth(1)
        .and_then(|section| {
            section
                .lines()
                .find_map(|l| l.strip_prefix("c=IN IP4 "))
                .map(str::to_owned)
        })
        .expect("a c= line in the first section");
    (port, address)
}

/// Before ICE selects a pair the default candidate (the server-reflexive one) is the
/// destination; once it has, the selected pair's local candidate is, in the offer and in the
/// answer, and the controlling agent's offer names the pair's remote candidate in
/// `a=remote-candidates`. (Here the answerer's selected pair and the named candidate agree;
/// `an_answer_ignores_the_candidate_remote_candidates_names` makes them differ.)
#[test]
fn once_ice_selected_a_pair_descriptions_name_it() -> Result<()> {
    let mut world = World {
        peers: vec![
            Peer::new(&["10.0.0.1:5000"], false)?,
            Peer::new(&["10.0.0.2:5000"], false)?,
        ],
        now: Instant::now(),
    };
    let a = world.peers[0].addrs[0];
    let b = world.peers[1].addrs[0];
    world.negotiate([vec![host(&a)?, unreachable_srflx(&a)?], vec![host(&b)?]])?;

    // Not selected yet: the default candidate.
    let offer = world.peers[0].pc.create_offer(None)?;
    assert_eq!(
        destination(&offer.sdp),
        ("6000".to_owned(), "198.51.100.7".to_owned()),
        "{}",
        offer.sdp
    );
    assert!(attributes(&offer.sdp, "remote-candidates").is_empty());

    world.run("the connection", |peers| {
        peers.iter().all(|p| p.connected && p.channel_open)
    })?;
    // RFC 8839 sections 4.3.4 and 4.4.1.2.2 name the pair ICE selected, the nominated one
    // (RFC 8445 section 8.1.1). Data, and so `connected` and the open channel, may come before
    // the nomination (RFC 8445 section 12.1; the W3C selected pair is the one data goes on):
    // the nomination is waited for.
    world.run("settle", |_| false).ok();

    let offer = world.peers[0].pc.create_offer(None)?;
    assert_eq!(
        destination(&offer.sdp),
        ("5000".to_owned(), "10.0.0.1".to_owned()),
        "the selected pair's local candidate: {}",
        offer.sdp
    );
    assert_eq!(
        attributes(&offer.sdp, "remote-candidates"),
        vec!["1 10.0.0.2 5000"],
        "{}",
        offer.sdp
    );
    // Every candidate line names its ICE generation.
    let ufrag = attributes(&offer.sdp, "ice-ufrag")[0].to_owned();
    let candidates = attributes(&offer.sdp, "candidate");
    assert_eq!(candidates.len(), 2, "{}", offer.sdp);
    for line in candidates {
        assert!(line.ends_with(&format!(" ufrag {ufrag}")), "{line}");
    }

    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.peers[1].pc.set_remote_description(now, offer)?;
    let answer = world.peers[1].pc.create_answer(None)?;
    assert_eq!(
        destination(&answer.sdp),
        ("5000".to_owned(), "10.0.0.2".to_owned()),
        "{}",
        answer.sdp
    );
    assert!(
        attributes(&answer.sdp, "remote-candidates").is_empty(),
        "never in an answer (RFC 8839 section 4.4.2): {}",
        answer.sdp
    );
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.peers[0].pc.set_remote_description(now, answer)?;
    world.run("still connected", |peers| peers.iter().all(|p| p.connected))
}

/// A candidate's transport address, as the (address, port) of its SDP line.
type Candidate = (String, String);

/// The answerer's selected pair, as (address, port) of its local candidate.
fn selected_local(peer: &Peer) -> Option<Candidate> {
    peer.pc
        .sctp()
        .and_then(|sctp| {
            sctp.transport()
                .ice_transport()
                .get_selected_candidate_pair()
        })
        .map(|pair| (pair.local().address.clone(), pair.local().port.to_string()))
}

/// Two full agents, the answerer (peer 1) with two host candidates. Once connected, the
/// controlling offerer's later offer names the answerer's selected candidate in
/// `a=remote-candidates`; the offer peer 1 is given names its other candidate instead. Returns
/// the answer, the answerer's selected local candidate and the candidate the offer named, both
/// as (address, port).
fn answer_to_an_offer_naming_the_other_candidate(
    answerer: SettingEngineBuilder,
) -> Result<(World, RTCSessionDescription, Candidate, Candidate)> {
    let mut world = World {
        peers: vec![
            Peer::new(&["10.0.0.1:5000"], false)?,
            Peer::with_settings(&["10.0.0.2:5000", "10.0.0.3:5000"], answerer)?,
        ],
        now: Instant::now(),
    };
    let a = world.peers[0].addrs[0];
    let (b, c) = (world.peers[1].addrs[0], world.peers[1].addrs[1]);
    world.negotiate([vec![host(&a)?], vec![host(&b)?, host(&c)?]])?;
    world.run("the connection", |peers| {
        peers.iter().all(|p| p.connected && p.channel_open)
    })?;
    // RFC 8839 sections 4.3.4 and 4.4.1.2.2 name the pair ICE selected, the nominated one
    // (RFC 8445 section 8.1.1). Data, and so `connected` and the open channel, may come before
    // the nomination (RFC 8445 section 12.1; the W3C selected pair is the one data goes on):
    // the nomination is waited for.
    world.run("settle", |_| false).ok();

    let selected = selected_local(&world.peers[1]).expect("the answerer selected a pair");
    let offer = world.peers[0].pc.create_offer(None)?;
    // Preconditions: the offer carries the attribute, naming the answerer's selected candidate.
    let named = attributes(&offer.sdp, "remote-candidates");
    assert_eq!(
        named,
        vec![format!("1 {} {}", selected.0, selected.1)],
        "the controlling agent's offer names the pair: {}",
        offer.sdp
    );
    let other = [b, c]
        .into_iter()
        .map(|addr| (addr.ip().to_string(), addr.port().to_string()))
        .find(|candidate| *candidate != selected)
        .expect("the answerer's other candidate");
    assert_ne!(
        other, selected,
        "the named candidate is not the selected one"
    );
    let edited = offer.sdp.replace(
        &format!("a=remote-candidates:{}", named[0]),
        &format!("a=remote-candidates:1 {} {}", other.0, other.1),
    );
    assert_eq!(
        attributes(&edited, "remote-candidates"),
        vec![format!("1 {} {}", other.0, other.1)],
        "{edited}"
    );

    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.peers[1]
        .pc
        .set_remote_description(now, RTCSessionDescription::offer(edited)?)?;
    let answer = world.peers[1].pc.create_answer(None)?;
    // A full agent's answer lists every candidate, the named one included (RFC 9429 section
    // 5.3.2; RFC 8839 section 4.4.2: "a "candidate" attribute in the answer for each
    // candidate in the "remote-candidates" attribute").
    let listed = attributes(&answer.sdp, "candidate");
    assert_eq!(listed.len(), 2, "{}", answer.sdp);
    assert!(
        listed
            .iter()
            .any(|line| line.contains(&format!(" {} {} typ host", other.0, other.1))),
        "{}",
        answer.sdp
    );
    assert!(
        attributes(&answer.sdp, "remote-candidates").is_empty(),
        "{}",
        answer.sdp
    );
    Ok((world, answer, selected, other))
}

/// RFC 9429 section 5.8: "Any "a=remote-candidates" attributes MUST be parsed as specified in
/// [RFC8839], Section 5.2, but their values are ignored." An offer naming another candidate
/// of the answerer than the one its ICE agent selected leaves the answer's `m=` / `c=`
/// destination at the selected pair's local candidate, and the connection goes on.
#[test]
fn an_answer_ignores_the_candidate_remote_candidates_names() -> Result<()> {
    let (mut world, answer, selected, _) =
        answer_to_an_offer_naming_the_other_candidate(SettingEngineBuilder::new())?;
    assert_eq!(
        destination(&answer.sdp),
        (selected.1.clone(), selected.0.clone()),
        "the selected pair's local candidate, not the named one: {}",
        answer.sdp
    );
    let now = world.now;
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.peers[0].pc.set_remote_description(now, answer)?;
    world.run("still connected", |peers| peers.iter().all(|p| p.connected))?;
    assert_eq!(selected_local(&world.peers[1]), Some(selected));
    Ok(())
}

/// RFC 8839 section 4.4.2 with `with_answer_destination_from_remote_candidates(true)`: the
/// answerer "MUST set the default destination for media to the candidates in the
/// "remote-candidates" attribute from the offer", here the candidate its ICE agent did not
/// select.
#[test]
fn an_answer_takes_the_candidate_remote_candidates_names_when_asked() -> Result<()> {
    let (mut world, answer, selected, other) = answer_to_an_offer_naming_the_other_candidate(
        SettingEngineBuilder::new().sdp(|s| s.with_answer_destination_from_remote_candidates(true)),
    )?;
    assert_eq!(
        destination(&answer.sdp),
        (other.1.clone(), other.0.clone()),
        "the named candidate: {}",
        answer.sdp
    );
    assert_ne!(destination(&answer.sdp), (selected.1, selected.0));
    let now = world.now;
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.peers[0].pc.set_remote_description(now, answer)?;
    world.run("still connected", |peers| peers.iter().all(|p| p.connected))
}

/// Two lite agents with two candidates each pair four ways. The controlling one (the offerer)
/// chooses a pair and asks for negotiation; its offer lists the chosen local candidate alone
/// and the remote one in `a=remote-candidates`; the controlled agent answers with the named
/// candidate alone and takes the pair (RFC 8445 section 8.2, RFC 8839 sections 4.4.1.3 and
/// 4.4.2.2).
#[test]
fn two_lite_agents_reconcile_their_pair_with_an_updated_offer() -> Result<()> {
    let mut world = World {
        peers: vec![
            Peer::new(&["10.0.0.1:5000", "10.1.0.1:5000"], true)?,
            Peer::new(&["10.0.0.2:5000", "10.1.0.2:5000"], true)?,
        ],
        now: Instant::now(),
    };
    let candidates =
        |p: &Peer| -> Result<Vec<RTCIceCandidateInit>> { p.addrs.iter().map(host).collect() };
    let lists = [candidates(&world.peers[0])?, candidates(&world.peers[1])?];
    world.negotiate(lists)?;
    world.run("the update", |peers| peers[0].negotiation_needed > 0)?;

    let offer = world.peers[0].pc.create_offer(None)?;
    let offered = attributes(&offer.sdp, "candidate");
    assert_eq!(
        offered.len(),
        1,
        "the chosen local candidate only: {}",
        offer.sdp
    );
    let named = attributes(&offer.sdp, "remote-candidates");
    assert_eq!(named.len(), 1, "{}", offer.sdp);
    let named_remote: Vec<&str> = named[0].split(' ').collect();

    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.peers[1]
        .pc
        .set_remote_description(now, offer.clone())?;
    let answer = world.peers[1].pc.create_answer(None)?;
    let answered = attributes(&answer.sdp, "candidate");
    assert_eq!(answered.len(), 1, "{}", answer.sdp);
    let answered_fields: Vec<&str> = answered[0].split(' ').collect();
    assert_eq!(
        (answered_fields[4], answered_fields[5]),
        (named_remote[1], named_remote[2]),
        "the answer lists the candidate a=remote-candidates names"
    );
    // RFC 8839 section 4.4.1.3: the lite controlled agent's description has "the default
    // destination and a candidate for the valid pair": the m= / c= destination is that
    // candidate too.
    assert_eq!(
        destination(&answer.sdp),
        (answered_fields[5].to_owned(), answered_fields[4].to_owned()),
        "{}",
        answer.sdp
    );
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.peers[0].pc.set_remote_description(now, answer)?;

    world.run("the reconciled pair", |peers| {
        peers[1]
            .pc
            .sctp()
            .and_then(|sctp| {
                sctp.transport()
                    .ice_transport()
                    .get_selected_candidate_pair()
            })
            .is_some()
    })?;
    let offered_fields: Vec<&str> = offered[0].split(' ').collect();
    let pair = world.peers[1]
        .pc
        .sctp()
        .and_then(|sctp| {
            sctp.transport()
                .ice_transport()
                .get_selected_candidate_pair()
        })
        .expect("a selected pair");
    assert_eq!(
        (
            pair.remote().address.as_str(),
            pair.remote().port.to_string()
        ),
        (offered_fields[4], offered_fields[5].to_owned()),
        "the controlled agent's pair is the controlling agent's"
    );
    // The update is done: no further negotiation is asked for.
    let asked = world.peers[0].negotiation_needed;
    world.run("settle", |_| false).ok();
    assert_eq!(world.peers[0].negotiation_needed, asked);
    Ok(())
}

/// RFC 8839 section 4.4.1.2.2 with `with_nominated_candidates_only(true)`: once ICE selected
/// a pair, a later offer lists the pair's local candidate alone ("The offerer MUST NOT include
/// any other SDP "candidate" attributes"); by default it lists every candidate of the most
/// recent gathering (RFC 9429 section 5.2.2), as `once_ice_selected_a_pair_descriptions_name_it`
/// checks.
#[test]
fn a_later_offer_lists_the_selected_candidate_alone_when_asked() -> Result<()> {
    let mut world = World {
        peers: vec![
            Peer::with_settings(
                &["10.0.0.1:5000"],
                SettingEngineBuilder::new().ice(|s| s.with_nominated_candidates_only(true)),
            )?,
            Peer::new(&["10.0.0.2:5000"], false)?,
        ],
        now: Instant::now(),
    };
    let a = world.peers[0].addrs[0];
    let b = world.peers[1].addrs[0];
    world.negotiate([vec![host(&a)?, unreachable_srflx(&a)?], vec![host(&b)?]])?;
    let offer = world.peers[0].pc.create_offer(None)?;
    assert_eq!(
        attributes(&offer.sdp, "candidate").len(),
        2,
        "{}",
        offer.sdp
    );

    world.run("the connection", |peers| {
        peers.iter().all(|p| p.connected && p.channel_open)
    })?;
    // RFC 8839 sections 4.3.4 and 4.4.1.2.2 name the pair ICE selected, the nominated one
    // (RFC 8445 section 8.1.1). Data, and so `connected` and the open channel, may come before
    // the nomination (RFC 8445 section 12.1; the W3C selected pair is the one data goes on):
    // the nomination is waited for.
    world.run("settle", |_| false).ok();
    let offer = world.peers[0].pc.create_offer(None)?;
    let candidates = attributes(&offer.sdp, "candidate");
    assert_eq!(candidates.len(), 1, "{}", offer.sdp);
    assert!(
        candidates[0].contains(" 10.0.0.1 5000 typ host"),
        "{}",
        offer.sdp
    );
    Ok(())
}

/// RFC 8839 section 4.4.2.2: a lite agent that believed it was controlling and is offered
/// `a=remote-candidates` lost the glare: it "MUST change its role to controlled". Peer 0
/// offered first and is the controlling agent; peer 1's offer naming a remote candidate makes
/// it the controlled one.
#[test]
fn a_lite_agent_offered_remote_candidates_becomes_controlled() -> Result<()> {
    use rtci::peer_connection::transport::RTCIceRole;
    let mut world = World {
        peers: vec![
            Peer::new(&["10.0.0.1:5000"], true)?,
            Peer::new(&["10.0.0.2:5000"], true)?,
        ],
        now: Instant::now(),
    };
    let candidates =
        |p: &Peer| -> Result<Vec<RTCIceCandidateInit>> { p.addrs.iter().map(host).collect() };
    let lists = [candidates(&world.peers[0])?, candidates(&world.peers[1])?];
    world.negotiate(lists)?;
    let role = |peer: &Peer| {
        peer.pc
            .sctp()
            .map(|sctp| sctp.transport().ice_transport().role())
    };
    assert_eq!(role(&world.peers[0]), Some(RTCIceRole::Controlling));

    let now = world.now;
    let offer = world.peers[1].pc.create_offer(None)?;
    world.peers[1]
        .pc
        .set_local_description(now, offer.clone())?;
    assert!(attributes(&offer.sdp, "remote-candidates").is_empty());
    let named = offer
        .sdp
        .replace("a=mid:", "a=remote-candidates:1 10.0.0.1 5000\r\na=mid:");
    assert_ne!(named, offer.sdp);
    world.peers[0]
        .pc
        .set_remote_description(now, RTCSessionDescription::offer(named)?)?;
    let answer = world.peers[0].pc.create_answer(None)?;
    world.peers[0].pc.set_local_description(now, answer)?;
    assert_eq!(role(&world.peers[0]), Some(RTCIceRole::Controlled));
    Ok(())
}

/// W3C webrtc-pc 4.4.2: "The UA MUST prohibit connections to addresses on the [Fetch] block
/// bad port list", on every path a remote candidate takes. Two lite agents: an updated offer
/// naming `a=remote-candidates` replaces the controlled agent's remote candidates (RFC 8839
/// section 4.4.2.2) once the answer is applied, and its candidate on a bad port (5060) is not
/// paired or checked.
///
/// The same update with the candidate on a port off the list (5070) is the control: there
/// the replacement forms a pair with it, so an empty pair list cannot pass for a refusal.
#[test]
fn a_lite_update_does_not_pair_a_candidate_on_a_bad_port() -> Result<()> {
    let pairs_after_update = |port: u16| -> Result<Vec<u16>> {
        let mut world = World {
            peers: vec![
                Peer::new(&["10.0.0.1:5000"], true)?,
                Peer::new(&["10.0.0.2:5000"], true)?,
            ],
            now: Instant::now(),
        };
        let candidates =
            |p: &Peer| -> Result<Vec<RTCIceCandidateInit>> { p.addrs.iter().map(host).collect() };
        let lists = [candidates(&world.peers[0])?, candidates(&world.peers[1])?];
        world.negotiate(lists)?;

        let now = world.now;
        let offer = world.peers[1].pc.create_offer(None)?;
        world.peers[1]
            .pc
            .set_local_description(now, offer.clone())?;
        let moved = format!(" 10.0.0.2 {port} typ host");
        let named = offer
            .sdp
            .replace(" 10.0.0.2 5000 typ host", &moved)
            .replace("a=mid:", "a=remote-candidates:1 10.0.0.1 5000\r\na=mid:");
        assert!(named.contains(&moved), "{named}");
        world.peers[0]
            .pc
            .set_remote_description(now, RTCSessionDescription::offer(named)?)?;
        // A remote offer's transport parameters, the lite update's candidates among them,
        // reach the agent with the local answer (`defer_remote_transport`).
        let answer = world.peers[0].pc.create_answer(None)?;
        world.peers[0].pc.set_local_description(now, answer)?;
        let pairs = world.peers[0]
            .pc
            .sctp()
            .map(|sctp| sctp.transport().ice_transport().get_candidate_pairs())
            .unwrap_or_default();
        Ok(pairs.iter().map(|pair| pair.remote().port).collect())
    };

    let control = pairs_after_update(5070)?;
    assert!(
        control.contains(&5070),
        "the update pairs a candidate on an allowed port: {control:?}"
    );
    let ports = pairs_after_update(5060)?;
    assert!(
        !ports.contains(&5060),
        "no pair with the bad port: {ports:?}"
    );
    Ok(())
}

/// RFC 8839 section 4.3.4: when the nominated pair does not match the default destination and
/// "the peer did not indicate support for the 'ice2' ice-option, the controlling agent MUST
/// generate a subsequent offer" that aligns `m=` / `c=` with the pair. Peer 0 (controlling)
/// offered its unreachable server-reflexive candidate as the default; ICE selects the host
/// pair. A peer whose answer lacks `ice2` gets the negotiation-needed flag raised (and the
/// offer names the pair); one that has `ice2` does not.
#[test]
fn a_peer_without_ice2_is_sent_an_offer_that_aligns_the_default_destination() -> Result<()> {
    for ice2 in [true, false] {
        let mut world = World {
            peers: vec![
                Peer::new(&["10.0.0.1:5000"], false)?,
                Peer::new(&["10.0.0.2:5000"], false)?,
            ],
            now: Instant::now(),
        };
        let a = world.peers[0].addrs[0];
        let b = world.peers[1].addrs[0];
        world.negotiate([vec![host(&a)?, unreachable_srflx(&a)?], vec![host(&b)?]])?;

        // A second exchange whose offer has the candidates: its default destination is the
        // server-reflexive one.
        let now = world.now;
        let offer = world.peers[0].pc.create_offer(None)?;
        assert_eq!(
            destination(&offer.sdp),
            ("6000".to_owned(), "198.51.100.7".to_owned())
        );
        world.peers[0]
            .pc
            .set_local_description(now, offer.clone())?;
        world.peers[1].pc.set_remote_description(now, offer)?;
        let answer = world.peers[1].pc.create_answer(None)?;
        world.peers[1]
            .pc
            .set_local_description(now, answer.clone())?;
        assert!(answer.sdp.contains("a=ice-options:trickle ice2\r\n"));
        let answer = if ice2 {
            answer.sdp
        } else {
            answer.sdp.replace(
                "a=ice-options:trickle ice2\r\n",
                "a=ice-options:trickle\r\n",
            )
        };
        world.peers[0]
            .pc
            .set_remote_description(now, RTCSessionDescription::answer(answer)?)?;
        world.peers[0].negotiation_needed = 0;

        world.run("the connection", |peers| {
            peers.iter().all(|p| p.connected && p.channel_open)
        })?;
        world.run("settle", |_| false).ok();
        if ice2 {
            assert_eq!(world.peers[0].negotiation_needed, 0, "with ice2");
            continue;
        }
        assert!(world.peers[0].negotiation_needed > 0, "without ice2");
        let offer = world.peers[0].pc.create_offer(None)?;
        assert_eq!(
            destination(&offer.sdp),
            ("5000".to_owned(), "10.0.0.1".to_owned()),
            "{}",
            offer.sdp
        );
        // Applied, and answered again without ice2: aligned, nothing more is asked for.
        let now = world.now;
        world.peers[0]
            .pc
            .set_local_description(now, offer.clone())?;
        world.peers[1].pc.set_remote_description(now, offer)?;
        let answer = world.peers[1].pc.create_answer(None)?;
        world.peers[1]
            .pc
            .set_local_description(now, answer.clone())?;
        let answer = answer.sdp.replace(
            "a=ice-options:trickle ice2\r\n",
            "a=ice-options:trickle\r\n",
        );
        world.peers[0]
            .pc
            .set_remote_description(now, RTCSessionDescription::answer(answer)?)?;
        let asked = world.peers[0].negotiation_needed;
        world.run("settle", |_| false).ok();
        assert_eq!(world.peers[0].negotiation_needed, asked, "aligned");
    }
    Ok(())
}

/// RFC 8839 section 4.4.1.3: a lite agent "MUST NOT add additional host candidates in a
/// subsequent offer ... If an agent needs to offer additional candidates ... it MUST request
/// an ICE restart." Once its gathering is complete, another host candidate is refused until
/// `restart_ice` asks for a restart; a full agent may add one.
#[test]
fn a_lite_agent_adds_no_host_candidate_without_an_ice_restart() -> Result<()> {
    for lite in [true, false] {
        let mut world = World {
            peers: vec![
                Peer::new(&["10.0.0.1:5000"], lite)?,
                Peer::new(&["10.0.0.2:5000"], lite)?,
            ],
            now: Instant::now(),
        };
        let a = world.peers[0].addrs[0];
        let b = world.peers[1].addrs[0];
        world.negotiate([vec![host(&a)?], vec![host(&b)?]])?;
        world.peers[0]
            .pc
            .add_local_candidate(RTCIceCandidateInit::default())?;
        let another = host(&"10.2.0.1:5000".parse()?)?;
        let added = world.peers[0].pc.add_local_candidate(another.clone());
        if !lite {
            assert!(added.is_ok(), "a full agent: {added:?}");
            continue;
        }
        assert!(matches!(added, Err(rtci::Error::InvalidStateError)));
        world.peers[0].pc.restart_ice();
        world.peers[0].pc.add_local_candidate(another)?;
    }
    Ok(())
}
