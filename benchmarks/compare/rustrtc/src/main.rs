//! bench-rustrtc: the rustrtc driver of the comparison harness (`benchmarks/compare/README.md`).
//!
//! rustrtc's API as its README and `examples/benchmark.rs` use it: `RtcConfiguration::webrtc()`
//! bound to loopback (`bind_ips`), descriptions exchanged once gathering is complete
//! (`wait_for_gathering_complete`), `PeerConnection::send_data` for data channel messages,
//! `DataChannel::recv` for their events, sample tracks (`sample_track`) for media: one
//! `VideoFrame` written is one RTP packet sent (the default depacketizer passes payloads
//! through, so one packet read is one sample). The forwarder hands each sample read to every
//! subscriber's sample source, as rustrtc's `rustrtc_sfu` example does. Default
//! configuration otherwise (NACK, TWCC/GCC on; rustrtc does not throttle sends itself).

use bench_common::{
    Args, Counters, Failure, HIGH_WATER, IDLE_CONCURRENCY, LOW_WATER, LatencyRecorder, Outcome,
    Pacer, RTT_WARMUP, Scenario, Snapshot, alloc,
};
use bytes::{Bytes, BytesMut};
use rustrtc::media::track::{SampleStreamSource, sample_track};
use rustrtc::media::{MediaKind, MediaSample, MediaStreamTrack, VideoFrame};
use rustrtc::{
    DataChannel, DataChannelConfig, DataChannelEvent, PeerConnection, PeerConnectionEvent,
    RtcConfiguration, RtpCodecParameters,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc, watch};

bench_common::install_counting_allocator!();

const STACK: &str = "rustrtc";
const VERSION: &str = "0.6.15";
const VP8_PT: u8 = 96;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
struct LatencySink {
    counters: Arc<Counters>,
    recorder: Arc<Mutex<LatencyRecorder>>,
    collect: Arc<AtomicBool>,
    epoch: Instant,
}

/// What a connection does with what it reads.
#[derive(Clone)]
enum Role {
    Plain,
    BulkSender(Bytes),
    Sink(Arc<Counters>),
    LatencySink(LatencySink),
    Echo,
    Pinger(mpsc::UnboundedSender<(u64, Instant)>),
    /// Every subscriber's sample source.
    Forwarder(Arc<Vec<SampleStreamSource>>),
}

fn config() -> RtcConfiguration {
    let mut config = RtcConfiguration::webrtc();
    config.bind_ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    config.disable_ipv6 = true;
    config
}

/// Sends until the channel's buffered amount reaches the high watermark.
async fn fill(pc: &PeerConnection, dc: &DataChannel, message: &[u8]) -> bool {
    while dc.buffered_amount() < HIGH_WATER {
        if pc.send_data(dc.id, message).await.is_err() {
            return false;
        }
    }
    true
}

/// Reads one data channel for as long as it lives, doing what `role` says.
fn run_channel(pc: PeerConnection, dc: Arc<DataChannel>, role: Role, open: watch::Sender<bool>) {
    tokio::spawn(async move {
        if let Role::BulkSender(_) = &role {
            dc.set_buffered_amount_low_threshold(LOW_WATER);
        }
        while let Some(event) = dc.recv().await {
            match event {
                DataChannelEvent::Open => {
                    open.send_replace(true);
                    if let Role::BulkSender(m) = &role
                        && !fill(&pc, &dc, m).await
                    {
                        break;
                    }
                }
                DataChannelEvent::BufferedAmountLow(_) => {
                    if let Role::BulkSender(m) = &role
                        && !fill(&pc, &dc, m).await
                    {
                        break;
                    }
                }
                DataChannelEvent::Message(data) => match &role {
                    Role::Sink(c) => c.add(data.len()),
                    Role::Echo => {
                        let _ = pc.send_data(dc.id, &data).await;
                    }
                    Role::Pinger(tx) => {
                        if let Some(seq) = bench_common::seq_of(&data) {
                            let _ = tx.send((seq, Instant::now()));
                        }
                    }
                    _ => {}
                },
                DataChannelEvent::Close => break,
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    });
}

/// Reads a remote track's samples, doing what `role` says.
fn run_track(track: Arc<dyn MediaStreamTrack>, role: Role) {
    tokio::spawn(async move {
        while let Ok(mut sample) = track.recv().await {
            match &role {
                Role::Sink(c) => {
                    let len = match &sample {
                        MediaSample::Video(f) => f.data.len(),
                        MediaSample::Audio(f) => f.data.len(),
                    };
                    c.add(len);
                }
                Role::LatencySink(sink) => {
                    let data: &[u8] = match &sample {
                        MediaSample::Video(f) => &f.data,
                        MediaSample::Audio(f) => &f.data,
                    };
                    sink.counters.add(data.len());
                    if sink.collect.load(Ordering::Relaxed)
                        && let Ok(mut rec) = sink.recorder.lock()
                    {
                        rec.record_payload(0, data, sink.epoch);
                    }
                }
                Role::Forwarder(outs) => {
                    // As rustrtc_sfu: the subscriber's sender sets its own payload type and
                    // header extensions.
                    if let MediaSample::Video(f) = &mut sample {
                        f.header_extension = None;
                        f.payload_type = None;
                    }
                    for out in outs.iter() {
                        let _ = out.send(sample.clone());
                    }
                }
                _ => {}
            }
        }
    });
}

/// The answerer's events: data channels and tracks announced by the offer.
fn run_events(pc: PeerConnection, role: Role, open: watch::Sender<bool>) {
    tokio::spawn(async move {
        while let Some(event) = pc.recv().await {
            match event {
                PeerConnectionEvent::DataChannel(dc) => {
                    open.send_replace(true);
                    run_channel(pc.clone(), dc, role.clone(), open.clone());
                }
                PeerConnectionEvent::Track(transceiver) => {
                    if let Some(receiver) = transceiver.receiver() {
                        run_track(receiver.track(), role.clone());
                    }
                }
            }
        }
    });
}

#[derive(Clone, Copy, Default)]
struct PairSpec {
    channel: bool,
    ordered: bool,
    video: bool,
}

struct Pair {
    a: PeerConnection,
    b: PeerConnection,
    channel: Option<Arc<DataChannel>>,
    video: Option<SampleStreamSource>,
}

async fn wait_up(
    pc: &PeerConnection,
    open: Option<watch::Receiver<bool>>,
    timeout: Duration,
) -> Result<(), BoxError> {
    tokio::time::timeout(timeout, async {
        pc.wait_for_connected().await?;
        if let Some(mut open) = open {
            open.wait_for(|o| *o).await?;
        }
        Ok::<(), BoxError>(())
    })
    .await
    .map_err(|_| "timed out connecting")?
}

async fn connect_pair(
    spec: PairSpec,
    role_a: Role,
    role_b: Role,
    timeout: Duration,
) -> Result<Pair, BoxError> {
    let a = PeerConnection::new(config());
    let b = PeerConnection::new(config());
    let video = if spec.video {
        let (source, track, _feedback) = sample_track(MediaKind::Video, 1024);
        a.add_track(
            track,
            RtpCodecParameters {
                payload_type: VP8_PT,
                name: "VP8".to_string(),
                clock_rate: 90000,
                channels: 0,
            },
        )?;
        Some(source)
    } else {
        None
    };
    let (open_a_tx, open_a) = watch::channel(false);
    let (open_b_tx, open_b) = watch::channel(false);
    let channel = if spec.channel {
        let dc = a.create_data_channel(
            "bench",
            Some(DataChannelConfig {
                ordered: spec.ordered,
                ..Default::default()
            }),
        )?;
        run_channel(a.clone(), dc.clone(), role_a, open_a_tx);
        Some(dc)
    } else {
        None
    };
    run_events(b.clone(), role_b, open_b_tx);

    let offer = a.create_offer().await?;
    a.set_local_description(offer)?;
    a.wait_for_gathering_complete().await;
    let offer = a.local_description().ok_or("no offer")?;
    b.set_remote_description(offer).await?;
    let answer = b.create_answer().await?;
    b.set_local_description(answer)?;
    b.wait_for_gathering_complete().await;
    let answer = b.local_description().ok_or("no answer")?;
    a.set_remote_description(answer).await?;

    wait_up(&a, spec.channel.then_some(open_a), timeout).await?;
    wait_up(&b, spec.channel.then_some(open_b), timeout).await?;
    Ok(Pair {
        a,
        b,
        channel,
        video,
    })
}

/// Paces media on a sample source, counting what was written in `sent`.
fn spawn_media_sender(
    source: SampleStreamSource,
    pps: u32,
    size: usize,
    sent: Arc<AtomicU64>,
    stamp_epoch: Option<Instant>,
) {
    let template = bench_common::payload(size, 0);
    let static_payload = Bytes::from(template.clone());
    tokio::spawn(async move {
        let mut pacer = Pacer::new(pps);
        let mut ts: u32 = 0;
        let mut interval = tokio::time::interval(bench_common::PACING_TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut slab = stamp_epoch.map(|_| BytesMut::with_capacity(size * 4096));
        loop {
            interval.tick().await;
            for _ in 0..pacer.due(Instant::now()) {
                ts = ts.wrapping_add(3000);
                let data = if let (Some(epoch), Some(buf)) = (stamp_epoch, slab.as_mut()) {
                    if buf.capacity() < size {
                        *buf = BytesMut::with_capacity(size * 4096);
                    }
                    buf.extend_from_slice(&template);
                    bench_common::stamp_payload_ns(buf, bench_common::mono_ns(epoch));
                    buf.split_to(size).freeze()
                } else {
                    static_payload.clone()
                };
                let frame = VideoFrame {
                    rtp_timestamp: ts,
                    is_last_packet: true,
                    data,
                    ..Default::default()
                };
                if source.send(MediaSample::Video(frame)).is_err() {
                    return;
                }
                sent.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
}

fn media_spec() -> PairSpec {
    PairSpec {
        video: true,
        ..Default::default()
    }
}

fn channel_spec(ordered: bool) -> PairSpec {
    PairSpec {
        channel: true,
        ordered,
        ..Default::default()
    }
}

async fn measure_window(
    args: &Args,
    counters: &Counters,
    sent: &AtomicU64,
    collect: Option<&AtomicBool>,
) -> (Snapshot, Snapshot, u64) {
    tokio::time::sleep(args.warmup_time()).await;
    if let Some(flag) = collect {
        flag.store(true, Ordering::Release);
    }
    alloc::enable(args.count_allocs);
    let (a, s0) = (Snapshot::take(counters), sent.load(Ordering::Relaxed));
    tokio::time::sleep(args.window()).await;
    let (b, s1) = (Snapshot::take(counters), sent.load(Ordering::Relaxed));
    alloc::enable(false);
    if let Some(flag) = collect {
        flag.store(false, Ordering::Release);
    }
    (a, b, s1 - s0)
}

fn take_recorders(handles: &[Arc<Mutex<LatencyRecorder>>]) -> Vec<LatencyRecorder> {
    handles
        .iter()
        .map(|h| {
            let mut g = h.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *g, LatencyRecorder::empty())
        })
        .collect()
}

async fn throughput(args: &Args) -> Outcome {
    let counters = Arc::new(Counters::default());
    let message = Bytes::from(bench_common::payload(args.size, 0));
    let mut pairs = vec![];
    for _ in 0..args.conns {
        pairs.push(
            connect_pair(
                channel_spec(args.ordered),
                Role::BulkSender(message.clone()),
                Role::Sink(counters.clone()),
                args.connect_timeout(),
            )
            .await
            .map_err(Failure::from)?,
        );
    }
    tokio::time::sleep(args.warmup_time()).await;
    alloc::enable(args.count_allocs);
    let a = Snapshot::take(&counters);
    tokio::time::sleep(args.window()).await;
    let b = Snapshot::take(&counters);
    alloc::enable(false);
    Ok(bench_common::throughput_metrics(&a, &b))
}

async fn rtt(args: &Args) -> Outcome {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let pair = connect_pair(
        channel_spec(true),
        Role::Pinger(tx),
        Role::Echo,
        args.connect_timeout(),
    )
    .await
    .map_err(Failure::from)?;
    let dc = pair.channel.clone().expect("a channel");
    let mut samples = Vec::with_capacity(args.count);
    for seq in 0..(RTT_WARMUP + args.count) as u64 {
        let message = bench_common::payload(args.size, seq);
        let start = Instant::now();
        pair.a
            .send_data(dc.id, &message)
            .await
            .map_err(Failure::from)?;
        let (got, at) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .map_err(|_| Failure::Error(format!("no echo of message {seq}")))?
            .ok_or("the channel ended")?;
        if got != seq {
            return Err(Failure::Error(format!("echo {got} for message {seq}")));
        }
        if seq >= RTT_WARMUP as u64 {
            samples.push(at - start);
        }
    }
    Ok(bench_common::latency_metrics(&mut samples, "us"))
}

async fn media(args: &Args, started: Instant) -> Outcome {
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let collect = Arc::new(AtomicBool::new(false));
    let measure_jitter = args.conns <= 10 && args.size >= 16;
    let mut recorder_handles = Vec::with_capacity(args.conns);
    let mut pairs = vec![];
    for _ in 0..args.conns {
        let rx_role = if measure_jitter {
            let rec = Arc::new(Mutex::new(LatencyRecorder::new(
                (f64::from(args.pps) * args.seconds) as u64,
                LatencyRecorder::recommended_cap(args.conns),
                2,
            )));
            recorder_handles.push(rec.clone());
            Role::LatencySink(LatencySink {
                counters: counters.clone(),
                recorder: rec,
                collect: collect.clone(),
                epoch: started,
            })
        } else {
            Role::Sink(counters.clone())
        };
        pairs.push(
            connect_pair(media_spec(), Role::Plain, rx_role, args.connect_timeout())
                .await
                .map_err(Failure::from)?,
        );
    }
    for pair in &pairs {
        let source = pair.video.clone().expect("a video source");
        spawn_media_sender(
            source,
            args.pps,
            args.size,
            sent.clone(),
            measure_jitter.then_some(started),
        );
    }
    let (a, b, s) = measure_window(
        args,
        &counters,
        &sent,
        measure_jitter.then_some(collect.as_ref()),
    )
    .await;
    let mut m = bench_common::packet_metrics(&a, &b, s);
    if measure_jitter {
        let recs = take_recorders(&recorder_handles);
        bench_common::merge_media_jitter_metrics(&recs, &mut m);
    }
    Ok(m)
}

async fn forward(args: &Args, started: Instant) -> Outcome {
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let collect = Arc::new(AtomicBool::new(false));
    let cap = LatencyRecorder::recommended_cap(args.receivers);
    let expected_per_rx = (f64::from(args.pps) * args.seconds).ceil() as u64;
    let mut recorder_handles = Vec::with_capacity(args.receivers);
    let mut outs = vec![];
    let mut subscriptions = vec![];
    for _ in 0..args.receivers {
        let rec = Arc::new(Mutex::new(LatencyRecorder::new(expected_per_rx, cap, 2)));
        recorder_handles.push(rec.clone());
        let pair = connect_pair(
            media_spec(),
            Role::Plain,
            Role::LatencySink(LatencySink {
                counters: counters.clone(),
                recorder: rec,
                collect: collect.clone(),
                epoch: started,
            }),
            args.connect_timeout(),
        )
        .await
        .map_err(Failure::from)?;
        outs.push(pair.video.clone().expect("a video source"));
        subscriptions.push(pair);
    }
    let publisher = connect_pair(
        media_spec(),
        Role::Plain,
        Role::Forwarder(Arc::new(outs)),
        args.connect_timeout(),
    )
    .await
    .map_err(Failure::from)?;
    let source = publisher.video.clone().expect("a video source");
    spawn_media_sender(source, args.pps, args.size, sent.clone(), Some(started));
    let (a, b, s) = measure_window(args, &counters, &sent, Some(&collect)).await;
    let mut m = bench_common::packet_metrics(&a, &b, s * args.receivers as u64);
    m.insert("receivers".into(), serde_json::json!(args.receivers));
    let recs = take_recorders(&recorder_handles);
    bench_common::merge_fwd_latency_metrics(&recs, &mut m);
    drop(subscriptions);
    Ok(m)
}

async fn setup(args: &Args) -> Outcome {
    let mut samples = Vec::with_capacity(args.count);
    let mut failures = 0u64;
    for _ in 0..args.count {
        let start = Instant::now();
        match connect_pair(
            channel_spec(true),
            Role::Plain,
            Role::Plain,
            args.connect_timeout(),
        )
        .await
        {
            Ok(pair) => {
                samples.push(start.elapsed());
                pair.a.close();
                pair.b.close();
            }
            Err(_) => failures += 1,
        }
    }
    let mut m = bench_common::latency_metrics(&mut samples, "ms");
    m.insert("failures".into(), serde_json::json!(failures));
    Ok(m)
}

async fn idle(args: &Args) -> Outcome {
    let counters = Counters::default();
    let rss_before = bench_common::proc::rss_kib();
    let pss_before = bench_common::proc::pss_kib();
    let start = Instant::now();
    let limit = Arc::new(Semaphore::new(IDLE_CONCURRENCY));
    let mut tasks = vec![];
    for _ in 0..args.conns {
        let limit = limit.clone();
        let timeout = args.connect_timeout();
        tasks.push(tokio::spawn(async move {
            let _permit = limit.acquire_owned().await;
            connect_pair(channel_spec(true), Role::Plain, Role::Plain, timeout)
                .await
                .ok()
        }));
    }
    let mut pairs = vec![];
    for t in tasks {
        if let Ok(Some(pair)) = t.await {
            pairs.push(pair);
        }
    }
    let connect_s = start.elapsed().as_secs_f64();
    tokio::time::sleep(args.warmup_time()).await;
    let a = Snapshot::take(&counters);
    tokio::time::sleep(args.window()).await;
    let b = Snapshot::take(&counters);
    Ok(bench_common::idle_metrics(
        args.conns,
        pairs.len(),
        rss_before,
        pss_before,
        connect_s,
        &a,
        &b,
    ))
}

#[tokio::main]
async fn main() {
    alloc::mark_installed();
    let started = Instant::now();
    let args = Args::from_env(STACK, VERSION);
    let outcome = match args.scenario {
        Scenario::Throughput => throughput(&args).await,
        Scenario::Rtt => rtt(&args).await,
        Scenario::Media => media(&args, started).await,
        Scenario::Forward => forward(&args, started).await,
        Scenario::Room => Err(Failure::NotApplicable(
            "room scenario not implemented".into(),
        )),
        Scenario::Setup => setup(&args).await,
        Scenario::Failover => Err(Failure::NotApplicable(
            "ICE restart failover not implemented in rustrtc driver".into(),
        )),
        Scenario::Idle => idle(&args).await,
    };
    bench_common::emit(STACK, VERSION, &args, started, outcome);
}
