// bench-pion: the Pion driver of the comparison harness (benchmarks/compare/README.md).
//
// Pion's API as its examples use it: one API per connection with the default media engine
// and the default interceptors (RegisterDefaultInterceptors), loopback UDP4 host candidates
// only (no mDNS), descriptions exchanged once gathering is complete
// (GatheringCompletePromise). Throughput follows data-channels-flow-control: send while
// BufferedAmount is under the high watermark, wait for OnBufferedAmountLow. Media is a
// TrackLocalStaticRTP written with WriteRTP (Pion sets SSRC and payload type), read with
// TrackRemote.Read; the forwarder passes each packet read to every subscriber's track with
// Write, as Pion's broadcast example does.
//
// Command line, JSON and metrics: the same as the Rust drivers (benchmarks/compare/common).
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

const (
	stack       = "pion"
	version     = "v4.2.29"
	highWater   = 1024 * 1024
	lowWater    = 512 * 1024
	pacingTick  = 10 * time.Millisecond
	rttWarmup   = 100
	concurrency = 50
)

type args struct {
	Scenario     string
	Size         int
	Conns        int
	Unordered    bool
	Seconds      float64
	Warmup       float64
	Count        int
	Pps          int
	Receivers    int
	Participants int
	Timeout      float64
	CountAllocs  bool
}

var started = time.Now()

func monoNs() uint64 {
	d := time.Since(started).Nanoseconds()
	if d < 0 {
		return 0
	}
	return uint64(d)
}

func parseArgs() (*args, error) {
	if len(os.Args) < 2 {
		return nil, errors.New("usage: bench-pion throughput|rtt|media|forward|room|setup|failover|idle [options]")
	}
	a := &args{Scenario: os.Args[1]}
	switch a.Scenario {
	case "throughput", "rtt", "media", "forward", "room", "setup", "failover", "idle":
	default:
		return nil, fmt.Errorf("unknown scenario %q", a.Scenario)
	}
	fs := flag.NewFlagSet("bench-pion", flag.ContinueOnError)
	fs.IntVar(&a.Size, "size", 1024, "message or RTP payload size")
	fs.IntVar(&a.Conns, "conns", 1, "pairs")
	fs.BoolVar(&a.Unordered, "unordered", false, "unordered data channels")
	fs.Float64Var(&a.Seconds, "seconds", 10, "window, seconds")
	fs.Float64Var(&a.Warmup, "warmup", 2, "warm-up, seconds")
	defCount := 1000
	if a.Scenario == "setup" || a.Scenario == "failover" {
		defCount = 20
	}
	fs.IntVar(&a.Count, "count", defCount, "round trips, setups, or failovers")
	fs.IntVar(&a.Pps, "pps", 1000, "packets a second per sender")
	fs.IntVar(&a.Receivers, "receivers", 1, "forwarder subscribers")
	fs.IntVar(&a.Participants, "participants", 10, "room participants")
	fs.Float64Var(&a.Timeout, "timeout", 60, "connect timeout, seconds")
	fs.BoolVar(&a.CountAllocs, "count-allocs", false, "count allocations in the window")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return nil, err
	}
	if a.Size < 8 {
		return nil, errors.New("--size must be at least 8 (the sequence number)")
	}
	if (a.Scenario == "forward" || a.Scenario == "room") && a.Size < 16 {
		return nil, errors.New("--size must be at least 16 for timestamped media payloads")
	}
	if a.Conns < 1 || a.Receivers < 1 || a.Count < 1 || a.Pps < 1 {
		return nil, errors.New("--conns, --receivers, --count and --pps must be positive")
	}
	if a.Scenario == "room" && a.Participants < 2 {
		return nil, errors.New("--participants must be at least 2")
	}
	return a, nil
}

func (a *args) params() map[string]any {
	p := map[string]any{"count_allocs": a.CountAllocs}
	switch a.Scenario {
	case "throughput":
		p["size"], p["conns"], p["ordered"], p["seconds"] = a.Size, a.Conns, !a.Unordered, a.Seconds
	case "rtt":
		p["size"], p["count"] = a.Size, a.Count
	case "media":
		p["size"], p["conns"], p["pps"], p["seconds"] = a.Size, a.Conns, a.Pps, a.Seconds
	case "forward":
		p["size"], p["receivers"], p["pps"], p["seconds"] = a.Size, a.Receivers, a.Pps, a.Seconds
	case "room":
		p["participants"], p["size"], p["pps"], p["seconds"] = a.Participants, a.Size, a.Pps, a.Seconds
	case "setup", "failover":
		p["count"] = a.Count
	case "idle":
		p["conns"], p["seconds"] = a.Conns, a.Seconds
	}
	return p
}

func dur(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

// ---- process figures ----

func cpuSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	return tv(ru.Utime) + tv(ru.Stime)
}

func statusField(file, field string) any {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, field) {
			f := strings.Fields(line)
			if len(f) >= 2 {
				if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return nil
}

func rssKiB() any { return statusField("/proc/self/status", "VmRSS:") }
func pssKiB() any { return statusField("/proc/self/smaps_rollup", "Pss:") }

func round(x float64, d int) float64 {
	f := math.Pow(10, float64(d))
	return math.Round(x*f) / f
}

func emit(a *args, metrics map[string]any, status, reason string) {
	var r any
	if reason != "" {
		r = reason
	}
	var m any
	if metrics != nil {
		m = metrics
	}
	scenario, params := "", map[string]any{}
	if a != nil {
		scenario, params = a.Scenario, a.params()
	}
	out := map[string]any{
		"stack": stack, "version": version, "scenario": scenario, "params": params,
		"status": status, "reason": r, "metrics": m,
		"process": map[string]any{
			"wall_s":       round(time.Since(started).Seconds(), 3),
			"cpu_s":        round(cpuSeconds(), 3),
			"rss_kib":      rssKiB(),
			"pss_kib":      pssKiB(),
			"peak_rss_kib": statusField("/proc/self/status", "VmHWM:"),
			"threads":      statusField("/proc/self/status", "Threads:"),
			"goroutines":   runtime.NumGoroutine(),
		},
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	switch status {
	case "ok":
		os.Exit(0)
	case "na":
		os.Exit(3)
	default:
		os.Exit(1)
	}
}

// ---- windows, latency recorders, and metrics (as bench-common) ----

type counters struct{ bytes, msgs atomic.Uint64 }

func (c *counters) add(n int) {
	c.bytes.Add(uint64(n))
	c.msgs.Add(1)
}

type streamJitter struct {
	ssrc        uint32
	prevTransit int64
	jitterNs    float64
	count       uint64
}

type latencyRecorder struct {
	mu           sync.Mutex
	samples100ns []uint32
	cap          int
	stride       uint64
	seen         uint64
	streams      []streamJitter
}

func recommendedCap(numReceivers int) int {
	if numReceivers < 1 {
		numReceivers = 1
	}
	c := 200_000 / numReceivers
	if c < 256 {
		return 256
	}
	if c > 50_000 {
		return 50_000
	}
	return c
}

func newLatencyRecorder(expected uint64, maxSamples, maxStreams int) *latencyRecorder {
	if maxSamples < 1 {
		maxSamples = 1
	}
	capN := maxSamples
	if expected > 0 && int(expected) < capN {
		capN = int(expected)
	}
	stride := uint64(1)
	if expected > uint64(capN) {
		stride = expected / uint64(capN)
		if stride < 1 {
			stride = 1
		}
	}
	if maxStreams < 1 {
		maxStreams = 1
	}
	return &latencyRecorder{
		samples100ns: make([]uint32, 0, capN),
		cap:          capN,
		stride:       stride,
		streams:      make([]streamJitter, 0, maxStreams),
	}
}

func (r *latencyRecorder) recordRawRtp(buf []byte) {
	n := len(buf)
	if n < 12 {
		return
	}
	hdrLen := 12 + int(buf[0]&0x0f)*4
	if buf[0]&0x10 != 0 {
		if hdrLen+4 > n {
			return
		}
		extWords := binary.BigEndian.Uint16(buf[hdrLen+2 : hdrLen+4])
		hdrLen += 4 + int(extWords)*4
	}
	if hdrLen+8 > n {
		return
	}
	sendNs := binary.LittleEndian.Uint64(buf[hdrLen : hdrLen+8])
	if sendNs == 0 {
		return
	}
	recvNs := monoNs()
	ssrc := binary.BigEndian.Uint32(buf[8:12])
	transit := int64(recvNs) - int64(sendNs)

	r.mu.Lock()
	found := false
	for i := range r.streams {
		if r.streams[i].ssrc == ssrc {
			d := math.Abs(float64(transit - r.streams[i].prevTransit))
			r.streams[i].jitterNs += (d - r.streams[i].jitterNs) / 16.0
			r.streams[i].prevTransit = transit
			r.streams[i].count++
			found = true
			break
		}
	}
	if !found && len(r.streams) < cap(r.streams) {
		r.streams = append(r.streams, streamJitter{ssrc: ssrc, prevTransit: transit, count: 1})
	}
	idx := r.seen
	r.seen++
	if idx%r.stride == 0 && len(r.samples100ns) < r.cap {
		var latNs uint64
		if recvNs > sendNs {
			latNs = recvNs - sendNs
		}
		tenths := (latNs + 50) / 100
		if tenths > math.MaxUint32 {
			tenths = math.MaxUint32
		}
		r.samples100ns = append(r.samples100ns, uint32(tenths))
	}
	r.mu.Unlock()
}

func meanJitterUs(recs []*latencyRecorder) (float64, bool) {
	var sum float64
	var count uint64
	for _, r := range recs {
		r.mu.Lock()
		for _, s := range r.streams {
			if s.count >= 2 {
				sum += s.jitterNs / 1000.0
				count++
			}
		}
		r.mu.Unlock()
	}
	if count == 0 {
		return 0, false
	}
	return round(sum/float64(count), 2), true
}

func mergeFwdLatencyMetrics(recs []*latencyRecorder, m map[string]any) {
	total := 0
	for _, r := range recs {
		r.mu.Lock()
		total += len(r.samples100ns)
		r.mu.Unlock()
	}
	if total > 0 {
		all := make([]uint32, 0, total)
		for _, r := range recs {
			r.mu.Lock()
			all = append(all, r.samples100ns...)
			r.mu.Unlock()
		}
		sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
		at := func(q float64) float64 {
			rank := int(math.Ceil(q * float64(len(all))))
			rank = max(1, min(rank, len(all)))
			return round(float64(all[rank-1])/10.0, 1)
		}
		m["fwd_p50_us"] = at(0.50)
		m["fwd_p95_us"] = at(0.95)
		m["fwd_p99_us"] = at(0.99)
		m["fwd_p999_us"] = at(0.999)
	}
	if j, ok := meanJitterUs(recs); ok {
		m["fwd_jitter_us"] = j
	}
}

type snapshot struct {
	at                 time.Time
	cpu                float64
	bytes, msgs        uint64
	allocs, allocBytes uint64
	countedAllocations bool
}

func take(c *counters, countAllocs bool) snapshot {
	s := snapshot{at: time.Now(), cpu: cpuSeconds(), bytes: c.bytes.Load(), msgs: c.msgs.Load()}
	if countAllocs {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		s.allocs, s.allocBytes, s.countedAllocations = ms.Mallocs, ms.TotalAlloc, true
	}
	return s
}

func windowMetrics(a, b snapshot, units uint64, per string) map[string]any {
	wall := b.at.Sub(a.at).Seconds()
	cpu := b.cpu - a.cpu
	m := map[string]any{
		"window_s": round(wall, 3), "cpu_s": round(cpu, 3), "cpu_cores": round(cpu/wall, 3),
	}
	if a.countedAllocations && units > 0 {
		m["allocs_per_"+per] = round(float64(b.allocs-a.allocs)/float64(units), 2)
		m["alloc_bytes_per_"+per] = round(float64(b.allocBytes-a.allocBytes)/float64(units), 1)
	}
	return m
}

func throughputMetrics(a, b snapshot) map[string]any {
	msgs, bytes := b.msgs-a.msgs, b.bytes-a.bytes
	m := windowMetrics(a, b, msgs, "msg")
	wall := b.at.Sub(a.at).Seconds()
	cpu := b.cpu - a.cpu
	mbit := float64(bytes) * 8 / 1e6
	m["bytes"], m["msgs"] = bytes, msgs
	m["mbit_s"] = round(mbit/wall, 2)
	m["msgs_per_s"] = round(float64(msgs)/wall, 1)
	if mbit > 0 {
		m["cpu_s_per_gbit"] = round(cpu/mbit*1000, 4)
	}
	return m
}

func packetMetrics(a, b snapshot, expected uint64) map[string]any {
	packets := b.msgs - a.msgs
	m := windowMetrics(a, b, packets, "packet")
	wall := b.at.Sub(a.at).Seconds()
	cpu := b.cpu - a.cpu
	m["packets"], m["expected"] = packets, expected
	m["pps"] = round(float64(packets)/wall, 1)
	if expected > 0 {
		m["delivered"] = round(float64(packets)/float64(expected), 4)
	}
	if packets > 0 {
		m["cpu_us_per_packet"] = round(cpu/float64(packets)*1e6, 3)
	}
	if cpu > 0 {
		m["packets_per_cpu_s"] = round(float64(packets)/cpu, 1)
	}
	return m
}

func latencyMetrics(samples []time.Duration, unit string) map[string]any {
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	m := map[string]any{"samples": len(samples)}
	if len(samples) == 0 {
		return m
	}
	scale := 1e6
	if unit == "ms" {
		scale = 1e3
	}
	at := func(q float64) float64 {
		rank := int(math.Ceil(q * float64(len(samples))))
		rank = max(1, min(rank, len(samples)))
		return round(samples[rank-1].Seconds()*scale, 2)
	}
	var sum float64
	for _, s := range samples {
		sum += s.Seconds()
	}
	m["p50_"+unit], m["p90_"+unit], m["p99_"+unit] = at(0.50), at(0.90), at(0.99)
	m["min_"+unit], m["max_"+unit] = at(0), at(1)
	m["mean_"+unit] = round(sum/float64(len(samples))*scale, 2)
	return m
}

func payload(size int, seq uint64) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i) * 31
	}
	binary.BigEndian.PutUint64(b, seq)
	return b
}

// ---- peer connections ----

func newPC() (*webrtc.PeerConnection, error) {
	m := &webrtc.MediaEngine{}
	if err := m.RegisterDefaultCodecs(); err != nil {
		return nil, err
	}
	ir := &interceptor.Registry{}
	if err := webrtc.RegisterDefaultInterceptors(m, ir); err != nil {
		return nil, err
	}
	se := webrtc.SettingEngine{}
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetIncludeLoopbackCandidate(true)
	se.SetIPFilter(func(ip net.IP) bool { return ip.IsLoopback() })
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	api := webrtc.NewAPI(webrtc.WithMediaEngine(m), webrtc.WithInterceptorRegistry(ir), webrtc.WithSettingEngine(se))
	return api.NewPeerConnection(webrtc.Configuration{})
}

type pair struct {
	a, b   *webrtc.PeerConnection
	dc     *webrtc.DataChannel
	tracks []*webrtc.TrackLocalStaticRTP
	openA  chan struct{}
	openB  chan struct{}
	upA    chan error
	upB    chan error
	onceA  sync.Once
	onceB  sync.Once
}

type pairSpec struct {
	channel, ordered bool
	videoTracks      int
}

// Callbacks of the answering side.
type answerer struct {
	onMessage func(dc *webrtc.DataChannel, msg webrtc.DataChannelMessage)
	onTrack   func(t *webrtc.TrackRemote)
}

func watchState(pc *webrtc.PeerConnection, up chan error) {
	var once sync.Once
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		switch s {
		case webrtc.PeerConnectionStateConnected:
			once.Do(func() { up <- nil })
		case webrtc.PeerConnectionStateFailed:
			once.Do(func() { up <- errors.New("connection failed") })
		}
	})
}

func connectPair(spec pairSpec, onOpenA func(dc *webrtc.DataChannel), onMessageA func(msg webrtc.DataChannelMessage), ans answerer, timeout time.Duration) (*pair, error) {
	a, err := newPC()
	if err != nil {
		return nil, err
	}
	b, err := newPC()
	if err != nil {
		return nil, err
	}
	p := &pair{a: a, b: b, openA: make(chan struct{}), openB: make(chan struct{}), upA: make(chan error, 1), upB: make(chan error, 1)}
	watchState(a, p.upA)
	watchState(b, p.upB)
	b.OnDataChannel(func(dc *webrtc.DataChannel) {
		p.onceB.Do(func() { close(p.openB) })
		if ans.onMessage != nil {
			dc.OnMessage(func(msg webrtc.DataChannelMessage) { ans.onMessage(dc, msg) })
		}
	})
	b.OnTrack(func(t *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		if ans.onTrack != nil {
			go ans.onTrack(t)
		}
	})
	for k := 0; k < spec.videoTracks; k++ {
		track, err := webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8},
			fmt.Sprintf("video-%d", k),
			fmt.Sprintf("bench-%d", k),
		)
		if err != nil {
			return nil, err
		}
		sender, err := a.AddTrack(track)
		if err != nil {
			return nil, err
		}
		// Pion's interceptors see RTCP only when the application reads it.
		go func() {
			buf := make([]byte, 1500)
			for {
				if _, _, err := sender.Read(buf); err != nil {
					return
				}
			}
		}()
		p.tracks = append(p.tracks, track)
	}
	if spec.channel {
		ordered := spec.ordered
		dc, err := a.CreateDataChannel("bench", &webrtc.DataChannelInit{Ordered: &ordered})
		if err != nil {
			return nil, err
		}
		dc.OnOpen(func() {
			p.onceA.Do(func() { close(p.openA) })
			if onOpenA != nil {
				onOpenA(dc)
			}
		})
		if onMessageA != nil {
			dc.OnMessage(onMessageA)
		}
		p.dc = dc
	}
	offer, err := a.CreateOffer(nil)
	if err != nil {
		return nil, err
	}
	gathered := webrtc.GatheringCompletePromise(a)
	if err := a.SetLocalDescription(offer); err != nil {
		return nil, err
	}
	<-gathered
	if err := b.SetRemoteDescription(*a.LocalDescription()); err != nil {
		return nil, err
	}
	answer, err := b.CreateAnswer(nil)
	if err != nil {
		return nil, err
	}
	gathered = webrtc.GatheringCompletePromise(b)
	if err := b.SetLocalDescription(answer); err != nil {
		return nil, err
	}
	<-gathered
	if err := a.SetRemoteDescription(*b.LocalDescription()); err != nil {
		return nil, err
	}
	deadline := time.After(timeout)
	for _, up := range []chan error{p.upA, p.upB} {
		select {
		case err := <-up:
			if err != nil {
				return nil, err
			}
		case <-deadline:
			return nil, errors.New("timed out connecting")
		}
	}
	if spec.channel {
		for _, open := range []chan struct{}{p.openA, p.openB} {
			select {
			case <-open:
			case <-deadline:
				return nil, errors.New("timed out opening the data channel")
			}
		}
	}
	return p, nil
}

func (p *pair) close() {
	_ = p.a.Close()
	_ = p.b.Close()
}

// The bulk sender: fill to the high watermark on open and whenever the buffer is low again.
func bulkSender(message []byte) func(dc *webrtc.DataChannel) {
	return func(dc *webrtc.DataChannel) {
		more := make(chan struct{}, 1)
		dc.SetBufferedAmountLowThreshold(lowWater)
		dc.OnBufferedAmountLow(func() {
			select {
			case more <- struct{}{}:
			default:
			}
		})
		go func() {
			for {
				for dc.BufferedAmount() < highWater {
					if err := dc.Send(message); err != nil {
						return
					}
				}
				<-more
			}
		}()
	}
}

func sink(c *counters) answerer {
	return answerer{
		onMessage: func(_ *webrtc.DataChannel, msg webrtc.DataChannelMessage) { c.add(len(msg.Data)) },
		onTrack: func(t *webrtc.TrackRemote) {
			buf := make([]byte, 1500)
			for {
				n, _, err := t.Read(buf)
				if err != nil {
					return
				}
				c.add(n)
			}
		},
	}
}

func latencySink(c *counters, rec *latencyRecorder, collect *atomic.Bool) answerer {
	return answerer{
		onTrack: func(t *webrtc.TrackRemote) {
			buf := make([]byte, 1500)
			for {
				n, _, err := t.Read(buf)
				if err != nil {
					return
				}
				c.add(n)
				if collect.Load() {
					rec.recordRawRtp(buf[:n])
				}
			}
		},
	}
}

func paceMedia(track *webrtc.TrackLocalStaticRTP, pps, size int, sent *atomic.Uint64, stamp bool) {
	body := payload(size, 0)
	start := time.Now()
	var done uint64
	var seq uint16
	ticker := time.NewTicker(pacingTick)
	defer ticker.Stop()
	for now := range ticker.C {
		owed := uint64(now.Sub(start).Seconds() * float64(pps))
		for ; done < owed; done++ {
			seq++
			if stamp {
				binary.LittleEndian.PutUint64(body[:8], monoNs())
			}
			err := track.WriteRTP(&rtp.Packet{
				Header:  rtp.Header{Version: 2, Marker: true, SequenceNumber: seq, Timestamp: uint32(seq) * 3000},
				Payload: body,
			})
			if err != nil {
				return
			}
			sent.Add(1)
		}
	}
}

func measurePackets(a *args, c *counters, sent *atomic.Uint64, receivers uint64, collect *atomic.Bool) map[string]any {
	time.Sleep(dur(a.Warmup))
	if collect != nil {
		collect.Store(true)
	}
	s0, x := sent.Load(), take(c, a.CountAllocs)
	time.Sleep(dur(a.Seconds))
	s1, y := sent.Load(), take(c, a.CountAllocs)
	if collect != nil {
		collect.Store(false)
	}
	return packetMetrics(x, y, (s1-s0)*receivers)
}

// ---- scenarios ----

func throughput(a *args) (map[string]any, error) {
	c := &counters{}
	message := payload(a.Size, 0)
	var pairs []*pair
	for i := 0; i < a.Conns; i++ {
		p, err := connectPair(pairSpec{channel: true, ordered: !a.Unordered}, bulkSender(message), nil, sink(c), dur(a.Timeout))
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, p)
	}
	time.Sleep(dur(a.Warmup))
	x := take(c, a.CountAllocs)
	time.Sleep(dur(a.Seconds))
	y := take(c, a.CountAllocs)
	runtime.KeepAlive(pairs)
	return throughputMetrics(x, y), nil
}

func rtt(a *args) (map[string]any, error) {
	type echo struct {
		seq uint64
		at  time.Time
	}
	echoes := make(chan echo, 16)
	p, err := connectPair(pairSpec{channel: true, ordered: true}, nil,
		func(msg webrtc.DataChannelMessage) {
			if len(msg.Data) >= 8 {
				echoes <- echo{binary.BigEndian.Uint64(msg.Data), time.Now()}
			}
		},
		answerer{onMessage: func(dc *webrtc.DataChannel, msg webrtc.DataChannelMessage) { _ = dc.Send(msg.Data) }},
		dur(a.Timeout))
	if err != nil {
		return nil, err
	}
	samples := make([]time.Duration, 0, a.Count)
	for seq := uint64(0); seq < uint64(rttWarmup+a.Count); seq++ {
		start := time.Now()
		if err := p.dc.Send(payload(a.Size, seq)); err != nil {
			return nil, err
		}
		select {
		case e := <-echoes:
			if e.seq != seq {
				return nil, fmt.Errorf("echo %d for message %d", e.seq, seq)
			}
			if seq >= rttWarmup {
				samples = append(samples, e.at.Sub(start))
			}
		case <-time.After(5 * time.Second):
			return nil, fmt.Errorf("no echo of message %d", seq)
		}
	}
	return latencyMetrics(samples, "us"), nil
}

func media(a *args) (map[string]any, error) {
	c := &counters{}
	var sent atomic.Uint64
	var collect atomic.Bool
	measureJitter := a.Conns <= 10 && a.Size >= 16
	var recs []*latencyRecorder
	var pairs []*pair
	for i := 0; i < a.Conns; i++ {
		var ans answerer
		if measureJitter {
			rec := newLatencyRecorder(uint64(float64(a.Pps)*a.Seconds), recommendedCap(a.Conns), 2)
			recs = append(recs, rec)
			ans = latencySink(c, rec, &collect)
		} else {
			ans = sink(c)
		}
		p, err := connectPair(pairSpec{videoTracks: 1}, nil, nil, ans, dur(a.Timeout))
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, p)
	}
	for _, p := range pairs {
		go paceMedia(p.tracks[0], a.Pps, a.Size, &sent, measureJitter)
	}
	var col *atomic.Bool
	if measureJitter {
		col = &collect
	}
	m := measurePackets(a, c, &sent, 1, col)
	if measureJitter {
		if j, ok := meanJitterUs(recs); ok {
			m["jitter_us"] = j
		}
	}
	runtime.KeepAlive(pairs)
	return m, nil
}

func forward(a *args) (map[string]any, error) {
	c := &counters{}
	var sent atomic.Uint64
	var collect atomic.Bool
	capN := recommendedCap(a.Receivers)
	expectedPerRx := uint64(math.Ceil(float64(a.Pps) * a.Seconds))
	var recs []*latencyRecorder
	var outs []*webrtc.TrackLocalStaticRTP
	var subs []*pair
	for i := 0; i < a.Receivers; i++ {
		rec := newLatencyRecorder(expectedPerRx, capN, 2)
		recs = append(recs, rec)
		p, err := connectPair(pairSpec{videoTracks: 1}, nil, nil, latencySink(c, rec, &collect), dur(a.Timeout))
		if err != nil {
			return nil, err
		}
		outs = append(outs, p.tracks[0])
		subs = append(subs, p)
	}
	forwarder := answerer{onTrack: func(t *webrtc.TrackRemote) {
		buf := make([]byte, 1500)
		for {
			n, _, err := t.Read(buf)
			if err != nil {
				return
			}
			for _, out := range outs {
				_, _ = out.Write(buf[:n])
			}
		}
	}}
	pub, err := connectPair(pairSpec{videoTracks: 1}, nil, nil, forwarder, dur(a.Timeout))
	if err != nil {
		return nil, err
	}
	go paceMedia(pub.tracks[0], a.Pps, a.Size, &sent, true)
	m := measurePackets(a, c, &sent, uint64(a.Receivers), &collect)
	m["receivers"] = a.Receivers
	mergeFwdLatencyMetrics(recs, m)
	runtime.KeepAlive(subs)
	return m, nil
}

func room(a *args) (map[string]any, error) {
	n := a.Participants
	rssBefore := rssKiB()
	c := &counters{}
	var sent atomic.Uint64
	var collect atomic.Bool
	capN := recommendedCap(n)
	expectedPerRx := uint64(math.Ceil(float64(n-1) * float64(a.Pps) * a.Seconds))
	recs := make([]*latencyRecorder, 0, n)
	forwardOuts := make([][]*webrtc.TrackLocalStaticRTP, n)
	for i := 0; i < n; i++ {
		forwardOuts[i] = make([]*webrtc.TrackLocalStaticRTP, 0, n-1)
	}
	subs := make([]*pair, 0, n)
	for j := 0; j < n; j++ {
		rec := newLatencyRecorder(expectedPerRx, capN, n)
		recs = append(recs, rec)
		p, err := connectPair(pairSpec{videoTracks: n - 1}, nil, nil, latencySink(c, rec, &collect), dur(a.Timeout))
		if err != nil {
			return nil, err
		}
		trackIdx := 0
		for i := 0; i < n; i++ {
			if i == j {
				continue
			}
			forwardOuts[i] = append(forwardOuts[i], p.tracks[trackIdx])
			trackIdx++
		}
		subs = append(subs, p)
	}
	pubs := make([]*pair, 0, n)
	for i := 0; i < n; i++ {
		outs := forwardOuts[i]
		forwarder := answerer{onTrack: func(t *webrtc.TrackRemote) {
			buf := make([]byte, 1500)
			for {
				rn, _, err := t.Read(buf)
				if err != nil {
					return
				}
				for _, out := range outs {
					_, _ = out.Write(buf[:rn])
				}
			}
		}}
		p, err := connectPair(pairSpec{videoTracks: 1}, nil, nil, forwarder, dur(a.Timeout))
		if err != nil {
			return nil, err
		}
		pubs = append(pubs, p)
	}
	for _, p := range pubs {
		go paceMedia(p.tracks[0], a.Pps, a.Size, &sent, true)
	}
	m := measurePackets(a, c, &sent, uint64(n-1), &collect)
	m["participants"] = n
	m["streams"] = n * (n - 1)
	rssAfter := rssKiB()
	m["rss_before_kib"], m["rss_after_kib"] = rssBefore, rssAfter
	if b, ok := rssBefore.(uint64); ok {
		if af, ok := rssAfter.(uint64); ok {
			m["rss_per_participant_bytes"] = round((float64(af)-float64(b))*1024/float64(n), 0)
		}
	}
	mergeFwdLatencyMetrics(recs, m)
	runtime.KeepAlive(pubs)
	runtime.KeepAlive(subs)
	return m, nil
}

func setup(a *args) (map[string]any, error) {
	samples := make([]time.Duration, 0, a.Count)
	failures := 0
	for i := 0; i < a.Count; i++ {
		start := time.Now()
		p, err := connectPair(pairSpec{channel: true, ordered: true}, nil, nil, answerer{}, dur(a.Timeout))
		if err != nil {
			failures++
			continue
		}
		samples = append(samples, time.Since(start))
		p.close()
	}
	m := latencyMetrics(samples, "ms")
	m["failures"] = failures
	return m, nil
}

func failover(a *args) (map[string]any, error) {
	samples := make([]time.Duration, 0, a.Count)
	failures := 0
	for i := 0; i < a.Count; i++ {
		echoes := make(chan uint64, 16)
		p, err := connectPair(
			pairSpec{channel: true, ordered: true},
			nil,
			func(msg webrtc.DataChannelMessage) {
				if len(msg.Data) >= 8 {
					echoes <- binary.BigEndian.Uint64(msg.Data)
				}
			},
			answerer{onMessage: func(dc *webrtc.DataChannel, msg webrtc.DataChannelMessage) { _ = dc.Send(msg.Data) }},
			dur(a.Timeout),
		)
		if err != nil {
			failures++
			continue
		}
		// Warmup echo before timing.
		if err := p.dc.Send(payload(64, 1)); err != nil {
			p.close()
			failures++
			continue
		}
		select {
		case seq := <-echoes:
			if seq != 1 {
				p.close()
				failures++
				continue
			}
		case <-time.After(5 * time.Second):
			p.close()
			failures++
			continue
		}

		oldPairA, _ := p.a.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
		oldPairB, _ := p.b.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
		doneA := make(chan struct{}, 1)
		doneB := make(chan struct{}, 1)
		var onceDoneA, onceDoneB sync.Once
		watchRestart := func(pc *webrtc.PeerConnection, old *webrtc.ICECandidatePair, once *sync.Once, ch chan struct{}) {
			pc.SCTP().Transport().ICETransport().OnSelectedCandidatePairChange(func(cur *webrtc.ICECandidatePair) {
				if cur == nil {
					return
				}
				if old == nil || cur.Local.Port != old.Local.Port || cur.Remote.Port != old.Remote.Port {
					once.Do(func() { ch <- struct{}{} })
				}
			})
		}

		start := time.Now()
		watchRestart(p.a, oldPairA, &onceDoneA, doneA)
		watchRestart(p.b, oldPairB, &onceDoneB, doneB)
		offer, err := p.a.CreateOffer(&webrtc.OfferOptions{ICERestart: true})
		if err != nil {
			p.close()
			failures++
			continue
		}
		gatheredA := webrtc.GatheringCompletePromise(p.a)
		if err := p.a.SetLocalDescription(offer); err != nil {
			p.close()
			failures++
			continue
		}
		<-gatheredA
		if err := p.b.SetRemoteDescription(*p.a.LocalDescription()); err != nil {
			p.close()
			failures++
			continue
		}
		answer, err := p.b.CreateAnswer(nil)
		if err != nil {
			p.close()
			failures++
			continue
		}
		gatheredB := webrtc.GatheringCompletePromise(p.b)
		if err := p.b.SetLocalDescription(answer); err != nil {
			p.close()
			failures++
			continue
		}
		<-gatheredB
		if err := p.a.SetRemoteDescription(*p.b.LocalDescription()); err != nil {
			p.close()
			failures++
			continue
		}

		// Wait until ICE has re-connected on both peers after restart.
		deadline := time.After(dur(a.Timeout))
		ok := true
		for _, ch := range []chan struct{}{doneA, doneB} {
			select {
			case <-ch:
			case <-deadline:
				ok = false
			}
		}
		if !ok {
			p.close()
			failures++
			continue
		}
		if err := p.dc.Send(payload(64, 2)); err != nil {
			p.close()
			failures++
			continue
		}
		select {
		case seq := <-echoes:
			if seq == 2 {
				samples = append(samples, time.Since(start))
			} else {
				failures++
			}
		case <-time.After(5 * time.Second):
			failures++
		}
		p.close()
	}
	m := latencyMetrics(samples, "ms")
	if v, ok := m["p50_ms"]; ok {
		m["failover_p50_ms"] = v
	}
	if v, ok := m["p99_ms"]; ok {
		m["failover_p99_ms"] = v
	}
	m["failures"] = failures
	return m, nil
}

func idle(a *args) (map[string]any, error) {
	c := &counters{}
	rssBefore, pssBefore := rssKiB(), pssKiB()
	start := time.Now()
	var mu sync.Mutex
	var pairs []*pair
	var wg sync.WaitGroup
	slots := make(chan struct{}, concurrency)
	for i := 0; i < a.Conns; i++ {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			p, err := connectPair(pairSpec{channel: true, ordered: true}, nil, nil, answerer{}, dur(a.Timeout))
			if err == nil {
				mu.Lock()
				pairs = append(pairs, p)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	connectS := time.Since(start).Seconds()
	time.Sleep(dur(a.Warmup))
	x := take(c, false)
	time.Sleep(dur(a.Seconds))
	y := take(c, false)
	m := windowMetrics(x, y, 0, "pc")
	pcs := float64(2 * len(pairs))
	rss, pss := rssKiB(), pssKiB()
	m["pairs"], m["connected_pairs"], m["connect_s"] = a.Conns, len(pairs), round(connectS, 3)
	m["rss_before_kib"], m["rss_after_kib"] = rssBefore, rss
	m["pss_before_kib"], m["pss_after_kib"] = pssBefore, pss
	if pcs > 0 {
		if b, ok := rssBefore.(uint64); ok {
			if af, ok := rss.(uint64); ok {
				m["rss_bytes_per_pc"] = round((float64(af)-float64(b))*1024/pcs, 0)
			}
		}
		if b, ok := pssBefore.(uint64); ok {
			if af, ok := pss.(uint64); ok {
				m["pss_bytes_per_pc"] = round((float64(af)-float64(b))*1024/pcs, 0)
			}
		}
		wall := y.at.Sub(x.at).Seconds()
		m["cpu_us_per_pc_s"] = round((y.cpu-x.cpu)/wall/pcs*1e6, 3)
	}
	runtime.KeepAlive(pairs)
	return m, nil
}

func main() {
	a, err := parseArgs()
	if err != nil {
		emit(a, nil, "error", err.Error())
	}
	var m map[string]any
	switch a.Scenario {
	case "throughput":
		m, err = throughput(a)
	case "rtt":
		m, err = rtt(a)
	case "media":
		m, err = media(a)
	case "forward":
		m, err = forward(a)
	case "room":
		m, err = room(a)
	case "setup":
		m, err = setup(a)
	case "failover":
		m, err = failover(a)
	case "idle":
		m, err = idle(a)
	}
	if err != nil {
		emit(a, nil, "error", err.Error())
	}
	emit(a, m, "ok", "")
}
