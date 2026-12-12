// External SFU interop cells (issue #108): publish from rtci into pinned versions of
// mediasoup (3.34.1), Janus VideoRoom (1.1.2), and LiveKit server (v1.14.0), and subscribe
// back in a second rtci RTCPeerConnection over the test environment's WAN (open-a <-> open-b).
//
// Each SFU is a Playwright project (`mediasoup`, `janus`, `livekit`), so every cell appears in
// the "External SFUs" matrix table and is gated by gate.mjs.
import { test, expect } from "@playwright/test";
import { spawn } from "node:child_process";
import { RtciSfuClient } from "/opt/sfu/rtci-client.mjs";
import { spawnJanus, JanusClient } from "/opt/sfu/janus-helper.mjs";
import {
  spawnLiveKit,
  LiveKitSignalClient,
  encodeUserDataPacket,
  decodeUserDataPacket,
  TrackType,
  SignalTarget,
} from "/opt/sfu/livekit-helper.mjs";

const SFU_IP = "203.0.113.51";
const CLIENT_IP = "203.0.113.50";

async function spawnMediasoupServer(httpPort, rtcMin, rtcMax) {
  let logs = "";
  const proc = spawn(
    "ip",
    [
      "netns",
      "exec",
      "open-b",
      "node",
      "/opt/sfu/mediasoup-server.mjs",
      "--ip",
      SFU_IP,
      "--port",
      String(httpPort),
      "--rtc-min",
      String(rtcMin),
      "--rtc-max",
      String(rtcMax),
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  proc.stdout.on("data", (d) => {
    logs += d.toString();
  });
  proc.stderr.on("data", (d) => {
    logs += d.toString();
  });

  const url = `http://${SFU_IP}:${httpPort}`;
  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) break;
    try {
      const r = await fetch(`${url}/health`);
      if (r.ok) {
        ready = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ready) {
    try {
      proc.kill("SIGKILL");
    } catch {}
    throw new Error(`mediasoup-server failed to start on ${url}; logs:\n${logs.slice(-2000)}`);
  }

  return {
    url,
    logs: () => logs,
    async stop() {
      if (proc.exitCode === null && proc.signalCode === null) {
        const exited = new Promise((res) => proc.once("exit", res));
        try {
          proc.kill("SIGTERM");
        } catch {}
        await Promise.race([exited, new Promise((r) => setTimeout(r, 3000))]);
        if (proc.exitCode === null && proc.signalCode === null) {
          try {
            proc.kill("SIGKILL");
          } catch {}
          await Promise.race([exited, new Promise((r) => setTimeout(r, 1000))]);
        }
      }
    },
  };
}

async function runMediasoupScenario({ audio, video, data }, portOffset) {
  const sfu = await spawnMediasoupServer(19100 + portOffset, 40000 + portOffset * 20, 40019 + portOffset * 20);
  const pub = new RtciSfuClient("mediasoup-pub", { iceIp: CLIENT_IP });
  const sub = new RtciSfuClient("mediasoup-sub", { iceIp: CLIENT_IP });
  try {
    // mediasoup uses pre-negotiated SCTP stream IDs (no DCEP DATA_CHANNEL_OPEN).
    const pubOffer = await pub.createOffer({
      audio,
      video,
      datachannel: data ? { label: "chat", id: 0, ordered: true } : null,
    });
    const pubRes = await fetch(`${sfu.url}/publish`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sdp: pubOffer.sdp, audio, video, data, dataStreamId: 0, dataLabel: "chat" }),
    });
    const pubJson = await pubRes.json();
    if (!pubRes.ok) throw new Error(`mediasoup /publish failed: ${JSON.stringify(pubJson)}`);
    await pub.setRemoteAnswer(pubJson.answerSdp);
    await pub.waitConnected(20_000);

    // Subscribe in a second rtci RTCPeerConnection.
    const subRes = await fetch(`${sfu.url}/subscribe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ audio, video, data }),
    });
    const subJson = await subRes.json();
    if (!subRes.ok) throw new Error(`mediasoup /subscribe failed: ${JSON.stringify(subJson)}`);

    const subAns = await sub.setRemoteOffer(subJson.offerSdp, {
      datachannel: data ? { label: "chat", id: subJson.dataStreamId, ordered: true } : null,
    });
    const ansRes = await fetch(`${sfu.url}/subscribe-answer`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ answerSdp: subAns.sdp }),
    });
    if (!ansRes.ok) throw new Error(`mediasoup /subscribe-answer failed: ${await ansRes.text()}`);
    await sub.waitConnected(20_000);

    if (audio) await sub.waitForRtp("audio", 50, 20_000);
    if (video) await sub.waitForRtp("video", 30, 20_000);

    const dcGot = [];
    if (data) {
      await pub.waitDcOpen("chat", 15_000);
      await sub.waitDcOpen("chat", 15_000);
      for (let i = 0; i < 5; i++) {
        const text = `mediasoup-msg-${i}`;
        await pub.sendDc({ label: "chat", text });
        const msg = await sub.waitDcMessage((m) => m.text === text, 10_000, text);
        dcGot.push(msg.text);
      }
    }

    const pubReport = await pub.report();
    const subReport = await sub.report();
    return { pubReport, subReport, dcGot, sfuLogs: sfu.logs() };
  } finally {
    await sub.close();
    await pub.close();
    await sfu.stop();
  }
}

async function runJanusScenario({ audio, video, data }, portOffset) {
  const janus = await spawnJanus({
    ip: SFU_IP,
    httpPort: 19200 + portOffset,
    rtpMin: 41000 + portOffset * 20,
    rtpMax: 41019 + portOffset * 20,
  });
  const pubSig = new JanusClient(janus.baseUrl);
  const subSig = new JanusClient(janus.baseUrl);
  const pub = new RtciSfuClient("janus-pub", { iceIp: CLIENT_IP });
  const sub = new RtciSfuClient("janus-sub", { iceIp: CLIENT_IP });
  try {
    await pubSig.create();
    await pubSig.attachVideoRoom();
    await pubSig.message({ request: "join", room: 1234, ptype: "publisher", display: "rtci-pub" });
    const joinedEv = await pubSig.pollEvent(
      (e) => e.plugindata?.data?.videoroom === "joined",
      15_000,
      "publisher joined",
    );
    const publisherId = joinedEv.plugindata.data.id;

    // Janus VideoRoom requires data channel label "JanusDataChannel" (in-band DCEP).
    const pubOffer = await pub.createOffer({
      audio,
      video,
      datachannel: data ? { label: "JanusDataChannel", ordered: true } : null,
    });
    await pubSig.message(
      { request: "configure", audio, video, data },
      { type: "offer", sdp: pubOffer.sdp },
    );
    const pubAnsEv = await pubSig.pollEvent(
      (e) => e.jsep && e.jsep.type === "answer",
      15_000,
      "publisher answer",
    );
    await pub.setRemoteAnswer(pubAnsEv.jsep.sdp);
    for (const c of pub.candidates) {
      await pubSig.trickle({
        candidate: c.candidate,
        sdpMid: c.sdpMid ?? "0",
        sdpMLineIndex: c.sdpMLineIndex ?? 0,
      });
    }
    await pubSig.trickle({ completed: true });
    await pub.waitConnected(20_000);

    // Subscribe to the publisher's feed in a second rtci RTCPeerConnection.
    await subSig.create();
    await subSig.attachVideoRoom();
    await subSig.message({
      request: "join",
      room: 1234,
      ptype: "subscriber",
      streams: [{ feed: publisherId }],
    });
    const subOfferEv = await subSig.pollEvent(
      (e) => e.jsep && e.jsep.type === "offer",
      15_000,
      "subscriber offer",
    );
    const subAns = await sub.setRemoteOffer(subOfferEv.jsep.sdp, {
      datachannel: data ? { label: "JanusDataChannel", ordered: true } : null,
    });
    await subSig.message({ request: "start", room: 1234 }, { type: "answer", sdp: subAns.sdp });
    for (const c of sub.candidates) {
      await subSig.trickle({
        candidate: c.candidate,
        sdpMid: c.sdpMid ?? "0",
        sdpMLineIndex: c.sdpMLineIndex ?? 0,
      });
    }
    await subSig.trickle({ completed: true });
    await sub.waitConnected(20_000);

    if (audio) await sub.waitForRtp("audio", 50, 20_000);
    if (video) await sub.waitForRtp("video", 30, 20_000);

    const dcGot = [];
    if (data) {
      await pub.waitDcOpen("JanusDataChannel", 15_000);
      await sub.waitDcOpen("JanusDataChannel", 15_000);
      await new Promise((r) => setTimeout(r, 300));
      for (let i = 0; i < 5; i++) {
        const text = `janus-msg-${i}`;
        await pub.sendDc({ label: "JanusDataChannel", text });
        const msg = await sub.waitDcMessage((m) => m.text === text, 10_000, text);
        dcGot.push(msg.text);
      }
    }

    const pubReport = await pub.report();
    const subReport = await sub.report();
    return { pubReport, subReport, dcGot, sfuLogs: janus.logs() };
  } catch (e) {
    throw new Error(`${e.message}\n[janus] logs:\n${janus.logs().slice(-2000)}`);
  } finally {
    await subSig.destroy();
    await pubSig.destroy();
    await sub.close();
    await pub.close();
    await janus.stop();
  }
}

async function runLiveKitScenario({ audio, video, data }, portOffset) {
  const lkServer = await spawnLiveKit({
    ip: SFU_IP,
    httpPort: 19300 + portOffset,
    rtpMin: 42000 + portOffset * 20,
    rtpMax: 42019 + portOffset * 20,
  });
  const pubSig = new LiveKitSignalClient();
  const subSig = new LiveKitSignalClient();
  // LiveKit server v1.14.0 stamps the publisher's media SSRC as SenderSSRC in upstream RTCP
  // ReceiverReport (PT=201) and ExtendedReport (PT=207) packets; BehaviourProfile::Chrome
  // disables RFC 3550 8.2 collision migration on incoming RTCP (matching libwebrtc).
  const pub = new RtciSfuClient("livekit-pub", { iceIp: CLIENT_IP, profile: "chrome" });
  const sub = new RtciSfuClient("livekit-sub", { iceIp: CLIENT_IP, profile: "chrome" });
  try {
    const room = `rtci-room-${portOffset}`;
    await pubSig.connect(lkServer.wsUrl, { room, identity: "rtci-pub", autoSubscribe: false });
    await pubSig.waitFor("join", 15_000);

    // Connect subscriber before/during publish so LiveKit auto-subscribes tracks and forwards data.
    await subSig.connect(lkServer.wsUrl, { room, identity: "rtci-sub", autoSubscribe: true });
    await subSig.waitFor("join", 15_000);

    // LiveKit publisher always creates `_reliable` DataChannel (in-band DCEP) for DataPacket.
    const pubOffer = await pub.createOffer({
      audio,
      video,
      datachannel: { label: "_reliable", ordered: true },
    });

    if (audio) {
      pubSig.sendAddTrack({ cid: pubOffer.tracks.audio, name: "audio", type: TrackType.AUDIO });
      await pubSig.waitFor("trackPublished", 15_000);
    }
    if (video) {
      pubSig.sendAddTrack({
        cid: pubOffer.tracks.video,
        name: "video",
        type: TrackType.VIDEO,
        width: 640,
        height: 480,
      });
      await pubSig.waitFor("trackPublished", 15_000);
    }

    pubSig.sendOffer(pubOffer.sdp);
    for (const c of pub.candidates) {
      pubSig.sendTrickle(c, SignalTarget.PUBLISHER);
    }
    const pubAns = await pubSig.waitFor("answer", 15_000);
    await pub.setRemoteAnswer(pubAns.sdp);
    pubSig.drainTrickles(SignalTarget.PUBLISHER, (c) => pub.addCandidate(c));
    await pub.waitConnected(20_000);

    // LiveKit sends one or more subscriber offers (initial data channel, then published tracks).
    // Answer each offer LiveKit sends until the subscriber has all expected media/data.
    const answerSubOffer = async (offer) => {
      const ans = await sub.setRemoteOffer(offer.sdp);
      subSig.sendAnswer(ans.sdp, offer.id || 0);
      for (const c of sub.candidates) {
        subSig.sendTrickle(c, SignalTarget.SUBSCRIBER);
      }
      subSig.drainTrickles(SignalTarget.SUBSCRIBER, (c) => sub.addCandidate(c));
    };

    const firstOffer = await subSig.waitFor("offer", 15_000);
    await answerSubOffer(firstOffer);
    await sub.waitConnected(20_000);

    // Keep answering any renegotiation offers LiveKit sends as tracks become live.
    let stopReneg = false;
    const renegLoop = (async () => {
      while (!stopReneg) {
        try {
          const next = await subSig.waitFor("offer", 1000);
          if (stopReneg) break;
          await answerSubOffer(next);
        } catch {
          // timeout slice; continue polling until stopped
        }
      }
    })();

    try {
      if (audio) await sub.waitForRtp("audio", 50, 20_000);
      if (video) await sub.waitForRtp("video", 30, 20_000);

      const dcGot = [];
      if (data) {
        await pub.waitDcOpen("_reliable", 15_000);
        await sub.waitDcOpen("_reliable", 15_000);
        for (let i = 0; i < 5; i++) {
          const text = `livekit-msg-${i}`;
          const b64 = encodeUserDataPacket(text, "interop");
          await pub.sendDc({ label: "_reliable", base64: b64 });
          const msg = await sub.waitDcMessage(
            (m) => {
              if (!m.base64) return false;
              try {
                const decoded = decodeUserDataPacket(m.base64);
                return decoded && decoded.text === text;
              } catch {
                return false;
              }
            },
            10_000,
            text,
          );
          dcGot.push(decodeUserDataPacket(msg.base64).text);
        }
      }

      const pubReport = await pub.report();
      const subReport = await sub.report();
      return { pubReport, subReport, dcGot, sfuLogs: lkServer.logs() };
    } catch (e) {
      const pubRep = await pub.report().catch(() => null);
      throw new Error(`${e.message}\n[livekit] pubReport=${JSON.stringify(pubRep)}\nlogs:\n${lkServer.logs().slice(-2000)}`);
    } finally {
      stopReneg = true;
      await renegLoop;
    }
  } finally {
    subSig.close();
    pubSig.close();
    await sub.close();
    await pub.close();
    await lkServer.stop();
  }
}

const SCENARIOS = [
  { title: "publish and subscribe audio (Opus)", audio: true, video: false, data: false, idx: 1 },
  { title: "publish and subscribe video (VP8)", audio: false, video: true, data: false, idx: 2 },
  { title: "publish and subscribe data channel", audio: false, video: false, data: true, idx: 3 },
  { title: "publish and subscribe audio, video and data", audio: true, video: true, data: true, idx: 4 },
];

for (const sc of SCENARIOS) {
  test(sc.title, async ({}, testInfo) => {
    const sfu = testInfo.project.name;
    test.setTimeout(90_000);

    let res;
    if (sfu === "mediasoup") {
      res = await runMediasoupScenario(sc, sc.idx);
    } else if (sfu === "janus") {
      res = await runJanusScenario(sc, sc.idx);
    } else if (sfu === "livekit") {
      res = await runLiveKitScenario(sc, sc.idx);
    } else {
      throw new Error(`unknown SFU project: ${sfu}`);
    }

    const { pubReport, subReport, dcGot } = res;
    console.log(
      `[${sfu}] ${sc.title}: pub dtls=${JSON.stringify(pubReport.dtls)} sent=${JSON.stringify(pubReport.rtpSent)} | ` +
        `sub dtls=${JSON.stringify(subReport.dtls)} rtp=${JSON.stringify(subReport.rtp)} dcGot=${dcGot.length}`,
    );

    expect(pubReport.errors, `publisher errors: ${JSON.stringify(pubReport)}`).toEqual([]);
    expect(subReport.errors, `subscriber errors: ${JSON.stringify(subReport)}`).toEqual([]);
    expect(pubReport.connected, JSON.stringify(pubReport)).toBe(true);
    expect(subReport.connected, JSON.stringify(subReport)).toBe(true);

    if (sc.audio) {
      expect(pubReport.rtpSent?.audio?.packets || 0).toBeGreaterThanOrEqual(50);
      expect(subReport.rtp?.audio?.packets || 0).toBeGreaterThanOrEqual(50);
      expect((subReport.rtp?.audio?.codec || "").toLowerCase()).toBe("audio/opus");
    }
    if (sc.video) {
      expect(pubReport.rtpSent?.video?.packets || 0).toBeGreaterThanOrEqual(30);
      expect(subReport.rtp?.video?.packets || 0).toBeGreaterThanOrEqual(30);
      expect((subReport.rtp?.video?.codec || "").toLowerCase()).toBe("video/vp8");
    }
    if (sc.data) {
      expect(dcGot.length).toBe(5);
    }
  });
}
