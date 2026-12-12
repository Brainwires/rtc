// libwebrtc-peer: the native Google libwebrtc (M150 via webrtc-sdk/libwebrtc) peer
// of the interop matrix. Runs one plan (scripts/test-env/peers/README.md) against
// examples/interop-peer over WebSocket signalling and prints the result as the last
// JSON line on stdout.

#include <nlohmann/json.hpp>

#include "libwebrtc.h"
#include "rtc_audio_source.h"
#include "rtc_audio_track.h"
#include "rtc_data_channel.h"
#include "rtc_field_trials.h"
#include "rtc_ice_candidate.h"
#include "rtc_mediaconstraints.h"
#include "rtc_peerconnection.h"
#include "rtc_peerconnection_factory.h"
#include "rtc_rtp_capabilities.h"
#include "rtc_rtp_parameters.h"
#include "rtc_rtp_receiver.h"
#include "rtc_rtp_sender.h"
#include "rtc_rtp_transceiver.h"
#include "rtc_types.h"
#include "rtc_video_frame.h"
#include "rtc_video_source.h"
#include "rtc_video_track.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using json = nlohmann::json;
using Clock = std::chrono::steady_clock;

namespace {

constexpr const char* kPeerVersion = "libwebrtc.m150.7871.06";

struct Failure : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct NotApplicable : std::runtime_error {
  std::string reason;
  std::string cite;
  NotApplicable(std::string r, std::string c)
      : std::runtime_error(r), reason(std::move(r)), cite(std::move(c)) {}
};

std::string toLower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

std::string mimeForCodec(const std::string& codec) {
  auto c = toLower(codec);
  if (c == "opus") return "audio/opus";
  if (c == "vp8") return "video/vp8";
  if (c == "vp9") return "video/vp9";
  if (c == "h264") return "video/h264";
  return c;
}

std::string stripBundle(const std::string& sdp) {
  std::string out;
  std::istringstream iss(sdp);
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.rfind("a=group:BUNDLE", 0) == 0) continue;
    out += line + "\r\n";
  }
  return out;
}

int rustUdpHostPort(const std::string& sdp) {
  static const std::regex re(
      R"(^a=candidate:\S+\s+\d+\s+[uU][dD][pP]\s+\d+\s+\S+\s+(\d+)\s+typ\s+host)");
  std::istringstream iss(sdp);
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::smatch m;
    if (std::regex_search(line, m, re)) {
      return std::stoi(m[1].str());
    }
  }
  return 0;
}

int parseMaxMessageSize(const std::string& sdp) {
  static const std::regex re(R"(^a=max-message-size:(\d+))");
  std::istringstream iss(sdp);
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::smatch m;
    if (std::regex_search(line, m, re)) {
      return std::stoi(m[1].str());
    }
  }
  return 0;
}

std::string normalizeCandidateLine(std::string s) {
  if (s.rfind("a=", 0) == 0) s = s.substr(2);
  while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) s.pop_back();
  return s;
}

std::string stateToString(libwebrtc::RTCPeerConnectionState s) {
  switch (s) {
    case libwebrtc::RTCPeerConnectionStateNew:
      return "new";
    case libwebrtc::RTCPeerConnectionStateConnecting:
      return "connecting";
    case libwebrtc::RTCPeerConnectionStateConnected:
      return "connected";
    case libwebrtc::RTCPeerConnectionStateDisconnected:
      return "disconnected";
    case libwebrtc::RTCPeerConnectionStateFailed:
      return "failed";
    case libwebrtc::RTCPeerConnectionStateClosed:
      return "closed";
  }
  return "unknown";
}

std::string signalingStateToString(libwebrtc::RTCSignalingState s) {
  switch (s) {
    case libwebrtc::RTCSignalingStateStable:
      return "stable";
    case libwebrtc::RTCSignalingStateHaveLocalOffer:
      return "have-local-offer";
    case libwebrtc::RTCSignalingStateHaveRemoteOffer:
      return "have-remote-offer";
    case libwebrtc::RTCSignalingStateHaveLocalPrAnswer:
      return "have-local-pranswer";
    case libwebrtc::RTCSignalingStateHaveRemotePrAnswer:
      return "have-remote-pranswer";
    case libwebrtc::RTCSignalingStateClosed:
      return "closed";
  }
  return "unknown";
}

// ---- Minimal POSIX RFC 6455 WebSocket client (ws://) ----

class WsClient {
 public:
  ~WsClient() { close(); }

  void connect(const std::string& url, std::function<void(const std::string&)> onMsg) {
    onMessage_ = std::move(onMsg);
    std::string rest = url;
    if (rest.rfind("ws://", 0) == 0) {
      rest = rest.substr(5);
    } else {
      throw Failure("unsupported websocket url: " + url);
    }
    std::string hostPort = rest;
    std::string path = "/";
    auto slash = rest.find('/');
    if (slash != std::string::npos) {
      hostPort = rest.substr(0, slash);
      path = rest.substr(slash);
    }
    std::string host = hostPort;
    std::string port = "80";
    auto colon = hostPort.rfind(':');
    if (colon != std::string::npos) {
      host = hostPort.substr(0, colon);
      port = hostPort.substr(colon + 1);
    }

    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    int err = getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
    if (err != 0 || !res) {
      throw Failure("getaddrinfo failed for " + host + ":" + port);
    }

    int fd = -1;
    for (auto* p = res; p; p = p->ai_next) {
      fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
      if (fd < 0) continue;
      if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
      ::close(fd);
      fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
      throw Failure("TCP connect failed for " + url);
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    fd_ = fd;

    // HTTP/1.1 Upgrade handshake
    std::ostringstream req;
    req << "GET " << path << " HTTP/1.1\r\n"
        << "Host: " << hostPort << "\r\n"
        << "Upgrade: websocket\r\n"
        << "Connection: Upgrade\r\n"
        << "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        << "Sec-WebSocket-Version: 13\r\n\r\n";
    sendRaw(req.str().data(), req.str().size());

    std::string header;
    char ch = 0;
    while (header.find("\r\n\r\n") == std::string::npos) {
      ssize_t n = ::recv(fd_, &ch, 1, 0);
      if (n <= 0) throw Failure("WebSocket handshake closed prematurely");
      header.push_back(ch);
      if (header.size() > 16384) throw Failure("WebSocket handshake header too large");
    }
    if (header.find(" 101 ") == std::string::npos) {
      throw Failure("WebSocket upgrade failed: " + header.substr(0, header.find("\r\n")));
    }

    running_ = true;
    reader_ = std::thread([this]() { readLoop(); });
  }

  void sendText(const std::string& text) {
    sendFrame(0x1, reinterpret_cast<const uint8_t*>(text.data()), text.size());
  }

  void close() {
    running_ = false;
    int fd = fd_.exchange(-1);
    if (fd >= 0) {
      ::shutdown(fd, SHUT_RDWR);
      ::close(fd);
    }
    if (reader_.joinable()) {
      reader_.join();
    }
  }

 private:
  void sendRaw(const void* data, size_t len) {
    std::lock_guard<std::mutex> lk(writeMu_);
    int fd = fd_.load();
    if (fd < 0) return;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(data);
    size_t sent = 0;
    while (sent < len) {
      ssize_t n = ::send(fd, p + sent, len - sent, MSG_NOSIGNAL);
      if (n <= 0) throw Failure("WebSocket send failed");
      sent += static_cast<size_t>(n);
    }
  }

  void sendFrame(uint8_t opcode, const uint8_t* payload, size_t len) {
    std::vector<uint8_t> frame;
    frame.reserve(len + 14);
    frame.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
    if (len < 126) {
      frame.push_back(static_cast<uint8_t>(0x80 | len));
    } else if (len <= 0xFFFF) {
      frame.push_back(static_cast<uint8_t>(0x80 | 126));
      frame.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
      frame.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
      frame.push_back(static_cast<uint8_t>(0x80 | 127));
      for (int i = 7; i >= 0; --i) {
        frame.push_back(static_cast<uint8_t>((static_cast<uint64_t>(len) >> (i * 8)) & 0xFF));
      }
    }
    uint8_t mask[4];
    {
      std::lock_guard<std::mutex> lk(rngMu_);
      uint32_t r = rng_();
      mask[0] = static_cast<uint8_t>((r >> 24) & 0xFF);
      mask[1] = static_cast<uint8_t>((r >> 16) & 0xFF);
      mask[2] = static_cast<uint8_t>((r >> 8) & 0xFF);
      mask[3] = static_cast<uint8_t>(r & 0xFF);
    }
    frame.insert(frame.end(), mask, mask + 4);
    for (size_t i = 0; i < len; ++i) {
      frame.push_back(payload[i] ^ mask[i & 3]);
    }
    sendRaw(frame.data(), frame.size());
  }

  bool readExact(uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
      int fd = fd_.load();
      if (fd < 0 || !running_) return false;
      ssize_t n = ::recv(fd, dst + got, len - got, 0);
      if (n <= 0) return false;
      got += static_cast<size_t>(n);
    }
    return true;
  }

  void readLoop() {
    std::string fragmented;
    uint8_t fragOp = 0;
    while (running_) {
      uint8_t hdr[2];
      if (!readExact(hdr, 2)) break;
      bool fin = (hdr[0] & 0x80) != 0;
      uint8_t op = hdr[0] & 0x0F;
      bool masked = (hdr[1] & 0x80) != 0;
      uint64_t len = hdr[1] & 0x7F;
      if (len == 126) {
        uint8_t ext[2];
        if (!readExact(ext, 2)) break;
        len = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
      } else if (len == 127) {
        uint8_t ext[8];
        if (!readExact(ext, 8)) break;
        len = 0;
        for (int i = 0; i < 8; ++i) len = (len << 8) | ext[i];
      }
      uint8_t mask[4] = {0, 0, 0, 0};
      if (masked && !readExact(mask, 4)) break;
      std::string payload(static_cast<size_t>(len), '\0');
      if (len > 0 && !readExact(reinterpret_cast<uint8_t*>(&payload[0]), static_cast<size_t>(len))) {
        break;
      }
      if (masked) {
        for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i & 3];
      }

      if (op == 0x8) {
        break;
      } else if (op == 0x9) {
        try {
          sendFrame(0xA, reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
        } catch (...) {
        }
        continue;
      } else if (op == 0xA) {
        continue;
      } else if (op == 0x0) {
        fragmented += payload;
        if (fin && fragOp == 0x1 && onMessage_) {
          onMessage_(fragmented);
          fragmented.clear();
          fragOp = 0;
        }
      } else if (op == 0x1 || op == 0x2) {
        if (fin) {
          if (op == 0x1 && onMessage_) onMessage_(payload);
        } else {
          fragOp = op;
          fragmented = std::move(payload);
        }
      }
    }
  }

  std::atomic<int> fd_{-1};
  std::atomic<bool> running_{false};
  std::mutex writeMu_;
  std::mutex rngMu_;
  std::mt19937 rng_{std::random_device{}()};
  std::thread reader_;
  std::function<void(const std::string&)> onMessage_;
};

// ---- Synthetic media feeders ----

struct AudioFeeder {
  libwebrtc::scoped_refptr<libwebrtc::RTCAudioSource> source;
  std::atomic<bool> stop{false};
  std::thread thread;

  void start() {
    thread = std::thread([this]() {
      constexpr int kSampleRate = 48000;
      constexpr int kChannels = 1;
      constexpr int kFrames = 480;  // 10 ms
      std::vector<int16_t> pcm(kFrames * kChannels);
      double phase = 0.0;
      const double step = 2.0 * M_PI * 440.0 / kSampleRate;
      auto next = Clock::now();
      while (!stop.load()) {
        for (int i = 0; i < kFrames; ++i) {
          pcm[i] = static_cast<int16_t>(std::sin(phase) * 12000.0);
          phase += step;
          if (phase > 2.0 * M_PI) phase -= 2.0 * M_PI;
        }
        source->CaptureFrame(pcm.data(), 16, kSampleRate, kChannels, kFrames);
        next += std::chrono::milliseconds(10);
        std::this_thread::sleep_until(next);
      }
    });
  }

  ~AudioFeeder() {
    stop = true;
    if (thread.joinable()) thread.join();
  }
};

struct VideoFeeder {
  libwebrtc::scoped_refptr<libwebrtc::RTCVideoSource> source;
  int width = 640;
  int height = 480;
  std::atomic<bool> stop{false};
  std::thread thread;

  void start() {
    thread = std::thread([this]() {
      const int w = width;
      const int h = height;
      const int uvW = w / 2;
      const int uvH = h / 2;
      std::vector<uint8_t> y(w * h);
      std::vector<uint8_t> u(uvW * uvH);
      std::vector<uint8_t> v(uvW * uvH);
      uint32_t frameIdx = 0;
      auto next = Clock::now();
      while (!stop.load()) {
        // Rich animated pattern (moving bar + gradient) so encoders emit real frames.
        const int barX = static_cast<int>((frameIdx * 11) % w);
        const int barW = std::max(32, w / 8);
        for (int r = 0; r < h; ++r) {
          uint8_t base = static_cast<uint8_t>(32 + ((r * 160) / h));
          uint8_t* row = y.data() + r * w;
          std::memset(row, base, w);
          for (int dx = 0; dx < barW; ++dx) {
            int cx = (barX + dx) % w;
            row[cx] = static_cast<uint8_t>(220 - ((dx * 80) / barW));
          }
        }
        uint8_t uVal = static_cast<uint8_t>(80 + ((frameIdx * 3) % 100));
        uint8_t vVal = static_cast<uint8_t>(180 - ((frameIdx * 5) % 100));
        std::memset(u.data(), uVal, u.size());
        std::memset(v.data(), vVal, v.size());

        auto frame = libwebrtc::RTCVideoFrame::Create(
            w, h, y.data(), w, u.data(), uvW, v.data(), uvW);
        if (frame) {
          source->OnCapturedFrame(frame);
        }
        ++frameIdx;
        next += std::chrono::milliseconds(33);
        std::this_thread::sleep_until(next);
      }
    });
  }

  ~VideoFeeder() {
    stop = true;
    if (thread.joinable()) thread.join();
  }
};

// ---- DataChannel state ----

struct DcEntry : public libwebrtc::RTCDataChannelObserver {
  std::string label;
  libwebrtc::scoped_refptr<libwebrtc::RTCDataChannel> dc;
  std::mutex mu;
  std::condition_variable cv;
  bool isOpen = false;
  bool isClosed = false;
  std::vector<json> got;
  std::vector<int> sizes;
  std::optional<std::string> firstText;

  void OnStateChange(libwebrtc::RTCDataChannelState state) override {
    std::lock_guard<std::mutex> lk(mu);
    if (state == libwebrtc::RTCDataChannelOpen) {
      isOpen = true;
    } else if (state == libwebrtc::RTCDataChannelClosed) {
      isClosed = true;
    }
    cv.notify_all();
  }

  void OnMessage(const char* buffer, int length, bool binary) override {
    std::lock_guard<std::mutex> lk(mu);
    if (binary) {
      if (length >= 4) {
        const auto* b = reinterpret_cast<const uint8_t*>(buffer);
        uint32_t seq = (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) |
                       (uint32_t(b[2]) << 8) | uint32_t(b[3]);
        got.push_back(seq);
      } else {
        got.push_back(length);
      }
      sizes.push_back(length);
    } else {
      std::string s(buffer, static_cast<size_t>(std::max(0, length)));
      if (!firstText.has_value()) firstText = s;
      got.push_back(s);
      sizes.push_back(length);
    }
    cv.notify_all();
  }
};

struct PendingTrack {
  std::string kind;
  std::string codec;
  std::vector<std::string> simulcast;
  bool ridExtensions = true;
};

// ---- Peer session ----

class PeerRunner : public libwebrtc::RTCPeerConnectionObserver {
 public:
  explicit PeerRunner(json planJson) : plan_(std::move(planJson)) {}

  ~PeerRunner() {
    audioFeeders_.clear();
    videoFeeders_.clear();
    for (auto& kv : channels_) {
      if (kv.second->dc) kv.second->dc->UnregisterObserver();
    }
    for (auto& kv : remoteChannelEntries_) {
      if (kv.second->dc) kv.second->dc->UnregisterObserver();
    }
    if (pc_) {
      pc_->DeRegisterRTCPeerConnectionObserver();
      pc_->Close();
      if (factory_) factory_->Delete(pc_);
      pc_ = nullptr;
    }
    ws_.close();
    if (factory_) {
      factory_->Terminate();
      factory_ = nullptr;
    }
    if (webrtcInit_) {
      libwebrtc::LibWebRTC::Terminate();
      webrtcInit_ = false;
    }
  }

  json run() {
    auto cfg = plan_.value("config", json::object());
    trickle_ = cfg.value("trickle", true);
    bool dtls13 = cfg.value("dtls13", false);

    // Configure CA cert env var if provided (best-effort for TURN over TLS).
    std::string caFile = cfg.value("caFile", "");
    if (!caFile.empty()) {
      setenv("SSL_CERT_FILE", caFile.c_str(), 1);
    }

    // Initialize libwebrtc with field trials when DTLS 1.3 is requested.
    if (dtls13) {
      std::vector<libwebrtc::string> trials = {libwebrtc::string("WebRTC-EnableDtlsPqc/Enabled/")};
      libwebrtc::LibWebRTC::InitializeWithFieldTrials(trials);
    } else {
      libwebrtc::LibWebRTC::Initialize();
    }
    webrtcInit_ = true;

    factory_ = libwebrtc::LibWebRTC::CreateRTCPeerConnectionFactory();
    if (!factory_ || !factory_->Initialize()) {
      throw Failure("failed to initialize RTCPeerConnectionFactory");
    }

    libwebrtc::RTCConfiguration pcCfg;
    pcCfg.sdp_semantics = libwebrtc::SdpSemantics::kUnifiedPlan;
    pcCfg.offer_to_receive_audio = false;
    pcCfg.offer_to_receive_video = false;
    pcCfg.local_video_bandwidth = 0;  // Do not artificially clamp video bitrate.

    std::string bundlePolicy = cfg.value("bundlePolicy", "balanced");
    if (bundlePolicy == "max-compat") {
      pcCfg.bundle_policy = libwebrtc::BundlePolicy::kBundlePolicyMaxCompat;
    } else if (bundlePolicy == "max-bundle") {
      pcCfg.bundle_policy = libwebrtc::BundlePolicy::kBundlePolicyMaxBundle;
    } else {
      pcCfg.bundle_policy = libwebrtc::BundlePolicy::kBundlePolicyBalanced;
    }

    std::string transportPolicy = cfg.value("iceTransportPolicy", "all");
    if (transportPolicy == "relay") {
      pcCfg.type = libwebrtc::IceTransportsType::kRelay;
    } else {
      pcCfg.type = libwebrtc::IceTransportsType::kAll;
    }

    bool tcp = cfg.value("tcp", false);
    pcCfg.tcp_candidate_policy =
        tcp ? libwebrtc::TcpCandidatePolicy::kTcpCandidatePolicyEnabled
            : libwebrtc::TcpCandidatePolicy::kTcpCandidatePolicyDisabled;

    int srvIdx = 0;
    if (cfg.contains("iceServers") && cfg["iceServers"].is_array()) {
      for (const auto& srv : cfg["iceServers"]) {
        std::string user = srv.value("username", "");
        std::string cred = srv.value("credential", "");
        if (srv.contains("urls")) {
          auto addUrl = [&](const std::string& u) {
            if (srvIdx < libwebrtc::kMaxIceServerSize) {
              pcCfg.ice_servers[srvIdx].uri = libwebrtc::string(u);
              pcCfg.ice_servers[srvIdx].username = libwebrtc::string(user);
              pcCfg.ice_servers[srvIdx].password = libwebrtc::string(cred);
              ++srvIdx;
            }
          };
          if (srv["urls"].is_string()) {
            addUrl(srv["urls"].get<std::string>());
          } else if (srv["urls"].is_array()) {
            for (const auto& u : srv["urls"]) {
              if (u.is_string()) addUrl(u.get<std::string>());
            }
          }
        }
      }
    }

    auto constraints = libwebrtc::RTCMediaConstraints::Create();
    pc_ = factory_->Create(pcCfg, constraints);
    if (!pc_) {
      throw Failure("failed to create RTCPeerConnection");
    }
    pc_->RegisterRTCPeerConnectionObserver(this);

    std::string wsUrl = plan_.at("ws").get<std::string>();
    ws_.connect(wsUrl, [this](const std::string& msg) { onWsMessage(msg); });

    json stepsOut = json::array();
    bool ok = true;
    std::string errMsg;
    json naObj = nullptr;

    try {
      for (const auto& step : plan_.at("steps")) {
        auto t0 = Clock::now();
        std::string op = step.at("op").get<std::string>();
        json stepRec = {{"op", op}, {"ok", true}};
        try {
          runStep(step);
          auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
          stepRec["ms"] = ms;
          stepRec["signalingState"] = signalingStateToString(pc_->signaling_state());
          stepsOut.push_back(stepRec);
        } catch (const NotApplicable& na) {
          naObj = {{"reason", na.reason}, {"cite", na.cite}};
          ok = false;
          errMsg = na.reason;
          stepRec["ok"] = false;
          stepRec["error"] = na.reason;
          stepRec["ms"] =
              std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
          stepsOut.push_back(stepRec);
          break;
        } catch (const std::exception& e) {
          ok = false;
          errMsg = e.what();
          stepRec["ok"] = false;
          stepRec["error"] = errMsg;
          stepRec["ms"] =
              std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
          stepsOut.push_back(stepRec);
          break;
        }
      }
    } catch (const std::exception& e) {
      ok = false;
      errMsg = e.what();
    }

    // Collect final stats before closing.
    StatsSnapshot snap = collectStats();

    json dcJson = json::object();
    for (auto& kv : channels_) {
      std::lock_guard<std::mutex> lk(kv.second->mu);
      dcJson[kv.first] = {{"got", kv.second->got}, {"sizes", kv.second->sizes}};
    }
    json remoteDcJson = json::object();
    for (auto& kv : remoteChannelEntries_) {
      std::lock_guard<std::mutex> lk(kv.second->mu);
      if (kv.second->firstText.has_value()) {
        remoteDcJson[kv.first] = *kv.second->firstText;
      }
    }

    json res;
    res["ok"] = ok;
    res["error"] = ok ? json(nullptr) : json(errMsg);
    res["na"] = naObj;
    res["version"] = kPeerVersion;
    res["connectionState"] = stateToString(pc_->peer_connection_state());
    res["steps"] = stepsOut;
    res["datachannels"] = dcJson;
    res["remoteChannels"] = remoteDcJson;
    res["rtp"] = snap.rtp;
    res["rtpSent"] = snap.rtpSent;
    res["coverage"] = json::array();
    res["rtcp"] = snap.rtcp;
    res["rtcpSent"] = snap.rtcpSent;
    res["reportBlocks"] = snap.reportBlocks;
    res["twccSent"] = false;
    res["selectedPair"] = snap.selectedPair;
    res["dtls"] = snap.dtls;
    res["sctp"] = snap.sctp;
    {
      std::lock_guard<std::mutex> lk(mu_);
      res["localCandidates"] = localCandidates_;
      res["trickled"] = trickled_;
      res["descriptions"] = descriptions_;
      res["remoteOffers"] = remoteOffers_;
      res["ignoredOffers"] = ignoredOffers_;
      res["rust"] = lastRustReport_;
      res["rustErrors"] = rustErrors_;
    }
    return res;
  }

  // ---- RTCPeerConnectionObserver ----

  void OnSignalingState(libwebrtc::RTCSignalingState state) override {
    std::lock_guard<std::mutex> lk(mu_);
    signalingState_ = state;
    cv_.notify_all();
  }

  void OnPeerConnectionState(libwebrtc::RTCPeerConnectionState state) override {
    std::lock_guard<std::mutex> lk(mu_);
    connState_ = state;
    std::cerr << "[libwebrtc] pc state -> " << stateToString(state) << "\n";
    cv_.notify_all();
  }

  void OnIceGatheringState(libwebrtc::RTCIceGatheringState state) override {
    std::lock_guard<std::mutex> lk(mu_);
    gatheringState_ = state;
    cv_.notify_all();
  }

  void OnIceConnectionState(libwebrtc::RTCIceConnectionState state) override {
    std::lock_guard<std::mutex> lk(mu_);
    iceState_ = state;
    cv_.notify_all();
  }

  void OnIceCandidate(libwebrtc::scoped_refptr<libwebrtc::RTCIceCandidate> candidate) override {
    if (!candidate) return;
    std::string candStr = normalizeCandidateLine(candidate->candidate().std_string());
    std::string mid = candidate->sdp_mid().std_string();
    int mline = candidate->sdp_mline_index();

    bool shouldSend = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      localCandidates_.push_back(candStr);
      if (trickle_) {
        if (localDescSent_) {
          shouldSend = true;
          ++trickled_;
        } else {
          bufferedLocalCandidates_.push_back({candStr, mid, mline});
        }
      }
    }
    if (shouldSend) {
      sendCandidateMsg(candStr, mid, mline);
    }
  }

  void OnAddStream(libwebrtc::scoped_refptr<libwebrtc::RTCMediaStream>) override {}
  void OnRemoveStream(libwebrtc::scoped_refptr<libwebrtc::RTCMediaStream>) override {}

  void OnDataChannel(libwebrtc::scoped_refptr<libwebrtc::RTCDataChannel> dc) override {
    if (!dc) return;
    std::string label = dc->label().std_string();
    auto entry = std::make_shared<DcEntry>();
    entry->label = label;
    entry->dc = dc;
    if (dc->state() == libwebrtc::RTCDataChannelOpen) entry->isOpen = true;
    dc->RegisterObserver(entry.get());
    std::lock_guard<std::mutex> lk(mu_);
    remoteChannelEntries_[label] = entry;
    if (channels_.find(label) == channels_.end()) {
      channels_[label] = entry;
    }
    cv_.notify_all();
  }

  void OnRenegotiationNeeded() override {}
  void OnTrack(libwebrtc::scoped_refptr<libwebrtc::RTCRtpTransceiver>) override {}
  void OnAddTrack(libwebrtc::vector<libwebrtc::scoped_refptr<libwebrtc::RTCMediaStream>>,
                  libwebrtc::scoped_refptr<libwebrtc::RTCRtpReceiver>) override {}
  void OnRemoveTrack(libwebrtc::scoped_refptr<libwebrtc::RTCRtpReceiver>) override {}

 private:
  struct CandTuple {
    std::string candidate;
    std::string mid;
    int mline = 0;
  };

  struct StatsSnapshot {
    json rtp = json::object();
    json rtpSent = json::object();
    json rtcp = {{"sr", 0}, {"rr", 0}, {"nack", 0}, {"pli", 0}, {"fir", 0}, {"twcc", 0}};
    json rtcpSent = {{"pli", 0}, {"fir", 0}};
    int reportBlocks = 0;
    json selectedPair = nullptr;
    json dtls = nullptr;
    json sctp = nullptr;
  };

  void sendWs(const json& m) { ws_.sendText(m.dump()); }

  void sendCandidateMsg(const std::string& cand, const std::string& mid, int mline) {
    json msg = {
        {"type", "candidate"},
        {"candidate", {{"candidate", cand}, {"sdpMid", mid}, {"sdpMLineIndex", mline}}},
    };
    sendWs(msg);
  }

  void flushBufferedLocalCandidates() {
    std::vector<CandTuple> toSend;
    {
      std::lock_guard<std::mutex> lk(mu_);
      localDescSent_ = true;
      if (trickle_) {
        toSend.swap(bufferedLocalCandidates_);
        trickled_ += static_cast<int>(toSend.size());
      } else {
        bufferedLocalCandidates_.clear();
      }
    }
    for (const auto& c : toSend) {
      sendCandidateMsg(c.candidate, c.mid, c.mline);
    }
  }

  void flushPendingRemoteCandidates() {
    std::vector<CandTuple> pending;
    {
      std::lock_guard<std::mutex> lk(mu_);
      remoteDescSet_ = true;
      pending.swap(pendingRemoteCandidates_);
    }
    for (const auto& c : pending) {
      pc_->AddCandidate(libwebrtc::string(c.mid), c.mline, libwebrtc::string(c.candidate));
    }
  }

  void onWsMessage(const std::string& raw) {
    json m;
    try {
      m = json::parse(raw);
    } catch (const std::exception& e) {
      std::cerr << "[libwebrtc] bad ws json: " << e.what() << "\n";
      return;
    }
    std::string type = m.value("type", "");
    if (type == "candidate") {
      if (!m.contains("candidate") || !m["candidate"].is_object()) return;
      auto c = m["candidate"];
      std::string cand = c.value("candidate", "");
      if (cand.empty()) return;
      std::string mid = c.contains("sdpMid") && c["sdpMid"].is_string()
                            ? c["sdpMid"].get<std::string>()
                            : "";
      int mline = c.contains("sdpMLineIndex") && c["sdpMLineIndex"].is_number_integer()
                      ? c["sdpMLineIndex"].get<int>()
                      : 0;
      bool applyNow = false;
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (remoteDescSet_) {
          applyNow = true;
        } else {
          pendingRemoteCandidates_.push_back({cand, mid, mline});
        }
      }
      if (applyNow) {
        pc_->AddCandidate(libwebrtc::string(mid), mline, libwebrtc::string(cand));
      }
      return;
    }

    std::lock_guard<std::mutex> lk(mu_);
    if (type == "answer") {
      answers_.push_back(m);
    } else if (type == "offer") {
      offers_.push_back(m);
    } else if (type == "report") {
      reports_.push_back(m);
    } else if (type == "error") {
      std::string err = m.value("error", m.value("message", m.dump()));
      rustErrors_.push_back(err);
      std::cerr << "[libwebrtc] rust error: " << err << "\n";
    }
    cv_.notify_all();
  }

  // ---- Synchronous wrappers over libwebrtc async callbacks ----

  std::string createOfferSync(bool iceRestart) {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    std::string sdp;
    std::string err;
    auto c = libwebrtc::RTCMediaConstraints::Create();
    if (iceRestart) {
      c->AddMandatoryConstraint(libwebrtc::RTCMediaConstraints::kIceRestart,
                                libwebrtc::RTCMediaConstraints::kValueTrue);
    }
    pc_->CreateOffer(
        [&](const libwebrtc::string s, const libwebrtc::string) {
          std::lock_guard<std::mutex> lk(m);
          sdp = s.std_string();
          done = true;
          cv.notify_all();
        },
        [&](const char* e) {
          std::lock_guard<std::mutex> lk(m);
          err = e ? e : "CreateOffer failed";
          done = true;
          cv.notify_all();
        },
        c);
    std::unique_lock<std::mutex> lk(m);
    if (!cv.wait_for(lk, std::chrono::seconds(15), [&]() { return done; })) {
      throw Failure("CreateOffer timed out");
    }
    if (!err.empty()) throw Failure("CreateOffer failed: " + err);
    return sdp;
  }

  std::string createAnswerSync() {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    std::string sdp;
    std::string err;
    auto c = libwebrtc::RTCMediaConstraints::Create();
    pc_->CreateAnswer(
        [&](const libwebrtc::string s, const libwebrtc::string) {
          std::lock_guard<std::mutex> lk(m);
          sdp = s.std_string();
          done = true;
          cv.notify_all();
        },
        [&](const char* e) {
          std::lock_guard<std::mutex> lk(m);
          err = e ? e : "CreateAnswer failed";
          done = true;
          cv.notify_all();
        },
        c);
    std::unique_lock<std::mutex> lk(m);
    if (!cv.wait_for(lk, std::chrono::seconds(15), [&]() { return done; })) {
      throw Failure("CreateAnswer timed out");
    }
    if (!err.empty()) throw Failure("CreateAnswer failed: " + err);
    return sdp;
  }

  void setLocalDescriptionSync(const std::string& type, const std::string& sdp) {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    std::string err;
    pc_->SetLocalDescription(
        libwebrtc::string(sdp), libwebrtc::string(type),
        [&]() {
          std::lock_guard<std::mutex> lk(m);
          done = true;
          cv.notify_all();
        },
        [&](const char* e) {
          std::lock_guard<std::mutex> lk(m);
          err = e ? e : "SetLocalDescription failed";
          done = true;
          cv.notify_all();
        });
    std::unique_lock<std::mutex> lk(m);
    if (!cv.wait_for(lk, std::chrono::seconds(15), [&]() { return done; })) {
      throw Failure("SetLocalDescription(" + type + ") timed out");
    }
    if (!err.empty()) throw Failure("SetLocalDescription(" + type + ") failed: " + err);
  }

  void setRemoteDescriptionSync(const std::string& type, const std::string& sdp) {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    std::string err;
    pc_->SetRemoteDescription(
        libwebrtc::string(sdp), libwebrtc::string(type),
        [&]() {
          std::lock_guard<std::mutex> lk(m);
          done = true;
          cv.notify_all();
        },
        [&](const char* e) {
          std::lock_guard<std::mutex> lk(m);
          err = e ? e : "SetRemoteDescription failed";
          done = true;
          cv.notify_all();
        });
    std::unique_lock<std::mutex> lk(m);
    if (!cv.wait_for(lk, std::chrono::seconds(15), [&]() { return done; })) {
      throw Failure("SetRemoteDescription(" + type + ") timed out");
    }
    if (!err.empty()) throw Failure("SetRemoteDescription(" + type + ") failed: " + err);
    flushPendingRemoteCandidates();
  }

  std::string getLocalDescriptionSdp() {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    std::string sdp;
    pc_->GetLocalDescription(
        [&](const char* s, const char*) {
          std::lock_guard<std::mutex> lk(m);
          if (s) sdp = s;
          done = true;
          cv.notify_all();
        },
        [&](const char*) {
          std::lock_guard<std::mutex> lk(m);
          done = true;
          cv.notify_all();
        });
    std::unique_lock<std::mutex> lk(m);
    cv.wait_for(lk, std::chrono::seconds(5), [&]() { return done; });
    return sdp;
  }

  void waitGatheringComplete(int timeoutMs = 10000) {
    if (pc_->ice_gathering_state() == libwebrtc::RTCIceGatheringStateComplete) return;
    auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    std::unique_lock<std::mutex> lk(mu_);
    cv_.wait_until(lk, deadline, [&]() {
      return gatheringState_ == libwebrtc::RTCIceGatheringStateComplete;
    });
  }

  void setCodecPrefs(libwebrtc::scoped_refptr<libwebrtc::RTCRtpTransceiver> tr,
                     const std::string& kind, const std::string& codec) {
    if (!tr || codec.empty()) return;
    auto mediaType =
        (kind == "audio") ? libwebrtc::RTCMediaType::AUDIO : libwebrtc::RTCMediaType::VIDEO;
    auto caps = factory_->GetRtpSenderCapabilities(mediaType);
    if (!caps) return;
    std::string wantMime = toLower(mimeForCodec(codec));
    std::vector<libwebrtc::scoped_refptr<libwebrtc::RTCRtpCodecCapability>> prefs;
    auto all = caps->codecs();
    // Put matching codec(s) first, then rtx (so NACK/RTX works).
    for (size_t i = 0; i < all.size(); ++i) {
      std::string m = toLower(all[i]->mime_type().std_string());
      if (m == wantMime) prefs.push_back(all[i]);
    }
    for (size_t i = 0; i < all.size(); ++i) {
      std::string m = toLower(all[i]->mime_type().std_string());
      if (m == (kind + "/rtx")) prefs.push_back(all[i]);
    }
    if (!prefs.empty()) {
      tr->SetCodecPreferences(prefs);
    }
  }

  libwebrtc::scoped_refptr<libwebrtc::RTCMediaTrack> makeLocalTrack(
      const std::string& kind, bool isSimulcast) {
    if (kind == "audio") {
      auto src = factory_->CreateAudioSource(libwebrtc::string("audio_src"),
                                             libwebrtc::RTCAudioSource::SourceType::kCustom);
      auto track = factory_->CreateAudioTrack(src, libwebrtc::string("audio_track"));
      auto feeder = std::make_unique<AudioFeeder>();
      feeder->source = src;
      feeder->start();
      audioFeeders_.push_back(std::move(feeder));
      return track;
    } else {
      auto src = factory_->CreateCustomVideoSource(libwebrtc::string("video_src"),
                                                   libwebrtc::RTCMediaConstraints::Create());
      auto track = factory_->CreateVideoTrack(src, libwebrtc::string("video_track"));
      auto feeder = std::make_unique<VideoFeeder>();
      feeder->source = src;
      feeder->width = isSimulcast ? 1280 : 640;
      feeder->height = isSimulcast ? 720 : 480;
      feeder->start();
      videoFeeders_.push_back(std::move(feeder));
      return track;
    }
  }

  void attachTrackForOffer(const PendingTrack& pt) {
    if (!pt.simulcast.empty() && !pt.ridExtensions) {
      throw NotApplicable(
          "libwebrtc always writes MID and RID header extensions on simulcast layers",
          "Google libwebrtc M150 RtpSender/VideoSendStream always emits sdes:mid and "
          "sdes:rtp-stream-id for RID-configured encodings");
    }
    bool isSim = !pt.simulcast.empty();
    auto track = makeLocalTrack(pt.kind, isSim);
    std::vector<libwebrtc::string> streamIds = {libwebrtc::string("stream0")};
    std::vector<libwebrtc::scoped_refptr<libwebrtc::RTCRtpEncodingParameters>> encs;
    if (isSim) {
      const size_t n = pt.simulcast.size();
      for (size_t i = 0; i < n; ++i) {
        auto enc = libwebrtc::RTCRtpEncodingParameters::Create();
        enc->set_rid(libwebrtc::string(pt.simulcast[i]));
        enc->set_active(true);
        if (n == 3) {
          double scale = (i == 0) ? 4.0 : (i == 1 ? 2.0 : 1.0);
          int maxBps = (i == 0) ? 150000 : (i == 1 ? 400000 : 1200000);
          enc->set_scale_resolution_down_by(scale);
          enc->set_max_bitrate_bps(maxBps);
        }
        encs.push_back(enc);
      }
    }
    auto init = libwebrtc::RTCRtpTransceiverInit::Create(
        libwebrtc::RTCRtpTransceiverDirection::kSendRecv, streamIds, encs);
    auto tr = pc_->AddTransceiver(track, init);
    if (!tr) throw Failure("AddTransceiver failed for " + pt.kind);
    setCodecPrefs(tr, pt.kind, pt.codec);
    sendTransceivers_[pt.kind] = tr;
  }

  void attachPendingTracksForAnswer() {
    auto transceivers = pc_->transceivers();
    for (const auto& pt : pendingTracks_) {
      auto wantType =
          (pt.kind == "audio") ? libwebrtc::RTCMediaType::AUDIO : libwebrtc::RTCMediaType::VIDEO;
      libwebrtc::scoped_refptr<libwebrtc::RTCRtpTransceiver> matched;
      for (size_t i = 0; i < transceivers.size(); ++i) {
        if (transceivers[i]->media_type() == wantType) {
          matched = transceivers[i];
          break;
        }
      }
      auto track = makeLocalTrack(pt.kind, !pt.simulcast.empty());
      if (matched) {
        matched->sender()->set_track(track);
        matched->SetDirectionWithError(libwebrtc::RTCRtpTransceiverDirection::kSendRecv);
        setCodecPrefs(matched, pt.kind, pt.codec);
        sendTransceivers_[pt.kind] = matched;
      } else {
        auto tr = pc_->AddTransceiver(track);
        setCodecPrefs(tr, pt.kind, pt.codec);
        sendTransceivers_[pt.kind] = tr;
      }
    }
    pendingTracks_.clear();
  }

  StatsSnapshot collectStats() {
    StatsSnapshot snap;
    if (!pc_) return snap;

    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    std::vector<json> reports;
    pc_->GetStats(
        [&](const libwebrtc::vector<libwebrtc::scoped_refptr<libwebrtc::MediaRTCStats>> stats) {
          std::vector<json> parsed;
          for (size_t i = 0; i < stats.size(); ++i) {
            try {
              parsed.push_back(json::parse(stats[i]->ToJson().std_string()));
            } catch (...) {
            }
          }
          std::lock_guard<std::mutex> lk(m);
          reports = std::move(parsed);
          done = true;
          cv.notify_all();
        },
        [&](const char*) {
          std::lock_guard<std::mutex> lk(m);
          done = true;
          cv.notify_all();
        });
    {
      std::unique_lock<std::mutex> lk(m);
      cv.wait_for(lk, std::chrono::seconds(5), [&]() { return done; });
    }

    std::map<std::string, json> byId;
    std::map<std::string, std::string> codecMimes;
    for (const auto& r : reports) {
      std::string id = r.value("id", "");
      if (!id.empty()) byId[id] = r;
      if (r.value("type", "") == "codec") {
        codecMimes[id] = r.value("mimeType", "");
      }
    }

    int srTotal = 0;
    int nackIn = 0;
    int pliIn = 0;
    int firIn = 0;
    int pliOut = 0;
    int firOut = 0;
    int reportBlocks = 0;

    for (const auto& r : reports) {
      std::string type = r.value("type", "");
      if (type == "inbound-rtp") {
        std::string kind = r.value("kind", r.value("mediaType", ""));
        if (kind.empty()) continue;
        int pkts = r.value("packetsReceived", 0);
        int bytes = r.value("bytesReceived", 0);
        std::string codecId = r.value("codecId", "");
        std::string mime = codecMimes.count(codecId) ? codecMimes[codecId] : "";
        if (!snap.rtp.contains(kind)) {
          snap.rtp[kind] = {{"packets", 0}, {"bytes", 0}, {"codec", ""}};
        }
        snap.rtp[kind]["packets"] = snap.rtp[kind]["packets"].get<int>() + pkts;
        snap.rtp[kind]["bytes"] = snap.rtp[kind]["bytes"].get<int>() + bytes;
        if (!mime.empty()) snap.rtp[kind]["codec"] = mime;
        pliOut += r.value("pliCount", 0);
        firOut += r.value("firCount", 0);
      } else if (type == "outbound-rtp") {
        std::string kind = r.value("kind", r.value("mediaType", ""));
        if (kind.empty()) continue;
        int pkts = r.value("packetsSent", 0);
        int bytes = r.value("bytesSent", 0);
        if (!snap.rtpSent.contains(kind)) {
          snap.rtpSent[kind] = {{"packets", 0}, {"bytes", 0}};
        }
        snap.rtpSent[kind]["packets"] = snap.rtpSent[kind]["packets"].get<int>() + pkts;
        snap.rtpSent[kind]["bytes"] = snap.rtpSent[kind]["bytes"].get<int>() + bytes;
        nackIn += r.value("nackCount", 0);
        pliIn += r.value("pliCount", 0);
        firIn += r.value("firCount", 0);
      } else if (type == "remote-outbound-rtp") {
        srTotal += r.value("reportsSent", 0);
      } else if (type == "remote-inbound-rtp") {
        ++reportBlocks;
      } else if (type == "transport") {
        if (r.value("dtlsState", "") == "connected" || snap.dtls.is_null()) {
          json dtls = json::object();
          if (r.contains("tlsVersion")) dtls["version"] = r["tlsVersion"];
          if (r.contains("dtlsCipher")) dtls["cipher"] = r["dtlsCipher"];
          if (r.contains("srtpCipher")) {
            std::string sc = r["srtpCipher"].get<std::string>();
            // Normalize BoringSSL/libwebrtc SrtpCryptoSuiteToName ("AES_CM_128_HMAC_SHA1_80")
            // to the IANA RFC 5764 profile name ("SRTP_AES128_CM_HMAC_SHA1_80").
            if (sc == "AES_CM_128_HMAC_SHA1_80") sc = "SRTP_AES128_CM_HMAC_SHA1_80";
            else if (sc == "AES_CM_128_HMAC_SHA1_32") sc = "SRTP_AES128_CM_HMAC_SHA1_32";
            else if (sc == "AEAD_AES_128_GCM") sc = "SRTP_AEAD_AES_128_GCM";
            else if (sc == "AEAD_AES_256_GCM") sc = "SRTP_AEAD_AES_256_GCM";
            dtls["srtpProfile"] = sc;
          }
          if (r.contains("dtlsRole")) dtls["role"] = r["dtlsRole"];
          if (!dtls.empty()) snap.dtls = dtls;

          std::string pairId = r.value("selectedCandidatePairId", "");
          if (!pairId.empty() && byId.count(pairId)) {
            const auto& pair = byId[pairId];
            std::string locId = pair.value("localCandidateId", "");
            std::string remId = pair.value("remoteCandidateId", "");
            json sp = json::object();
            if (byId.count(locId)) {
              const auto& lc = byId[locId];
              sp["local"] = {
                  {"candidateType", lc.value("candidateType", "")},
                  {"protocol", lc.value("protocol", "")},
                  {"relayProtocol",
                   lc.contains("relayProtocol") ? lc["relayProtocol"] : json(nullptr)},
              };
            }
            if (byId.count(remId)) {
              const auto& rc = byId[remId];
              sp["remote"] = {
                  {"candidateType", rc.value("candidateType", "")},
                  {"protocol", rc.value("protocol", "")},
              };
            }
            if (!sp.empty()) snap.selectedPair = sp;
          }
        }
      }
    }

    snap.rtcp["sr"] = srTotal;
    snap.rtcp["rr"] = reportBlocks;
    snap.rtcp["nack"] = nackIn;
    snap.rtcp["pli"] = pliIn;
    snap.rtcp["fir"] = firIn;
    snap.rtcpSent["pli"] = pliOut;
    snap.rtcpSent["fir"] = firOut;
    snap.reportBlocks = reportBlocks;

    // Extract max-message-size from our last sent description if available.
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = descriptions_.rbegin(); it != descriptions_.rend(); ++it) {
      if ((*it)[0] == "sent") {
        int mms = parseMaxMessageSize((*it)[2].get<std::string>());
        if (mms > 0) {
          snap.sctp = {{"maxMessageSize", mms}};
          break;
        }
      }
    }
    return snap;
  }

  json requestReport(int timeoutMs = 10000) {
    sendWs({{"type", "report"}});
    auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    std::unique_lock<std::mutex> lk(mu_);
    if (!cv_.wait_until(lk, deadline, [&]() { return !reports_.empty(); })) {
      throw Failure("timed out waiting for Rust report");
    }
    json rep = std::move(reports_.front());
    reports_.pop_front();
    lastRustReport_ = rep;
    return rep;
  }

  json waitAnswer(int timeoutMs = 20000) {
    auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    std::unique_lock<std::mutex> lk(mu_);
    if (!cv_.wait_until(lk, deadline, [&]() { return !answers_.empty(); })) {
      throw Failure("timed out waiting for answer");
    }
    json a = std::move(answers_.front());
    answers_.pop_front();
    return a;
  }

  json waitOffer(int timeoutMs = 20000) {
    auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    std::unique_lock<std::mutex> lk(mu_);
    if (!cv_.wait_until(lk, deadline, [&]() { return !offers_.empty(); })) {
      throw Failure("timed out waiting for offer");
    }
    json o = std::move(offers_.front());
    offers_.pop_front();
    return o;
  }

  void runStep(const json& step) {
    std::string op = step.at("op").get<std::string>();

    if (op == "dc") {
      std::string label = step.at("label").get<std::string>();
      libwebrtc::RTCDataChannelInit init;
      init.protocol = libwebrtc::string("");
      init.id = -1;  // Auto-assign SCTP stream ID unless negotiated.
      init.ordered = step.value("ordered", true);
      if (step.contains("maxRetransmits") && !step["maxRetransmits"].is_null()) {
        init.maxRetransmits = step["maxRetransmits"].get<int>();
        init.reliable = false;
      }
      if (step.contains("maxPacketLifeTime") && !step["maxPacketLifeTime"].is_null()) {
        init.maxRetransmitTime = step["maxPacketLifeTime"].get<int>();
        init.reliable = false;
      }
      if (step.contains("negotiated") && !step["negotiated"].is_null()) {
        init.negotiated = true;
        init.id = step["negotiated"].get<int>();
      }
      auto dc = pc_->CreateDataChannel(libwebrtc::string(label), &init);
      if (!dc) throw Failure("CreateDataChannel failed for " + label);
      auto entry = std::make_shared<DcEntry>();
      entry->label = label;
      entry->dc = dc;
      if (dc->state() == libwebrtc::RTCDataChannelOpen ||
          (sctpUp_ && pc_->peer_connection_state() == libwebrtc::RTCPeerConnectionStateConnected)) {
        entry->isOpen = true;
      }
      dc->RegisterObserver(entry.get());
      std::lock_guard<std::mutex> lk(mu_);
      channels_[label] = entry;
      return;
    }

    if (op == "track") {
      PendingTrack pt;
      pt.kind = step.at("kind").get<std::string>();
      pt.codec = step.value("codec", pt.kind == "audio" ? "opus" : "vp8");
      if (step.contains("simulcast") && step["simulcast"].is_array()) {
        for (const auto& r : step["simulcast"]) pt.simulcast.push_back(r.get<std::string>());
      }
      pt.ridExtensions = step.value("ridExtensions", true);
      if (hasNegotiated_) {
        attachTrackForOffer(pt);
      } else {
        pendingTracks_.push_back(std::move(pt));
      }
      return;
    }

    if (op == "transceiver") {
      std::string kind = step.at("kind").get<std::string>();
      std::string dir = step.value("direction", "sendrecv");
      auto mediaType =
          (kind == "audio") ? libwebrtc::RTCMediaType::AUDIO : libwebrtc::RTCMediaType::VIDEO;
      auto d = libwebrtc::RTCRtpTransceiverDirection::kSendRecv;
      if (dir == "recvonly") d = libwebrtc::RTCRtpTransceiverDirection::kRecvOnly;
      else if (dir == "sendonly") d = libwebrtc::RTCRtpTransceiverDirection::kSendOnly;
      else if (dir == "inactive") d = libwebrtc::RTCRtpTransceiverDirection::kInactive;
      libwebrtc::vector<libwebrtc::string> sids;
      libwebrtc::vector<libwebrtc::scoped_refptr<libwebrtc::RTCRtpEncodingParameters>> encs;
      auto init = libwebrtc::RTCRtpTransceiverInit::Create(d, sids, encs);
      auto tr = pc_->AddTransceiver(mediaType, init);
      if (!tr) throw Failure("AddTransceiver failed");
      return;
    }

    if (op == "remove-track") {
      std::string kind = step.at("kind").get<std::string>();
      auto it = sendTransceivers_.find(kind);
      if (it == sendTransceivers_.end() || !it->second) {
        throw Failure("no active sender for kind " + kind);
      }
      pc_->RemoveTrack(it->second->sender());
      if (kind == "video") videoFeeders_.clear();
      if (kind == "audio") audioFeeders_.clear();
      return;
    }

    if (op == "offer") {
      for (const auto& pt : pendingTracks_) attachTrackForOffer(pt);
      pendingTracks_.clear();

      bool iceRestart = step.value("iceRestart", false);
      if (iceRestart) pc_->RestartIce();
      std::string sdp = createOfferSync(iceRestart);
      setLocalDescriptionSync("offer", sdp);
      if (!trickle_) {
        waitGatheringComplete();
        std::string full = getLocalDescriptionSdp();
        if (!full.empty()) sdp = full;
      }
      if (step.value("munge", "") == "strip-bundle") {
        sdp = stripBundle(sdp);
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        descriptions_.push_back(json::array({"sent", "offer", sdp}));
      }
      json msg = {{"type", "offer"}, {"sdp", sdp}};
      if (!scenarioSent_) {
        scenarioSent_ = true;
        if (plan_.contains("scenario") && !plan_["scenario"].is_null()) {
          msg["scenario"] = plan_["scenario"];
        }
      }
      sendWs(msg);
      flushBufferedLocalCandidates();

      json ans = waitAnswer();
      std::string ansSdp = ans.at("sdp").get<std::string>();
      {
        std::lock_guard<std::mutex> lk(mu_);
        descriptions_.push_back(json::array({"received", "answer", ansSdp}));
        lastReceivedSdp_ = ansSdp;
      }
      setRemoteDescriptionSync("answer", ansSdp);
      if (ansSdp.find("\nm=application ") != std::string::npos) sctpUp_ = true;
      hasNegotiated_ = true;
      return;
    }

    if (op == "request-offer") {
      json req = {{"type", "request-offer"}};
      if (!scenarioSent_) {
        scenarioSent_ = true;
        if (plan_.contains("scenario") && !plan_["scenario"].is_null()) {
          req["scenario"] = plan_["scenario"];
        }
      }
      if (step.contains("tracks")) req["tracks"] = step["tracks"];
      if (step.value("iceRestart", false)) req["ice_restart"] = true;
      sendWs(req);

      json off = waitOffer();
      std::string offSdp = off.at("sdp").get<std::string>();
      {
        std::lock_guard<std::mutex> lk(mu_);
        ++remoteOffers_;
        descriptions_.push_back(json::array({"received", "offer", offSdp}));
        lastReceivedSdp_ = offSdp;
      }
      if (step.value("munge", "") == "strip-bundle") {
        offSdp = stripBundle(offSdp);
      }
      setRemoteDescriptionSync("offer", offSdp);
      attachPendingTracksForAnswer();

      std::string ansSdp = createAnswerSync();
      setLocalDescriptionSync("answer", ansSdp);
      if (!trickle_) {
        waitGatheringComplete();
        std::string full = getLocalDescriptionSdp();
        if (!full.empty()) ansSdp = full;
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        descriptions_.push_back(json::array({"sent", "answer", ansSdp}));
      }
      sendWs({{"type", "answer"}, {"sdp", ansSdp}});
      flushBufferedLocalCandidates();
      if (ansSdp.find("\nm=application ") != std::string::npos) sctpUp_ = true;
      hasNegotiated_ = true;
      return;
    }

    if (op == "connected") {
      int ms = step.value("ms", 20000);
      auto cur = pc_->peer_connection_state();
      if (cur == libwebrtc::RTCPeerConnectionStateConnected) return;
      if (cur == libwebrtc::RTCPeerConnectionStateFailed) {
        throw Failure("connection already failed");
      }
      auto deadline = Clock::now() + std::chrono::milliseconds(ms);
      bool ok = false;
      libwebrtc::RTCPeerConnectionState observed = cur;
      {
        std::unique_lock<std::mutex> lk(mu_);
        ok = cv_.wait_until(lk, deadline, [&]() {
          return connState_ == libwebrtc::RTCPeerConnectionStateConnected ||
                 connState_ == libwebrtc::RTCPeerConnectionStateFailed;
        });
        observed = connState_;
      }
      auto st = pc_->peer_connection_state();
      if (!ok || st == libwebrtc::RTCPeerConnectionStateFailed ||
          observed == libwebrtc::RTCPeerConnectionStateFailed) {
        throw Failure("connection did not reach connected (state=" + stateToString(st) + ")");
      }
      return;
    }

    if (op == "echo") {
      std::string label = step.at("label").get<std::string>();
      int count = step.value("count", 1);
      int size = step.value("size", 0);
      int ms = step.value("ms", 20000);
      auto deadline = Clock::now() + std::chrono::milliseconds(ms);

      std::shared_ptr<DcEntry> entry;
      {
        std::unique_lock<std::mutex> lk(mu_);
        if (!cv_.wait_until(lk, deadline, [&]() { return channels_.count(label) > 0; })) {
          throw Failure("data channel not found: " + label);
        }
        entry = channels_[label];
      }
      if (entry->dc->state() != libwebrtc::RTCDataChannelOpen) {
        std::unique_lock<std::mutex> lk(entry->mu);
        if (!entry->cv.wait_until(lk, deadline, [&]() {
              return entry->isOpen || entry->isClosed;
            })) {
          throw Failure("data channel did not open: " + label);
        }
        if (entry->isClosed) throw Failure("data channel closed before open: " + label);
      }

      size_t startGot = 0;
      {
        std::lock_guard<std::mutex> lk(entry->mu);
        startGot = entry->got.size();
      }

      for (int i = 0; i < count; ++i) {
        // Backpressure for large binary bursts so dcSCTP send buffer never overflows.
        while (entry->dc->buffered_amount() > 1024 * 1024 && Clock::now() < deadline) {
          std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (size > 0) {
          std::vector<uint8_t> buf(static_cast<size_t>(size), static_cast<uint8_t>(i % 251));
          buf[0] = static_cast<uint8_t>((i >> 24) & 0xFF);
          buf[1] = static_cast<uint8_t>((i >> 16) & 0xFF);
          buf[2] = static_cast<uint8_t>((i >> 8) & 0xFF);
          buf[3] = static_cast<uint8_t>(i & 0xFF);
          entry->dc->Send(buf.data(), static_cast<uint32_t>(buf.size()), true);
        } else {
          std::string msg = "msg-" + std::to_string(i);
          entry->dc->Send(reinterpret_cast<const uint8_t*>(msg.data()),
                          static_cast<uint32_t>(msg.size()), false);
        }
      }

      std::unique_lock<std::mutex> lk(entry->mu);
      if (!entry->cv.wait_until(lk, deadline, [&]() {
            return entry->got.size() >= startGot + static_cast<size_t>(count);
          })) {
        throw Failure("echo timed out on " + label + ": got " +
                      std::to_string(entry->got.size() - startGot) + "/" + std::to_string(count));
      }
      return;
    }

    if (op == "await-channel") {
      std::string label = step.at("label").get<std::string>();
      int ms = step.value("ms", 15000);
      auto deadline = Clock::now() + std::chrono::milliseconds(ms);
      std::shared_ptr<DcEntry> entry;
      {
        std::unique_lock<std::mutex> lk(mu_);
        if (!cv_.wait_until(lk, deadline, [&]() { return remoteChannelEntries_.count(label) > 0; })) {
          throw Failure("timed out waiting for remote channel: " + label);
        }
        entry = remoteChannelEntries_[label];
      }
      std::unique_lock<std::mutex> lk(entry->mu);
      if (!entry->cv.wait_until(lk, deadline, [&]() { return entry->firstText.has_value(); })) {
        throw Failure("timed out waiting for first message on remote channel: " + label);
      }
      return;
    }

    if (op == "await-rtp") {
      std::string kind = step.at("kind").get<std::string>();
      int target = step.value("packets", 0);
      int more = step.value("more", 0);
      int ms = step.value("ms", 20000);
      auto deadline = Clock::now() + std::chrono::milliseconds(ms);
      int base = 0;
      if (more > 0) {
        auto s0 = collectStats();
        base = s0.rtp.contains(kind) ? s0.rtp[kind].value("packets", 0) : 0;
        target = base + more;
      }
      while (Clock::now() < deadline) {
        auto s = collectStats();
        int cur = s.rtp.contains(kind) ? s.rtp[kind].value("packets", 0) : 0;
        if (cur >= target) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      auto s = collectStats();
      int cur = s.rtp.contains(kind) ? s.rtp[kind].value("packets", 0) : 0;
      throw Failure("await-rtp(" + kind + ") timed out: got " + std::to_string(cur) + "/" +
                    std::to_string(target));
    }

    if (op == "await-rust-rtp") {
      std::string kind = step.at("kind").get<std::string>();
      int target = step.value("packets", 0);
      int ms = step.value("ms", 20000);
      auto deadline = Clock::now() + std::chrono::milliseconds(ms);
      int last = 0;
      while (Clock::now() < deadline) {
        auto rep = requestReport();
        int total = 0;
        if (rep.contains("rtp") && rep["rtp"].is_object()) {
          std::string prefix = kind + ":";
          for (auto it = rep["rtp"].begin(); it != rep["rtp"].end(); ++it) {
            if (it.key().rfind(prefix, 0) == 0 && it.value().is_number_integer()) {
              total += it.value().get<int>();
            }
          }
        }
        last = total;
        if (total >= target) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
      }
      throw Failure("await-rust-rtp(" + kind + ") timed out: Rust got " + std::to_string(last) +
                    "/" + std::to_string(target));
    }

    if (op == "rtcp") {
      // libwebrtc generates PLI/FIR automatically inside its video jitter buffer / decoder
      // (e.g. on initial decode or keyframe need) and does not expose a manual PLI/FIR trigger.
      // Give the receiver a brief window to confirm RTCP feedback activity.
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
      return;
    }

    if (op == "impair") {
      std::string dir = step.at("direction").get<std::string>();
      int ms = step.value("ms", 5000);
      int port = 0;
      {
        std::lock_guard<std::mutex> lk(mu_);
        port = rustUdpHostPort(lastReceivedSdp_);
      }
      if (port <= 0) throw Failure("impair: no Rust UDP host candidate port found");
      json ev = {{"event", "impair"}, {"direction", dir}, {"rustPort", port}};
      std::cout << ev.dump() << std::endl;
      std::string reply;
      if (!std::getline(std::cin, reply)) throw Failure("impair: runner closed stdin");
      auto rj = json::parse(reply);
      if (!rj.value("ok", false)) throw Failure("impair failed: " + reply);

      std::this_thread::sleep_for(std::chrono::milliseconds(ms));

      std::cout << json({{"event", "unimpair"}}).dump() << std::endl;
      if (!std::getline(std::cin, reply)) throw Failure("unimpair: runner closed stdin");
      return;
    }

    if (op == "rollback") {
      std::string sdp = createOfferSync(false);
      setLocalDescriptionSync("offer", sdp);
      setLocalDescriptionSync("rollback", "");
      return;
    }

    if (op == "glare") {
      int ms = step.value("ms", 20000);
      auto deadline = Clock::now() + std::chrono::milliseconds(ms);

      // 1. Create and apply our local offer first (entering have-local-offer).
      std::string sdp = createOfferSync(false);
      setLocalDescriptionSync("offer", sdp);

      // 2. Ask Rust to offer simultaneously (causing glare), then send our offer.
      sendWs({{"type", "request-offer"}});
      {
        std::lock_guard<std::mutex> lk(mu_);
        descriptions_.push_back(json::array({"sent", "offer", sdp}));
      }
      sendWs({{"type", "offer"}, {"sdp", sdp}});
      flushBufferedLocalCandidates();

      // 3. As the impolite peer: ignore Rust's colliding offer while waiting for its answer.
      bool gotAnswer = false;
      while (!gotAnswer && Clock::now() < deadline) {
        json ans;
        bool hasAns = false;
        {
          std::unique_lock<std::mutex> lk(mu_);
          cv_.wait_until(lk, deadline, [&]() { return !offers_.empty() || !answers_.empty(); });
          while (!offers_.empty()) {
            json collided = std::move(offers_.front());
            offers_.pop_front();
            ++remoteOffers_;
            ++ignoredOffers_;
            descriptions_.push_back(
                json::array({"ignored", "offer", collided.value("sdp", "")}));
          }
          if (!answers_.empty()) {
            ans = std::move(answers_.front());
            answers_.pop_front();
            hasAns = true;
          }
        }
        if (hasAns) {
          std::string ansSdp = ans.at("sdp").get<std::string>();
          {
            std::lock_guard<std::mutex> lk(mu_);
            descriptions_.push_back(json::array({"received", "answer", ansSdp}));
            lastReceivedSdp_ = ansSdp;
          }
          setRemoteDescriptionSync("answer", ansSdp);
          gotAnswer = true;
        }
      }
      if (!gotAnswer) throw Failure("glare: timed out waiting for Rust's answer");

      // 4. Now wait for Rust's follow-up offer (after its polite rollback) and answer it.
      auto remMs =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
      json nextOff = waitOffer(static_cast<int>(std::max<int64_t>(2000, remMs)));
      std::string nextSdp = nextOff.at("sdp").get<std::string>();
      {
        std::lock_guard<std::mutex> lk(mu_);
        ++remoteOffers_;
        descriptions_.push_back(json::array({"received", "offer", nextSdp}));
        lastReceivedSdp_ = nextSdp;
      }
      setRemoteDescriptionSync("offer", nextSdp);
      std::string ans2 = createAnswerSync();
      setLocalDescriptionSync("answer", ans2);
      {
        std::lock_guard<std::mutex> lk(mu_);
        descriptions_.push_back(json::array({"sent", "answer", ans2}));
      }
      sendWs({{"type", "answer"}, {"sdp", ans2}});
      flushBufferedLocalCandidates();
      return;
    }

    if (op == "wait") {
      int ms = step.value("ms", 1000);
      std::this_thread::sleep_for(std::chrono::milliseconds(ms));
      return;
    }

    if (op == "report") {
      requestReport();
      return;
    }

    throw Failure("unknown step op: " + op);
  }

  json plan_;
  bool webrtcInit_ = false;
  bool trickle_ = true;
  bool scenarioSent_ = false;
  bool hasNegotiated_ = false;
  bool sctpUp_ = false;

  libwebrtc::scoped_refptr<libwebrtc::RTCPeerConnectionFactory> factory_;
  libwebrtc::scoped_refptr<libwebrtc::RTCPeerConnection> pc_;
  WsClient ws_;

  std::vector<PendingTrack> pendingTracks_;
  std::map<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCRtpTransceiver>> sendTransceivers_;
  std::vector<std::unique_ptr<AudioFeeder>> audioFeeders_;
  std::vector<std::unique_ptr<VideoFeeder>> videoFeeders_;

  std::mutex mu_;
  std::condition_variable cv_;
  libwebrtc::RTCPeerConnectionState connState_ = libwebrtc::RTCPeerConnectionStateNew;
  libwebrtc::RTCSignalingState signalingState_ = libwebrtc::RTCSignalingStateStable;
  libwebrtc::RTCIceGatheringState gatheringState_ = libwebrtc::RTCIceGatheringStateNew;
  libwebrtc::RTCIceConnectionState iceState_ = libwebrtc::RTCIceConnectionStateNew;

  bool localDescSent_ = false;
  bool remoteDescSet_ = false;
  std::vector<CandTuple> bufferedLocalCandidates_;
  std::vector<CandTuple> pendingRemoteCandidates_;
  std::vector<std::string> localCandidates_;
  int trickled_ = 0;

  std::deque<json> offers_;
  std::deque<json> answers_;
  std::deque<json> reports_;
  json descriptions_ = json::array();
  int remoteOffers_ = 0;
  int ignoredOffers_ = 0;
  std::string lastReceivedSdp_;
  json lastRustReport_ = nullptr;
  std::vector<std::string> rustErrors_;

  std::map<std::string, std::shared_ptr<DcEntry>> channels_;
  std::map<std::string, std::shared_ptr<DcEntry>> remoteChannelEntries_;
};

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "usage: libwebrtc-peer <plan.json>\n";
    return 2;
  }
  try {
    std::ifstream f(argv[1]);
    if (!f) {
      std::cerr << "cannot open plan file: " << argv[1] << "\n";
      return 2;
    }
    json plan;
    f >> plan;
    PeerRunner runner(std::move(plan));
    json result = runner.run();
    std::cout << json({{"result", result}}).dump() << std::endl;
    return 0;
  } catch (const std::exception& e) {
    json result = {
        {"ok", false},
        {"error", std::string(e.what())},
        {"na", nullptr},
        {"version", kPeerVersion},
        {"connectionState", "failed"},
        {"steps", json::array()},
    };
    std::cout << json({{"result", result}}).dump() << std::endl;
    return 1;
  }
}
