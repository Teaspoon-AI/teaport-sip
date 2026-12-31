// SPDX-License-Identifier: GPL-2.0-or-later
//
// AF_UNIX SOCK_SEQPACKET server. Accepts a single brain client and exchanges
// protocol frames (see protocol.h). One background thread owns accept() and
// the recv loop; sends are thread-safe and may be issued from any thread.
//
// Each new connection starts CLOSED to ordinary sends: sendControl/sendAudioIn
// refuse until openStream(). The connect callback runs in that window, puts the
// frames a fresh brain must see first on the wire with sendHandshake() (hello, and
// the replay of a call in progress), and then opens the stream -- or, if any of
// those frames failed, drops the connection with dropClient() so the brain
// reconnects to a complete handshake. See docs/PROTOCOL.md, "Brain (re)connect".
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace teaport {

class UdsServer {
public:
    using ThreadStartCb = std::function<void()>;
    using ConnectCb     = std::function<void()>;
    using DisconnectCb  = std::function<void()>;
    using ControlCb     = std::function<void(const std::string& json)>;
    using AudioCb       = std::function<void(uint32_t stream, const uint8_t* pcm, size_t len)>;

    UdsServer() = default;
    ~UdsServer();

    UdsServer(const UdsServer&) = delete;
    UdsServer& operator=(const UdsServer&) = delete;

    // Create/bind/listen on `path` and spawn the accept+recv thread.
    bool start(const std::string& path);
    void stop();

    // Thread-safe. Return false if no brain client is connected, or if its
    // stream has not been opened yet (the connect callback is still running).
    //
    // A control frame that does not fit in the socket (a brain that has stopped reading)
    // ends the connection: the brain is promised every event, and gets the state of the
    // call again when it reconnects. Audio is dropped instead.
    bool sendControl(const std::string& json);
    bool sendAudioIn(uint32_t stream, const uint8_t* pcm, size_t len);
    // Tells the brain that something it sent was not acted on, and logs it.
    void sendError(const char* code, const std::string& message);
    // False while the brain has about a second of frames to read already: audio is then
    // better kept back, where the oldest is dropped, and leaves the socket to the events.
    bool roomForAudio();

    // For the connect callback only: send a control frame on a connection whose
    // stream is not open yet. Frames sent this way reach the brain before anything
    // any other thread sends on this connection.
    bool sendHandshake(const std::string& json);
    // Let ordinary sends through on the current connection. Called by the connect
    // callback once its handshake is on the wire (by the server itself when no
    // connect callback is installed).
    void openStream();
    // For the connect callback only: end the current connection instead of opening
    // it (shutdown(SHUT_RDWR); the server thread then retires it as a disconnect).
    void dropClient();

    bool clientConnected() const { return clientFd_.load() >= 0; }

    // Callbacks. Install before start(). onThreadStart runs once at the top of
    // the server thread (used to register the thread with PJSUA2). onConnect runs
    // on the server thread with the new connection's stream still closed, and must
    // end with exactly one of openStream() or dropClient(). If its handshake replays
    // state that other threads also send live (sendControl), it must call
    // openStream() while still holding the lock that orders those live sends:
    // otherwise a live event sent between its snapshot and the open is refused (the
    // stream is still closed) AND missing from the replay, i.e. lost.
    void onThreadStart(ThreadStartCb cb) { threadStartCb_ = std::move(cb); }
    void onConnect(ConnectCb cb)         { connectCb_     = std::move(cb); }
    void onDisconnect(DisconnectCb cb)   { disconnectCb_  = std::move(cb); }
    void onControl(ControlCb cb)         { controlCb_     = std::move(cb); }
    void onAudioOut(AudioCb cb)          { audioCb_       = std::move(cb); }

private:
    void serverLoop();
    void handleClient(int fd);
    bool sendFrame(const uint8_t* header, size_t headerLen, const void* payload, size_t len,
                   bool handshake = false);
    bool sendControlFrame(const std::string& json, bool handshake);

    std::string          path_;
    int                  listenFd_ = -1;
    std::atomic<int>     clientFd_{-1};
    std::atomic<bool>    running_{false};
    std::thread          thread_;
    std::mutex           sendMtx_;
    bool                 open_ = false;  // ordinary sends allowed; guarded by sendMtx_

    ThreadStartCb        threadStartCb_;
    ConnectCb            connectCb_;
    DisconnectCb         disconnectCb_;
    ControlCb            controlCb_;
    AudioCb              audioCb_;
};

}  // namespace teaport
