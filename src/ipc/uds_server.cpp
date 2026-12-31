// SPDX-License-Identifier: GPL-2.0-or-later
#include "ipc/uds_server.h"

#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <vector>

#include "ipc/json_util.h"
#include "ipc/protocol.h"
#include "log_text.h"

namespace teaport {

namespace {
void logmsg(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[uds] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

// Makes way for bind() at `addr`: removes the socket a previous run left there. False,
// with nothing removed, if the path holds anything else, or a socket that is still
// served: a second gateway must not take a live one's brain away.
bool removeStaleSocket(const struct sockaddr_un& addr) {
    struct stat st;
    if (::lstat(addr.sun_path, &st) != 0) {
        if (errno == ENOENT) return true;
        logmsg("cannot look at %s: %s", addr.sun_path, strerror(errno));
        return false;
    }
    if (!S_ISSOCK(st.st_mode)) {
        logmsg("%s exists and is not a socket: not touching it", addr.sun_path);
        return false;
    }
    // Only a socket nobody listens on refuses the connection. Non-blocking: a live
    // one whose backlog is full answers EAGAIN.
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        logmsg("socket() failed: %s", strerror(errno));
        return false;
    }
    const int rc = ::connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
    const int err = rc == 0 ? 0 : errno;
    ::close(fd);
    if (err != ECONNREFUSED) {
        logmsg("%s is in use by another process, or not ours to replace (%s)", addr.sun_path,
               err ? strerror(err) : "it accepts connections");
        return false;
    }
    if (::unlink(addr.sun_path) != 0 && errno != ENOENT) {
        logmsg("cannot remove the stale socket %s: %s", addr.sun_path, strerror(errno));
        return false;
    }
    return true;
}
}  // namespace

UdsServer::~UdsServer() { stop(); }

bool UdsServer::start(const std::string& path) {
    path_ = path;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (path_.size() >= sizeof(addr.sun_path)) {
        logmsg("socket path too long: %s", path_.c_str());
        return false;
    }
    memcpy(addr.sun_path, path_.c_str(), path_.size());
    if (!removeStaleSocket(addr)) return false;

    listenFd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listenFd_ < 0) {
        logmsg("socket() failed: %s", strerror(errno));
        return false;
    }

    if (::bind(listenFd_, reinterpret_cast<struct sockaddr*>(&addr),
               sizeof(addr)) < 0) {
        logmsg("bind(%s) failed: %s", path_.c_str(), strerror(errno));
        ::close(listenFd_);
        listenFd_ = -1;
        return false;
    }

    // Whoever connects hears the calls and speaks on them, so never "other", whatever
    // the umask; group access stays the umask's to give. Before listen(), so nobody can
    // connect ahead of it.
    struct stat st;
    if (::lstat(path_.c_str(), &st) != 0 ||
        ::chmod(path_.c_str(), st.st_mode & (S_IRWXU | S_IRWXG)) != 0) {
        logmsg("cannot restrict %s: %s", path_.c_str(), strerror(errno));
        ::unlink(path_.c_str());
        ::close(listenFd_);
        listenFd_ = -1;
        return false;
    }

    if (::listen(listenFd_, 1) < 0) {
        logmsg("listen() failed: %s", strerror(errno));
        ::close(listenFd_);
        listenFd_ = -1;
        return false;
    }

    running_.store(true);
    thread_ = std::thread(&UdsServer::serverLoop, this);
    logmsg("listening on %s", path_.c_str());
    return true;
}

void UdsServer::stop() {
    if (!running_.exchange(false)) {
        // Not running, but still make sure fds are gone.
        if (listenFd_ >= 0) {
            ::close(listenFd_);
            listenFd_ = -1;
        }
        return;
    }

    // Unblock accept()/recv() by shutting down and closing the fds. The client fd
    // is taken and closed under the send lock, like the server thread's own retire,
    // so no sender can be inside sendmsg() on it (or on a recycled number) then.
    {
        std::lock_guard<std::mutex> lk(sendMtx_);
        int cfd = clientFd_.exchange(-1);
        if (cfd >= 0) {
            ::shutdown(cfd, SHUT_RDWR);
            ::close(cfd);
        }
        open_ = false;
    }
    if (listenFd_ >= 0) {
        ::shutdown(listenFd_, SHUT_RDWR);
        ::close(listenFd_);
        listenFd_ = -1;
    }
    if (thread_.joinable()) thread_.join();

    ::unlink(path_.c_str());
}

void UdsServer::serverLoop() {
    if (threadStartCb_) threadStartCb_();

    int lastErr = 0;
    while (running_.load()) {
        int fd = ::accept4(listenFd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            const int err = errno;
            if (!running_.load()) break;
            if (err == EINTR) continue;
            // Out of descriptors or memory, say. It may pass, and a gateway that gave up
            // here would go on taking calls with no brain ever able to serve them.
            if (err != lastErr) logmsg("accept() failed: %s; retrying", strerror(err));
            lastErr = err;
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            continue;
        }
        lastErr = 0;
        {
            // Publish the fd with the stream CLOSED, under the send lock, so no other
            // thread can get a frame onto this connection ahead of the connect
            // callback's handshake: before this gate the bridge writer's audio_in (and
            // any call.state a PJSUA thread sent) could reach a new brain before hello.
            std::lock_guard<std::mutex> lk(sendMtx_);
            open_ = false;
            clientFd_.store(fd);
        }
        logmsg("brain connected");
        if (connectCb_) connectCb_();
        else openStream();

        handleClient(fd);

        {
            // Retire the fd under the send lock, as stop() does, so a sender that
            // already loaded it cannot hit a recycled fd number after the close. If
            // stop() got here first it has already taken and closed the fd; closing it
            // again could close whatever reused the number.
            std::lock_guard<std::mutex> lk(sendMtx_);
            int expected = fd;
            if (clientFd_.compare_exchange_strong(expected, -1)) ::close(fd);
            open_ = false;
        }
        logmsg("brain disconnected");
        if (disconnectCb_) disconnectCb_();
    }
}

void UdsServer::handleClient(int fd) {
    std::vector<uint8_t> buf(MAX_FRAME_IN);
    bool toldType = false;  // once per connection: an old brain sends 50 a second
    while (running_.load()) {
        // MSG_TRUNC: the frame's real length, even when it did not fit.
        ssize_t n = ::recv(fd, buf.data(), buf.size(), MSG_TRUNC);
        if (n == 0) return;  // peer closed
        if (n < 0) {
            if (errno == EINTR) continue;
            if (!running_.load()) return;
            logmsg("recv() failed: %s", strerror(errno));
            return;
        }
        if (static_cast<size_t>(n) > buf.size()) {
            sendError("too_long", "a frame of " + std::to_string(n) + " bytes; the limit is " +
                                      std::to_string(buf.size()));
            continue;
        }

        uint8_t type = buf[0];
        const uint8_t* payload = buf.data() + 1;
        size_t plen = static_cast<size_t>(n) - 1;

        switch (type) {
            case MSG_CONTROL:
                if (controlCb_)
                    controlCb_(std::string(reinterpret_cast<const char*>(payload),
                                           plen));
                break;
            case MSG_AUDIO_OUT:
                if (plen < AUDIO_HEADER - 1 || (plen - (AUDIO_HEADER - 1)) % 2) {
                    sendError("bad_audio", "an audio frame is a type byte, a 4-byte stream "
                                           "number and whole 16-bit samples");
                    break;
                }
                if (audioCb_)
                    audioCb_(static_cast<uint32_t>(payload[0]) | static_cast<uint32_t>(payload[1]) << 8 |
                                 static_cast<uint32_t>(payload[2]) << 16 |
                                 static_cast<uint32_t>(payload[3]) << 24,
                             payload + 4, plen - 4);
                break;
            default:
                if (toldType) break;
                toldType = true;
                sendError("unknown_frame",
                          "frame type " + std::to_string(type) +
                              (type == 0x11 ? " is protocol 0's audio; this gateway speaks protocol "
                                            : "; this gateway speaks protocol ") +
                              std::to_string(PROTO_VERSION));
                break;
        }
    }
}

bool UdsServer::sendFrame(const uint8_t* header, size_t headerLen, const void* payload,
                          size_t len, bool handshake) {
    if (clientFd_.load() < 0) return false;  // fast path: no brain

    struct iovec iov[2];
    iov[0].iov_base = const_cast<uint8_t*>(header);
    iov[0].iov_len = headerLen;
    iov[1].iov_base = const_cast<void*>(payload);
    iov[1].iov_len = len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = (len > 0) ? 2 : 1;

    std::lock_guard<std::mutex> lk(sendMtx_);
    int fd = clientFd_.load();
    if (fd < 0) return false;
    if (!open_ && !handshake) return false;  // connect callback still handshaking
    if (::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT) >= 0) return true;
    const bool full = errno == EAGAIN || errno == EWOULDBLOCK;
    if (!full) logmsg("sendmsg() failed: %s", strerror(errno));
    if (header[0] == MSG_CONTROL && !handshake) {  // a handshake's caller drops it itself
        logmsg("the brain has missed an event%s: closing its connection, so that it "
               "reconnects and is told where things stand", full ? " (it stopped reading)" : "");
        open_ = false;
        ::shutdown(fd, SHUT_RDWR);  // as dropClient
    }
    return false;
}

bool UdsServer::sendControlFrame(const std::string& json, bool handshake) {
    const uint8_t header = MSG_CONTROL;
    return sendFrame(&header, 1, json.data(), json.size(), handshake);
}

bool UdsServer::sendControl(const std::string& json) { return sendControlFrame(json, false); }

bool UdsServer::sendHandshake(const std::string& json) { return sendControlFrame(json, true); }

bool UdsServer::sendAudioIn(uint32_t stream, const uint8_t* pcm, size_t len) {
    const uint8_t header[AUDIO_HEADER] = {
        MSG_AUDIO_IN, static_cast<uint8_t>(stream), static_cast<uint8_t>(stream >> 8),
        static_cast<uint8_t>(stream >> 16), static_cast<uint8_t>(stream >> 24)};
    return sendFrame(header, sizeof(header), pcm, len);
}

void UdsServer::sendError(const char* code, const std::string& message) {
    // It can quote the brain's own words, or a caller's Call-ID.
    logmsg("told the brain: %s: %s", code, logText(message, 256).c_str());
    sendControl(std::string("{\"type\":\"error\",\"code\":\"") + code + "\",\"message\":\"" +
                json::escape(message, 512) + "\"}");
}

bool UdsServer::roomForAudio() {
    std::lock_guard<std::mutex> lk(sendMtx_);
    const int fd = clientFd_.load();
    int unread = 0, size = 0;
    socklen_t len = sizeof(size);
    if (fd < 0 || ::ioctl(fd, SIOCOUTQ, &unread) != 0 ||
        ::getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, &len) != 0)
        return true;
    return unread < size / 4;
}

void UdsServer::openStream() {
    std::lock_guard<std::mutex> lk(sendMtx_);
    open_ = true;
}

void UdsServer::dropClient() {
    // shutdown, not close: the server thread owns the fd and is about to recv() on
    // it; SHUT_RDWR makes that recv return 0 and the ordinary disconnect path close
    // it. The brain sees EOF.
    std::lock_guard<std::mutex> lk(sendMtx_);
    open_ = false;
    int fd = clientFd_.load();
    if (fd >= 0) ::shutdown(fd, SHUT_RDWR);
}

}  // namespace teaport
