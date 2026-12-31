// SPDX-License-Identifier: GPL-2.0-or-later
//
// sd_notify(3) without libsystemd: the protocol is one datagram to $NOTIFY_SOCKET.
//
// Under a Type=notify unit systemd sets $NOTIFY_SOCKET and treats the service as
// started only when READY=1 arrives on it, so `After=` on this unit orders against
// the moment the gateway says it is ready rather than against fork(). Everywhere
// else (a Type=simple unit, a shell, a test) the variable is unset and this does
// nothing. The socket is a filesystem path, or an abstract one that systemd spells
// with a leading '@' standing for the NUL byte.
#pragma once

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace teaport {

// Send `state` (e.g. "READY=1") to $NOTIFY_SOCKET. Returns false when the variable
// is unset or the send fails; never throws, because a gateway that is serving must
// not die over a status message.
inline bool sdNotify(const char* state) {
    const char* addr = std::getenv("NOTIFY_SOCKET");
    if (!addr || !*addr) return false;

    struct sockaddr_un sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    const size_t alen = std::strlen(addr);
    if (alen >= sizeof(sa.sun_path)) {
        std::fprintf(stderr, "[sdnotify] NOTIFY_SOCKET too long; not notifying\n");
        return false;
    }
    std::memcpy(sa.sun_path, addr, alen);
    socklen_t salen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + alen);
    if (addr[0] == '@') {
        sa.sun_path[0] = '\0';  // abstract namespace: no trailing NUL in the length
    } else {
        salen += 1;             // path socket: count the terminating NUL
    }

    int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        std::fprintf(stderr, "[sdnotify] socket(): %s\n", std::strerror(errno));
        return false;
    }
    ssize_t n = ::sendto(fd, state, std::strlen(state), MSG_NOSIGNAL,
                         reinterpret_cast<struct sockaddr*>(&sa), salen);
    int err = errno;
    ::close(fd);
    if (n < 0) {
        std::fprintf(stderr, "[sdnotify] could not send %s to %s: %s\n", state, addr,
                     std::strerror(err));
        return false;
    }
    return true;
}

// The unit's WatchdogSec in ms, or 0: systemd restarts the service when WATCHDOG=1 stays
// away that long.
inline unsigned sdWatchdogMs() {
    const char* usec = std::getenv("WATCHDOG_USEC");
    const char* pid = std::getenv("WATCHDOG_PID");
    if (!usec || (pid && std::atol(pid) != static_cast<long>(::getpid()))) return 0;
    const long long ms = std::atoll(usec) / 1000;
    return ms > 0 && ms < 86400000 ? static_cast<unsigned>(ms) : 0;
}

}  // namespace teaport
