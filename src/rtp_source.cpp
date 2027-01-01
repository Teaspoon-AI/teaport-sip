// SPDX-License-Identifier: GPL-2.0-or-later
#include "rtp_source.h"

#include <cstdio>
#include <cstring>

#include <pj/lock.h>
#include <pj/sock.h>
#include <pj/string.h>

#include "log_text.h"

namespace teaport {

namespace {

// Sources that get a log line of their own, per call.
constexpr unsigned kLoggedSources = 3;
// Packets from the address before a re-INVITE that are merely late: 3 s of audio. More than
// that, and the far end announced a move it did not make.
constexpr unsigned kLatePackets = 150;

// Modelled on pjmedia's transport_adapter_sample.c.
//
// Threads: the callbacks run on pjmedia's I/O queue thread; attach and detach on the SIP
// worker (or main at shutdown); send_rtcp on whichever thread runs the stream. `base.grp_lock`
// is the UDP transport's own group lock, which that takes in the same places. It guards every
// field below that changes, and is never held across a call into the stream.
//
// Lifetime: the group lock's. The I/O queue holds a reference while it runs a callback.
struct Filter {
    pjmedia_transport  base{};  // first: pjmedia's pointer to it is our pointer to the Filter
    pjmedia_transport* slave = nullptr;
    std::string        callId;  // as the log shows it

    // The stream's, while attached.
    void* user = nullptr;
    void (*rtpCb)(void*, void*, pj_ssize_t)  = nullptr;
    void (*rtpCb2)(pjmedia_tp_cb_param*)     = nullptr;
    void (*rtcpCb)(void*, void*, pj_ssize_t) = nullptr;
    pj_grp_lock_t* userLock = nullptr;

    pj_sockaddr sdpRtp{};   // from the SDP; family 0 before the first attach
    pj_sockaddr sdpRtcp{};
    pj_sockaddr oldRtp{};   // the SDP's before the last re-INVITE that moved the media
    unsigned    late = 0;   // packets from oldRtp since then
    pj_sockaddr rtcpTo{};   // where our RTCP goes
    bool        mux = false;        // RTCP on the RTP port
    bool        rtcpHeard = false;  // since the attach

    unsigned long dropped = 0;  // in the whole call
    pj_sockaddr   logged[kLoggedSources] = {};
    unsigned      nLogged = 0;
};

Filter* self(pjmedia_transport* tp) { return reinterpret_cast<Filter*>(tp); }

struct Locked {
    explicit Locked(Filter* f) : lock(f->base.grp_lock) { pj_grp_lock_acquire(lock); }
    ~Locked() { pj_grp_lock_release(lock); }
    Locked(const Locked&) = delete;
    Locked& operator=(const Locked&) = delete;
    pj_grp_lock_t* lock;
};

bool isIp(const pj_sockaddr& a) {
    return a.addr.sa_family == pj_AF_INET() || a.addr.sa_family == pj_AF_INET6();
}

bool sameIp(const pj_sockaddr& a, const pj_sockaddr& b) {
    return isIp(a) && a.addr.sa_family == b.addr.sa_family &&
           std::memcmp(pj_sockaddr_get_addr(&a), pj_sockaddr_get_addr(&b),
                       pj_sockaddr_get_addr_len(&a)) == 0;
}

// `flags` as pj_sockaddr_print: 1 adds the port.
std::string text(const pj_sockaddr& a, unsigned flags) {
    char buf[PJ_INET6_ADDRSTRLEN + 10] = "";
    return isIp(a) ? pj_sockaddr_print(&a, buf, sizeof(buf), flags) : "(unknown)";
}

// Counts a dropped packet, and says so for the first few sources of a call: the operator must
// be able to tell a provider that sends from elsewhere from a call that is merely silent, and
// a stray packet must not use up the only line.
void drop(Filter* f, const pj_sockaddr& src, const char* what) {
    pj_sockaddr sdp;
    {
        Locked lk(f);
        ++f->dropped;
        // Nothing to say about a far end on hold, or one whose last packets from its old
        // address arrive after the re-INVITE that moved it.
        if (!isIp(src) || !isIp(f->sdpRtp) || !pj_sockaddr_has_addr(&f->sdpRtp) ||
            (sameIp(src, f->oldRtp) && ++f->late <= kLatePackets) || f->nLogged == kLoggedSources)
            return;
        for (unsigned i = 0; i < f->nLogged; ++i)
            if (sameIp(src, f->logged[i])) return;
        f->logged[f->nLogged++] = src;
        sdp = f->sdpRtp;
    }
    fprintf(stderr, "[rtp] call %s: dropping %s from %s: not the address in the call's SDP (%s). "
                    "If the caller is not heard, their side sends from another address than it "
                    "announces: set rtp_source = any\n",
            f->callId.c_str(), what, text(src, 1).c_str(), text(sdp, 0).c_str());
}

void onRtp(pjmedia_tp_cb_param* prm) {
    Filter* f = static_cast<Filter*>(prm->user_data);
    // A negative size is a socket error, not a packet.
    const bool packet = prm->size >= 0;
    pj_sockaddr src{};
    if (prm->src_addr) src = *prm->src_addr;

    pjmedia_tp_cb_param up = *prm;
    void (*cb)(void*, void*, pj_ssize_t) = nullptr;
    void (*cb2)(pjmedia_tp_cb_param*) = nullptr;
    pj_grp_lock_t* userLock = nullptr;
    bool ok;
    {
        Locked lk(f);
        ok = !packet || sameIp(src, f->sdpRtp);
        if (ok) {
            cb = f->rtpCb;
            cb2 = f->rtpCb2;
            up.user_data = f->user;
            // As the UDP transport does: keeps the stream alive while it has the packet. A
            // stream that is being destroyed detached first, so it is not here any more.
            if ((cb || cb2) && f->userLock) pj_grp_lock_add_ref(userLock = f->userLock);
        }
    }
    if (!ok) {
        drop(f, src, "RTP");
        return;
    }
    if (cb2) {
        cb2(&up);
        prm->rem_switch = up.rem_switch;
    } else if (cb) {
        cb(up.user_data, up.pkt, up.size);
    }
    if (userLock) pj_grp_lock_dec_ref(userLock);

    if (packet && up.rem_switch) {
        // The far end's RTP comes from another port, and pjmedia sends there from now on.
        // Its RTCP has probably moved along (pjmedia's own guess).
        Locked lk(f);
        if (sameIp(src, f->sdpRtp) && (f->mux || !f->rtcpHeard)) {
            f->rtcpTo = src;
            if (!f->mux)
                pj_sockaddr_set_port(&f->rtcpTo,
                                     static_cast<pj_uint16_t>(pj_sockaddr_get_port(&src) + 1));
        }
    }
}

void onRtcp(void* user, void* pkt, pj_ssize_t size) {
    Filter* f = static_cast<Filter*>(user);
    const bool packet = size >= 0;
    pj_sockaddr src{};
    void (*cb)(void*, void*, pj_ssize_t) = nullptr;
    void* cbUser = nullptr;
    pj_grp_lock_t* userLock = nullptr;
    bool ok = true;
    {
        Locked lk(f);
        if (packet) {
            // This callback is not told the source; the transport keeps it until the next
            // read, which it starts after we return. An attach meanwhile zeroes it: dropped.
            pjmedia_transport_info info;
            pjmedia_transport_info_init(&info);
            if (pjmedia_transport_get_info(f->slave, &info) == PJ_SUCCESS)
                src = info.src_rtcp_name;
            ok = sameIp(src, f->sdpRtp) || sameIp(src, f->sdpRtcp);
        }
        if (ok) {
            if (packet && !f->mux) {
                f->rtcpHeard = true;
                f->rtcpTo = src;  // the port may differ from the SDP's
            }
            cb = f->rtcpCb;
            cbUser = f->user;
            if (cb && f->userLock) pj_grp_lock_add_ref(userLock = f->userLock);
        }
    }
    if (!ok) {
        drop(f, src, "RTCP");
        return;
    }
    if (cb) cb(cbUser, pkt, size);
    if (userLock) pj_grp_lock_dec_ref(userLock);
}

void clearStream(Filter* f) {
    Locked lk(f);
    f->user = nullptr;
    f->rtpCb = nullptr;
    f->rtpCb2 = nullptr;
    f->rtcpCb = nullptr;
    f->userLock = nullptr;
}

pj_status_t attach2(pjmedia_transport* tp, pjmedia_transport_attach_param* prm) {
    Filter* f = self(tp);
    {
        Locked lk(f);
        f->user = prm->user_data;
        f->rtpCb = prm->rtp_cb;
        f->rtpCb2 = prm->rtp_cb2;
        f->rtcpCb = prm->rtcp_cb;
        f->userLock = prm->grp_lock;

        if (isIp(f->sdpRtp) && !sameIp(f->sdpRtp, prm->rem_addr)) {
            f->oldRtp = f->sdpRtp;
            f->late = 0;
        }
        f->sdpRtp = prm->rem_addr;
        f->sdpRtcp = prm->rem_rtcp;
        if (!isIp(f->sdpRtcp) || !pj_sockaddr_has_addr(&f->sdpRtcp)) {
            f->sdpRtcp = f->sdpRtp;
            pj_sockaddr_set_port(&f->sdpRtcp, static_cast<pj_uint16_t>(
                                                  pj_sockaddr_get_port(&f->sdpRtp) + 1));
        }
        f->mux = pj_sockaddr_has_addr(&f->sdpRtp) &&
                 pj_sockaddr_cmp(&f->sdpRtp, &f->sdpRtcp) == 0;
        f->rtcpTo = f->sdpRtcp;
        f->rtcpHeard = false;
    }
    pjmedia_transport_attach_param mine = *prm;
    mine.user_data = f;
    mine.rtp_cb = nullptr;
    mine.rtp_cb2 = &onRtp;
    mine.rtcp_cb = &onRtcp;
    const pj_status_t st = pjmedia_transport_attach2(f->slave, &mine);
    if (st != PJ_SUCCESS) clearStream(f);
    return st;
}

void detach(pjmedia_transport* tp, void*) {
    Filter* f = self(tp);
    pjmedia_transport_detach(f->slave, f);
    clearStream(f);
}

pj_status_t sendRtcp(pjmedia_transport* tp, const void* pkt, pj_size_t size) {
    Filter* f = self(tp);
    pj_sockaddr to;
    {
        Locked lk(f);
        to = f->rtcpTo;
    }
    if (!isIp(to)) return PJ_SUCCESS;  // not attached yet
    return pjmedia_transport_send_rtcp2(f->slave, &to,
                                        static_cast<unsigned>(pj_sockaddr_get_len(&to)), pkt, size);
}

pj_status_t destroy(pjmedia_transport* tp) {
    Filter* f = self(tp);
    pj_grp_lock_t* lock = f->base.grp_lock;
    pjmedia_transport_close(f->slave);  // no callback starts after this
    unsigned long n;
    {
        Locked lk(f);
        n = f->dropped;
    }
    if (n)
        fprintf(stderr, "[rtp] call %s: dropped %lu RTP and RTCP packets in all from addresses "
                        "not in its SDP\n", f->callId.c_str(), n);
    pj_grp_lock_dec_ref(lock);  // the last reference deletes f
    return PJ_SUCCESS;
}

void onDestroyed(void* f) { delete static_cast<Filter*>(f); }

// The rest goes to the UDP transport as it is.
pjmedia_transport_op makeOps() {
    pjmedia_transport_op op{};
    op.get_info = [](pjmedia_transport* tp, pjmedia_transport_info* info) {
        return pjmedia_transport_get_info(self(tp)->slave, info);
    };
    op.attach2 = &attach2;
    op.detach = &detach;
    op.send_rtp = [](pjmedia_transport* tp, const void* pkt, pj_size_t size) {
        return pjmedia_transport_send_rtp(self(tp)->slave, pkt, size);
    };
    op.send_rtcp = &sendRtcp;
    op.send_rtcp2 = [](pjmedia_transport* tp, const pj_sockaddr_t* addr, unsigned len,
                       const void* pkt, pj_size_t size) {
        return pjmedia_transport_send_rtcp2(self(tp)->slave, addr, len, pkt, size);
    };
    op.media_create = [](pjmedia_transport* tp, pj_pool_t* pool, unsigned options,
                         const pjmedia_sdp_session* rem, unsigned idx) {
        return pjmedia_transport_media_create(self(tp)->slave, pool, options, rem, idx);
    };
    op.encode_sdp = [](pjmedia_transport* tp, pj_pool_t* pool, pjmedia_sdp_session* loc,
                       const pjmedia_sdp_session* rem, unsigned idx) {
        return pjmedia_transport_encode_sdp(self(tp)->slave, pool, loc, rem, idx);
    };
    op.media_start = [](pjmedia_transport* tp, pj_pool_t* pool, const pjmedia_sdp_session* loc,
                        const pjmedia_sdp_session* rem, unsigned idx) {
        return pjmedia_transport_media_start(self(tp)->slave, pool, loc, rem, idx);
    };
    op.media_stop = [](pjmedia_transport* tp) {
        return pjmedia_transport_media_stop(self(tp)->slave);
    };
    op.simulate_lost = [](pjmedia_transport* tp, pjmedia_dir dir, unsigned pct) {
        return pjmedia_transport_simulate_lost(self(tp)->slave, dir, pct);
    };
    op.destroy = &destroy;
    return op;
}

}  // namespace

pjmedia_transport* filterRtpSource(pjmedia_transport* base, const std::string& callId) {
    static pjmedia_transport_op ops = makeOps();
    pj_grp_lock_t* lock = base->grp_lock;
    Filter* f = new Filter;
    f->slave = base;
    f->callId = logWord(callId);
    pj_ansi_snprintf(f->base.name, sizeof(f->base.name), "rtpsrc%p", static_cast<void*>(f));
    f->base.type = static_cast<pjmedia_transport_type>(PJMEDIA_TRANSPORT_TYPE_USER + 1);
    f->base.op = &ops;
    f->base.grp_lock = lock;
    if (!lock || pj_grp_lock_add_handler(lock, nullptr, f, &onDestroyed) != PJ_SUCCESS) {
        fprintf(stderr, "[rtp] call %s: cannot check where its audio comes from; refusing it\n",
                f->callId.c_str());
        delete f;
        pjmedia_transport_close(base);
        return nullptr;
    }
    pj_grp_lock_add_ref(lock);
    return &f->base;
}

}  // namespace teaport
