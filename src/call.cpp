// SPDX-License-Identifier: GPL-2.0-or-later
#include "call.h"

#include <algorithm>
#include <cctype>
#include <cstdio>

#include <pjsua-lib/pjsua.h>  // pjsua_pool_create

#include "gateway.h"
#include "ipc/json_util.h"
#include "ipc/protocol.h"
#include "log_text.h"
#include "rtp_source.h"
#include "sdnotify.h"
#include "transfer_refusal.h"

namespace teaport {

namespace {

// pj::Call::id, the call's pjsua slot, is private, and pjsua2 has no way to clear
// it (TeaportCall::detachFromSlot needs to; see ~TeaportCall). An explicit instantiation
// is the one place C++ does not check access ([temp.explicit], C++17 17.7.2/14), so this
// instantiation hands out a pointer to the member. If pjsua2 renames or retypes the
// member, this stops compiling rather than quietly doing nothing.
using CallSlotMember = pjsua_call_id pj::Call::*;
CallSlotMember callSlotMember();
template <CallSlotMember M>
struct CallSlotAccess {
    friend CallSlotMember callSlotMember() { return M; }
};
template struct CallSlotAccess<&pj::Call::id>;

const char* invStateName(pjsip_inv_state s) {
    switch (s) {
        case PJSIP_INV_STATE_NULL:         return "null";
        case PJSIP_INV_STATE_CALLING:      return "calling";
        case PJSIP_INV_STATE_INCOMING:     return "incoming";
        case PJSIP_INV_STATE_EARLY:        return "early";
        case PJSIP_INV_STATE_CONNECTING:   return "connecting";
        case PJSIP_INV_STATE_CONFIRMED:    return "confirmed";
        case PJSIP_INV_STATE_DISCONNECTED: return "disconnected";
        default:                           return "unknown";
    }
}

// A From or To value for the brain, at most MAX_PARTY_BYTES once escaped: without the display
// name if the whole does not fit, so that a long name does not cost the number. pjsua's own
// text for it (CallInfo) is an error message when it is longer than PJSIP_MAX_URL_SIZE.
std::string partyText(const pjsip_fromto_hdr* hdr, const std::string& fallback) {
    if (!hdr || !hdr->uri) return fallback;
    std::vector<char> buf(3 * PJSIP_MAX_PKT_LEN);  // printing can escape a byte as three
    int n = pjsip_uri_print(PJSIP_URI_IN_FROMTO_HDR, hdr->uri, buf.data(), buf.size());
    if (n > 0) {
        std::string whole(buf.data(), static_cast<size_t>(n));
        if (json::escape(whole).size() <= MAX_PARTY_BYTES) return whole;
    }
    n = pjsip_uri_print(PJSIP_URI_IN_FROMTO_HDR, pjsip_uri_get_uri(hdr->uri), buf.data(),
                        buf.size());
    return n > 0 ? "<" + std::string(buf.data(), static_cast<size_t>(n)) + ">" : fallback;
}

}  // namespace

// ---------------------------------------------------------------------------
// TapPort
// ---------------------------------------------------------------------------

void TapPort::onFrameReceived(pj::MediaFrame& frame) {
    // Audio arriving from the caller (already decoded + resampled to 16 kHz by
    // the conference bridge). This is the CAPTURED signal: cancel the bot's
    // echo out of it in place, then hand the cleaned frame to the brain.
    if (frame.type == PJMEDIA_FRAME_TYPE_AUDIO && !frame.buf.empty()) {
        // Diagnostic capture: the caller frame BEFORE cancellation (contains the
        // bot's echo when the bot is speaking) plus a bot-playout mark. Fast-
        // pathed on an atomic so an ordinary call pays nothing. capMtx_ guards
        // the file handles against start/stopCapture on the call-state thread
        // (the same threads that run start/stopAec; see ecMtx_ in call.h).
        const bool capturing = capturing_.load(std::memory_order_acquire);
        if (capturing) {
            std::lock_guard<std::mutex> cap(capMtx_);
            if (capPre_) {
                // Mark a bot-playout transition at this sample offset first, so a
                // BOT_START lands on the frame the echo first appears in.
                const bool bot = botSpeaking_.load(std::memory_order_relaxed);
                if (bot != capLastBot_ && capMarks_) {
                    std::fprintf(capMarks_, "%lu %s\n", capSamples_,
                                 bot ? "BOT_START" : "BOT_STOP");
                    std::fflush(capMarks_);
                    capLastBot_ = bot;
                }
                std::fwrite(frame.buf.data(), 1, frame.buf.size(), capPre_);
                capSamples_ += frame.buf.size() / 2;
            }
        }

        // The echo canceller only accepts exactly samples_per_frame (320)
        // samples == BYTES_PER_FRAME. Anything else passes through uncancelled
        // rather than crashing the media clock.
        {
            // Scoped so the bridge push below stays OUTSIDE the lock: only the
            // canceller needs guarding, and holding it across a queue push would put
            // stopAec() behind unrelated work.
            std::lock_guard<std::mutex> lk(ecMtx_);
            if (ec_ && frame.buf.size() == BYTES_PER_FRAME) {
                pjmedia_echo_capture(
                    ec_, reinterpret_cast<pj_int16_t*>(frame.buf.data()), 0);
            }
        }

        // ...and the SAME frame AFTER cancellation, sample-aligned with pre.
        if (capturing) {
            std::lock_guard<std::mutex> cap(capMtx_);
            if (capPost_) std::fwrite(frame.buf.data(), 1, frame.buf.size(), capPost_);
        }

        gw_.bridge().pushCapture(stream_, frame.buf.data(), frame.buf.size());
    }
}

void TapPort::onFrameRequested(pj::MediaFrame& frame) {
    // The bridge is asking us for one frame to send to the caller. frame.size
    // is the requested byte count (640 at 16 kHz / 20 ms).
    frame.type = PJMEDIA_FRAME_TYPE_AUDIO;
    frame.buf.assign(frame.size, 0);  // start as silence
    size_t n = 0;
    if (sending_.load(std::memory_order_relaxed))
        n = gw_.bridge().popPlayout(stream_, frame.buf.data(), frame.size);
    // n>0 means the brain handed us bot audio this frame: the bot is speaking,
    // which onFrameReceived uses to mark bot-playout spans in the capture.
    botSpeaking_.store(n > 0, std::memory_order_relaxed);

    // This bot frame is what the caller hears, so register it as the echo
    // PLAYBACK reference. Runs every 20 ms alongside the capture above, which
    // is what lets the adaptive filter align the echo. Full frames only.
    std::lock_guard<std::mutex> lk(ecMtx_);
    if (ec_ && frame.buf.size() == BYTES_PER_FRAME) {
        pjmedia_echo_playback(
            ec_, reinterpret_cast<pj_int16_t*>(frame.buf.data()));
    }
}

void TapPort::startAec() {
    // Guards the whole construction: a frame callback must never see a half-built
    // canceller, and two starts must not race into two pools.
    std::lock_guard<std::mutex> lk(ecMtx_);
    if (ec_) return;  // already active
    if (!gw_.config().aec) {
        fprintf(stderr, "[aec] disabled (aec=false); passing caller audio "
                        "through uncancelled\n");
        return;
    }

    // A per-call pool for the echo canceller, from the PJSUA endpoint. Released
    // in stopAec(). init/increment are just chunk sizes; the pool auto-grows.
    ecPool_ = pjsua_pool_create("teaport-ec", 4096, 4096);
    if (!ecPool_) {
        fprintf(stderr, "[aec] pjsua_pool_create failed; AEC off\n");
        return;
    }

    const unsigned clock_rate = SAMPLE_RATE_HZ;         // 16000
    const unsigned channels   = CHANNELS;               // 1
    const unsigned spf        = BYTES_PER_FRAME / 2;    // 320
    const unsigned tail_ms    = static_cast<unsigned>(gw_.config().aecTailMs);
    const unsigned latency_ms = 0;                      // unknown; let EC align

    // Prefer the WebRTC adaptive AEC. It is compiled into libpjmedia via
    // PJMEDIA_HAS_WEBRTC_AEC=1 (pjproject built WITHOUT --disable-libwebrtc).
    // If it is unavailable for any reason, fall back to the default sw EC (a
    // weaker echo *suppressor*). The Speex AEC is intentionally not used here:
    // scripts/build-pjproject.sh configures --disable-speex-aec, so asking for it
    // returns ENOTSUP (70012). `backend` reflects whichever engine actually loaded
    // (webrtc/default).
    //
    // Suppression strength. pjmedia maps this onto the WebRTC AEC's nlpMode (see
    // echo_webrtc.c and the table in config.h), and it decides double-talk
    // behaviour: at the aggressive end the canceller removes the CALLER's voice
    // along with the echo whenever both ends speak at once, which reads to the
    // caller as a bot that cannot be interrupted. Configurable because the right
    // point on that scale is a property of the line, not of the code -- it belongs
    // next to aec_tail_ms where it can be A/B'd against a live call instead of
    // rebuilt. The default is moderate, what pjmedia picks with no bits and what
    // the gateway has always run (see config.h).
    //
    // The name was validated when the config was loaded (loadConfig), so it is one
    // of the four; anything else would get moderate, the default.
    const std::string& aggrName = gw_.config().aecAggressiveness;
    unsigned aggr = PJMEDIA_ECHO_AGGRESSIVENESS_MODERATE;
    if      (aggrName == "conservative") aggr = PJMEDIA_ECHO_AGGRESSIVENESS_CONSERVATIVE;
    else if (aggrName == "aggressive")   aggr = PJMEDIA_ECHO_AGGRESSIVENESS_AGGRESSIVE;
    else if (aggrName == "default")      aggr = PJMEDIA_ECHO_AGGRESSIVENESS_DEFAULT;

    const char* backend = "webrtc";
    pj_status_t st = pjmedia_echo_create2(ecPool_, clock_rate, channels, spf,
                                          tail_ms, latency_ms,
                                          PJMEDIA_ECHO_WEBRTC | aggr, &ec_);
    if (st != PJ_SUCCESS) {
        fprintf(stderr, "[aec] webrtc EC create failed (status=%d); "
                        "falling back to default sw EC\n", st);
        backend = "default";
        st = pjmedia_echo_create2(ecPool_, clock_rate, channels, spf,
                                  tail_ms, latency_ms,
                                  PJMEDIA_ECHO_DEFAULT | aggr, &ec_);
    }
    if (st != PJ_SUCCESS) {
        fprintf(stderr, "[aec] echo_create2 failed (status=%d); AEC off\n", st);
        ec_ = nullptr;
        pj_pool_release(ecPool_);
        ecPool_ = nullptr;
        return;
    }

    fprintf(stderr,
            "[aec] enabled backend=%s clock=%u ch=%u spf=%u tail=%ums aggressiveness=%s\n",
            backend, clock_rate, channels, spf, tail_ms, aggrName.c_str());
}

void TapPort::stopAec() {
    // Blocks until any in-flight pjmedia_echo_* call finishes, so the pool is released
    // only once the clock thread is out of it. See the note on ecMtx_ in call.h.
    std::lock_guard<std::mutex> lk(ecMtx_);
    if (ec_) {
        pjmedia_echo_destroy(ec_);
        ec_ = nullptr;
        fprintf(stderr, "[aec] echo canceller destroyed\n");
    }
    if (ecPool_) {
        pj_pool_release(ecPool_);
        ecPool_ = nullptr;
    }
}

void TapPort::startCapture(const std::string& callId) {
    const std::string& dir = gw_.config().captureDir;
    if (dir.empty()) return;  // capture off (the default)
    std::lock_guard<std::mutex> cap(capMtx_);
    if (capPre_) return;  // already capturing this call
    // Sanitise the call id for a filename (SIP call-ids carry '@' and '.').
    // (`stem`, not `id`: AudioMedia already has an `id`, the bridge slot.)
    std::string stem;
    for (char c : callId)
        stem += (std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_') ? c : '_';
    if (stem.empty()) stem = "call";
    const std::string base = dir + "/" + stem;
    capPre_   = std::fopen((base + "_pre.s16").c_str(), "wb");
    capPost_  = std::fopen((base + "_post.s16").c_str(), "wb");
    capMarks_ = std::fopen((base + ".marks").c_str(), "w");
    if (!capPre_ || !capPost_ || !capMarks_) {
        // A capture that cannot open its files must not stop the call.
        fprintf(stderr, "[capture] cannot open files under %s; capture off for this call\n",
                dir.c_str());
        stopCaptureLocked();
        return;
    }
    std::fprintf(capMarks_, "# sample offsets into %s_pre.s16 @ 16000 Hz mono s16le "
                            "(post.s16 is the same frames after the echo canceller)\n",
                 stem.c_str());
    std::fflush(capMarks_);
    capSamples_ = 0;
    capLastBot_ = false;
    capturing_.store(true, std::memory_order_release);
    fprintf(stderr, "[capture] pre/post-EC caller capture -> %s_{pre,post}.s16\n", base.c_str());
}

void TapPort::stopCaptureLocked() {
    // capMtx_ held by the caller.
    capturing_.store(false, std::memory_order_release);
    for (std::FILE** f : {&capPre_, &capPost_, &capMarks_}) {
        if (*f) { std::fclose(*f); *f = nullptr; }
    }
}

void TapPort::stopCapture() {
    std::lock_guard<std::mutex> cap(capMtx_);
    stopCaptureLocked();
}

// ---------------------------------------------------------------------------
// TeaportCall
// ---------------------------------------------------------------------------

TeaportCall::TeaportCall(Gateway& gw, pj::Account& account, int callId)
    : pj::Call(account, callId), gw_(gw) {}

TeaportCall::~TeaportCall() {
    // ~Call (which runs after this body and after tap_) lets go of slot getId() and hangs
    // it up if it is active. Since 2.18 it first checks that the slot is still this
    // call's; the gateway does not depend on that. pjsua2 never resets
    // the id when a call ends, though, and a call is deleted well after it ended: at
    // the next reap, or at shutdown, later still if a brain control held it. By then
    // pjsua may have given the slot to a newer call -- every INVITE pjsua sets up takes
    // one, round-robin -- and ~Call would orphan that call (no callbacks reach its
    // TeaportCall, so it never rings, and it stays the active call, turning every
    // later caller away) or hang it up. So unless the slot is still this call's, point
    // it at no slot first, and ~Call does nothing to pjsua.
    //
    // Nothing can reuse the slot between the check and ~Call. pjsua allocates slots
    // under PJSUA_LOCK and zeroes the user data of each one it allocates (see
    // ownsSlot), and calls are deleted by the reaper, which runs inside
    // pjsua_call_on_incoming with PJSUA_LOCK held, or at teardown, after every call was
    // hung up and while the gateway refuses new ones. A call that still owns its slot
    // (one still up at teardown) keeps its id, and ~Call clears the user data and hangs
    // it up, as it always did; one whose slot is freed but not reused yet does too,
    // harmlessly (~Call writes NULL to a free slot, and isActive() is false).
    if (!ownsSlot()) detachFromSlot();
    // tap_ destructor unregisters the media port from the conference bridge.
}

bool TeaportCall::ownsSlot() const {
    const int slot = getId();
    // Not running: pjsua's call table is going or gone (its range check would assert).
    if (slot == PJSUA_INVALID_ID || pjsua_get_state() != PJSUA_STATE_RUNNING) return false;
    return pjsua_call_get_user_data(slot) == static_cast<const pj::Call*>(this);
}

void TeaportCall::detachFromSlot() {
    static_cast<pj::Call&>(*this).*callSlotMember() = PJSUA_INVALID_ID;
}

TeaportCall::Act TeaportCall::answerCall() {
    // A call that has ended no longer has a slot of its own: answering getId() could
    // answer whatever call pjsua has put there since. The same for
    // ringCall and hangupCall below. ownsSlot() also catches a call that ended without
    // the gateway seeing its DISCONNECTED (see the reaper).
    //
    // For a brain's control, and for the gateway's own answer and ring, the check holds
    // until the act because they run on the SIP worker (a brain's control is queued there,
    // Gateway::queueControl). pjsua allocates call slots only on that thread (an incoming
    // INVITE), so there nothing can hand this call's slot to a newer call between the
    // check and pjsua taking the call. When brain controls ran on the brain-socket thread,
    // a single INVITE in that window was enough, once earlier refusals had moved pjsua's
    // round-robin onto the slot, to make a call.answer answer a caller the brain never
    // chose, or a call.hangup refuse it 603. The call can still end in
    // the window (main hangs everything up at shutdown); pjsua then refuses.
    //
    // Not so for ~TeaportAccount's hangup at teardown, which checks and acts on main while
    // the worker still runs (pjsua stops it only in pjsua_destroy). The INVITE screen
    // refuses every INVITE from the stop request on, before pjsua
    // allocates it a slot, so only one it let through just before can still take one
    // (and, with TEAPORT_SIP_TEST_REFUSE_LATE, the 503s: pjsua allocates a slot before it
    // looks for an account). In principle the slot can change hands there between the
    // check and the hangup; the worst that does is a 603 to an INVITE that is being
    // refused anyway.
    if (disconnected_ || !ownsSlot()) return Act::Ended;
    if (answered_) return Act::Done;  // by auto_answer, or by an earlier call.answer
    pj::CallOpParam prm;
    prm.statusCode = PJSIP_SC_OK;  // 200
    try {
        gw_.testHookControlAct("call.answer");  // a no-op unless a test hook is set
        answer(prm);
        answered_ = true;
        answeredAt_ = heardAt_ = Clock::now();
    } catch (pj::Error& e) {
        fprintf(stderr, "[call] answer failed: %s\n", e.info().c_str());
        return Act::Failed;
    }
    return Act::Done;
}

void TeaportCall::ringCall() {
    if (disconnected_ || !ownsSlot()) return;  // see answerCall
    pj::CallOpParam prm;
    prm.statusCode = PJSIP_SC_RINGING;  // 180: the caller hears ringback
    try {
        answer(prm);
    } catch (pj::Error& e) {
        fprintf(stderr, "[call] 180 Ringing failed: %s\n", e.info().c_str());
    }
}

TeaportCall::Act TeaportCall::hangupCall(pjsip_status_code code) {
    if (disconnected_ || !ownsSlot()) return Act::Ended;  // see answerCall
    pj::CallOpParam prm;
    prm.statusCode = code;  // if not yet answered; BYE if up
    try {
        gw_.testHookControlAct("call.hangup");  // a no-op unless a test hook is set
        hangup(prm);
    } catch (pj::Error& e) {
        fprintf(stderr, "[call] hangup failed: %s\n", e.info().c_str());
        return Act::Failed;
    }
    return Act::Done;
}

bool TeaportCall::mediaHeard() {
    pjsua_call_info ci;
    if (pjsua_call_get_info(getId(), &ci) != PJ_SUCCESS) return false;
    for (unsigned i = 0; i < ci.media_cnt; ++i) {
        // The first active audio line, as in onCallMediaState.
        const pjsua_call_media_info& m = ci.media[i];
        if (m.type != PJMEDIA_TYPE_AUDIO) continue;
        if (m.status == PJSUA_CALL_MEDIA_REMOTE_HOLD) return true;
        if (m.status != PJSUA_CALL_MEDIA_ACTIVE) continue;
        pjsua_stream_stat st;
        if (pjsua_call_get_stream_stat(getId(), m.index, &st) != PJ_SUCCESS) return false;
        // rx.pkt: every RTP packet, comfort noise and DTMF included. tx.update_cnt: the
        // RTCP reports on what we send. (pjmedia does not count an RTCP packet without a
        // report block, which an end sends only while it hears nothing from us; with the
        // usual codecs we send at least every 5 s, silence or not.) Both start again from 0
        // when a re-INVITE changes the media, so look for a change, not for more.
        const unsigned count = st.rtcp.rx.pkt + st.rtcp.tx.update_cnt;
        const bool heard = count != 0 && count != heardCount_;
        heardCount_ = count;
        return heard;
    }
    return false;
}

void TeaportCall::checkLimits() {
    // On the SIP worker, like a brain's control, so neither the caller's CANCEL or BYE nor
    // a brain's answer can come between the checks here and the hangup, and the slot is
    // still this call's (see answerCall).
    if (disconnected_ || !ownsSlot()) return;
    const Config& cfg = gw_.config();
    const Clock::time_point now = Clock::now();
    const auto over = [now](Clock::time_point since, int limit) {
        return limit > 0 && now - since >= std::chrono::seconds(limit);
    };
    if (!answered_) {
        if (!over(arrivedAt_, cfg.ringTimeout)) return;
        fprintf(stderr, "[call] %s refused (480): not answered within %d s (ring_timeout)\n",
                logWord(callId_).c_str(), cfg.ringTimeout);
        hangupCall(PJSIP_SC_TEMPORARILY_UNAVAILABLE);
        return;
    }
    // A caller who never ACKs our 200 needs no limit here: pjsip gives up on the ACK after
    // 32 s and sends the BYE itself, and the call ends with the answer to it, or 32 s later
    // without one.
    if (cfg.mediaTimeout > 0 && mediaHeard()) heardAt_ = now;
    if (over(answeredAt_, cfg.maxCallTime))
        fprintf(stderr, "[call] %s hung up: it has lasted %d s (max_call_time)\n",
                logWord(callId_).c_str(), cfg.maxCallTime);
    else if (over(heardAt_, cfg.mediaTimeout))
        fprintf(stderr, "[call] %s hung up: no RTP or RTCP from the caller for %d s "
                        "(media_timeout)\n", logWord(callId_).c_str(), cfg.mediaTimeout);
    else
        return;
    hangupCall();
}

void TeaportCall::onCallState(pj::OnCallStateParam& prm) {
    (void)prm;
    gw_.testHookCallState();  // a no-op unless the test hook is set
    pj::CallInfo ci;
    try {
        ci = getInfo();
    } catch (pj::Error& e) {
        fprintf(stderr, "[call] getInfo failed: %s\n", e.info().c_str());
        // This transition is unknown -- it may have been the `disconnected` that
        // clears the replay record. Better a later brain misses this call than is
        // replayed one that is gone and holds its session open for good.
        gw_.forgetCall(callId_);
        return;
    }
    if (callId_.empty()) callId_ = ci.callIdString;

    fprintf(stderr, "[call] %s state=%s (%s)\n", logWord(callId_).c_str(),
            invStateName(ci.state), ci.stateText.c_str());

    // First, so that the brain's audio for this call is refused once it has been told.
    if (ci.state == PJSIP_INV_STATE_DISCONNECTED) gw_.bridge().endCall(stream_);
    gw_.sendCallState(callId_, invStateName(ci.state));

    if (ci.state == PJSIP_INV_STATE_DISCONNECTED) {
        disconnected_ = true;
        {
            std::lock_guard<std::mutex> lk(dtmfMtx_);
            if (dtmfDropped_)
                fprintf(stderr, "[call] %s sent DTMF digits too fast: %lu dropped\n",
                        logWord(callId_).c_str(), dtmfDropped_);
        }
        gw_.testHookDisconnect();  // a no-op unless the test hook is set
        if (tap_) { tap_->stopAec(); tap_->stopCapture(); }
        gw_.clearActiveCall(this);
        // The account drops its reference later (the reaper), never in a callback, and
        // a brain hangup running this (on the SIP worker) holds one of its own: the call
        // outlives this callback (Gateway::activeCall).
    }
}

void TeaportCall::onCallMediaState(pj::OnCallMediaStateParam& prm) {
    (void)prm;

    // The first active audio line, the one getAudioMedia(-1) gives, if it sends.
    bool sending = false;
    try {
        for (const pj::CallMediaInfo& m : getInfo().media) {
            if (m.type != PJMEDIA_TYPE_AUDIO || (m.status != PJSUA_CALL_MEDIA_ACTIVE &&
                                                 m.status != PJSUA_CALL_MEDIA_REMOTE_HOLD))
                continue;
            sending = (m.dir & PJMEDIA_DIR_ENCODING) != 0;
            break;
        }
    } catch (pj::Error& e) {
        // Unknown, so leave the audio as it is rather than mute it.
        fprintf(stderr, "[call] getInfo failed: %s\n", e.info().c_str());
        return;
    }
    if (tap_ && !sending) tap_->setSending(false);

    pj::AudioMedia aud;
    try {
        aud = getAudioMedia(-1);  // first active audio stream
    } catch (...) {
        fprintf(stderr, "[call] no active audio media yet\n");
        return;
    }

    const bool first = !tap_;
    if (first) {
        tap_ = std::make_unique<TapPort>(gw_, stream_);
        pj::MediaFormatAudio fmt;
        // PCM, 16 kHz, mono, 20 ms frame, 16 bits/sample.
        fmt.init(PJMEDIA_FORMAT_PCM, SAMPLE_RATE_HZ, CHANNELS,
                 PTIME_MS * 1000, 16);
        try {
            tap_->createPort("teaport-tap", fmt);
        } catch (pj::Error& e) {
            fprintf(stderr, "[call] createPort failed: %s\n", e.info().c_str());
            tap_.reset();
            return;
        }
    }

    // Wire both directions through the conference bridge:
    //   tap -> caller  (drives onFrameRequested)
    //   caller -> tap  (drives onFrameReceived)
    // On every media update, not only the first: a re-INVITE that changes the media (hold
    // and unhold, a moved RTP address) makes pjsua replace the stream's conference port,
    // and the new one is connected to nothing. Its id does not tell, as the bridge reuses
    // them; connecting a pair that is still connected changes nothing.
    try {
        tap_->startTransmit(aud);
        aud.startTransmit(*tap_);
    } catch (pj::Error& e) {
        fprintf(stderr, "[call] startTransmit failed: %s\n", e.info().c_str());
        return;
    }
    tap_->setSending(sending);
    fprintf(stderr, "[call] %s media %s (16 kHz)%s\n", logWord(callId_).c_str(),
            first ? "active, tap wired" : "updated, tap rewired",
            sending ? "" : "; on hold, the brain's audio waits");
    if (first) {
        // Media is live: stand up the echo canceller now (once per call).
        tap_->startAec();
        // ...and the diagnostic capture (no-op unless capture_dir is set).
        tap_->startCapture(callId_);
    }
}

bool TeaportCall::admitDtmf() {
    std::lock_guard<std::mutex> lk(dtmfMtx_);
    const Clock::time_point now = Clock::now();
    const double passed = std::chrono::duration<double>(now - dtmfAt_).count();
    dtmfTokens_ = std::min(kDtmfBurst, dtmfTokens_ + passed * kDtmfPerSecond);
    dtmfAt_ = now;
    if (dtmfTokens_ < 1) {
        if (!dtmfDropped_++)
            fprintf(stderr, "[call] %s sends DTMF digits too fast: those beyond %.0f a second are "
                            "dropped, and counted when the call ends\n",
                    logWord(callId_).c_str(), kDtmfPerSecond);
        return false;
    }
    dtmfTokens_ -= 1;
    return true;
}

void TeaportCall::onDtmfDigit(pj::OnDtmfDigitParam& prm) {
    if (disconnected_ || !admitDtmf()) return;
    fprintf(stderr, "[call] %s DTMF '%s'\n", logWord(callId_).c_str(),
            logWord(prm.digit, 8).c_str());
    gw_.sendDtmf(callId_, prm.digit);
}

void TeaportCall::onCreateMediaTransport(pj::OnCreateMediaTransportParam& prm) {
    if (gw_.config().rtpSource == "any") return;  // pjmedia's own: learns the address
    prm.mediaTp = filterRtpSource(static_cast<pjmedia_transport*>(prm.mediaTp), callId_);
}

void TeaportCall::onCallTransferRequest(pj::OnCallTransferRequestParam& prm) {
    // pjsua2 leaves 202 here, and pjsua then dials prm.dstUri; >= 300 makes pjsua answer
    // the REFER with it and do nothing else (pjsua_call.c, on_call_transferred).
    prm.statusCode = static_cast<pjsip_status_code>(kTransferRefusal);
    logTransferRefusal("REFER", callId_, true);
}

void TeaportCall::onCallReplaceRequest(pj::OnCallReplaceRequestParam& prm) {
    // pjsua answers the INVITE with this status (pjsua_call_on_incoming). prm.reason stays
    // as it is ("OK"): pjsua2 hands pjsua a pointer into this callback's copy of it, which
    // is gone by the time pjsua sends the response, and pjsua only replaces a 2-character
    // reason with the standard text.
    prm.statusCode = static_cast<pjsip_status_code>(kTransferRefusal);
    logTransferRefusal("INVITE with Replaces", callId_, false);
}

// ---------------------------------------------------------------------------
// TeaportAccount
// ---------------------------------------------------------------------------

TeaportAccount::~TeaportAccount() {
    // 1. While this object is still whole, take the account out of pjsua. pjsua2 asks
    //    exactly this of a derived class ("call shutdown() in the beginning stage of
    //    its destructor ... to avoid race condition between the derived class
    //    destructor and Account callbacks", account.hpp); ~Account would do it only
    //    after calls_ and this class are gone. pjsua_acc_del() takes PJSUA_LOCK, so it
    //    waits for an onIncomingCall already running on the SIP worker, and leaves no
    //    account for the next INVITE to reach: from here on only this thread touches
    //    calls_. It also un-REGISTERs, as ~Account always has, just before rather than
    //    after the calls are deleted. Idempotent: a no-op once the account is deleted.
    shutdown();
    gw_.testHookTeardown();  // a no-op unless the test hook is set
    // 2. That waits out the account's callback, not the call's. Once onIncomingCall
    //    returns, the same pjsua_call_on_incoming goes on to send the 100 and the
    //    answer, and pjsua reports the call's state with PJSUA_LOCK released (it holds
    //    only the call's dialog lock across on_call_state), so TeaportCall::onCallState
    //    can still be running on the SIP worker now. hangupAllCalls() did not
    //    necessarily end it either: it takes no lock, and gives up on a call whose
    //    locks it cannot get within 2 s (PJSUA_ACQUIRE_CALL_TIMEOUT), which is a call
    //    still inside a callback. So hang up whatever is still active: the hangup
    //    takes the dialog lock, i.e. waits for a callback in progress, and pjsua
    //    reports no further states of a call that is hanging up. Only then delete.
    //    (A callback that held the call for more than 2 s would still beat this; none
    //    of ours blocks.) hangupCall() already catches pj::Error; the catch here is
    //    so that nothing at all can escape a destructor.
    for (const auto& c : calls_) {
        try {
            // Not isActive(): it reads the call without pjsua's lock, while the SIP worker
            // may be freeing it.
            pjsua_call_info ci;
            if (c->ownsSlot() && pjsua_call_get_info(c->getId(), &ci) == PJ_SUCCESS &&
                ci.state != PJSIP_INV_STATE_DISCONNECTED)
                c->hangupCall();
        } catch (...) {
            fprintf(stderr, "[call] hangup at shutdown failed; deleting the call anyway\n");
        }
    }
    // 3. Let go of the calls (the active-call slot, then ours) and delete them, still on
    //    this thread. Gateway::run closed the brain controls before this, so no queued
    //    control holds a call any more; one that the brain-socket thread has just looked
    //    up is retired when it lets go, and Gateway::run deletes it after joining that
    //    thread and before libDestroy(). ~Call needs nothing from this account.
    gw_.setActiveCall(nullptr);
    calls_.clear();
    gw_.deleteRetiredCalls();
}

void TeaportAccount::reapFinishedCalls() {
    for (auto it = calls_.begin(); it != calls_.end();) {
        // !ownsSlot(): pjsua no longer reports anything of this call to it (it ended
        // without the gateway seeing DISCONNECTED, e.g. getInfo failed in that
        // callback), so it would never be reaped otherwise.
        if ((*it)->disconnected() || !(*it)->ownsSlot()) {
            it = calls_.erase(it);  // retires it, unless a brain control still holds it
        } else {
            ++it;
        }
    }
    // Ours, and any that a brain control or the active-call slot let go of since.
    gw_.deleteRetiredCalls();
}

void TeaportAccount::onRegState(pj::OnRegStateParam& prm) {
    pj::AccountInfo ai = getInfo();
    fprintf(stderr, "[reg] %s code=%d %s\n",
            ai.regIsActive ? "REGISTERED" : "unregistered", prm.code,
            logText(prm.reason).c_str());
    // `systemctl status` shows it: the unit is active whether the line is registered or not.
    if (!gw_.stopping())
        sdNotify((ai.regIsActive ? std::string("STATUS=Registered")
                                 : "STATUS=NOT registered: " + std::to_string(prm.code) +
                                       " " + logText(prm.reason)).c_str());
    gw_.registrarFailover().onRegState(prm, ai.regIsActive, ai.id);
}

void TeaportAccount::refuseWhileStopping(int callId) {
    // 503: this gateway is going away, not the callee; an upstream proxy may try
    // another route. No Retry-After: pjsua runs this callback before the call's media
    // is set up and defers the hangup until it is (pjsua_call_hangup), and the deferred
    // path sends the final response without any extra headers.
    pjsua_call_info ci;
    std::string cid = "(unknown)", from = "(unknown)";
    if (pjsua_call_get_info(callId, &ci) == PJ_SUCCESS) {
        cid.assign(ci.call_id.ptr, static_cast<size_t>(ci.call_id.slen));
        from.assign(ci.remote_info.ptr, static_cast<size_t>(ci.remote_info.slen));
    }
    pj_str_t reason = pj_str(const_cast<char*>("Service Unavailable (gateway shutting down)"));
    pj_status_t st = pjsua_call_hangup(callId, PJSIP_SC_SERVICE_UNAVAILABLE, &reason, nullptr);
    fprintf(stderr, "[call] refusing incoming call %s from %s: the gateway is shutting "
                    "down (503%s)\n",
            logWord(cid).c_str(), logText(from, 256).c_str(),
            st == PJ_SUCCESS ? "" : ", but the hangup failed");
}

void TeaportAccount::refuseBusy(int callId) {
    // As refuseWhileStopping: pjsua defers the final response until the call's media
    // is set up.
    pjsua_call_info ci;
    std::string cid = "(unknown)";
    if (pjsua_call_get_info(callId, &ci) == PJ_SUCCESS)
        cid.assign(ci.call_id.ptr, static_cast<size_t>(ci.call_id.slen));
    pj_str_t reason = pj_str(const_cast<char*>("Busy Here"));
    pj_status_t st = pjsua_call_hangup(callId, PJSIP_SC_BUSY_HERE, &reason, nullptr);
    fprintf(stderr, "[call] refusing incoming call %s: another call is in progress "
                    "(486%s)\n",
            logWord(cid).c_str(), st == PJ_SUCCESS ? "" : ", but the hangup failed");
}

void TeaportAccount::onAuthChallenge(pj::OnAuthChallengeParam& prm) {
    gw_.trunkAuth().onChallenge(prm);
}

void TeaportAccount::onIncomingCall(pj::OnIncomingCallParam& iprm) {
    // SIP worker thread, PJSUA_LOCK held (see calls_).
    //
    // First, whatever happens to the call: pjsua gave its dialog the account's
    // credentials, and nothing in it may answer a challenge with them (see
    // trunk_auth.h). Nothing has been sent in the dialog but pjsua's 100 Trying.
    gw_.trunkAuth().clearCallCredentials(iprm.callId);
    gw_.trunkAuth().noteInvite(iprm.callId,
                                static_cast<const pjsip_rx_data*>(iprm.rdata.pjRxData));
    //
    // The two refusals below are made before pjsua sees the INVITE, by the INVITE screen
    // (invite_screen.h): by the time pjsua calls this, it has given the
    // INVITE a call slot and opened its media sockets, which a flood of refused INVITEs
    // used to exhaust. They stay here as the backstop, for the INVITE that the screen
    // handed to pjsua just before the stop request (the request comes from main), and for
    // the TEAPORT_SIP_TEST_REFUSE_LATE test hook. The predicates are the screen's own
    // (Gateway::stopping, Gateway::lineBusy), so the two cannot disagree.
    //
    // Once shutdown has begun, a call accepted now would only be answered to be torn down
    // again, so refuse it: no TeaportCall, nothing added to calls_, nothing sent to the
    // brain. A call accepted just before the stop is still hung up by Gateway::run's
    // hangupAllCalls(), or at the latest by ~Call when the destructor deletes it.
    if (gw_.stopping()) {
        refuseWhileStopping(iprm.callId);
        return;
    }
    // One conversation at a time (the protocol carries one call). A second INVITE while
    // a call is ringing or up is turned away with 486 Busy Here, and the caller's side
    // handles it (voicemail, a busy tone). It must not touch the call in progress: no
    // TeaportCall, so activeCall_ and the replay record stay the first call's, and its
    // teardown cannot reset the first call's media bridge. (Gateway::lineBusy says why it
    // checks ownsSlot() and isActive() as well.)
    if (gw_.lineBusy()) {
        refuseBusy(iprm.callId);
        return;
    }
    if (std::shared_ptr<TeaportCall> cur = gw_.activeCall(); cur && !cur->disconnected()) {
        // Not when the slot is merely free: an INVITE can land while a brain hangup's
        // DISCONNECTED callback is still on its way to setting disconnected_, and that
        // is an ordinary hangup. Only when isActive() would have refused this INVITE
        // because of whatever call holds the old slot now -- possibly this very
        // INVITE.
        if (!cur->ownsSlot() && cur->isActive())
            fprintf(stderr, "[call] active call %s left pjsua slot %d without a disconnect "
                            "the gateway saw, and another call holds the slot now; "
                            "taking this call\n",
                    logWord(cur->callId()).c_str(), cur->getId());
    }
    reapFinishedCalls();
    gw_.noteSipThread();  // for runControls' thread check

    // Deleted only through Gateway::deleteRetiredCalls (see Gateway::activeCall).
    std::shared_ptr<TeaportCall> call(new TeaportCall(gw_, *this, iprm.callId),
                                      [gw = &gw_](TeaportCall* c) { gw->retireCall(c); });
    calls_.push_back(call);  // reaped once it disconnects, whatever happens below

    pj::CallInfo ci;
    try {
        ci = call->getInfo();
    } catch (pj::Error& e) {
        fprintf(stderr, "[call] getInfo failed on incoming: %s; refusing the call\n",
                e.info().c_str());
        call->hangupCall();  // never the active call: nothing could answer it
        return;
    }

    fprintf(stderr, "[call] incoming from %s -> %s (id=%s)\n",
            logText(ci.remoteUri, 256).c_str(), logText(ci.localUri, 256).c_str(),
            logWord(ci.callIdString).c_str());

    // The id first, THEN the active call: the brain-socket thread reads the active
    // call's id (Gateway::callFor), and must never see it half written.
    call->setCallId(ci.callIdString);
    gw_.setActiveCall(call);
    const auto* rdata = static_cast<const pjsip_rx_data*>(iprm.rdata.pjRxData);
    call->setStream(gw_.sendCallIncoming(
        ci.callIdString, partyText(rdata ? rdata->msg_info.from : nullptr, ci.remoteUri),
        partyText(rdata ? rdata->msg_info.to : nullptr, ci.localUri)));

    if (gw_.config().autoAnswer) {
        call->answerCall();
    } else {
        // The brain answers (call.answer) when it is ready, or never: it may let the call
        // ring on (a conversation in the room said not to pick up). Until then the caller
        // hears it ring -- a 180 is what tells the far end to play ringback; with only
        // pjsua's 100 Trying the caller hears silence, or the carrier gives up early.
        call->ringCall();
    }
}

}  // namespace teaport
