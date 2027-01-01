// SPDX-License-Identifier: GPL-2.0-or-later
//
// SIP call handling: the account that accepts inbound calls, the call object
// that reports state/DTMF to the brain, and the AudioMediaPort that taps the
// call's audio into the MediaBridge.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <pjsua2.hpp>
#include <pjmedia/echo.h>  // pjmedia_echo_state / pjmedia_echo_*

namespace teaport {

class Gateway;

// AudioMediaPort registered into the conference bridge and wired
// bidirectionally to the call's AudioMedia. Runs at 16 kHz mono S16LE.
//   onFrameReceived : caller audio  -> MediaBridge capture queue (-> brain)
//   onFrameRequested: MediaBridge playout queue (from brain) -> caller
class TapPort : public pj::AudioMediaPort {
public:
    TapPort(Gateway& gw, uint32_t stream) : gw_(gw), stream_(stream) {}
    // Safety net; both calls are idempotent and already ran at DISCONNECTED.
    //
    // Lifetime: the bridge keeps calling this port until ~AudioMediaPort (the base,
    // which runs AFTER this body and after our members are gone) clears pjsua2's
    // back-pointer under the port's group lock. pjsua2 holds that lock across
    // every onFrame* call, so the base destructor waits out an in-flight frame and
    // no frame reaches us after it, and our storage is not freed before then.
    // Between our body and that point a frame can still arrive. That is harmless
    // only because a TapPort is destroyed after its call disconnected (reaped when
    // the next call arrives, or at shutdown). By then stopAec/stopCapture have run,
    // the call's stream is unwired, and the bridge sends only NONE heart-beat
    // frames, which onFrameReceived ignores without touching a member. The one
    // exception is an INVITE landing within a tick of the previous BYE: a trailing
    // audio frame then finds ec_ and the capture files already null. Keep the
    // invariant: never destroy a TapPort that is still wired to a live call.
    ~TapPort() override { stopAec(); stopCapture(); }

    void onFrameReceived(pj::MediaFrame& frame) override;
    void onFrameRequested(pj::MediaFrame& frame) override;

    // Echo-canceller lifecycle. Owned here (both echo playback/capture calls
    // live in this port) but driven by TeaportCall: startAec() when media goes
    // active, stopAec() on disconnect. Both are safe to call more than once.
    void startAec();  // create pool + echo canceller (no-op if aec disabled)
    void stopAec();   // destroy echo canceller + release its pool

    // Diagnostic capture (no-op unless config.captureDir is set). Opens the
    // pre/post-EC files for this call; driven by TeaportCall like the AEC.
    void startCapture(const std::string& callId);
    void stopCapture();

    // Whether what is played now is sent to the caller: not while the call is on hold.
    // Until it is, the brain's audio waits, and so do the marks in it.
    void setSending(bool sending) { sending_.store(sending, std::memory_order_relaxed); }

private:
    Gateway&            gw_;
    const uint32_t      stream_;  // the call's, in every frame to and from the brain
    std::atomic<bool>   sending_{false};
    // ec_/ecPool_ are touched from TWO threads: pjmedia's media clock thread runs
    // onFrameReceived/onFrameRequested every 20 ms, while startAec/stopAec run on
    // whichever thread pjsua delivers the call state on -- the SIP worker for a
    // remote BYE and for the brain's call.hangup (pjsua_call_hangup reports
    // DISCONNECTED synchronously; never the UDS thread), main at
    // shutdown. Without this lock the clock thread could test `ec_`, be preempted
    // while stopAec() destroyed the canceller and released its pool, and then
    // dereference freed memory. It is a sub-millisecond window per 20 ms tick, so it
    // shows as a rare crash at the end of a call (test/run_teardown_stress.sh).
    //
    // Held across the pjmedia_echo_* calls themselves, so stopAec() blocks until an
    // in-flight frame finishes rather than pulling the pool out from under it. The cost
    // on the media path is one uncontended lock per frame beside DSP that already costs
    // far more, and contention happens only at start/stop.
    std::mutex          ecMtx_;
    pjmedia_echo_state* ec_     = nullptr;  // NULL => cancellation is off; guarded by ecMtx_
    pj_pool_t*          ecPool_ = nullptr;  // pool backing ec_;             guarded by ecMtx_

    // --- Diagnostic pre/post-EC capture (config: capture_dir) ---------------
    // The SAME caller frame written before and after pjmedia_echo_capture,
    // sample-aligned, so the canceller's effect on echo and on the caller is a
    // measured A/B rather than an offline proxy. `capturing_` is an atomic fast
    // path so a call with capture OFF (the default) pays nothing. The files are
    // opened/closed on the call-state thread (start/stopCapture) and written on
    // the media clock thread (onFrameReceived), so capMtx_ guards their
    // lifecycle against the per-frame writes -- the same hazard ecMtx_ guards
    // for the canceller. capMtx_ and ecMtx_ are never held at the same time
    // (onFrameReceived drops one before taking the other, and start/stop take
    // them in turn), so there is no lock order to keep. Keep it that way.
    // botSpeaking_ is set from onFrameRequested (playout had bot audio this
    // frame) and read from onFrameReceived to mark bot-playout spans.
    void stopCaptureLocked();  // capMtx_ held by caller

    std::mutex        capMtx_;
    std::atomic<bool> capturing_{false};
    std::atomic<bool> botSpeaking_{false};
    std::FILE*        capPre_    = nullptr;  // pre-EC caller,  raw s16le 16k mono
    std::FILE*        capPost_   = nullptr;  // post-EC caller, raw s16le 16k mono
    std::FILE*        capMarks_  = nullptr;  // "<sampleoffset> BOT_START|BOT_STOP"
    unsigned long     capSamples_ = 0;       // samples written to capPre_
    bool              capLastBot_ = false;   // last bot-speaking state marked
};

class TeaportCall : public pj::Call {
public:
    TeaportCall(Gateway& gw, pj::Account& acc, int callId = PJSUA_INVALID_ID);
    ~TeaportCall() override;

    void onCallState(pj::OnCallStateParam& prm) override;
    void onCallMediaState(pj::OnCallMediaStateParam& prm) override;
    void onDtmfDigit(pj::OnDtmfDigitParam& prm) override;
    // Puts the RTP source filter (rtp_source.h) on each media transport pjsua opens for the
    // call, before the SDP answer. SIP worker.
    void onCreateMediaTransport(pj::OnCreateMediaTransportParam& prm) override;
    // Refuse a transfer. Backstops only: the transfer refusal module
    // (transfer_refusal.h) answers every REFER and every INVITE with Replaces before
    // pjsua's call layer sees it, so these never run while it is installed.
    void onCallTransferRequest(pj::OnCallTransferRequestParam& prm) override;
    void onCallReplaceRequest(pj::OnCallReplaceRequestParam& prm) override;

    // On the SIP worker (or main at teardown), never the brain-socket thread: see
    // answerCall.
    enum class Act {
        Done,    // pjsua has done it (or the call was answered already)
        Ended,   // nothing done: the call has ended, or left its pjsua slot
        Failed,  // pjsua refused; logged
    };
    Act answerCall();  // 200 OK
    void ringCall();    // 180 Ringing (auto_answer=false: the brain answers later)
    // `code` (603) if not answered yet, BYE if up.
    Act hangupCall(pjsip_status_code code = PJSIP_SC_DECLINE);
    // Hangs the call up if it has reached one of the config's limits (ring_timeout,
    // media_timeout, max_call_time). SIP worker, once a second (Gateway::runLimits).
    void checkLimits();

    const std::string& callId() const { return callId_; }
    // The number of its audio stream, set once from onIncomingCall, before any media.
    void setStream(uint32_t stream) { stream_ = stream; }
    // Set once from onIncomingCall, so the call has its id even if the first
    // onCallState cannot read it (see the getInfo failure path there).
    void setCallId(const std::string& callId) { if (callId_.empty()) callId_ = callId; }
    bool disconnected() const { return disconnected_; }
    // False once pjsua's call slot getId() can belong to another call. pjsua2 never
    // resets getId() when a call ends, and pjsua hands the freed slot to a later INVITE
    // (round-robin over its kCallSlots slots, one for each INVITE that the INVITE screen
    // lets through; a held brain control can keep a call past its slot's reuse). What
    // makes the test sound: every slot allocation runs reset_call(), which zeroes the
    // slot's user data, under PJSUA_LOCK (pjsua_call.c: pjsua_call_on_incoming, and
    // pjsua_call_make_call), and the user data is set to this call only by our own
    // pj::Call constructor. So a slot reused by another call never still points here:
    // when this is true, the slot is ours, or freed and not reused yet. pjsua2 also
    // clears the user data when it reports DISCONNECTED, but only if pjsua_call_get_info
    // succeeds there (pjsua2 call.cpp, processStateChange), so this is not a "has
    // ended" test: a freed slot with stale user data reads as ours, which is harmless
    // (~Call then sets NULL on a free slot, and isActive() is false). Reads pjsua's call
    // table without its lock, like isActive(): only on the SIP worker (which runs the
    // brain's controls) or at teardown (see ~TeaportCall), never from the
    // brain-socket thread.
    bool ownsSlot() const;

private:
    // Points this pj::Call at no slot, so ~Call leaves pjsua's call table alone. Only
    // from ~TeaportCall; see there.
    void detachFromSlot();
    // Whether the caller's end has shown itself since the last time this was asked: an RTP
    // packet, or an RTCP report. True while the call is on hold, when none need come.
    bool mediaHeard();
    // Whether another DTMF digit may go to the brain and the log now. A caller can send
    // digits as fast as it can send RTP packets. Any thread.
    bool admitDtmf();
    static constexpr double kDtmfBurst = 40, kDtmfPerSecond = 10;

    using Clock = std::chrono::steady_clock;
    Gateway&                 gw_;
    std::unique_ptr<TapPort> tap_;
    std::string              callId_;
    uint32_t                 stream_ = 0;
    bool                     answered_ = false;  // 200 sent (answerCall's threads only)
    // For checkLimits; SIP worker only.
    const Clock::time_point  arrivedAt_ = Clock::now();
    Clock::time_point        answeredAt_;
    Clock::time_point        heardAt_;           // the answer, then the last mediaHeard()
    unsigned                 heardCount_ = 0;    // packets and reports, at the last look
    // For admitDtmf: digits come on pjmedia's worker (RTP) and on the SIP worker (INFO).
    std::mutex               dtmfMtx_;
    double                   dtmfTokens_ = kDtmfBurst;
    Clock::time_point        dtmfAt_ = arrivedAt_;
    unsigned long            dtmfDropped_ = 0;
    // Set on whichever thread reports DISCONNECTED (the SIP worker, which also runs a
    // brain's hangup, or main at shutdown); read on the SIP worker (the reaper, a brain
    // control's check in answerCall/hangupCall) and by Gateway::callFor's early out on
    // the UDS thread.
    std::atomic<bool>        disconnected_{false};
};

class TeaportAccount : public pj::Account {
public:
    explicit TeaportAccount(Gateway& gw) : gw_(gw) {}
    // Removes the account from pjsua (Account::shutdown) BEFORE touching calls_; see
    // the note on calls_.
    ~TeaportAccount() override;

    void onRegState(pj::OnRegStateParam& prm) override;
    // Once the gateway is stopping (Gateway::stopping), refuses the call with 503
    // instead of accepting one that shutdown is about to tear down.
    void onIncomingCall(pj::OnIncomingCallParam& iprm) override;
    // Every 401/407 to a request of this account's: a REGISTER's is left
    // to pjsua; anything else is answered only when the challenged request went to a
    // trunk address (TrunkAuth::onChallenge). SIP worker, or main inside
    // pjsua_destroy; pjsua no longer asks once the account is gone (trunk_auth.h).
    void onAuthChallenge(pj::OnAuthChallengeParam& prm) override;

private:
    void reapFinishedCalls();
    void refuseWhileStopping(int callId);
    void refuseBusy(int callId);  // 486: a second INVITE while a call is in progress

    Gateway&                  gw_;
    // Every call this account accepted, dropped once it has disconnected (reaped when
    // the next call arrives) or at destruction. The vector holds one reference per call;
    // a brain control (from its lookup on the UDS thread until it has run on the SIP
    // worker) may hold another, and
    // then the call is deleted at the next reap (or at shutdown) instead
    // (see Gateway::activeCall). No lock on the vector itself,
    // because only two places touch it and pjsua's own lock orders them:
    //   * onIncomingCall (and the reaper inside it), on pjsua's SIP worker thread.
    //     pjsua runs it inside pjsua_call_on_incoming, which holds PJSUA_LOCK across
    //     the callback (pjsua_call.c).
    //   * ~TeaportAccount, on the main thread at shutdown. It calls shutdown() first,
    //     and pjsua_acc_del() takes that same PJSUA_LOCK: it waits out an
    //     onIncomingCall in progress, and once the account is gone pjsua has no
    //     account to offer an INVITE to (it answers 480 itself), so none can start.
    // The calls in it are another matter: shutdown() does not wait for the rest of
    // pjsua_call_on_incoming, nor for a call's own callbacks (onCallState runs without
    // PJSUA_LOCK). The destructor hangs up every call still active before deleting
    // any, which waits for those; see ~TeaportAccount.
    // Not before shutdown(): the destructor used to walk calls_ with the account still
    // live, and an INVITE landing in that window reaped and appended to the vector from the
    // SIP worker at the same time (ASan: heap-use-after-free in reapFinishedCalls).
    std::vector<std::shared_ptr<TeaportCall>> calls_;
};

}  // namespace teaport
