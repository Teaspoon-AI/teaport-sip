// SPDX-License-Identifier: GPL-2.0-or-later
//
// Gateway: owns the PJSUA2 Endpoint, the local account, the UNIX-socket server
// to the brain, and the MediaBridge that shuttles decoded PCM between the SIP
// media thread and the brain.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <pjsua2.hpp>

#include "config.h"
#include "invite_screen.h"
#include "ipc/uds_server.h"
#include "playout.h"
#include "registrar_failover.h"
#include "source_allowlist.h"
#include "test_hooks.h"
#include "trunk_auth.h"

namespace teaport {

class TeaportCall;

// The caller's audio on its way to the brain: at most `maxFrames` frames, oldest dropped.
class CaptureQueue {
public:
    struct Frame {
        uint32_t             stream;
        std::vector<uint8_t> pcm;
    };
    explicit CaptureQueue(size_t maxFrames) : maxFrames_(maxFrames) {}

    void push(uint32_t stream, const uint8_t* data, size_t len) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (q_.size() >= maxFrames_) q_.pop_front();
        q_.push_back(Frame{stream, std::vector<uint8_t>(data, data + len)});
    }
    bool pop(Frame& out) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (q_.empty()) return false;
        out = std::move(q_.front());
        q_.pop_front();
        return true;
    }
    // Returns how many frames were dropped.
    size_t clear() {
        std::lock_guard<std::mutex> lk(mtx_);
        return std::exchange(q_, {}).size();
    }
    bool empty() {
        std::lock_guard<std::mutex> lk(mtx_);
        return q_.empty();
    }

private:
    std::mutex        mtx_;
    std::deque<Frame> q_;
    size_t            maxFrames_;
};

// Bridges audio between the media thread (via the call's AudioMediaPort) and
// the brain socket. Capture path (caller -> brain) is decoupled by a writer
// thread so a slow brain never blocks the media clock. Playout path
// (brain -> caller) is a buffer drained by the media thread (playout.h).
class MediaBridge {
public:
    explicit MediaBridge(UdsServer& uds);
    ~MediaBridge();

    void start();
    void stop();

    // Called from the media (conference-bridge) thread.
    void pushCapture(uint32_t stream, const uint8_t* pcm, size_t len);  // caller -> brain
    size_t popPlayout(uint32_t stream, uint8_t* out, size_t cap);       // brain -> caller

    // Called from the UDS reader thread.
    void pushPlayout(uint32_t stream, const uint8_t* pcm, size_t len);
    void mark(uint32_t stream, const std::string& name);
    void clearPlayout(uint32_t stream);

    void beginCall(uint32_t stream, const std::string& callId) { playout_.begin(stream, callId); }
    void endCall(uint32_t stream) { playout_.end(stream); }

    // Forget what is queued either way: every brain connect and disconnect. Returns how
    // many 20 ms frames that was.
    struct Flushed { size_t capture, playout; };
    Flushed reset();

private:
    void writerLoop();

    UdsServer&              uds_;
    CaptureQueue            captureQ_;
    Playout                 playout_;
    // What the brain has been told once (UDS reader thread only).
    bool                    wrongTold_ = false;  // told of audio for stream wrongStream_
    uint32_t                wrongStream_ = 0;
    bool                    fullTold_ = false;
    std::thread             writer_;
    std::atomic<bool>       running_{false};
    void wakeWriter();

    std::mutex              cvMtx_;
    std::condition_variable cv_;
};

// Custom PJSUA2 Endpoint (hook point for credential-auth callbacks etc.).
class TeaportEndpoint : public pj::Endpoint {
public:
    TeaportEndpoint() = default;
};

class Gateway {
public:
    explicit Gateway(const Config& cfg);
    ~Gateway();

    // Bring up PJSUA2 + IPC and block until stop() is requested.
    int run();
    void requestStop() { stopFlag_.store(true); }
    // True from the stop request on (a signal handler sets it): new calls are refused
    // 503 from then (by the INVITE screen).
    bool stopping() const { return stopFlag_.load(); }
    // A call is ringing or up, so a new INVITE is refused 486 (one call at a time). Called
    // on the SIP worker, which is what makes the pjsua call-table reads in it sound (see
    // TeaportCall::ownsSlot): from the INVITE screen, before pjsua sees
    // the INVITE, and from TeaportAccount::onIncomingCall, the backstop.
    bool lineBusy();
    // TEAPORT_SIP_TEST_REFUSE_LATE (test_hooks.h): the INVITE screen leaves the busy and
    // stopping refusals to TeaportAccount::onIncomingCall.
    bool testRefuseLate() const { return hooks_.refuseLate > 0; }
    // TEAPORT_SIP_TEST_STATE_DELAY_MS (test_hooks.h): from TeaportCall::onCallState,
    // and from ~TeaportAccount before it touches its calls. No-ops without the hook.
    void testHookCallState();
    void testHookTeardown();
    // TEAPORT_SIP_TEST_CONTROL_DELAY_MS / _DISCONNECT_DELAY_MS (test_hooks.h): from the
    // brain-control lookup on the brain-socket thread, and from
    // TeaportCall::onCallState(DISCONNECTED) inside a brain's hangup (on the SIP worker).
    // No-ops without the hook.
    void testHookControl(const std::string& type);
    void testHookDisconnect();
    // TEAPORT_SIP_TEST_CONTROL_ACT_DELAY_MS (test_hooks.h): from TeaportCall::answerCall /
    // hangupCall, between the check that the call has not ended and the act, when they
    // run for a brain control (on the SIP worker). With TEAPORT_SIP_TEST_FAIL_CONTROL it
    // throws pj::Error, as the act can. A no-op without the hooks.
    void testHookControlAct(const char* type);

    // At shutdown, how long Gateway::run waits for the BYEs of the calls it hung up to be
    // answered before it removes the account (waitForHangups).
    static constexpr int kShutdownByeWaitMs = 3000;

    // --- accessors used by the account/call objects ---
    const Config& config() const { return cfg_; }
    MediaBridge&  bridge() { return bridge_; }
    UdsServer&    uds() { return uds_; }
    RegistrarFailover& registrarFailover() { return regFailover_; }
    TrunkAuth&    trunkAuth() { return trunkAuth_; }

    // Active-call tracking (one call at a time).
    //
    // Calls are shared-owned: TeaportAccount::calls_ holds one
    // reference per call, the active-call slot here another, and any thread that uses
    // a call it got from activeCall() or callFor() holds its own for as long as it uses
    // it. So no thread can lose a call it is using, whatever the SIP worker does
    // meanwhile. The last reference does not delete the call, though: it retires it
    // (retireCall), and the call is deleted by deleteRetiredCalls(), which runs only
    // where calls were always deleted: the account's reaper on the SIP worker, and main
    // at shutdown. A brain control (looked up on the UDS thread, queued, run on the SIP
    // worker) can therefore keep a call alive but never deletes one. That matters
    // because ~Call writes pjsua's call table without pjsua's lock
    // (pjsua_call_set_user_data), which the reaper orders against the SIP worker simply
    // by running on it. activeMtx_ and retiredMtx_ are leaf locks: held only to copy or
    // swap a pointer, never across anything else.
    void setActiveCall(std::shared_ptr<TeaportCall> c);
    std::shared_ptr<TeaportCall> activeCall();
    // Empties the active-call slot if it still holds `c` (a call that has ended); a
    // newer call that has replaced it stays.
    void clearActiveCall(const TeaportCall* c);
    // The active call, if a brain's call.answer / call.hangup names it (`id`) and it
    // has not ended. The caller holds the call alive for as long as it keeps the result.
    std::shared_ptr<TeaportCall> callFor(const std::string& id, const std::string& type);
    // The deleter of every call's shared_ptr: queues the call for deleteRetiredCalls().
    void retireCall(TeaportCall* c);
    // Deletes the retired calls. Only from the SIP worker (TeaportAccount's reaper) or
    // from main at shutdown; see above.
    void deleteRetiredCalls();

    // Brain controls run on the SIP worker. The brain-socket thread
    // looks up the call a call.answer / call.hangup is for (callFor) and queues the
    // control with a reference to that call; the SIP worker checks that the call has not
    // ended and has pjsua act on its slot. pjsua hands a freed slot to the next INVITE,
    // round-robin, and it allocates slots only while handling an incoming INVITE, on the
    // SIP worker; so on that thread nothing can give the call's slot to a newer call
    // between the check and the act. On the brain-socket thread an INVITE could (the
    // control then answered or 603'd a caller the brain never chose).
    //
    // How it gets there: a 0 ms pjsua timer per control (pjsua_schedule_timer2), which
    // the SIP worker runs from the same pjsua_handle_events loop that reads SIP
    // messages. That needs exactly one thread polling pjsua, the worker: run() sets
    // threadCnt = 1, and see runControls for what else can poll. The controls wait in
    // controls_, in order, and whichever timer fires first runs every control queued
    // so far; the timers carry no control of their own, so one that fires late, or never
    // (pjsua destroys its timer heap with pending entries in it), owns nothing.
    //
    // queueControl: brain-socket thread. Refused (logged) once the gateway is stopping.
    void queueControl(const std::string& type, std::shared_ptr<TeaportCall> call);
    // SIP worker, from onIncomingCall: remembers the thread that handles INVITEs, which
    // runControls checks it runs on (a loud log, once, if not).
    void noteSipThread();
    // main, at teardown, before the account and its calls go: drops the controls still
    // queued (logged), refuses later ones, and waits for one the SIP worker is running.
    // After it, no brain control and no limit runs, and timers still pending find nothing
    // to do.
    void closeControls();

    // Control messages -> brain. call.incoming and call.state also record the
    // call they describe, which is what a reconnecting brain is replayed from
    // (onBrainConnected); both hold ctlMtx_ across record + send, so every event
    // lands either in a replay or on the wire after it, never both and never
    // neither.
    // Returns the number of the call's audio stream, which is ready for the brain's audio
    // by the time the brain hears of the call.
    uint32_t sendCallIncoming(const std::string& callId, const std::string& from,
                              const std::string& to);
    void sendCallState(const std::string& callId, const std::string& state);
    void sendDtmf(const std::string& callId, const std::string& digit);

    // The gateway lost track of `callId` (pjsua could not report its state), so a
    // brain that connects later must not be replayed it: a phantom call would hold
    // the brain's session, and the engine's STT slot, with no `disconnected` ever
    // coming to release them.
    void forgetCall(const std::string& callId);

private:
    // What a freshly connected brain needs to build a session for the call in
    // progress: the facts call.incoming carried plus the latest call.state.
    // Guarded by ctlMtx_. callId empty == no call to replay.
    //
    // Cleared by the call's `disconnected`, which pjsua reports as soon as a hangup
    // is issued (its "immediate hangup": DISCONNECTED is delivered inside
    // pjsua_call_hangup, before the BYE is even sent, and nothing after it), so
    // there is no window in which a call the gateway is hanging up still looks
    // replayable.
    struct CallRecord {
        std::string callId;
        std::string from;
        std::string to;
        uint32_t stream = 0;
        // The last call.state actually sent for this call; empty until pjsua reports
        // the first one. The replay sends call.state only when this is set, so a
        // state is never replayed ahead of its own live delivery (which would reach
        // the brain twice).
        std::string state;
    };

    std::string helloJson() const;
    // Runs on the UDS server thread for every brain connect. See docs/PROTOCOL.md,
    // "Brain (re)connect".
    void onBrainConnected();
    void onBrainDisconnected();
    void onBrainControl(const std::string& json);

    struct Control {
        std::string                  type;  // "call.answer" or "call.hangup"
        std::shared_ptr<TeaportCall> call;  // holds the call until the control has run
    };
    // pjsua timer callback (SIP worker): runs the queued controls. `gw` is the Gateway,
    // which outlives pjsua (run() destroys pjsua before it returns).
    static void onControlTimer(void* gw);
    static void onWatchdogTimer(void* gw);
    unsigned    watchdogMs_ = 0;  // how often to tell systemd; 0: not asked to
    void runControls();
    // The call limits run on the SIP worker too: a timer that comes round every second looks
    // at the active call (runLimits). It holds no call, so a call that ends, is deleted or
    // gives its slot to a newer one leaves nothing pending behind it.
    static void onLimitTimer(void* gw);
    void scheduleLimits();
    void runLimits();
    // From run() at shutdown, after hangupAllCalls (main thread).
    void waitForHangups();

    Config                    cfg_;

    // Orders the brain-bound control stream. Taken by whichever thread runs a PJSUA
    // call callback (sendCallIncoming/sendCallState/forgetCall: pjsua's worker, which
    // also runs the brain's call.answer/call.hangup, or main at shutdown) and by
    // the UDS server thread (onBrainConnected, the disconnect callback); never held
    // while calling into PJSUA, and never taken by the media clock or bridge writer
    // threads. Lock order: pjsua's own locks, then ctlMtx_, then the bridge's queue
    // locks or the UdsServer's send lock.
    //
    // Declared BEFORE uds_ so it outlives it: members are destroyed in reverse, and
    // ~UdsServer joins the server thread, whose disconnect callback takes this lock.
    std::mutex                ctlMtx_;
    CallRecord                call_;   // guarded by ctlMtx_
    uint32_t                  lastStream_ = 0;  // guarded by ctlMtx_
    TestHooks                 hooks_;  // failHandshakeFrame guarded by ctlMtx_

    // The call registry (see activeCall). Declared before uds_ and account_ so that it
    // outlives both: ~TeaportAccount, which runs from ~Gateway on run()'s error path,
    // calls setActiveCall and deleteRetiredCalls. And retired_ before activeCall_, so
    // that it outlives it: releasing a call retires it.
    std::mutex                                retiredMtx_;
    std::vector<std::unique_ptr<TeaportCall>> retired_;     // guarded by retiredMtx_
    std::mutex                                activeMtx_;
    std::shared_ptr<TeaportCall>              activeCall_;  // guarded by activeMtx_

    // Brain controls waiting for the SIP worker (see queueControl). Declared after the
    // call registry: a queued control holds a call, and releasing it retires the call.
    // controlMtx_ is held only to queue, take or drop controls and to schedule the timer
    // (pjsua's timer locks, which the timer callback does not hold while it runs us);
    // never across a control. controlRunMtx_ is held by the SIP worker while it runs
    // controls or limits, so closeControls can wait one out; nothing else is held when it is
    // taken.
    std::mutex                                controlMtx_;
    std::deque<Control>                       controls_;          // guarded by controlMtx_
    bool                                      controlsClosed_ = false;  // controlMtx_
    std::mutex                                controlRunMtx_;
    std::atomic<pj_thread_t*>                 sipThread_{nullptr};  // see noteSipThread
    std::atomic<bool>                         threadWarned_{false};

    // Before ep_, so that it outlives pjsua: its module and timer call into it until
    // libDestroy() (which run() always calls before it returns).
    InviteScreen              screen_{*this};
    // The same goes for the source allowlist, whose module, timer and
    // resolver hook (through regFailover_) call into it until libDestroy().
    SourceAllowlist           allow_;
    // The trunk credentials guard: its module and its log timer call into
    // it until libDestroy(), and it asks allow_ which addresses are the trunk's.
    TrunkAuth                 trunkAuth_{allow_};
    TeaportEndpoint           ep_;
    UdsServer                 uds_;
    MediaBridge               bridge_;
    RegistrarFailover         regFailover_;
    std::unique_ptr<pj::Account> account_;
    std::atomic<bool>         stopFlag_{false};
    std::atomic<bool>         stateHookFired_{false};
};

}  // namespace teaport
