// SPDX-License-Identifier: GPL-2.0-or-later
#include "gateway.h"

#include <chrono>
#include <cstdio>
#include <thread>

#include "call.h"
#include "ipc/json_util.h"
#include "ipc/protocol.h"
#include "log_text.h"
#include "sdnotify.h"
#include "transfer_refusal.h"

// Brain controls run on pjsua's timer, and they are serialized with SIP message handling
// only if the same, single worker thread polls both (see Gateway::queueControl).
#if PJSUA_SEPARATE_WORKER_FOR_TIMER
#error "brain controls need pjsua timers on the SIP worker that handles INVITEs"
#endif

namespace teaport {

namespace {
// True on the SIP worker while it runs brain controls (Gateway::runControls), so also in
// the DISCONNECTED callback that pjsua runs synchronously inside a brain's hangup. Only
// the test hooks read it: TEAPORT_SIP_TEST_DISCONNECT_DELAY_MS (testHookDisconnect), to
// hold only that callback, and TEAPORT_SIP_TEST_CONTROL_ACT_DELAY_MS
// (testHookControlAct), to hold only a brain's answer or hangup, not the gateway's own.
thread_local bool tlBrainControl = false;

// Sets tlBrainControl for a scope, and clears it however the scope is left.
struct BrainControlScope {
    BrainControlScope() { tlBrainControl = true; }
    ~BrainControlScope() { tlBrainControl = false; }
    BrainControlScope(const BrainControlScope&) = delete;
    BrainControlScope& operator=(const BrainControlScope&) = delete;
};

// pjsua's own log: to stdout as before, but as logEntry shows it.
class PjsuaLog : public pj::LogWriter {
public:
    void write(const pj::LogEntry& e) override {
        const std::string s = logEntry(e.msg);
        fwrite(s.data(), 1, s.size(), stdout);
        fflush(stdout);
    }
};

// How often the active call is held against its limits (Gateway::runLimits).
constexpr unsigned kLimitCheckMs = 1000;

// True while this thread is inside Gateway::runControls or runLimits. pjsua can poll its
// events from inside its own calls (see runControls); a timer that fires there, nested in
// a control's act or a limit's hangup, must run neither again on the same thread.
thread_local bool tlRunningControls = false;

struct RunningControlsScope {
    RunningControlsScope() { tlRunningControls = true; }
    ~RunningControlsScope() { tlRunningControls = false; }
    RunningControlsScope(const RunningControlsScope&) = delete;
    RunningControlsScope& operator=(const RunningControlsScope&) = delete;
};
}  // namespace

// ---------------------------------------------------------------------------
// MediaBridge
// ---------------------------------------------------------------------------

MediaBridge::MediaBridge(UdsServer& uds)
    : uds_(uds),
      captureQ_(/*maxFrames=*/50),   // ~1 s
      playout_(MAX_PLAYOUT_BYTES) {}

MediaBridge::~MediaBridge() { stop(); }

void MediaBridge::start() {
    if (running_.exchange(true)) return;
    writer_ = std::thread(&MediaBridge::writerLoop, this);
}

void MediaBridge::stop() {
    if (!running_.exchange(false)) return;
    wakeWriter();
    if (writer_.joinable()) writer_.join();
}

void MediaBridge::wakeWriter() {
    // Call it after the change the writer is to see. The lock waits out a writer that has
    // looked and is not asleep yet, which would miss the notification.
    { std::lock_guard<std::mutex> lk(cvMtx_); }
    cv_.notify_one();
}

void MediaBridge::pushCapture(uint32_t stream, const uint8_t* pcm, size_t len) {
    captureQ_.push(stream, pcm, len);
    wakeWriter();
}

size_t MediaBridge::popPlayout(uint32_t stream, uint8_t* out, size_t cap) {
    return playout_.pop(stream, out, cap);
}

void MediaBridge::pushPlayout(uint32_t stream, const uint8_t* pcm, size_t len) {
    switch (playout_.push(stream, pcm, len)) {
        case Playout::Push::Ok:
            fullTold_ = false;
            break;
        case Playout::Push::WrongStream:
            // Ordinary just after a call has ended, so once for each stream.
            if (wrongTold_ && stream == wrongStream_) break;
            wrongTold_ = true;
            wrongStream_ = stream;
            uds_.sendError("wrong_stream", "audio for stream " + std::to_string(stream) +
                                               ", which is not the call's; dropped");
            break;
        case Playout::Push::Full:
            if (fullTold_) break;
            fullTold_ = true;
            uds_.sendError("audio_full", "more than 60 s of audio is waiting to be played; "
                                         "dropped what came after");
            break;
    }
}

void MediaBridge::mark(uint32_t stream, const std::string& name) {
    switch (playout_.mark(stream, name)) {
        case Playout::Mark::Ok:          wakeWriter(); break;
        case Playout::Mark::WrongStream: break;  // the call ended just now
        case Playout::Mark::Full:
            uds_.sendError("too_many_marks", "100 marks are waiting; ignored '" + name + "'");
            break;
    }
}

void MediaBridge::clearPlayout(uint32_t stream) {
    playout_.clear(stream);
    fullTold_ = false;
    wakeWriter();
}

MediaBridge::Flushed MediaBridge::reset() {
    wrongTold_ = fullTold_ = false;  // the next brain has not been told
    Flushed f;
    f.capture = captureQ_.clear();
    f.playout = (playout_.drop() + BYTES_PER_FRAME - 1) / BYTES_PER_FRAME;
    return f;
}

void MediaBridge::writerLoop() {
    CaptureQueue::Frame frame;
    while (running_.load()) {
        {
            std::unique_lock<std::mutex> lk(cvMtx_);
            cv_.wait_for(lk, std::chrono::milliseconds(50), [this] {
                return !running_.load() || !captureQ_.empty() || playout_.hasNotices();
            });
        }
        for (const Playout::Notice& n : playout_.takeNotices())
            uds_.sendControl("{\"type\":\"audio.mark\",\"call_id\":\"" + json::escape(n.callId) +
                             "\",\"name\":\"" + json::escape(n.name) + "\",\"cleared\":" +
                             (n.cleared ? "true}" : "false}"));
        while (uds_.roomForAudio() && captureQ_.pop(frame))
            uds_.sendAudioIn(frame.stream, frame.pcm.data(), frame.pcm.size());
        // A brain that is behind: what comes meanwhile waits here, the last second of it.
        if (!captureQ_.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// ---------------------------------------------------------------------------
// Gateway
// ---------------------------------------------------------------------------

Gateway::Gateway(const Config& cfg)
    : cfg_(cfg), hooks_(TestHooks::fromEnv()), bridge_(uds_) {}

Gateway::~Gateway() {}

namespace {

std::string callIncomingJson(const std::string& callId, const std::string& from,
                             const std::string& to, uint32_t stream, bool replay) {
    return "{\"type\":\"call.incoming\",\"call_id\":\"" + json::escape(callId) +
           "\",\"stream\":" + std::to_string(stream) + ",\"from\":\"" +
           json::escape(from, MAX_PARTY_BYTES) + "\",\"to\":\"" +
           json::escape(to, MAX_PARTY_BYTES) + "\"" + (replay ? ",\"replay\":true" : "") + "}";
}

std::string callStateJson(const std::string& callId, const std::string& state,
                          bool replay) {
    return "{\"type\":\"call.state\",\"call_id\":\"" + json::escape(callId) +
           "\",\"state\":\"" + json::escape(state) + "\"" +
           (replay ? ",\"replay\":true" : "") + "}";
}

}  // namespace

std::string Gateway::helloJson() const {
    // "replay":true advertises that this gateway resynchronizes on connect, so a
    // supervisor can tell whether restarting the brain alone is safe: an older
    // gateway omits it, and a brain restarted under that one strands a live call.
    return "{\"type\":\"hello\",\"proto\":" + std::to_string(PROTO_VERSION) +
           ",\"role\":\"gateway\",\"codec\":\"s16le\",\"rate\":" +
           std::to_string(SAMPLE_RATE_HZ) + ",\"channels\":" +
           std::to_string(CHANNELS) + ",\"ptime_ms\":" + std::to_string(PTIME_MS) +
           ",\"replay\":true}";
}

void Gateway::onBrainConnected() {
    // UDS server thread, with the new connection's stream still closed: nothing any
    // other thread sends can reach this brain until openStream() below. Holding
    // ctlMtx_ across the snapshot, the handshake and the open is what makes the
    // replay exact -- a call.incoming/call.state racing us on a PJSUA thread either
    // updated call_ before we read it (and is replayed) or waits for the lock and
    // goes out live after the open. It is never lost and never sent twice; a
    // duplicate `confirmed` would make the brain tear its fresh pipeline down and
    // build another.
    //
    // Nothing in here calls into PJSUA: call_ is our own record, so the lock is
    // never held against pjsua's. Logging waits until the lock is released.
    MediaBridge::Flushed fl{};
    CallRecord replayed;
    int sent = 0, failedAt = 0;
    {
        std::lock_guard<std::mutex> lk(ctlMtx_);

        // Start the new brain clean. The playout buffer may still hold the tail of the
        // previous brain's speech (the disconnect flush normally got it; this covers
        // the brain that connects first), and the capture queue caller audio nobody consumed.
        // Everything the new brain sends is read on this thread after we return, so
        // the flush cannot eat any of it.
        fl = bridge_.reset();

        auto handshake = [&](const std::string& json) {
            if (failedAt) return;  // a frame is missing already: stop here
            ++sent;
            bool ok;
            if (hooks_.failHandshakeFrame == sent) {
                hooks_.failHandshakeFrame = 0;  // once
                ok = false;
                fprintf(stderr, "[gw] TEST HOOK: dropping handshake frame %d\n", sent);
            } else {
                ok = uds_.sendHandshake(json);
            }
            if (!ok) failedAt = sent;
        };

        handshake(helloJson());
        if (hooks_.handshakeDelayMs)
            std::this_thread::sleep_for(std::chrono::milliseconds(hooks_.handshakeDelayMs));
        if (!call_.callId.empty()) {
            replayed = call_;
            handshake(callIncomingJson(call_.callId, call_.from, call_.to, call_.stream,
                                       /*replay=*/true));
            // Only a state that was actually sent: before pjsua reports the first one
            // there is none, and it will arrive live after the open.
            if (!call_.state.empty())
                handshake(callStateJson(call_.callId, call_.state, /*replay=*/true));
        }

        // A handshake with a frame missing must not be opened: a brain handed hello
        // and call.incoming but no `confirmed` would get audio for a call it never
        // builds a session for -- the very silence the replay exists to end, with no
        // reconnect coming to repair it. Drop the connection instead; the brain sees
        // EOF, reconnects, and gets the whole handshake again from the record.
        if (failedAt)
            uds_.dropClient();
        else
            uds_.openStream();
    }

    std::string what = replayed.callId.empty()
        ? std::string("hello, no call to replay")
        : "hello + replay of call " + logWord(replayed.callId) + " (state=" +
              (replayed.state.empty() ? std::string("none sent yet") : replayed.state) + ")";
    if (failedAt)
        fprintf(stderr,
                "[gw] brain connected: %s -- handshake frame %d NOT delivered; "
                "dropping the connection so the brain reconnects to a complete one\n",
                what.c_str(), failedAt);
    else
        fprintf(stderr, "[gw] brain connected: %s; flushed %zu playout + %zu capture frames\n",
                what.c_str(), fl.playout, fl.capture);
}

void Gateway::onBrainDisconnected() {
    // UDS server thread. Cut off the dead brain's queued speech (up to ~1 s) now, at
    // the moment it died, rather than letting the caller hear its last words after
    // the fact; the connect flush then only has the first connect to cover.
    MediaBridge::Flushed fl = bridge_.reset();
    CallRecord c;
    {
        std::lock_guard<std::mutex> lk(ctlMtx_);
        c = call_;
    }
    if (c.callId.empty())
        fprintf(stderr, "[gw] brain socket closed; flushed %zu playout frames\n",
                fl.playout);
    else
        fprintf(stderr,
                "[gw] brain socket closed mid-call (%s, state=%s); the call stays up and "
                "is replayed to the next brain that connects; flushed %zu playout frames\n",
                logWord(c.callId).c_str(), c.state.empty() ? "none sent yet" : c.state.c_str(),
                fl.playout);
}

uint32_t Gateway::sendCallIncoming(const std::string& callId,
                                   const std::string& from, const std::string& to) {
    uint32_t stream;
    {
        std::lock_guard<std::mutex> lk(ctlMtx_);
        // A new INVITE replaces the record, the same way it replaces activeCall_:
        // there is one active call. No state yet: pjsua reports the
        // call's first state (incoming) itself, right after this, and sendCallState
        // records it when it does.
        if (++lastStream_ == 0) ++lastStream_;  // 0 is no stream
        stream = lastStream_;
        call_ = CallRecord{callId, from, to, stream, std::string()};
        bridge_.beginCall(stream, callId);
        uds_.sendControl(callIncomingJson(callId, from, to, stream, /*replay=*/false));
    }
    if (hooks_.incomingDelayMs)
        std::this_thread::sleep_for(std::chrono::milliseconds(hooks_.incomingDelayMs));
    return stream;
}

void Gateway::sendCallState(const std::string& callId,
                            const std::string& state) {
    std::lock_guard<std::mutex> lk(ctlMtx_);
    if (!callId.empty() && callId == call_.callId) {
        if (state == "disconnected")
            call_ = CallRecord{};  // nothing left to replay
        else
            call_.state = state;
    }
    uds_.sendControl(callStateJson(callId, state, /*replay=*/false));
}

void Gateway::forgetCall(const std::string& callId) {
    bool forgot = false;
    {
        std::lock_guard<std::mutex> lk(ctlMtx_);
        if (!callId.empty() && callId == call_.callId) {
            call_ = CallRecord{};
            forgot = true;
        }
    }
    if (forgot)
        fprintf(stderr, "[gw] call %s: state unknown, so it will not be replayed to a "
                        "brain that connects later\n", logWord(callId).c_str());
}

void Gateway::waitForHangups() {
    // pjsua frees a call's slot only when its
    // INVITE session is disconnected, i.e. when its BYE got a final response, was refused a
    // challenge, or timed out (pjsua_call.c, pjsua_call_on_state_changed); the
    // DISCONNECTED the brain hears comes earlier, at the hangup. Until the account is
    // removed, a challenge to one of those BYEs reaches TrunkAuth::onChallenge, which
    // answers the trunk's; after it, pjsua answers from the call's dialog,
    // which has no credentials, so a trunk that challenges our BYE would be refused and its
    // leg left up. So wait for them, a little. A far end that never answers costs the wait.
    // Counted with pjsua_enum_calls, which takes pjsua's lock; pjsua_call_get_count reads
    // the counter without it, while the SIP worker writes it.
    auto count = [] {
        pjsua_call_id ids[PJSUA_MAX_CALLS];
        unsigned n = PJSUA_MAX_CALLS;
        return pjsua_enum_calls(ids, &n) == PJ_SUCCESS ? n : 0;
    };
    const int capMs = hooks_.byeWaitMs ? hooks_.byeWaitMs : kShutdownByeWaitMs;
    const auto start = std::chrono::steady_clock::now();
    const unsigned first = count();
    if (!first) return;
    unsigned left = first;
    while ((left = count()) &&
           std::chrono::steady_clock::now() - start < std::chrono::milliseconds(capMs))
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    if (left)
        fprintf(stderr, "[gw] %u of %u calls hung up at shutdown still unanswered after %lld ms; "
                        "removing the account anyway (a challenge to their BYE from now on is "
                        "not answered)\n", left, first, static_cast<long long>(ms));
    else
        fprintf(stderr, "[gw] the BYEs of %u calls hung up at shutdown were answered in %lld ms\n",
                first, static_cast<long long>(ms));
}

void Gateway::testHookCallState() {
    if (!hooks_.stateDelayMs || !stopping() || stateHookFired_.exchange(true)) return;
    fprintf(stderr, "[gw] TEST HOOK: holding a call-state callback for %d ms after the "
                    "stop request\n", hooks_.stateDelayMs);
    std::this_thread::sleep_for(std::chrono::milliseconds(hooks_.stateDelayMs));
}

void Gateway::testHookTeardown() {
    if (!hooks_.stateDelayMs) return;
    int waited = 0;
    while (!stateHookFired_.load() && waited < 1000) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        waited += 10;
    }
    fprintf(stderr, "[gw] TEST HOOK: account teardown waited %d ms for a call-state "
                    "callback (%s)\n", waited, stateHookFired_.load() ? "it is running" : "none came");
}

void Gateway::testHookControl(const std::string& type) {
    if (!hooks_.controlDelayMs) return;
    fprintf(stderr, "[gw] TEST HOOK: holding %s for %d ms with its call looked up\n",
            type.c_str(), hooks_.controlDelayMs);
    std::this_thread::sleep_for(std::chrono::milliseconds(hooks_.controlDelayMs));
    fprintf(stderr, "[gw] TEST HOOK: %s goes on\n", type.c_str());
}

void Gateway::testHookDisconnect() {
    if (!hooks_.disconnectDelayMs || !tlBrainControl) return;
    fprintf(stderr, "[gw] TEST HOOK: holding a brain hangup's DISCONNECTED callback for "
                    "%d ms\n", hooks_.disconnectDelayMs);
    std::this_thread::sleep_for(std::chrono::milliseconds(hooks_.disconnectDelayMs));
    fprintf(stderr, "[gw] TEST HOOK: DISCONNECTED callback goes on\n");
}

void Gateway::testHookControlAct(const char* type) {
    if (!tlBrainControl) return;
    if (hooks_.failControl) {
        hooks_.failControl = 0;  // once
        fprintf(stderr, "[gw] TEST HOOK: failing %s\n", type);
        throw pj::Error(PJ_EUNKNOWN, type, "test hook", __FILE__, __LINE__);
    }
    if (!hooks_.controlActDelayMs) return;
    fprintf(stderr, "[gw] TEST HOOK: holding %s for %d ms between its check and the act\n",
            type, hooks_.controlActDelayMs);
    std::this_thread::sleep_for(std::chrono::milliseconds(hooks_.controlActDelayMs));
    fprintf(stderr, "[gw] TEST HOOK: %s acts now\n", type);
}

void Gateway::sendDtmf(const std::string& callId, const std::string& digit) {
    // Not state: never replayed, so no need to order it against a replay. The
    // stream gate alone keeps it from reaching a new brain before hello.
    std::string j = "{\"type\":\"dtmf\",\"call_id\":\"" + json::escape(callId) +
                    "\",\"digit\":\"" + json::escape(digit) + "\"}";
    uds_.sendControl(j);
}

void Gateway::setActiveCall(std::shared_ptr<TeaportCall> c) {
    std::shared_ptr<TeaportCall> old;
    {
        std::lock_guard<std::mutex> lk(activeMtx_);
        old.swap(activeCall_);
        activeCall_ = std::move(c);
    }
    // `old` is released outside the lock: if it was the last reference, retiring the
    // call takes retiredMtx_.
}

std::shared_ptr<TeaportCall> Gateway::activeCall() {
    std::lock_guard<std::mutex> lk(activeMtx_);
    return activeCall_;
}

void Gateway::clearActiveCall(const TeaportCall* c) {
    std::shared_ptr<TeaportCall> old;
    {
        std::lock_guard<std::mutex> lk(activeMtx_);
        // Compare and clear under one lock: a new INVITE can make another call active
        // between a separate read and write, and that call must not be cleared.
        if (activeCall_.get() == c) old.swap(activeCall_);
    }
}

void Gateway::retireCall(TeaportCall* c) {
    std::unique_ptr<TeaportCall> owned(c);  // owned from here on, whatever happens below
    std::lock_guard<std::mutex> lk(retiredMtx_);
    retired_.push_back(std::move(owned));
}

void Gateway::deleteRetiredCalls() {
    std::vector<std::unique_ptr<TeaportCall>> doomed;
    {
        std::lock_guard<std::mutex> lk(retiredMtx_);
        doomed.swap(retired_);
    }
    // `doomed` deletes them on the way out, outside the lock: ~TeaportCall calls into
    // pjsua, and a reference dropped in there would retire into retired_ again.
}

bool Gateway::lineBusy() {
    // isActive() too: a call whose INVITE session is gone but whose `disconnected` has not
    // been reported must not turn every later caller away. And ownsSlot() first: once
    // pjsua has let go of the call's slot, isActive() describes whatever call holds that
    // slot now.
    std::shared_ptr<TeaportCall> cur = activeCall();
    return cur && !cur->disconnected() && cur->ownsSlot() && cur->isActive();
}

std::shared_ptr<TeaportCall> Gateway::callFor(const std::string& id, const std::string& type) {
    // The call a call.answer / call.hangup is for: the active one, when the message
    // names it. A call id that is not the active call's is a late message for a call
    // that is gone (a call that rang out, a superseded one): acting on it would answer
    // or hang up whatever call is active now.
    //
    // This runs on the brain-socket thread while the SIP worker ends calls and its
    // reaper drops them. `c` is a reference of our own, so the call cannot be deleted
    // under us however the threads interleave from here on. It can
    // still end, and its slot go to a newer call, before the control acts: which is why
    // the disconnected() check here is only an early out, and the control itself runs on
    // the SIP worker, which checks again (queueControl).
    std::shared_ptr<TeaportCall> c = activeCall();
    if (c) testHookControl(type);  // a no-op unless the test hook is set
    // Compared as the brain was sent it: escape() repairs a Call-ID that is not UTF-8.
    if (!c || id != json::toUtf8(c->callId())) {
        uds_.sendError("no_such_call", type + " for call " + id +
                                           ", which is not the active call: ignored");
        return nullptr;
    }
    if (c->disconnected()) {
        uds_.sendError("no_such_call", type + " for call " + id + ", which has ended: ignored");
        return nullptr;
    }
    return c;
}

void Gateway::onBrainControl(const std::string& json) {
    json::Object msg;
    if (!json::parse(json, msg)) {
        uds_.sendError("bad_message", "not a JSON object: " + json.substr(0, 100));
        return;
    }
    const std::string type = json::getString(msg, "type");
    const std::string id = json::getString(msg, "call_id");
    if (type == "hello") {
        const auto proto = msg.find("proto");
        if (proto != msg.end() && proto->second.text != std::to_string(PROTO_VERSION))
            uds_.sendError("wrong_proto", "the brain speaks protocol " +
                                              proto->second.text.substr(0, 20) + ", this gateway " +
                                              std::to_string(PROTO_VERSION));
        return;
    }
    const bool call = type == "call.answer" || type == "call.hangup";
    const bool audio = type == "audio.clear" || type == "audio.mark";
    if (!call && !audio) {
        uds_.sendError("unknown_type", type.empty() ? "a message without a \"type\""
                                                    : "'" + type.substr(0, 50) + "'");
        return;
    }
    if (id.empty()) {  // never guess: the call that is up now may be another
        uds_.sendError("bad_message", type + " needs a call_id, a string: ignored");
        return;
    }
    fprintf(stderr, "[gw] control <- brain: %s\n", type.c_str());
    if (call) {
        // The call is chosen here, when the control arrives, and the control is bound to
        // it: a newer call that becomes the active one before the control runs is never
        // its target. It runs on the SIP worker (queueControl). The queued control holds
        // the call until then.
        if (std::shared_ptr<TeaportCall> c = callFor(id, type)) queueControl(type, std::move(c));
        return;
    }
    uint32_t stream = 0;
    {
        std::lock_guard<std::mutex> lk(ctlMtx_);
        if (!call_.callId.empty() && id == json::toUtf8(call_.callId)) stream = call_.stream;
    }
    if (!stream) {
        uds_.sendError("no_such_call", type + " for call " + id +
                                           ", which is not the active call: ignored");
    } else if (type == "audio.clear") {
        bridge_.clearPlayout(stream);
    } else {
        const std::string name = json::getString(msg, "name");
        if (name.empty() || name.size() > MAX_MARK_BYTES)
            uds_.sendError("bad_message", "audio.mark needs a name of 1 to " +
                                              std::to_string(MAX_MARK_BYTES) + " bytes: ignored");
        else
            bridge_.mark(stream, name);
    }
}

void Gateway::queueControl(const std::string& type, std::shared_ptr<TeaportCall> call) {
    // Brain-socket thread (registered with pjlib, see run()).
    const std::string id = call->callId();
    const char* refused = nullptr;
    char err[PJ_ERR_MSG_SIZE] = "";
    {
        std::lock_guard<std::mutex> lk(controlMtx_);
        if (controlsClosed_) {
            refused = "the gateway is stopping";
        } else {
            // Scheduled and queued under one lock, so the timer cannot run before the
            // control is there, nor closeControls slip in between.
            pj_status_t st = pjsua_schedule_timer2(&Gateway::onControlTimer, this, 0);
            if (st == PJ_SUCCESS) {
                controls_.push_back(Control{type, std::move(call)});
            } else {
                pj_strerror(st, err, sizeof(err));
                refused = "could not hand it to the SIP worker";
            }
        }
    }
    // A control that was not queued releases its call here, outside controlMtx_.
    if (refused)
        fprintf(stderr, "[gw] %s for call %s: %s%s%s; ignored\n", type.c_str(), logWord(id).c_str(),
                refused, err[0] ? ": " : "", err);
}

void Gateway::onControlTimer(void* gw) {
    static_cast<Gateway*>(gw)->runControls();
}

void Gateway::onWatchdogTimer(void* gw) {
    // On the SIP worker, so that systemd restarts a gateway whose worker hangs.
    auto* self = static_cast<Gateway*>(gw);
    sdNotify("WATCHDOG=1");
    if (!self->stopFlag_.load())
        pjsua_schedule_timer2(&Gateway::onWatchdogTimer, gw, self->watchdogMs_);
}

void Gateway::noteSipThread() {
    pj_thread_t* expected = nullptr;
    sipThread_.compare_exchange_strong(expected, pj_thread_this());
}

void Gateway::runControls() {
    // pjsua's timer callback: on the SIP worker, the one thread that polls pjsua while it
    // runs (run() sets threadCnt = 1). That thread also handles every INVITE, BYE and
    // CANCEL, and pjsua allocates call slots only there (pjsua_call_on_incoming; the
    // gateway makes no outgoing calls), so from the check in answerCall/hangupCall to the
    // pjsua call, no INVITE can take the call's slot. pjsua runs the
    // callback with no lock of its own held (pj_timer_heap_poll releases the heap lock
    // first, pjsua's timer_cb takes its timer mutex only afterwards).
    //
    // pjsua_destroy() also polls, on main, once the worker has stopped; a timer that is
    // still pending then finds the controls closed (closeControls) and returns.
    //
    // Nested polling. With STUN, ICE/TURN media or video on, pjsua runs
    // pjsua_handle_events inside its own calls when the caller is the only worker
    // (pjsua_core.c, pjsua_media.c, pjsua_vid.c).
    // The gateway uses none of them. If one is ever turned on, a control's act can poll:
    // a control timer then fires in here, nested, and must not take controlRunMtx_ again
    // on the thread that holds it (a self-deadlock). It returns at once and leaves the
    // queue to the outer loop below, which runs until the queue is empty, so nothing is
    // stranded. What such polling also breaks, and nothing here can mend, is the serialization itself:
    // an INVITE could then be handled between a control's check and its act.
    if (tlRunningControls) return;
    RunningControlsScope nested;
    std::lock_guard<std::mutex> running(controlRunMtx_);
    BrainControlScope scope;  // for the test hooks only
    for (;;) {
        Control c;
        {
            std::lock_guard<std::mutex> lk(controlMtx_);
            if (controlsClosed_ || controls_.empty()) return;
            c = std::move(controls_.front());
            controls_.pop_front();
        }
        // The build-time #error and threadCnt = 1 should make this impossible; if pjsua's
        // threading ever changes under us, say so loudly (once) rather than act quietly
        // without that guarantee.
        pj_thread_t* sip = sipThread_.load();
        if (sip && sip != pj_thread_this() && !threadWarned_.exchange(true))
            fprintf(stderr, "[gw] WARNING: brain controls are running on pjsua thread '%s', "
                            "but INVITEs were handled on '%s': a control can act on a newer "
                            "call in its call's slot\n",
                    pj_thread_get_name(pj_thread_this()), pj_thread_get_name(sip));
        // Holds the call through the DISCONNECTED callback that pjsua runs synchronously
        // inside a hangup; releasing it afterwards may retire it (deleted by the reaper).
        const TeaportCall::Act act =
            c.type == "call.answer" ? c.call->answerCall() : c.call->hangupCall();
        if (act == TeaportCall::Act::Ended)
            uds_.sendError("no_such_call", c.type + " for call " + c.call->callId() +
                                               ", which has ended: ignored");
        else if (act == TeaportCall::Act::Failed)
            uds_.sendError("call_failed", c.type + " for call " + c.call->callId() +
                                              " failed; the gateway's log says why");
    }
}

void Gateway::onLimitTimer(void* gw) {
    auto* self = static_cast<Gateway*>(gw);
    self->runLimits();
    self->runControls();  // any whose timer fired nested in the hangup (see runControls)
}

void Gateway::scheduleLimits() {
    const pj_status_t st = pjsua_schedule_timer2(&Gateway::onLimitTimer, this, kLimitCheckMs);
    if (st != PJ_SUCCESS)
        fprintf(stderr, "[gw] WARNING: could not schedule the call limits (status=%d): they are "
                        "off until a restart\n", st);
}

void Gateway::runLimits() {
    // SIP worker. The same rules as a brain control (see runControls): one at a time under
    // controlRunMtx_, so that closeControls waits it out, and none after that.
    if (!tlRunningControls) {
        RunningControlsScope nested;
        std::lock_guard<std::mutex> running(controlRunMtx_);
        {
            std::lock_guard<std::mutex> lk(controlMtx_);
            if (controlsClosed_) return;
        }
        // A reference of our own holds the call through the DISCONNECTED callback that pjsua
        // runs inside the hangup.
        if (std::shared_ptr<TeaportCall> c = activeCall()) c->checkLimits();
    }
    scheduleLimits();
}

void Gateway::closeControls() {
    std::deque<Control> dropped;
    {
        std::lock_guard<std::mutex> lk(controlMtx_);
        controlsClosed_ = true;
        dropped.swap(controls_);
    }
    // Wait out a control the SIP worker is running. From here on none runs: the next
    // round of runControls finds the controls closed.
    { std::lock_guard<std::mutex> running(controlRunMtx_); }
    for (const Control& c : dropped)
        fprintf(stderr, "[gw] %s for call %s: the gateway is stopping; dropped\n",
                c.type.c_str(), logWord(c.call->callId()).c_str());
    // `dropped` releases its calls here, on main: retired, and deleted by
    // ~TeaportAccount or by run() before libDestroy.
}

int Gateway::run() {
    try {
        ep_.libCreate();

        pj::EpConfig epCfg;
        epCfg.logConfig.level = cfg_.logLevel;
        epCfg.logConfig.consoleLevel = cfg_.appLogLevel;
        epCfg.logConfig.writer = new PjsuaLog;  // the endpoint deletes it
        epCfg.uaConfig.userAgent = "teaport-sip";
        // One SIP worker thread (pjsua's default, set here because it is load-bearing):
        // brain controls run on pjsua's timer and rely on the thread that runs them being
        // the one that handles INVITEs (Gateway::runControls). And
        // pjsua2's mainThreadOnly stays off: pjsua's own thread delivers the callbacks.
        // The same goes for anything that makes pjsua poll its events from inside its own
        // calls: STUN, ICE/TURN media or video would let an INVITE be handled in the
        // middle of a control's act, and so break that serialization (see runControls).
        epCfg.uaConfig.threadCnt = 1;
        epCfg.uaConfig.mainThreadOnly = false;
        // pjsua's call slots: few, and part of the INVITE screen's budget for pjmedia's
        // I/O queue (invite_screen.h). A runtime setting: pjproject's
        // PJSUA_MAX_CALLS (32 in scripts/build-pjproject.sh) is only its ceiling.
        epCfg.uaConfig.maxCalls = InviteScreen::kCallSlots;
        // The gateway owns the media clock at 16 kHz mono.
        epCfg.medConfig.clockRate = SAMPLE_RATE_HZ;
        epCfg.medConfig.channelCount = CHANNELS;
        epCfg.medConfig.audioFramePtime = PTIME_MS;
        // The bridge on its clock thread alone: pjproject's default adds three workers,
        // which one call has no use for.
        epCfg.medConfig.confThreads = 1;
        // PJSUA's own echo canceller (ecTailLen, default 200 ms) is attached only to a
        // sound-device port: pjsua_aud.c feeds ecTailLen into the snd_port it opens,
        // and pjsua_set_ec() is a no-op without one. setNullDev() below never opens a
        // sound device -- it drives the bridge from a master port and a null port -- so
        // that canceller cannot instantiate here, whatever ecTailLen says. Checked on a
        // pjproject build: with ecTailLen = 200 the log shows exactly one
        // "Creating WebRTC AEC" per call (TapPort's), the same as with 0. TapPort's
        // canceller (`aec` in teaport-sip.conf) is the only one on the line.
        //
        // Zeroed anyway so it stays that way if this ever moves to a real device.
        epCfg.medConfig.ecTailLen = 0;
        // The media sockets in an I/O queue of pjmedia's own (pjsua's default, set here
        // because the INVITE screen's budget counts on it): the SIP transport and the DNS
        // resolver are in the SIP endpoint's, so they take none of the handles the calls
        // need (invite_screen.h).
        epCfg.medConfig.hasIoqueue = true;
        ep_.libInit(epCfg);
        fprintf(stderr, "[gw] pjsua call slots: %u\n", pjsua_call_get_max_count());

        // Ahead of pjsua: refuse the INVITEs we would refuse anyway before pjsua sets up
        // a call for them, and cap the calls it sets up. Before the SIP
        // transport exists, so no INVITE gets past it. A gateway without it can be
        // aborted by an INVITE flood, so failing to install it is fatal.
        if (!screen_.install())
            throw pj::Error(PJ_EUNKNOWN, "InviteScreen::install",
                            "the INVITE screen is not installed",
                            __FILE__, __LINE__);

        // SIP requests only from the trunk's addresses: ahead of every
        // other module, and before the SIP transport exists, so nothing gets past it. A
        // gateway told to enforce that cannot is a gateway open to everyone: fatal then.
        // In log mode it only warns. The registrar's addresses come from the resolver hook.
        if (!allow_.install(cfg_, static_cast<unsigned>(hooks_.aclTtlMs)))
            throw pj::Error(PJ_EUNKNOWN, "SourceAllowlist::install",
                            "sip_source_filter = enforce, but the source allowlist is not "
                            "installed",
                            __FILE__, __LINE__);
        // The trunk credentials only to the trunk, in every
        // sip_source_filter mode: before the SIP transport exists, so no request leaves
        // without the egress guard. A gateway without it can hand the trunk password's
        // digest to any caller, so failing to install it is fatal.
        if (!trunkAuth_.install(cfg_))
            throw pj::Error(PJ_EUNKNOWN, "TrunkAuth::install",
                            "the trunk credentials guard is not installed",
                            __FILE__, __LINE__);
        regFailover_.setResolvedHook(
            [this](const std::string& host, const pjsip_server_addresses& a) {
                allow_.learnRegistrar(host, a);
            });

        // DNS resolver + registrar failover; logs and falls back to
        // PJSIP's plain getaddrinfo() resolution on any error, never throws.
        regFailover_.install(cfg_, hooks_.resolvConf);

        // Null audio device: no ALSA, media clock driven by the null device.
        ep_.audDevManager().setNullDev();

        // Refuse every call transfer (REFER, INVITE with Replaces) ahead of pjsua, which
        // would follow one with an outbound call. Before the SIP
        // transport exists, so none gets past it; a gateway without it can be made to
        // dial out, so failing to install it is fatal.
        if (!installTransferRefusal())
            throw pj::Error(PJ_EUNKNOWN, "installTransferRefusal",
                            "call transfers would be followed",
                            __FILE__, __LINE__);

        if (cfg_.rtpSource == "any")
            fprintf(stderr, "[rtp] rtp_source = any: a call's audio is taken from any address, "
                            "and ours is sent to where it comes from\n");

        // SIP UDP transport.
        pj::TransportConfig tcfg;
        tcfg.port = static_cast<unsigned>(cfg_.sipPort);
        if (!cfg_.bindAddr.empty() && cfg_.bindAddr != "0.0.0.0")
            tcfg.boundAddress = cfg_.bindAddr;
        ep_.transportCreate(PJSIP_TRANSPORT_UDP, tcfg);

        ep_.libStart();
        fprintf(stderr, "[gw] PJSUA2 started, SIP UDP on %s:%d\n",
                cfg_.bindAddr.c_str(), cfg_.sipPort);

        // Wire the brain socket.
        uds_.onThreadStart([this] {
            try {
                ep_.libRegisterThread("uds-server");
            } catch (...) {
            }
        });
        uds_.onConnect([this] { onBrainConnected(); });
        uds_.onControl([this](const std::string& j) { onBrainControl(j); });
        uds_.onAudioOut(
            [this](uint32_t s, const uint8_t* p, size_t n) { bridge_.pushPlayout(s, p, n); });
        uds_.onDisconnect([this] { onBrainDisconnected(); });

        bridge_.start();
        // Thrown, not returned: the handler below takes pjsua down before the members its
        // modules call into are destroyed.
        if (!uds_.start(cfg_.udsPath))
            throw pj::Error(PJ_EUNKNOWN, "UdsServer::start",
                            "the brain socket could not be opened", __FILE__, __LINE__);
        if (const unsigned ms = sdWatchdogMs()) {
            watchdogMs_ = std::max(ms / 3, 100u);
            onWatchdogTimer(this);
            fprintf(stderr, "[gw] systemd watchdog: every %u ms, from the SIP worker\n", watchdogMs_);
        }
        if (cfg_.ringTimeout || cfg_.mediaTimeout || cfg_.maxCallTime) scheduleLimits();
        fprintf(stderr, "[gw] call limits (0: none): ring_timeout=%d media_timeout=%d "
                        "max_call_time=%d\n",
                cfg_.ringTimeout, cfg_.mediaTimeout, cfg_.maxCallTime);
        // The socket is bound and listening and the accept thread is running, so a
        // brain that connects from here on is served. That is what the brain unit's
        // After= needs to mean under Type=notify. Registration is deliberately NOT
        // part of readiness (the account is created below): the brain waits for the
        // socket, not for the trunk. A no-op outside systemd.
        if (sdNotify("READY=1"))
            fprintf(stderr, "[gw] READY=1 -> systemd (brain socket listening)\n");
        sdNotify(cfg_.doRegister ? "STATUS=Registering" : "STATUS=Registration is off");

        // Local account (answers inbound; REGISTERs if configured).
        pj::AccountConfig accCfg;
        accCfg.idUri = cfg_.idUri;
        if (cfg_.doRegister) {
            accCfg.regConfig.registrarUri = cfg_.registrarUri;
            accCfg.regConfig.timeoutSec = cfg_.regTimeout;
            pj::AuthCredInfo cred("digest", cfg_.realm, cfg_.username, 0,
                                  cfg_.password);
            accCfg.sipConfig.authCreds.push_back(PJSUA2_MOVE(cred));
            // Each dialog keeps an auth session of its own (pjsua's default, set here
            // because TrunkAuth::clearCallCredentials relies on it): a shared one would make
            // clearing a call's credentials clear the account's, REGISTER included.
            accCfg.sipConfig.useSharedAuth = false;
            // Our own address in Via, never the public one the registrar last saw us at: pjsua
            // keeps that until an answer replaces it, and a registrar that answers to it
            // cannot reach us once the address has changed, so none ever comes. `rport`
            // brings answers back through a NAT without it. The Contact is still rewritten.
            accCfg.natConfig.viaRewriteUse = PJ_FALSE;
            regFailover_.configureAccount(accCfg);
            fprintf(stderr, "[gw] registering %s at %s as '%s'\n",
                    cfg_.idUri.c_str(), cfg_.registrarUri.c_str(),
                    cfg_.username.c_str());
        }
        account_ = std::make_unique<TeaportAccount>(*this);
        account_->create(accCfg, /*make_default=*/true);

        fprintf(stderr, "[gw] ready. auto_answer=%s uds=%s\n",
                cfg_.autoAnswer ? "on" : "off", cfg_.udsPath.c_str());

        while (!stopFlag_.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }

        // Teardown. The SIP worker keeps receiving throughout, so INVITEs can still
        // arrive; since stopFlag_ is set, the INVITE screen refuses every one with 503
        // before pjsua sees it, and hangupAllCalls() is the last
        // word on the calls that were already up.
        fprintf(stderr, "[gw] shutting down...\n");
        // No brain control acts from here on: they would only race the teardown. The
        // brain-socket thread may still look one up until uds_.stop(); it is refused.
        closeControls();
        ep_.hangupAllCalls();
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        waitForHangups();
        regFailover_.stop();
        // ~TeaportAccount removes the account from pjsua (Account::shutdown, which
        // also un-REGISTERs) before it deletes its calls: see TeaportAccount::calls_.
        account_.reset();
        bridge_.stop();
        uds_.stop();
        // A call that a brain control still held when the account let go of it (one the
        // brain-socket thread had looked up) was retired when the control let go; the UDS
        // thread is joined now and the controls are closed, so nothing retires another.
        // Delete them while pjsua is still up (~Call, ~AudioMediaPort).
        deleteRetiredCalls();
        ep_.libDestroy();
        screen_.flushLog();
        allow_.flushLog();
        trunkAuth_.flushLog();
        return 0;
    } catch (pj::Error& e) {
        fprintf(stderr, "[gw] PJSUA2 error: %s\n", e.info().c_str());
        // The UDS thread may already be up (a throw from account creation lands here
        // after uds_.start()). Stop it, and the bridge writer that feeds it, before
        // pjsua goes away under the thread it registered with pjlib; and delete the account
        // while pjsua is up. In the order of the normal teardown.
        closeControls();
        regFailover_.stop();
        account_.reset();
        bridge_.stop();
        uds_.stop();
        deleteRetiredCalls();  // none can exist yet on this path; as the normal teardown
        try {
            ep_.libDestroy();
        } catch (...) {
        }
        screen_.flushLog();
        allow_.flushLog();
        trunkAuth_.flushLog();
        return 1;
    }
}

}  // namespace teaport
