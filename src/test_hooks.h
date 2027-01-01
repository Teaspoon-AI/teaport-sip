// SPDX-License-Identifier: GPL-2.0-or-later
//
// Test-only fault injection for the brain (re)connect handshake, read once from
// the environment at startup. Every hook is OFF unless its variable is set to a
// positive number, and the gateway logs each hook that is on, so a production
// journal shows at a glance that none is. test/run_reconnect.sh uses them to make
// the connect races deterministic instead of hoping to hit a microsecond window:
//
//   TEAPORT_SIP_TEST_INCOMING_DELAY_MS
//       Sleep this long right after a live call.incoming is sent, before pjsua goes
//       on to report the call's first state. Widens the gap a brain connects into
//       to be replayed a call that has no call.state yet.
//   TEAPORT_SIP_TEST_HANDSHAKE_DELAY_MS
//       Sleep this long in every connect handshake, after hello and before the
//       replay, with the call record locked. A state change pjsua reports meanwhile
//       waits for the lock; a brain that hangs up meanwhile makes the replay fail.
//   TEAPORT_SIP_TEST_FAIL_HANDSHAKE_FRAME
//       Drop handshake frame N (1 = hello, 2 = call.incoming, 3 = call.state) and
//       report it failed, the way ENOBUFS/ENOMEM would, on the first connect whose
//       handshake reaches frame N. Fires once.
//   TEAPORT_SIP_TEST_STATE_DELAY_MS
//       Sleep this long in the first call-state callback that runs after the stop
//       request, before it touches the call, and make ~TeaportAccount wait (up to
//       1 s) for that callback to have started before it touches its calls. Holds a
//       pjsua callback open across the account's teardown every time, instead of
//       when the threads happen to interleave that way (test/shutdown_invites.py). Fires once.
//   TEAPORT_SIP_TEST_CONTROL_DELAY_MS
//       Sleep this long on the brain-socket thread in every call.answer/call.hangup that
//       found an active call, after the lookup and before the call is checked and the
//       control handed to the SIP worker. The SIP worker can end the call, reap it and
//       give its slot to the next INVITE meanwhile (test/brain_control_race.py,
//       test/control_slot_reuse.py).
//   TEAPORT_SIP_TEST_DISCONNECT_DELAY_MS
//       Sleep this long in a call's DISCONNECTED callback when it runs inside a brain's
//       call.hangup (pjsua reports it synchronously, inside the hangup), once the call is
//       marked disconnected and before the rest of its teardown. The hangup runs on the
//       SIP worker, so an INVITE meanwhile waits for it; on any other thread the SIP
//       worker could reap the call under it (test/brain_control_race.py).
//   TEAPORT_SIP_TEST_CONTROL_ACT_DELAY_MS
//       Sleep this long in every brain call.answer/call.hangup, on the thread that runs
//       it (the SIP worker), between its check that the call has not ended and the pjsua
//       call that acts on the call's slot. A caller's CANCEL or BYE and the next INVITE
//       must wait for the act, or they can hand that slot to a newer call that the control then acts on
//       (test/control_slot_reuse.py).
//   TEAPORT_SIP_TEST_FAIL_CONTROL
//       The first brain call.answer/call.hangup that reaches pjsua fails as if pjsua had
//       refused it (test/agent_protocol.py).
//   TEAPORT_SIP_TEST_REFUSE_LATE
//       The INVITE screen (invite_screen.h) does not refuse a second caller (486) or an
//       INVITE during shutdown (503) itself; it hands them to pjsua like any other, and
//       TeaportAccount::onIncomingCall refuses them after pjsua gave them a call slot
//       and media sockets. Its cap on new calls a second stays
//       on. Each such refusal moves pjsua's slot round-robin on, which is how
//       test/slot_reuse.py and test/control_slot_reuse.py put a newer call in
//       an older call's slot; the screen's refusals do not.
//   TEAPORT_SIP_TEST_BYE_WAIT_MS
//       At shutdown, wait at most this long (instead of Gateway::kShutdownByeWaitMs) for
//       the BYEs of the calls hung up to be answered before the account is removed, so
//       test/bye_auth.py can land a challenge after the account is gone.
//   TEAPORT_SIP_TEST_ACL_TTL_MS
//       The source allowlist (source_allowlist.h) forgets a learned
//       registrar address this long after a successful resolution last returned it,
//       instead of 24 hours (test/source_allowlist.py).
//   TEAPORT_SIP_TEST_RESOLV_CONF
//       A file to read instead of /etc/resolv.conf (test/registrar_failover.py).
#pragma once

#include <cstdio>
#include <cstdlib>
#include <string>

namespace teaport {

struct TestHooks {
    int incomingDelayMs    = 0;
    int handshakeDelayMs   = 0;
    int failHandshakeFrame = 0;  // 0 = off; cleared once it has fired
    int stateDelayMs       = 0;
    int controlDelayMs     = 0;
    int disconnectDelayMs  = 0;
    int controlActDelayMs  = 0;
    int failControl        = 0;  // 0 = off; cleared once it has fired
    int refuseLate         = 0;
    int aclTtlMs           = 0;
    int byeWaitMs          = 0;
    std::string resolvConf = "/etc/resolv.conf";

    static TestHooks fromEnv() {
        TestHooks h;
        h.incomingDelayMs    = read("TEAPORT_SIP_TEST_INCOMING_DELAY_MS");
        h.handshakeDelayMs   = read("TEAPORT_SIP_TEST_HANDSHAKE_DELAY_MS");
        h.failHandshakeFrame = read("TEAPORT_SIP_TEST_FAIL_HANDSHAKE_FRAME");
        h.stateDelayMs       = read("TEAPORT_SIP_TEST_STATE_DELAY_MS");
        h.controlDelayMs     = read("TEAPORT_SIP_TEST_CONTROL_DELAY_MS");
        h.disconnectDelayMs  = read("TEAPORT_SIP_TEST_DISCONNECT_DELAY_MS");
        h.controlActDelayMs  = read("TEAPORT_SIP_TEST_CONTROL_ACT_DELAY_MS");
        h.failControl        = read("TEAPORT_SIP_TEST_FAIL_CONTROL");
        h.refuseLate         = read("TEAPORT_SIP_TEST_REFUSE_LATE");
        h.aclTtlMs           = read("TEAPORT_SIP_TEST_ACL_TTL_MS");
        h.byeWaitMs          = read("TEAPORT_SIP_TEST_BYE_WAIT_MS");
        if (const char* v = std::getenv("TEAPORT_SIP_TEST_RESOLV_CONF")) {
            h.resolvConf = v;
            std::fprintf(stderr, "[gw] TEST HOOK ON: TEAPORT_SIP_TEST_RESOLV_CONF=%s (for tests "
                                 "only; never set this in production)\n", v);
        }
        return h;
    }

private:
    static int read(const char* name) {
        const char* v = std::getenv(name);
        int n = v ? std::atoi(v) : 0;
        if (n <= 0) return 0;
        std::fprintf(stderr, "[gw] TEST HOOK ON: %s=%d (for tests only; never set this "
                             "in production)\n", name, n);
        return n;
    }
};

}  // namespace teaport
