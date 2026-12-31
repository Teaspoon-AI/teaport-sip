#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""systemd_notify.py [-b BINARY] - what the gateway tells systemd ($NOTIFY_SOCKET): ready, the
registration's state, and the watchdog's pings, in time. Its confs set no log level, so it also
checks that the default one keeps SIP messages out of the log. About 10 s; loopback only."""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time

from registrar_failover import Node

WATCHDOG = 3.0  # s
ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("-b", "--bin", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "..", "build", "teaport-sip"))
args = ap.parse_args()
work = tempfile.mkdtemp(prefix="tsip-sd-")
notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
notify.bind(work + "/notify")
notify.settimeout(0.2)
fails = 0


def check(what, ok, got=""):
    global fails
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else f"  ({got})"))


def run(name, modes, secs):
    ip = {"ok": "127.78.1.1", "403": "127.78.1.2"}[modes]
    node = Node("a", ip, 5081, modes, 60)
    node.t0 = time.monotonic()
    node.start()
    conf = f"{work}/{name}.conf"
    with open(conf, "w") as f:
        f.write(f"sip_port = 5080\nbind_addr = 127.0.0.1\nregister = true\nusername = gw\n"
                f"password = harness\nregistrar_uri = sip:{ip}:5081\n"
                f"uds_path = {work}/{name}.sock\n")
    env = dict(os.environ, NOTIFY_SOCKET=work + "/notify",
               WATCHDOG_USEC=str(int(WATCHDOG * 1e6)))
    env.pop("WATCHDOG_PID", None)
    with open(f"{work}/{name}.log", "w") as log:
        gw = subprocess.Popen([os.path.abspath(args.bin), conf], env=env, stdout=log, stderr=log)
    told, end = [], time.monotonic() + secs
    while time.monotonic() < end:
        try:
            told.append((time.monotonic(), notify.recv(4096).decode()))
        except socket.timeout:
            pass
    gw.terminate()
    rc = gw.wait(20)
    node.stop()
    try:  # what it said while stopping
        while True:
            told.append((time.monotonic(), notify.recv(4096).decode()))
    except socket.timeout:
        pass
    states = [m for _, m in told if m != "WATCHDOG=1"]
    check(f"{name}: exit 0 on SIGTERM", rc == 0, rc)
    return states, [t for t, m in told if m == "WATCHDOG=1"]


states, pings = run("accepted", "ok", 6)
check("accepted: ready, registering, registered",
      states == ["READY=1", "STATUS=Registering", "STATUS=Registered"], states)
with open(f"{work}/accepted.log") as f:
    check("accepted: no SIP message in the log at the default log level",
          "[reg] REGISTERED" in (log := f.read()) and "--end msg--" not in log)
gaps = [b - a for a, b in zip(pings, pings[1:])]
check("accepted: a ping well within WATCHDOG_USEC", len(gaps) >= 3 and max(gaps) < WATCHDOG * 0.8,
      gaps)
states, _ = run("refused", "403", 2)
check("refused: says so, and why", states[-1:] == ["STATUS=NOT registered: 403 Forbidden"], states)
print(f"RESULT: {'PASS' if not fails else f'FAIL ({fails})'}  logs in {work}")
sys.exit(bool(fails))
