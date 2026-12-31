# Third-party code in a teaport-sip binary

teaport-sip itself is Copyright © 2026 Teaspoon AI, under the GNU General Public License,
version 2 or (at your option) any later version.

A binary also contains [PJSIP](https://www.pjsip.org) 2.18 (its 2.18.x
branch, at the commit in `scripts/build-pjproject.sh`) and libraries bundled with it. A
release carries their full license texts in `third-party-licenses/`, and their source in the matching
`-source.tar.gz`.

| component | what for | license | text |
|---|---|---|---|
| PJSIP (pjproject), © Teluu Inc., Benny Prijono; modified | SIP, RTP, conference bridge | GPL-2.0-or-later | `pjproject-GPL-2.0.txt` |
| timer heap in PJSIP, from ACE, © 1993-2006 Douglas C. Schmidt | timers | GPL-2.0-or-later in PJSIP | `pjproject-GPL-2.0.txt` |
| WebRTC, © The WebRTC project authors | echo canceller | BSD-3-Clause, with a patent grant | `webrtc.txt`, `webrtc-PATENTS.txt` |
| code within WebRTC, © Takuya Ooura and others | FFT, square root | permissive or public domain | `webrtc-third-party.txt` |
| libsrtp, © Cisco Systems, Inc. | linked by PJSIP; SRTP is not used | BSD-3-Clause | `libsrtp.txt` |
| Speex, © Xiph.Org Foundation, Jean-Marc Valin and others | codec | BSD-3-Clause | `speex.txt` |
| GSM 06.10, © Jutta Degener and Carsten Bormann, TU Berlin | codec | permissive, notice kept | `gsm.txt` |
| libresample, by Julius O. Smith III | sample-rate conversion | LGPL-2.1 | `resample-LGPL-2.1.txt` |

MD5 (Colin Plumb), SHA-1 (Steve Reid) and CRC-32 (Wei Dai) in PJSIP are in the public domain.
Opus and the C and C++ runtimes are not in the binary: it loads the system's own.

## Left out on purpose

`scripts/build-pjproject.sh` builds PJSIP without these, and the gateway's build fails if they
come back:

- **OpenSSL.** Version 3 is under the Apache License 2.0, which the FSF considers incompatible
  with GPL version 2. The gateway has no TLS or SRTP to need it for, and the SHA-256 that
  some registrars ask for is [patched into PJSIP](patches/pjproject-sha256-digest.patch).
- **G.722.1.** PJSIP's copy is marked "Polycom, Inc. All rights reserved".
- **iLBC.** PJSIP's copy, from RFC 3951, comes without clear redistribution terms.
