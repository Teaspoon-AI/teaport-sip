// SPDX-License-Identifier: GPL-2.0-or-later
//
// The digests pjsip answers a challenge with, in the pjproject the gateway is linked with:
// SHA-256 is our patch (patches/pjproject-sha256-digest.patch). The expected values are
// RFC 7616's (section 3.9.1), and Python's hashlib for the variations on it.
#include <pjsip.h>

#include <cstdio>
#include <string>

namespace {

int failures = 0;

pj_str_t str(const std::string& s) {
    return {const_cast<char*>(s.data()), static_cast<pj_ssize_t>(s.size())};
}

void check(const char* what, pjsip_auth_algorithm_type algorithm, const std::string& password,
           bool qop, const std::string& expected) {
    const std::string user = "Mufasa", realm = "http-auth@example.org", uri = "/dir/index.html",
                      method = "GET", nc = "00000001", auth = "auth",
                      nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
                      cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    pjsip_cred_info cred;
    pj_bzero(&cred, sizeof(cred));
    cred.username = str(user);
    cred.data_type = PJSIP_CRED_DATA_PLAIN_PASSWD;
    cred.data = str(password);
    const pj_str_t n = str(nonce), c = str(nc), cn = str(cnonce), q = str(auth), u = str(uri),
                   r = str(realm), m = str(method);
    char buf[PJSIP_SHA256STRLEN];
    pj_str_t result = {buf, sizeof(buf)};
    const pj_status_t st =
        pjsip_auth_create_digest2(&result, &n, qop ? &c : nullptr, qop ? &cn : nullptr,
                                  qop ? &q : nullptr, &u, &r, &cred, &m, algorithm);
    const std::string got =
        st == PJ_SUCCESS ? std::string(result.ptr, static_cast<size_t>(result.slen))
                         : "status " + std::to_string(st);
    const bool ok = got == expected;
    if (!ok) ++failures;
    std::printf("%s  %s%s%s\n", ok ? "PASS" : "FAIL", what, ok ? "" : ": ", ok ? "" : got.c_str());
}

}  // namespace

int main() {
    if (pj_init() != PJ_SUCCESS) return 2;  // pjsip logs why it refuses an algorithm
    pj_log_set_level(1);
    const std::string password = "Circle of Life";
    check("MD5, RFC 7616", PJSIP_AUTH_ALGORITHM_MD5, password, true,
          "8ca523f5e9506fed4657c9700eebdbec");
    check("SHA-256, RFC 7616", PJSIP_AUTH_ALGORITHM_SHA256, password, true,
          "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1");
    check("SHA-256 without qop", PJSIP_AUTH_ALGORITHM_SHA256, password, false,
          "a1306b0595a6c7fe96c448631fb5cfbd5107bd1fe1da729d978dd7446b812363");
    check("SHA-256, a password longer than a block", PJSIP_AUTH_ALGORITHM_SHA256,
          std::string(200, 'x'), true,
          "69fe516518d1e2f180f61e1a8d1d4d9c7db44bdb7e59be18d28c30a49c0949b8");
    pj_shutdown();
    return failures ? 1 : 0;
}
