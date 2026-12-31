// SPDX-License-Identifier: GPL-2.0-or-later
//
// teaport-sip: native C++/PJSUA2 SIP gateway for voice agents.
//
// Usage: teaport-sip <config-file>
//        teaport-sip --check-config <config-file> | --version | --help | --defaults
//   Reads `config-file` (default ./teaport-sip.conf) for SIP/IPC settings. It fails
//   closed: a config it cannot read, an unknown option or a config
//   that cannot register is an error, never a silent start on built-in defaults.
//   Those defaults are a live, call-answering gateway on 0.0.0.0:5060, so they are
//   used only when asked for with --defaults.
#include <sys/stat.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>

// Generated on every build by cmake/version.cmake (see CMakeLists.txt).
#if __has_include("teaport_sip_version.h")
#include "teaport_sip_version.h"
#endif
#ifndef TEAPORT_SIP_VERSION
#define TEAPORT_SIP_VERSION "unknown"
#endif

#include "config.h"
#include "gateway.h"
#include "transfer_refusal.h"

namespace {
teaport::Gateway* g_gateway = nullptr;

void onSignal(int sig) {
    (void)sig;
    if (g_gateway) g_gateway->requestStop();
}
}  // namespace

namespace {
constexpr int kExitConfig = 78;  // EX_CONFIG: the config is missing, unreadable or unusable
constexpr int kExitUsage  = 2;   // bad command line
// (1 stays what Gateway::run() returns for a runtime failure, e.g. :5060 in use.)

void usage(FILE* to) {
    std::fprintf(to,
        "usage: teaport-sip <config-file>        run the gateway (default ./teaport-sip.conf)\n"
        "       teaport-sip --check-config <f>   load and validate <f>, print any warnings,\n"
        "                                        exit 0 or 78; never starts the gateway\n"
        "       teaport-sip --version | -V       print the build's version and exit\n"
        "       teaport-sip --help | -h          this text\n"
        "       teaport-sip --defaults           run on built-in defaults with no config file\n"
        "                                        (testing only: 0.0.0.0:5060, auto-answer, no REGISTER)\n"
        "       --  ends the options (for a config path that starts with '-')\n"
        "exit status: 0 ok, 2 usage error, 78 config error, 1 runtime failure\n");
}

// Load and validate `path` into `cfg`. 0 on success, else kExitConfig with the
// reason on stderr. `implicit`: no path was given and ./teaport-sip.conf is assumed.
// --check-config and a real start share this, so a check can never pass a config
// that the start would refuse.
int loadAndValidate(const std::string& path, bool implicit, teaport::Config& cfg) {
    // A path must name a readable regular file. std::ifstream "opens" a directory
    // and reads nothing from it, which used to load as an empty config: defaults.
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) {
        const int e = errno;
        if (implicit && e == ENOENT)
            fprintf(stderr, "[main] no config file given and no ./%s here: pass its path "
                            "(or --defaults to run on the built-in defaults)\n", path.c_str());
        else
            fprintf(stderr, "[main] cannot read config %s: %s\n", path.c_str(), std::strerror(e));
        return kExitConfig;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "[main] cannot read config %s: not a regular file\n", path.c_str());
        return kExitConfig;
    }
    errno = 0;
    if (!teaport::loadConfig(path, cfg)) {
        fprintf(stderr, "[main] cannot read config %s: %s\n", path.c_str(),
                errno ? std::strerror(errno) : "open or read failed");
        return kExitConfig;
    }
    fprintf(stderr, "[main] loaded config from %s\n", path.c_str());
    std::string why;
    if (!teaport::validateConfig(cfg, why)) {
        fprintf(stderr, "[main] config %s is not usable: %s\n", path.c_str(), why.c_str());
        return kExitConfig;
    }
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    // pjsip logs to stdout and the gateway to stderr; under systemd (or a test's log file)
    // stdout is a pipe or file, fully buffered, and its lines land out of order with, or in
    // the middle of, the gateway's. One line per write keeps them whole and in order.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);

    // Never let a dead brain socket kill us with SIGPIPE.
    std::signal(SIGPIPE, SIG_IGN);

    // Command line. Anything that starts with '-' is an option, never a config path
    // (after "--" everything is a path): an older build read an unknown `--version`
    // as a missing config file and started a gateway on the defaults.
    std::string cfgPath;
    bool useDefaults = false, checkOnly = false, haveCfg = false, optsDone = false;
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        const bool opt = !optsDone && a[0] == '-';
        if (opt && !std::strcmp(a, "--")) {
            optsDone = true;
        } else if (opt && (!std::strcmp(a, "--version") || !std::strcmp(a, "-V"))) {
            std::printf("teaport-sip %s\n", TEAPORT_SIP_VERSION);
            return 0;
        } else if (opt && (!std::strcmp(a, "--help") || !std::strcmp(a, "-h"))) {
            usage(stdout);
            return 0;
        } else if (opt && !std::strcmp(a, "--defaults")) {
            useDefaults = true;
        } else if (opt && !std::strcmp(a, "--check-config")) {
            checkOnly = true;
        } else if (opt) {
            std::fprintf(stderr, "teaport-sip: unknown option '%s'\n", a);
            usage(stderr);
            return kExitUsage;
        } else if (a[0] == '\0') {
            std::fprintf(stderr, "teaport-sip: empty config path\n");
            usage(stderr);
            return kExitUsage;
        } else if (!haveCfg) {
            cfgPath = a;
            haveCfg = true;
        } else {
            std::fprintf(stderr, "teaport-sip: more than one config file given ('%s', '%s')\n",
                         cfgPath.c_str(), a);
            usage(stderr);
            return kExitUsage;
        }
    }
    if (useDefaults && (haveCfg || checkOnly)) {
        std::fprintf(stderr, "teaport-sip: --defaults takes no config file\n");
        usage(stderr);
        return kExitUsage;
    }
    if (checkOnly && !haveCfg) {
        std::fprintf(stderr, "teaport-sip: --check-config needs a config path\n");
        usage(stderr);
        return kExitUsage;
    }

    fprintf(stderr, "[main] teaport-sip %s\n", TEAPORT_SIP_VERSION);

    teaport::Config cfg;
    if (useDefaults) {
        fprintf(stderr, "[main] --defaults: running on the built-in defaults, no config file "
                        "(testing only)\n");
    } else {
        const bool implicit = !haveCfg;
        if (implicit) cfgPath = "teaport-sip.conf";
        if (int rc = loadAndValidate(cfgPath, implicit, cfg)) return rc;
        if (checkOnly) {
            fprintf(stderr, "[main] config %s OK (--check-config: not starting)\n", cfgPath.c_str());
            return 0;
        }
    }
    // The echo canceller as it will run: after defaults and validation, so a
    // rejected or misspelt value shows up here once rather than per call.
    fprintf(stderr, "[main] aec=%s aec_tail_ms=%d aec_aggressiveness=%s capture=%s\n",
            cfg.aec ? "on" : "off", cfg.aecTailMs, cfg.aecAggressiveness.c_str(),
            cfg.captureDir.empty() ? "off" : cfg.captureDir.c_str());

    teaport::Gateway gw(cfg);
    g_gateway = &gw;

    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    int rc = gw.run();
    g_gateway = nullptr;
    teaport::flushTransferRefusalLog();  // pjsua is gone: no more refusals
    return rc;
}
