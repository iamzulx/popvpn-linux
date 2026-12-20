#!/usr/bin/env python3
import subprocess, time, statistics, os, shutil

ENG = os.path.expanduser("~/engagements/popvpn")
CLI = f"{ENG}/rust/popvpn-cli"           # gnu build
DIST = "/tmp/user/1000/opencode/pvpn-dist-test/popvpn-cli-1.0.0-linux-x86_64-static"
STATIC = f"{DIST}/popvpn-cli"
STATE = f"{DIST}/state"                    # has valid session from dist test

def bench(label, cmd, n=10, env=None, cwd=None):
    times = []
    e = dict(os.environ)
    if env: e.update(env)
    for _ in range(n):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e, cwd=cwd)
        t1 = time.perf_counter()
        if r.returncode != 0:
            print(f"{label}: FAIL rc={r.returncode}"); return
        times.append((t1 - t0) * 1000)
    print(f"{label:52s} n={n:2d}  med={statistics.median(times):7.1f} ms  min={min(times):7.1f}  p90={sorted(times)[int(0.9*n)-1]:7.1f}")

E = {"POPVPN_STATE_DIR": STATE}
bench("(--version) static musl", [STATIC, "--version"], n=20)
bench("(--version) gnu build", [CLI, "--version"], n=20)
bench("(status offline) static", [STATIC, "--state-dir", STATE, "status"], n=20)
bench("(config list --official) static", [STATIC, "--state-dir", STATE, "config", "list", "--official"], n=10)
bench("(pvpn wrapper overhead) pvpn help", ["bash", f"{DIST}/pvpn", "help"], n=10)
bench("(pvpn wrapper ensure_login: status)", ["bash", "-c", f"POPVPN_STATE_DIR={STATE} {DIST}/pvpn status"], n=10)
bench("(synthetic dry-run vless_reality)", [STATIC, "--state-dir", STATE, "connect", "--dry-run", "--synthetic", "vless_reality"], n=5)
bench("(update verify 84MB installer Ed25519)", [STATIC, "update", "verify", f"{ENG}/PopVPN-Setup-arm64.exe", "--appcast", f"{ENG}/recon/osint/appcast.xml"], n=3)
bench("(xray binary startup -version)", [f"{ENG}/loot/data/tools/xray/xray", "version"], n=5)
# live network (goes through current egress; TUN may be active)
bench("(LIVE geo: TLS full handshake + pin + HTTP)", [STATIC, "--state-dir", STATE, "geo"], n=3)
bench("(LIVE servers: envelope fetch+verify+decrypt)", [STATIC, "--state-dir", STATE, "servers"], n=3)
bench("(LIVE connect --dry-run NL: resolve+config)", [STATIC, "--state-dir", STATE, "connect", "--dry-run", "--location", "NL", "--protocol", "vless_reality"], n=3)
