#!/usr/bin/env python3
import subprocess, time, statistics, os, socket

ENG = os.path.expanduser("~/engagements/popvpn")
DIST = "/tmp/user/1000/opencode/pvpn-dist-test/popvpn-cli-1.0.0-linux-x86_64-static"
STATIC = f"{DIST}/popvpn-cli"
STATE = f"{DIST}/state"
E = dict(os.environ); E["POPVPN_STATE_DIR"] = STATE

def run(label, cmd, n=3, env=E):
    ts=[]; err=""
    for i in range(n):
        t0=time.perf_counter()
        r=subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        t1=time.perf_counter()
        if r.returncode!=0:
            err=r.stderr.decode()[-200:].replace("\n"," | ")
            continue
        ts.append((t1-t0)*1000)
    if ts: print(f"{label:48s} n={len(ts)} med={statistics.median(ts):7.1f} ms  min={min(ts):7.1f}  p90={max(ts):7.1f}")
    else:  print(f"{label:48s} FAIL: {err}")

run("LIVE servers (envelope+verify+decrypt)", [STATIC, "servers"], n=3)
run("LIVE connect --dry-run NL (resolve+cfg)", [STATIC, "connect", "--dry-run", "--location", "NL", "--protocol", "vless_reality"], n=3)
run("LIVE login (fresh session each)", [STATIC, "login"], n=3)  # uses stored creds? needs env POPVPN_EMAIL/PASSWORD
# baseline: raw curl TLS to same endpoint (no pin/parse) for comparison
ts=[]
for i in range(3):
    t0=time.perf_counter(); subprocess.run(["curl","-s","-o","/dev/null","--max-time","15","https://api.popvpn.app/api/v1/geo"]); ts.append((time.perf_counter()-t0)*1000)
print(f"{'baseline: curl geo (TLS+HTTP, no pin)':48s} n=3 med={statistics.median(ts):7.1f} ms  min={min(ts):7.1f}")
# connect startup: time until SOCKS port accepts + route verify, then SIGINT
t0=time.perf_counter()
p=subprocess.Popen([STATIC,"connect","--socks","127.0.0.1:1083","--location","NL","--protocol","vless_reality"],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=E)
ready=None
while time.perf_counter()-t0 < 30:
    try:
        s=socket.create_connection(("127.0.0.1",1083), timeout=0.2); s.close(); ready=time.perf_counter()-t0; break
    except OSError: time.sleep(0.05)
print(f"{'connect: spawn -> SOCKS port ready':48s} {ready*1000 if ready else -1:7.1f} ms")
# wait for 'route verified' line
line_ts=None
deadline=time.time()+15
while time.time()<deadline:
    line=p.stdout.readline()
    if not line: break
    if b"route verified" in line: line_ts=time.perf_counter()-t0; break
print(f"{'connect: spawn -> route verified':48s} {line_ts*1000 if line_ts else -1:7.1f} ms")
p.send_signal(2)
try: p.wait(timeout=8)
except subprocess.TimeoutExpired: p.kill()
print(f"{'connect: SIGINT -> process exit':48s} {(time.perf_counter()-t0 - (line_ts or 0))*1000:7.1f} ms")
