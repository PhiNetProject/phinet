import json, os, shutil, socket, struct, subprocess, sys, threading, time
# Local end-to-end test of hidden-service streams: 8 daemons on 127.N.0.1,
# a service forwarding port 37372 to an echo server, a client SOCKS proxy.
#   cargo build --release && python3 release/hs-streams-local-test.py
BIN = os.environ.get("PHINET_DAEMON", "target/release/phinet-daemon")
BASE = os.environ.get("PHINET_TEST_DIR", "/tmp/phinet-hs-streams-test")
shutil.rmtree(BASE, ignore_errors=True)
procs = []
def start(i, extra):
    home = f"{BASE}/n{i}"; os.makedirs(home, exist_ok=True)
    env = dict(os.environ, HOME=home)
    args = [BIN] + (["--verbose"] if os.environ.get("V") else []) + ["--testnet", "--host", f"127.{i+1}.0.1", "--port", str(17700+i), "--ctl-port", str(17810+10*i)] + extra
    p = subprocess.Popen(args, env=env, stdout=open(f"{home}/log","w"), stderr=subprocess.STDOUT)
    procs.append(p); return home
def ctl(i, home, cmd, **kw):
    for _ in range(300):
        if os.path.exists(f"{home}/.phinet/control.cookie"): break
        time.sleep(1)
    cookie = open(f"{home}/.phinet/control.cookie").read().strip()
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", 17810+10*i), timeout=5).close(); break
        except OSError: time.sleep(1)
    s = socket.create_connection(("127.0.0.1", 17810+10*i), timeout=60)
    s.sendall((json.dumps(dict(cmd=cmd, cookie=cookie, **kw))+"\n").encode())
    f = s.makefile(); r = json.loads(f.readline()); s.close(); return r
# echo server for the hidden service to forward to
echo = socket.socket(); echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(("127.0.0.1", 17999)); echo.listen()
def serve():
    while True:
        c,_ = echo.accept()
        def h(c):
            c.sendall(b"hello from behind phinet\n")
            while True:
                d = c.recv(65536)
                if not d: break
                c.sendall(d)
            c.close()
        threading.Thread(target=h, args=(c,), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
homes = {}
homes[0] = start(0, [])
time.sleep(2)
def boots(i): return sum([["--bootstrap", f"127.{j+1}.0.1:{17700+j}"] for j in range(i)], [])
for i in range(1, 6): homes[i] = start(i, boots(i)); time.sleep(1)
homes[6] = start(6, boots(6) + ["--hs-forward", "37372=127.0.0.1:17999"])
homes[7] = start(7, boots(7) + ["--socks-port", "17950"])
def socks(host, port, timeout=120):
    s = socket.create_connection(("127.0.0.1", 17950), timeout=timeout)
    s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
    if host.count(".") == 3 and host.replace(".","").isdigit():
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port))
    else:
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", port))
    r = s.recv(10); return s, r[1]
try:
    # wait for the mesh
    for t in range(90):
        peers = [ctl(i, homes[i], "peers").get("count", 0) for i in range(8)]
        if min(peers) >= 6: break
        time.sleep(2)
    print("peer counts", peers, flush=True)
    r = ctl(6, homes[6], "hs_register", name="coin")
    hs = r["hs_id"]; print("hs", hs, flush=True)
    time.sleep(3)
    t=time.time(); r = ctl(7, homes[7], "hs_fetch", hs_id=hs, path="/")
    print("control: page fetch status", r.get("status"), f"{time.time()-t:.1f}s", flush=True)
    # refusals that need no network
    s, code = socks("1.2.3.4", 80); print("raw IP ->", code); s.close()
    s, code = socks("example.com", 80); print("example.com ->", code); s.close()
    t0 = time.time()
    for attempt in range(6):
        s, code = socks(hs + ".phinet", 37372)
        print(f"connect attempt {attempt}: code {code} after {time.time()-t0:.1f}s", flush=True)
        if code == 0: break
        s.close(); time.sleep(5)
    assert code == 0
    s.settimeout(60)
    buf = b""
    while b"\n" not in buf: buf += s.recv(4096)
    print("greeting:", buf.strip())
    blob = os.urandom(200_000)
    threading.Thread(target=lambda: s.sendall(blob), daemon=True).start()
    got = b""
    t1 = time.time()
    while len(got) < len(blob): 
        d = s.recv(65536)
        if not d: break
        got += d
    print(f"echo {len(got)} bytes, match={got==blob}, {len(blob)/1e3/(time.time()-t1):.0f} kB/s", flush=True)
    s.close()
    assert got == blob
    s, code = socks(hs + ".phinet", 9)
    print("unknown port ->", code); s.close()
    assert code == 5
    print("ALL CHECKS PASSED")
finally:
    for p in procs: p.kill()
