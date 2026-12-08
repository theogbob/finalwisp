#!/usr/bin/env python3
"""40.09 (20.17) TLS extras for finalwisp kTLS mode: SNI with several certificates, SIGHUP certificate
reload, close_notify both ways, TLS 1.3 KeyUpdate (client-initiated via openssl s_client, and the
server's proactive KeyUpdate via --tls-rekey-records), --tls-cipher-order, startup errors.
Starts its own servers on PORT, PORT+1, PORT+2.  usage: tls_extras.py FINALWISP_BINARY PORT
Needs: `tls` kernel module, openssl, python3 (stdlib only).
Add --v2 to run it against finalwisp v2 (tests/compat/v2mode.py): no --tls-rekey-records (the client KeyUpdate cases
stay), and v2's default is server cipher order AES-128-GCM > AES-256-GCM > ChaCha20."""
import base64, fcntl, hashlib, os, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time
import v2mode

BIN, PORT = os.path.abspath(sys.argv[1]), int(sys.argv[2])
fails = 0
def ok(c, m):
    global fails
    print(("PASS " if c else "FAIL ") + m, flush=True)
    fails += 0 if c else 1

D = tempfile.mkdtemp(prefix="fw-tlsx-")
def mkcert(name, cn, san=None):
    cmd = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-days", "30", "-subj", f"/CN={cn}"]
    if san: cmd += ["-addext", f"subjectAltName={san}"]
    cmd += ["-keyout", f"{D}/{name}.key", "-out", f"{D}/{name}.pem"]
    subprocess.run(cmd, check=True, capture_output=True)
    return f"{D}/{name}.pem", f"{D}/{name}.key"
A = mkcert("a", "a.test", "DNS:a.test,DNS:*.wild.test")
B = mkcert("b", "b.test", "DNS:b.test,DNS:*.sub.test")
C = mkcert("c", "a-new.test", "DNS:a.test")
CN_ONLY = mkcert("cnonly", "cnonly.test")
def fp_file(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(pem).read())).hexdigest()[:16]
FA, FB, FC, FCN = fp_file(A[0]), fp_file(B[0]), fp_file(C[0]), fp_file(CN_ONLY[0])

procs = []
def start(port, *args):
    log = open(f"{D}/srv{port}.log", "w")
    p = subprocess.Popen(v2mode.args([BIN, "--port", str(port), "--allow-loopback", *args]), stdout=log, stderr=subprocess.STDOUT)
    procs.append(p)
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close(); return p
        except OSError:
            if p.poll() is not None: break
            time.sleep(0.05)
    raise SystemExit(f"server on {port} did not start: {open(f'{D}/srv{port}.log').read()}")

def ctx(maxv=None, ragged=True):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    if maxv: c.maximum_version = maxv
    return c

def tls_conn(port, sni="localhost", maxv=None, ragged=True):
    return ctx(maxv).wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname=sni,
                                 suppress_ragged_eofs=ragged)

def fp(port, sni):
    s = tls_conn(port, sni); d = s.getpeercert(binary_form=True); s.close()
    return hashlib.sha256(d).hexdigest()[:16]

def upgrade_req():
    key = base64.b64encode(os.urandom(16)).decode()
    return (f"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode()

def frame(op, payload):
    m = os.urandom(4)
    return bytes([0x80 | op, 0x80 | len(payload)]) + m + bytes(b ^ m[i & 3] for i, b in enumerate(payload))

class Ws:
    """wss client over an ssl socket: upgrade, then read server frames."""
    def __init__(self, port, sni="localhost", maxv=None, ragged=True):
        self.s = tls_conn(port, sni, maxv, ragged); self.buf = b""
        self.s.sendall(upgrade_req())
        while b"\r\n\r\n" not in self.buf:
            d = self.s.recv(65536)
            if not d: raise OSError("closed before 101")
            self.buf += d
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        self.status = head.split(b"\r\n", 1)[0].decode()
    def need(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d: raise EOFError
            self.buf += d
    def frame(self):
        self.need(2); op, ln = self.buf[0] & 15, self.buf[1] & 127; h = 2
        if ln == 126: self.need(4); ln = int.from_bytes(self.buf[2:4], "big"); h = 4
        elif ln == 127: self.need(10); ln = int.from_bytes(self.buf[2:10], "big"); h = 10
        self.need(h + ln); p = self.buf[h:h + ln]; self.buf = self.buf[h + ln:]
        return op, p
    def ping(self, payload):
        """send a ping, return True when its pong arrives (skips Wisp frames)"""
        self.s.sendall(frame(9, payload))
        while True:
            op, p = self.frame()
            if op == 10: return p == payload

def tls_stat():
    """/proc/net/tls_stat counters; {} where the kernel has none (e.g. 5.4): then "stat n/a"."""
    try:
        return {l.split()[0]: int(l.split()[1]) for l in open("/proc/net/tls_stat")}
    except FileNotFoundError:
        return {}
# 80.02: the rekey counters of /proc/net/tls_stat are per network namespace = host-wide for every gate on this
# kernel. Two runs of the KeyUpdate cases at the same moment count each other's rekeys (seen 2026-11-13: 3 of 5 gates
# failed "RX rekeys +6 TX rekeys +5"). So the cases that take a difference of these counters hold a host lock. Every
# entry point takes it, because it is taken here: the serial gate, `wst compat --jobs`, run_tls.sh by hand.
KTLS_LOCK = "/tmp/wst-ktls-counters.lock"
def ktls_lock():
    try: fd = os.open(KTLS_LOCK, os.O_RDONLY)
    except FileNotFoundError:
        try: fd = os.open(KTLS_LOCK, os.O_RDONLY | os.O_CREAT, 0o644)
        except OSError: fd = os.open(KTLS_LOCK, os.O_RDONLY)  # another user made it in between
    t0 = time.monotonic(); fcntl.flock(fd, fcntl.LOCK_EX)  # blocks; run_tls.sh bounds this script with `timeout`
    return fd, time.monotonic() - t0, time.monotonic()
def ktls_unlock(lk, what):
    os.close(lk[0])  # closing the descriptor releases the lock (also when the script dies)
    print(f"note: kTLS counter lock ({what}): waited {lk[1]:.1f} s, held {time.monotonic() - lk[2]:.1f} s", flush=True)
STAT = False if v2mode.V2 else bool(tls_stat())
if not STAT and not v2mode.V2:
    print("note: /proc/net/tls_stat missing (old kernel): stat n/a; the functional checks still run", flush=True)
REKEY = True if v2mode.V2 else ("TlsRxRekeyOk" in tls_stat())  # v2 pure-userspace ring TLS supports TLS 1.3 KeyUpdate on any kernel/OS
CLOSE_NOTIFY_IN = b"<<< TLS 1.3, Alert [length 0002], warning close_notify"  # s_client -msg

class SClient:
    """openssl s_client with stdin commands (k = KeyUpdate, K = KeyUpdate + update_requested)."""
    def __init__(self, port, *extra):
        self.p = subprocess.Popen(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
                                   "-alpn", "http/1.1", *extra], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT)
        self.out = b""; self.lock = threading.Lock()
        threading.Thread(target=self._rd, daemon=True).start()
    def _rd(self):
        while True:
            d = self.p.stdout.read1(65536)
            if not d: return
            with self.lock: self.out += d
    def send(self, b):
        try: self.p.stdin.write(b); self.p.stdin.flush()
        except BrokenPipeError: pass  # s_client exited (server closed): the checks below fail
    def wait_for(self, marker, t=3):
        end = time.time() + t
        while time.time() < end:
            with self.lock:
                if marker in self.out: return True
            if self.p.poll() is not None: break
            time.sleep(0.02)
        with self.lock: return marker in self.out
    def gone(self, t=3):
        """True when s_client exits within t seconds (the server closed the connection)"""
        try: self.p.wait(t); return True
        except subprocess.TimeoutExpired: return False
    def close(self):
        try: self.p.kill()
        except OSError: pass
        self.p.wait()

class HoldProxy:
    """40.09 KeyUpdate-behind-data: a one-connection TCP relay between s_client and the server. Server->client
    is relayed at once. Client->server is relayed at once until hold(); then the client's bytes are kept until
    flush(n) sees n complete TLS records, which go to the server in ONE send (one TCP segment on loopback)."""
    def __init__(self, port):
        self.ls = socket.socket(); self.ls.bind(("127.0.0.1", 0)); self.ls.listen(1)
        self.port = self.ls.getsockname()[1]; self.up = port
        self.held = None; self.cv = threading.Condition()
        threading.Thread(target=self._run, daemon=True).start()
    def _run(self):
        c, _ = self.ls.accept(); self.ls.close()
        s = socket.create_connection(("127.0.0.1", self.up))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.c, self.s = c, s
        threading.Thread(target=self._pipe, args=(s, c, False), daemon=True).start()
        self._pipe(c, s, True)
    def _pipe(self, a, b, up):
        try:
            while d := a.recv(65536):
                with self.cv:
                    if up and self.held is not None:
                        self.held += d; self.cv.notify_all(); continue
                b.sendall(d)
        except OSError:
            pass
    def hold(self):
        with self.cv: self.held = b""
    def records(self):
        n, off, h = 0, 0, self.held
        while off + 5 <= len(h) and off + 5 + int.from_bytes(h[off + 3:off + 5], "big") <= len(h):
            off += 5 + int.from_bytes(h[off + 3:off + 5], "big"); n += 1
        return n
    def wait_records(self, n, t=3):
        with self.cv: return self.cv.wait_for(lambda: self.records() >= n, t)
    def flush(self):
        with self.cv:
            d, self.held = self.held, None
            self.s.sendall(d)
        return len(d)

try:
    # ---------------------------------------------------------------- startup errors
    def startup(*args):
        p = subprocess.run([BIN, "--port", str(PORT), *args], capture_output=True, timeout=5)
        return p.returncode, p.stderr.decode(errors="replace").strip()
    rc, err = startup("--tls-cert", A[0], "--tls-key", A[1], "--tls-cert", B[0])
    ok(rc == 2, f"startup: 2 certs, 1 key -> exit {rc}")
    rc, err = startup("--tls-cert", A[0], "--tls-key", A[1], "--tls-cert", f"{D}/missing.pem", "--tls-key", B[1])
    ok(rc == 1 and "missing.pem" in err, f"startup: second pair unreadable -> exit {rc} ({err[:70]})")
    rc, err = startup("--tls-cert", A[0], "--tls-key", A[1], "--tls-cert", B[0], "--tls-key", A[1])
    ok(rc == 1, f"startup: second pair cert/key mismatch -> exit {rc} ({err[:70]})")
    if v2mode.V2:
        rc, err = startup("--public", "--tls-cert", A[0], "--tls-key", A[1], "--tls-rx-no-pad")
        ok(rc == 2 and "no-pad" in err, f"startup: removed kTLS flag --tls-rx-no-pad rejected -> exit {rc} ({err[:70]})")

    # ---------------------------------------------------------------- SNI: multi-cert on one port
    sni_args = ["--tls-cert", A[0], "--tls-key", A[1], "--tls-cert", B[0], "--tls-key", B[1]]
    if v2mode.V2:
        sni_args += ["--tls-cert", CN_ONLY[0], "--tls-key", CN_ONLY[1]]
    start(PORT, *sni_args)
    sni_cases = [("b.test", FB, "B"), ("a.test", FA, "A"), ("x.wild.test", FA, "A (wildcard)"),
                 ("B.TEST", FB, "B (case)"), ("nomatch.test", FA, "A (no match -> first)"),
                 (None, FA, "A (no SNI -> first)")]
    if v2mode.V2:
        sni_cases += [("x.sub.test", FB, "B (wildcard)"), ("X.SUB.TEST", FB, "B (wildcard case)"),
                      ("sub.test", FA, "A (wildcard apex non-match -> first)"),
                      ("a.b.sub.test", FA, "A (multi-label wildcard non-match -> first)"),
                      ("cnonly.test", FCN, "CN_ONLY (CN fallback)")]
    for sni, want, what in sni_cases:
        got = fp(PORT, sni)
        ok(got == want, f"SNI {sni}: cert {what} [{got}]")
    p = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{PORT}", "-servername", "b.test"], input=b"",
                       capture_output=True, timeout=5).stdout.decode(errors="replace").replace("CN = ", "CN=")  # OpenSSL 3.0 prints "CN = x"
    ok("CN=b.test" in p, "openssl s_client -servername b.test -> subject CN=b.test")
    p = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{PORT}", "-noservername"], input=b"",
                       capture_output=True, timeout=5).stdout.decode(errors="replace").replace("CN = ", "CN=")
    ok("CN=a.test" in p, "openssl s_client -noservername -> subject CN=a.test (first pair)")
    for v in (ssl.TLSVersion.TLSv1_2, None):
        w = Ws(PORT, "b.test", v); okp = w.ping(b"sni1"); vv = w.s.version(); w.s.close()
        ok(w.status.startswith("HTTP/1.1 101") and okp, f"wss via cert B ({vv}): upgrade + ping/pong")

    # ---------------------------------------------------------------- close_notify
    for v in (ssl.TLSVersion.TLSv1_2, None):
        w = Ws(PORT, maxv=v, ragged=False)
        w.s.sendall(frame(8, b"\x03\xe8"))  # WS close -> server echoes Close and closes the connection
        try:
            while True:
                op, _ = w.frame()
            r = "?"
        except EOFError:
            r = "clean close_notify"  # SSLSocket.recv returns b"" only after close_notify (ragged EOF raises)
        except ssl.SSLEOFError as e:
            r = f"EOF without close_notify ({e.__class__.__name__})"
        except OSError as e:
            r = f"{e.__class__.__name__} {e}"
        ok(r == "clean close_notify", f"server close sends close_notify ({w.s.version()}): {r}")
        w.s.close()
    # incoming close_notify: the server closes and answers with its own close_notify
    w = Ws(PORT)
    try:
        w.s.settimeout(3); w.s.unwrap(); r = "answered"
    except (ssl.SSLError, OSError) as e:
        r = f"{e.__class__.__name__} {e}"
    ok(r == "answered", f"client close_notify -> server close_notify back: {r}")

    # slow-reading half-close (SHUT_WR + unread close_notify while kTLS TX queue is backpressured):
    # server must drain its TX queue before SHUT_WR and drain the peer's close_notify before close (no RST/ragged EOF).
    if v2mode.V2:
        bulk_ls = socket.socket()
        bulk_ls.bind(("127.0.0.1", 0)); bulk_ls.listen(16)
        bulk_port = bulk_ls.getsockname()[1]
        bulk_stop = threading.Event()
        def bulk_srv():
            payload = b"Z" * (256 * 1024)
            bulk_ls.settimeout(0.2)
            while not bulk_stop.is_set():
                try:
                    c, _ = bulk_ls.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c.sendall(payload)
                except OSError:
                    pass
                finally:
                    c.close()
        threading.Thread(target=bulk_srv, daemon=True).start()
        clean_half = 0
        half_errs = []
        for trial in range(8):
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            raw.settimeout(5)
            raw.connect(("127.0.0.1", PORT))
            inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            o = ctx().wrap_bio(inc, out, server_hostname="a.test")
            try:
                while True:
                    try:
                        o.do_handshake(); break
                    except ssl.SSLWantReadError:
                        if out.pending: raw.sendall(out.read())
                        d = raw.recv(65536)
                        if not d: raise OSError("eof during hs")
                        inc.write(d)
                o.write(upgrade_req())
                raw.sendall(out.read())
                buf = b""
                while b"\r\n\r\n" not in buf:
                    d = raw.recv(65536)
                    if not d: raise OSError("eof before 101")
                    inc.write(d)
                    try:
                        while True: buf += o.read(65536)
                    except ssl.SSLWantReadError:
                        pass
                # Open Wisp stream 1 to bulk_port so server queues data onto kTLS TX.
                conn_pkt = bytes([1]) + (1).to_bytes(4, "little") + bytes([1]) + bulk_port.to_bytes(2, "little") + b"127.0.0.1"
                o.write(frame(2, conn_pkt))
                raw.sendall(out.read())
                time.sleep(0.03)
                # Send WS Close + TLS close_notify + TCP SHUT_WR while slowly draining RX.
                o.write(frame(8, b"\x03\xe8"))
                try: o.unwrap()
                except ssl.SSLWantReadError: pass
                raw.sendall(out.read())
                raw.shutdown(socket.SHUT_WR)
                got_zero = False; got_bytes = 0
                while True:
                    d = raw.recv(4096)
                    if not d:
                        break
                    inc.write(d)
                    try:
                        while True:
                            chunk = o.read(65536)
                            if not chunk:
                                break
                            got_bytes += len(chunk)
                    except ssl.SSLZeroReturnError:
                        got_zero = True
                    except ssl.SSLWantReadError:
                        pass
                    time.sleep(0.002)
                if got_zero and got_bytes >= 128 * 1024:
                    clean_half += 1
                else:
                    half_errs.append(f"t{trial}:zero={got_zero},bytes={got_bytes}")
            except OSError as e:
                half_errs.append(f"t{trial}:{e.__class__.__name__}:{e}")
            finally:
                raw.close()
        bulk_stop.set(); bulk_ls.close()
        ok(clean_half == 8, f"slow-reading half-close (SHUT_WR + close_notify) clean close: {clean_half}/8 ({half_errs[:3]})")

    # ---------------------------------------------------------------- client KeyUpdate (openssl s_client k / K)
    # Kernels before 6.14 (e.g. 6.8) have no kTLS rekey (no TlsRxRekeyOk in tls_stat): the new RX key
    # cannot be installed, so the documented behaviour there is a prompt close (no stall), server alive.
    lk = None if v2mode.V2 else ktls_lock()
    ku_t0 = time.monotonic()  # 60.12: the rate-limit check below needs all refusals inside one 60 s window
    for cmd, req in ((b"k\n", False), (b"K\n", True)):
        for attempt in (1, 2, 3):
            st0 = {} if v2mode.V2 else tls_stat()
            sc = SClient(PORT, "-tls1_3", "-msg")
            sc.send(upgrade_req())
            got101 = sc.wait_for(b"101 Switching Protocols")
            sc.send(frame(9, b"pre1")); pre = sc.wait_for(b"\x8a\x04pre1")
            sc.send(cmd); time.sleep(0.3)
            what = f"client KeyUpdate {'update_requested' if req else 'update_not_requested'}: 101={got101} ping before={pre}"
            if not REKEY:
                closed = sc.gone(); cn = sc.wait_for(CLOSE_NOTIFY_IN, 1)
                sc.close()
                ok(got101 and pre and closed and cn, f"{what}, no kernel rekey -> connection closed={closed} with close_notify={cn}")
                break
            sc.send(frame(9, b"aft1")); aft = sc.wait_for(b"\x8a\x04aft1")
            sc.send(frame(9, b"aft2")); aft2 = sc.wait_for(b"\x8a\x04aft2")
            sku = sc.wait_for(b"<<< TLS 1.3, Handshake [length 0005], KeyUpdate", 1 if req else 0.2)  # the server's own KeyUpdate, on this connection
            alive = sc.p.poll() is None
            sc.close()
            if v2mode.V2:
                ok(got101 and pre and aft and aft2 and alive and sku == req,
                   f"{what} after={aft},{aft2} alive={alive} server KeyUpdate seen={sku} (userspace TLS)")
                break
            st1 = tls_stat()
            drx = st1["TlsRxRekeyOk"] - st0["TlsRxRekeyOk"]; dtx = st1["TlsTxRekeyOk"] - st0["TlsTxRekeyOk"]
            rest = got101 and pre and aft and aft2 and alive and drx >= 1   # everything but the TX counter
            if rest and not req and dtx >= 1 and not sku and attempt < 3:   # only a try that is good but for the host's TX counter runs again
                print(f"note: client KeyUpdate update_not_requested, try {attempt}: TX rekeys +{dtx} on the host and no KeyUpdate from this "
                      f"server on the connection (another server's start): the case runs again", flush=True)
                continue
            ok(rest and (dtx >= 1) == req and sku == req,
               f"{what} after={aft},{aft2} alive={alive} kernel RX rekeys +{drx} TX rekeys +{dtx} server KeyUpdate seen={sku}"
               + (f" (try {attempt})" if attempt > 1 else ""))
            break

    # ---------------------------------------------------------------- 40.09 KeyUpdate right behind application data
    for cmd, req in ((b"k\n", False), (b"K\n", True)):
        for tail in (True, False):
            st0 = {} if v2mode.V2 else tls_stat()
            px = HoldProxy(PORT); sc = SClient(px.port, "-tls1_3", "-msg")
            sc.send(upgrade_req())
            got101 = sc.wait_for(b"101 Switching Protocols")
            px.hold()
            sc.send(frame(9, b"kuA1")); r1 = px.wait_records(1)
            sc.send(cmd); r2 = px.wait_records(2)
            want = 3 if tail else 2
            if tail:
                sc.send(frame(9, b"kuB1")); r2 = r2 and px.wait_records(3)
            nrec = px.records(); px.flush()
            pa = sc.wait_for(b"\x8a\x04kuA1")
            what = (f"KeyUpdate {'update_requested' if req else 'update_not_requested'} behind data, one segment "
                    f"({nrec} records{'' if tail else ', then a ping in a later segment'})")
            if not REKEY:
                closed = sc.gone(); cn = sc.wait_for(CLOSE_NOTIFY_IN, 1)
                sc.close()
                ok(got101 and r1 and r2 and nrec == want and pa and closed and cn,
                   f"{what}: pong before={pa}, no kernel rekey -> connection closed={closed} with close_notify={cn} (no stall)")
                continue
            if tail:
                pb = sc.wait_for(b"\x8a\x04kuB1", 3)
            else:
                time.sleep(0.2); sc.send(frame(9, b"kuC1")); pb = sc.wait_for(b"\x8a\x04kuC1", 3)
            sku = sc.wait_for(b"<<< TLS 1.3, Handshake [length 0005], KeyUpdate", 1) if req else None
            alive = sc.p.poll() is None
            sc.close()
            if v2mode.V2:
                ok(got101 and r1 and r2 and nrec == want and pa and pb and sku in (None, True) and alive,
                   f"{what}: pong before={pa} after={pb} server KeyUpdate={sku} alive={alive} (userspace TLS)")
            else:
                st1 = tls_stat()
                drx = st1["TlsRxRekeyOk"] - st0["TlsRxRekeyOk"]
                ok(got101 and r1 and r2 and nrec == want and pa and pb and sku in (None, True) and alive and drx >= 1,
                   f"{what}: pong before={pa} after={pb} server KeyUpdate={sku} alive={alive} RX rekeys +{drx}")

    # 60.12: a refused client KeyUpdate (no kernel rekey) logs ONE line per 60 s with the reason and the way out
    # (TLS at a reverse proxy, or Linux 6.14+); with kernel rekey nothing is logged
    if REKEY:
        if v2mode.V2:
            # KeyUpdate spam cap: 4 rapid KeyUpdates without 1 MiB intervening app data succeed; 5th closes cleanly.
            sc = SClient(PORT, "-tls1_3", "-msg")
            sc.send(upgrade_req())
            got101 = sc.wait_for(b"101 Switching Protocols")
            sc.send(frame(9, b"fl00")); pre = sc.wait_for(b"\x8a\x04fl00")
            for _ in range(4):
                sc.send(b"k\n"); time.sleep(0.06)
            sc.send(frame(9, b"fl04")); mid = sc.wait_for(b"\x8a\x04fl04", 2)
            alive4 = sc.p.poll() is None
            sc.send(b"k\n")
            closed5 = sc.gone(3); cn5 = sc.wait_for(CLOSE_NOTIFY_IN, 1)
            sc.close()
            ok(got101 and pre and mid and alive4 and closed5 and cn5,
               f"KeyUpdate burst cap: 4 ok (mid={mid} alive={alive4}), 5th closed={closed5} close_notify={cn5}")
        kul = [l for l in open(f"{D}/srv{PORT}.log").read().splitlines() if "client sent a TLS 1.3 KeyUpdate" in l]
        ok(not kul, f"KeyUpdate with kernel rekey: no refusal log line ({len(kul)})")
    else:
        kul = [l for l in open(f"{D}/srv{PORT}.log").read().splitlines() if "client sent a TLS 1.3 KeyUpdate" in l]
        took = time.monotonic() - ku_t0
        want = len(kul) == 1 if took < 55 else 1 <= len(kul) <= 2
        ok(want and "6.14" in kul[0] and "reverse proxy" in kul[0] and "1 such close(s)" in kul[0],
           f"KeyUpdate refused 6x in {took:.0f} s: {len(kul)} log line(s) (rate-limited, 1 per 60 s): {kul[:1]}")
    if lk is not None:
        ktls_unlock(lk, "client KeyUpdate cases")

    # ---------------------------------------------------------------- SIGHUP reload
    d2 = f"{D}/live"; os.mkdir(d2); shutil.copy(A[0], f"{d2}/c.pem"); shutil.copy(A[1], f"{d2}/k.pem")
    srv = start(PORT + 1, "--tls-cert", f"{d2}/c.pem", "--tls-key", f"{d2}/k.pem")
    old = Ws(PORT + 1); ok(old.ping(b"old0") and fp(PORT + 1, "a.test") == FA, "reload: before SIGHUP cert A")
    shutil.copy(C[0], f"{d2}/c.pem"); shutil.copy(C[1], f"{d2}/k.pem")
    ok(fp(PORT + 1, "a.test") == FA, "reload: files replaced, no SIGHUP yet -> still cert A")
    srv.send_signal(signal.SIGHUP); time.sleep(0.3)
    got = fp(PORT + 1, "a.test")
    ok(got == FC, f"reload: after SIGHUP new connections get cert C [{got}]")
    ok(old.ping(b"old1"), "reload: connection from before the reload still works")
    open(f"{d2}/c.pem", "w").write("-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n")
    srv.send_signal(signal.SIGHUP); time.sleep(0.3)
    got = fp(PORT + 1, "a.test"); log = open(f"{D}/srv{PORT + 1}.log").read()
    ok(got == FC and "reload failed" in log and srv.poll() is None,
       f"reload: bad cert file -> old config kept [{got}], error logged, server alive")
    shutil.copy(C[0], f"{d2}/c.pem"); shutil.copy(B[1], f"{d2}/k.pem")
    srv.send_signal(signal.SIGHUP); time.sleep(0.3)
    ok(fp(PORT + 1, "a.test") == FC, "reload: cert/key mismatch -> old config kept")
    ok(old.ping(b"old2"), "reload: old connection still works after failed reloads")
    old.s.close()
    if v2mode.V2:
        for sni in ("a.test", "nomatch.test", None):
            ok(fp(PORT + 1, sni) == FC, f"single-cert SNI fast path ({sni}) -> cert C")
        w1 = Ws(PORT + 1, "nomatch.test"); ok(w1.ping(b"sc1"), "single-cert SNI fast path: upgrade + ping/pong"); w1.s.close()

    # ---------------------------------------------------------------- server KeyUpdate + cipher order (+ pre-101 GET)
    p2_args = ["--tls-cert", A[0], "--tls-key", A[1], "--tls-rekey-records", "64", "--tls-cipher-order", "server"]
    start(PORT + 2, *p2_args)
    if v2mode.V2:
        # Pre-101 plain GET 200 works cleanly over pure-userspace TLS 1.3.
        s = tls_conn(PORT + 2, "a.test")
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        resp = s.recv(1024); s.close()
        ok(resp.startswith(b"HTTP/1.1 200"), f"userspace TLS pre-101 GET -> {resp[:24]!r}")
    lk = None if v2mode.V2 else ktls_lock()
    st0 = {} if v2mode.V2 else tls_stat()
    w = Ws(PORT + 2); good = 0
    try:
        for i in range(600):
            good += w.ping(b"r%05d" % i)
    except (OSError, EOFError) as e:  # e.g. a KeyUpdate the kernel could not follow: bad record mac
        print(f"rekey-64 connection broke after {good} pings: {e.__class__.__name__} {e}", flush=True)
    w.s.close(); st1 = {} if v2mode.V2 else tls_stat()
    if v2mode.V2:
        ok(good == 600, f"TLS 1.3: 600 ping/pong ok={good}")
        v2mode.skip("--tls-rekey-records: server-initiated KeyUpdate counts (dropped in v2)")
    elif REKEY:
        drx = st1["TlsRxRekeyOk"] - st0["TlsRxRekeyOk"]; dtx = st1["TlsTxRekeyOk"] - st0["TlsTxRekeyOk"]
        ok(good == 600 and dtx >= 5 and drx >= 5,
           f"--tls-rekey-records 64: 600 ping/pong ok={good}, server TX rekeys +{dtx}, client RX rekeys (update_requested) +{drx}")
    else:  # the startup probe found no kernel rekey: no KeyUpdate at all (one would break the connection here)
        log = open(f"{D}/srv{PORT + 2}.log").read()
        ok(good == 600 and "no kTLS rekey" in log,
           f"--tls-rekey-records 64, no kernel rekey: 600 ping/pong ok={good}, startup log says no kTLS rekey="
           f"{'no kTLS rekey' in log}")
    def neg(port, suites, extra=()):
        out = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", *extra, "-ciphersuites", suites, "-tls1_3"],
                             input=b"", capture_output=True, timeout=5).stdout.decode(errors="replace")
        return next((l.split("Cipher is")[1].strip() for l in out.splitlines() if "Cipher is" in l), "?")
    pref = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"
    first, first12 = ("TLS_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256") if v2mode.V2 else ("TLS_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384")
    if v2mode.V2:
        ok(neg(PORT, pref) == first, f"cipher order server (v2 default): client prefers ChaCha20 -> {neg(PORT, pref)}")
    else:
        ok(neg(PORT, pref) == "TLS_CHACHA20_POLY1305_SHA256", f"cipher order client (default): client prefers ChaCha20 -> {neg(PORT, pref)}")
    ok(neg(PORT + 2, pref) == first, f"cipher order server: client prefers ChaCha20 -> {neg(PORT + 2, pref)}")
    pref2 = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
    ok(neg(PORT + 2, pref2) == "TLS_AES_128_GCM_SHA256", f"cipher order server: client offers ChaCha20, AES-128 -> {neg(PORT + 2, pref2)}")
    ok(neg(PORT + 2, "TLS_CHACHA20_POLY1305_SHA256") == "TLS_CHACHA20_POLY1305_SHA256", "cipher order server: ChaCha20-only client still served")
    c12 = ctx(ssl.TLSVersion.TLSv1_2); c12.set_ciphers("ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256")
    s = c12.wrap_socket(socket.create_connection(("127.0.0.1", PORT + 2)), server_hostname="x"); c = s.cipher()[0]; s.close()
    ok(c == first12, f"cipher order server, TLS 1.2: -> {c}")
    w = Ws(PORT + 2, maxv=ssl.TLSVersion.TLSv1_2); good = sum(w.ping(b"t%04d" % i) for i in range(200)); w.s.close()
    ok(good == 200, "TLS 1.2 with --tls-rekey-records 64: no KeyUpdate (1.3 only), 200 ping/pong ok")
    if lk is not None:
        ktls_unlock(lk, "server KeyUpdate cases")
    for p in procs:
        ok(p.poll() is None, f"server pid {p.pid} alive at the end")
finally:
    for p in procs:
        p.kill(); p.wait()
    shutil.rmtree(D, ignore_errors=True)
print("ALL PASS" if not fails else f"{fails} FAILURES"); sys.exit(1 if fails else 0)
