#!/usr/bin/env python3
"""Differential, interoperability and adversarial tests for rattle-tls.

Drives the proved `tls_oracle` binary against OpenSSL 3 over TCP, against RFC 8448, and against
the independent implementation in reference.py.
"""

import argparse
import collections
import itertools
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time

import reference as ref
from reference import CCS, HYBRID, X25519, extension, message, plaintext, sha256, split_records, vec

HOST = b"example.com"
START, WAIT_SH, WAIT_EE, WAIT_CERT, WAIT_CV, WAIT_FIN, SEND_FIN, CONNECTED, CLOSED, FAILED = range(10)
DESCRIPTIONS = {
    "UnexpectedMessage": 10, "BadRecordMac": 20, "RecordOverflow": 22, "HandshakeFailure": 40,
    "BadCertificate": 42, "UnsupportedCertificate": 43, "CertificateExpired": 45, "IllegalParameter": 47, "UnknownCa": 48,
    "DecodeError": 50, "DecryptError": 51, "ProtocolVersion": 70, "MissingExtension": 109,
    "UnsupportedExtension": 110,
}
counts = collections.Counter()
crypto = ref.Libcrypto()


def check(group, condition, what):
    counts[group] += 1
    if not condition:
        raise AssertionError(f"{group}: {what}")


def equal(group, got, want, what):
    check(group, got == want, f"{what}: got {got!r}, want {want!r}")


Status = collections.namedtuple("Status", "error fields phase alert")


class Oracle:
    def __init__(self, binary):
        self.proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def raw(self, name, *args):
        words = [name]
        for a in args:
            words.append(str(int(a)) if isinstance(a, (int, bool)) else a.hex() or "-")
        self.proc.stdin.write((" ".join(words) + "\n").encode())
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().decode().split()
        if not line:
            raise RuntimeError(f"the oracle stopped at {name}: {self.proc.stderr.read().decode()}")
        if line[-1] == "UnknownCommand":
            raise RuntimeError(f"the oracle doesn't know {name}")
        return line

    def values(self, name, *args):
        line = self.raw(name, *args)
        if line[0] != "OK":
            raise AssertionError(f"{name}: {line}")
        return [unhex(x) for x in line[1:]]

    def session(self, name, *args):
        """Runs a command of the client (C_) or server (S_) session."""
        line = self.raw(name, *args)
        error = line[1] if line[0] == "ERR" else None
        return Status(error, line[1:-2] if error is None else line[2:-2], int(line[-2]), unhex(line[-1]))

    def bytes_of(self, name, *args):
        status = self.session(name, *args)
        if status.error:
            raise AssertionError(f"{name}: {status}")
        return unhex(status.fields[-1]) if status.fields else b""

    def new_client(self, rng, host=HOST, hybrid=False, classical=True):
        line = self.raw("C_NEW", host, hybrid, classical, *(rng.randbytes(32) for _ in range(5)))
        assert line == ["OK"], line
        return self.bytes_of("C_HELLO")


def unhex(text):
    return b"" if text == "-" else bytes.fromhex(text)


class Pki:
    """Certificates that the openssl command line makes fresh for each run."""

    def __init__(self, openssl, folder):
        self.openssl, self.folder = openssl, folder
        ca = "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n"
        leaf = "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:%s\n"
        self.root = self.make("root", "Test Root", None, ca)
        self.other_root = self.make("other", "Test Root", None, ca)
        self.inter = self.make("inter", "Test Issuer", "root", ca)
        self.leaf = self.make("leaf", "Leaf", "inter", leaf % "example.com")
        self.direct = self.make("direct", "Direct", "root", leaf % "example.com")
        self.fake_inter = self.make("fake", "Test Fake Issuer", "root", leaf % "fake.example")
        self.under_fake = self.make("under", "Under Fake", "fake", leaf % "example.com")
        self.stranger = self.make("stranger", "Stranger", "other", leaf % "example.com")
        no_sign = leaf.replace("digitalSignature", "keyAgreement")
        self.no_sign = self.make("nosign", "No Signing", "inter", no_sign % "example.com")
        self.seed = {name: self.run("pkey", "-in", self.path(name + ".key"), "-outform", "DER")[-32:]
                     for name in ("leaf", "direct", "under", "stranger", "nosign")}

    def path(self, name):
        return os.path.join(self.folder, name)

    def run(self, *args):
        return subprocess.run([self.openssl, *args], check=True, capture_output=True).stdout

    def make(self, name, subject, issuer, extensions):
        with open(self.path(name + ".ext"), "w", encoding="ascii") as f:
            f.write(extensions)
        key, request, pem = (self.path(name + end) for end in (".key", ".csr", ".pem"))
        self.run("genpkey", "-algorithm", "ed25519", "-out", key)
        self.run("req", "-new", "-key", key, "-subj", "/CN=" + subject, "-out", request)
        sign = ["-signkey", key] if issuer is None else ["-CA", self.path(issuer + ".pem"), "-CAkey", self.path(issuer + ".key")]
        serial = str(random.getrandbits(60) + 1)
        self.run("x509", "-req", "-in", request, *sign, "-set_serial", serial, "-days", "30",
                 "-extfile", self.path(name + ".ext"), "-out", pem)
        return self.run("x509", "-in", pem, "-outform", "DER")


# Live OpenSSL peers over TCP.


class Wire:
    """Reads and writes whole TLS records on a socket."""

    def __init__(self, sock):
        self.sock = sock
        sock.settimeout(20)

    def send(self, data):
        self.sock.sendall(data)

    def exactly(self, size):
        data = b""
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            if not part:
                raise EOFError("the peer closed the connection")
            data += part
        return data

    def record(self):
        header = self.exactly(5)
        return header + self.exactly(int.from_bytes(header[3:], "big"))


class Process:
    """An openssl child whose output is collected by a thread."""

    def __init__(self, args):
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.output = b""
        self.thread = threading.Thread(target=self.collect, daemon=True)
        self.thread.start()

    def collect(self):
        while True:
            part = os.read(self.proc.stdout.fileno(), 65536)
            if not part:
                return
            self.output += part

    def wait_for(self, what, count=1):
        end = time.time() + 20
        while self.output.count(what) < count:
            if time.time() > end:
                raise TimeoutError(f"openssl never printed {what[:60]!r}:\n{self.output[-2000:].decode(errors='replace')}")
            time.sleep(0.005)

    def write(self, data):
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def stop(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.thread.join(5)


def digits(rng, size):
    """Payload that openssl's interactive commands, which are letters, never match."""
    return "".join(rng.choices("0123456789", k=size)).encode()


class Bridge:
    """Connects one oracle session, C or S, to a TCP peer."""

    def __init__(self, oracle, side, wire):
        self.oracle, self.side, self.wire, self.controls = oracle, side, wire, 0

    def send(self, data):
        for i in range(0, max(len(data), 1), 16384):
            self.wire.send(self.oracle.bytes_of(self.side + "_ENCRYPT", data[i : i + 16384]))

    def receive(self):
        status = self.oracle.session(self.side + "_DECRYPT", self.wire.record())
        assert status.error is None, status
        self.controls += status.fields[0] == "control"
        return status

    def read(self, size):
        data = b""
        while len(data) < size:
            event, body = self.receive().fields
            assert event in ("data", "control"), event
            data += unhex(body)
        return data

    def wait_control(self):
        assert self.receive().fields[0] == "control"

    def exchange(self, rng, peer, group):
        """Application data of several sizes in both directions."""
        for size in (1, 5, 700, 16384, 16385, 50000):
            data = digits(rng, size)
            self.send(data)
            peer.wait_for(data)
            counts[group] += 1
            data = digits(rng, size) + b"\n"
            peer.write(data)
            equal(group, self.read(len(data)), data, f"{size} bytes from openssl")


def tls_options(group):
    return ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-groups", group]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def client_against_openssl(oracle, pki, rng, group, key_updates):
    name = "openssl s_server " + group
    port = free_port()
    server = Process([pki.openssl, "s_server", "-naccept", "1", "-accept", f"127.0.0.1:{port}", "-cert", pki.path("leaf.pem"),
                      "-key", pki.path("leaf.key"), "-cert_chain", pki.path("inter.pem"), *tls_options(group)])
    try:
        server.wait_for(b"ACCEPT")
        with socket.create_connection(("127.0.0.1", port)) as sock:
            wire = Wire(sock)
            bridge = Bridge(oracle, "C", wire)
            hybrid = group == "X25519MLKEM768"
            wire.send(oracle.new_client(rng, hybrid=hybrid, classical=not hybrid))
            phase = WAIT_SH
            while phase != SEND_FIN:
                status = oracle.session("C_READ", wire.record(), pki.root, int(time.time()))
                assert status.error is None, status
                phase = status.phase
            wire.send(oracle.bytes_of("C_FINISHED"))
            counts[name] += 1
            bridge.exchange(rng, server, name)
            for _ in range(key_updates):
                # OpenSSL answers with a KeyUpdate of its own before its next data.
                controls = bridge.controls
                wire.send(oracle.bytes_of("C_KEY_UPDATE", True))
                bridge.exchange(rng, server, name)
                equal(name, bridge.controls, controls + 1, "the answer to a KeyUpdate")
                server.write(b"K\n")
                bridge.wait_control()
                bridge.exchange(rng, server, name)
                server.write(b"k\n")
                bridge.wait_control()
                bridge.exchange(rng, server, name)
            status = oracle.session("C_CLOSE")
            equal(name, status.phase, CLOSED, "close")
            wire.send(status.alert)
            server.wait_for(b"DONE")
            # OpenSSL answers a close_notify with its own: one sealed alert of 24 bytes.
            record = wire.record()
            equal(name, (record[0], len(record)), (23, 24), "close_notify from openssl")
            counts[name] += 1
    finally:
        server.stop()
    check(name, b"error" not in server.output.lower().replace(b"verify error", b""), server.output[-1500:])


def server_against_openssl(oracle, pki, rng, group, close_first, key_updates):
    name = "openssl s_client " + group
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(20)
        port = listener.getsockname()[1]
        client = Process([pki.openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-CAfile", pki.path("root.pem"),
                          "-servername", "example.com", "-verify_hostname", "example.com", "-verify_return_error",
                          *tls_options(group)])
        try:
            sock, _ = listener.accept()
            with sock:
                wire = Wire(sock)
                bridge = Bridge(oracle, "S", wire)
                oracle.raw("S_NEW", True, True)
                equal(name, oracle.bytes_of("S_READ", wire.record()), HOST, "server_name")
                wire.send(oracle.bytes_of("S_FLIGHT", pki.leaf, pki.inter, pki.seed["leaf"], *(rng.randbytes(32) for _ in range(3))))
                phase = 2
                while phase != CONNECTED:
                    status = oracle.session("S_READ", wire.record())
                    assert status.error is None, (status, client.output[-1500:])
                    phase = status.phase
                client.wait_for(b"Verify return code: 0 (ok)")
                counts[name] += 1
                bridge.exchange(rng, client, name)
                for _ in range(key_updates):
                    # OpenSSL answers with a KeyUpdate of its own before its next data.
                    controls = bridge.controls
                    wire.send(oracle.bytes_of("S_KEY_UPDATE", True))
                    bridge.exchange(rng, client, name)
                    equal(name, bridge.controls, controls + 1, "the answer to a KeyUpdate")
                    client.write(b"K\n")
                    bridge.wait_control()
                    bridge.exchange(rng, client, name)
                if close_first:
                    status = oracle.session("S_CLOSE")
                    wire.send(status.alert)
                    client.wait_for(b"closed")
                else:
                    client.write(b"Q\n")
                    status = bridge.receive()
                    equal(name, (status.fields[0], status.phase), ("closed", CLOSED), "close_notify from openssl")
                counts[name] += 1
        finally:
            client.stop()


def openssl_rejects(oracle, pki, rng):
    """OpenSSL refuses a rattle server with the wrong chain, and a rattle client refuses OpenSSL's."""
    name = "openssl rejects"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        client = Process([pki.openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-CAfile", pki.path("root.pem"),
                          "-verify_return_error", *tls_options("X25519")])
        sock, _ = listener.accept()
        with sock:
            wire = Wire(sock)
            oracle.raw("S_NEW", True, True)
            oracle.bytes_of("S_READ", wire.record())
            wire.send(oracle.bytes_of("S_FLIGHT", pki.stranger, b"", pki.seed["stranger"], *(rng.randbytes(32) for _ in range(3))))
            status = oracle.session("S_READ", wire.record())
            while status.error is None and status.phase == 2:
                status = oracle.session("S_READ", wire.record())
            equal(name, (status.error, status.phase, status.alert), ("PeerAlert", FAILED, b""), "alert from s_client")
        client.stop()


def live_interop(oracle, pki, rng, group, rounds):
    for i in range(rounds):
        client_against_openssl(oracle, pki, rng, group, key_updates=1 + i % 3)
        server_against_openssl(oracle, pki, rng, group, close_first=i % 2 == 0, key_updates=1 + i % 3)


# Vectors and differential checks of the key schedule, the records and the key exchange.

# RFC 8448 Section 3, Simple 1-RTT Handshake.
RFC8448 = {
    "shared": "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d",
    "hello_hash": "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
    "early": "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a",
    "handshake": "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
    "master": "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
    "client_hs": "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
    "server_hs": "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
    "server_key": "3fce516009c21727d0f2e4e86ee403bc",
    "server_iv": "5d313eb2671276ee13000b30",
    "server_finished_key": "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",
}


def schedule_fields(answer):
    names = ["early", "handshake", "master"]
    for side in ("client_hs", "server_hs", "client_ap", "server_ap"):
        names += [side, side + "_key", side + "_iv", side + "_finished_key", side + "_verify", side + "_next"]
    return dict(zip(names, answer))


def rfc8448(oracle):
    v = {k: bytes.fromhex(x) for k, x in RFC8448.items()}
    got = schedule_fields(oracle.values("SCHEDULE", v["shared"], v["hello_hash"], bytes(32)))
    for name in ("early", "handshake", "master", "client_hs", "server_hs"):
        equal("RFC 8448 vectors", got[name], v[name], name)
    equal("RFC 8448 vectors", got["server_hs_finished_key"], v["server_finished_key"], "finished key")
    # The trace is for AES-128-GCM, so its key has 16 bytes and needs its own label call.
    for label, want in ((b"key", v["server_key"]), (b"iv", v["server_iv"])):
        answer = oracle.values("LABEL", v["server_hs"], label, b"", len(want))[0]
        equal("RFC 8448 vectors", answer, want, label.decode())


def key_schedule(oracle, rng, cases):
    group = "key schedule vs reference"
    for i in range(cases):
        shared, hello, finished = rng.randbytes(64 if i % 2 else 32), rng.randbytes(32), rng.randbytes(32)
        keys = ref.Schedule(shared, hello)
        want = [keys.early, keys.handshake, keys.master]
        for secret in (keys.client_hs, keys.server_hs, *keys.application(finished)):
            want += [secret, ref.expand_label(secret, b"key", b"", 32), ref.expand_label(secret, b"iv", b"", 12),
                     ref.expand_label(secret, b"finished", b"", 32), ref.verify_data(secret, finished),
                     ref.expand_label(secret, b"traffic upd", b"", 32)]
        equal(group, oracle.values("SCHEDULE", shared, hello, finished), want, f"case {i}")
        label, context, size = rng.randbytes(rng.randint(0, 12)), rng.randbytes(rng.randint(0, 32)), rng.randint(1, 256)
        want = ref.expand_label(shared[:32], label, context, size)
        equal(group, oracle.values("LABEL", shared[:32], label, context, size)[0], want, f"label {i}")
        chunks = [rng.randbytes(rng.choice((0, 1, 55, 56, 63, 64, 65, 119, 128, rng.randint(1, 900)))) for _ in range(6)]
        want = [sha256(b"".join(chunks[: k + 1])) for k in range(6)]
        equal(group, oracle.values("TRANSCRIPT", *chunks), want, f"transcript {i}")


def records(oracle, rng, cases):
    group = "records vs OpenSSL"
    for i in range(cases):
        secret = rng.randbytes(32)
        tx, rx = ref.Direction(crypto, secret), ref.Direction(crypto, secret)
        size = rng.choice((0, 1, 16, 1000, 16383, 16384)) if i % 3 == 0 else rng.randint(0, 2000)
        seq = rng.choice((0, 1, 255, 256, 2**32, 2**56 + 1, 2**64 - 2, rng.getrandbits(63)))
        tx.seq = rx.seq = seq
        kind, data = rng.choice((21, 22, 23)), rng.randbytes(size)
        sealed = oracle.values("SEAL", tx.key, tx.iv, seq, kind, data)[0]
        equal(group, sealed, tx.seal(kind, data), f"seal {i}")
        padded = rx.seal(kind, data, padding=rng.randint(0, 16384 - size) if i % 2 else 0)
        answer = oracle.raw("OPEN", tx.key, tx.iv, seq, padded)
        want = ["OK", f"{kind:02x}", data.hex() or "-"] if data or kind == 23 else ["ERR", "InvalidLength", "zeroed"]
        equal(group, answer, want, f"open {i}")
        broken = bytearray(sealed)
        broken[rng.randrange(5, len(broken))] ^= 1 << rng.randrange(8)
        equal(group, oracle.raw("OPEN", tx.key, tx.iv, seq, bytes(broken)), ["ERR", "BadRecordMac", "zeroed"], f"tag {i}")
        equal(group, oracle.raw("OPEN", tx.key, tx.iv, seq ^ 2, sealed), ["ERR", "BadRecordMac", "zeroed"], f"seq {i}")
        cut = sealed[: rng.randrange(len(sealed))]
        check(group, oracle.raw("OPEN", tx.key, tx.iv, seq, cut)[0::2] == ["ERR", "zeroed"], f"cut {i}")
    key, iv = rng.randbytes(32), rng.randbytes(12)
    last = 2**64 - 1
    equal(group, oracle.raw("SEAL", key, iv, last, 23, b"x"), ["ERR", "SequenceExhausted"], "last sequence number")
    equal(group, oracle.raw("SEAL", key, iv, 0, 23, bytes(16385)), ["ERR", "RecordOverflow"], "long plaintext")
    tx = ref.Direction(crypto, key)
    tx.seq = 2**64 - 1
    for what, seq, record, error in (
        ("last sequence number", last, tx.seal(23, b"x"), "SequenceExhausted"),
        ("16385 bytes of content", 0, None, "RecordOverflow"),
        ("no content type", 0, None, "InvalidContentType"),
    ):
        if record is None:
            tx.use(key)
            inner = bytes([7]) * 16385 + b"\x17" if error == "RecordOverflow" else bytes(40)
            header = bytes([23, 3, 3]) + (len(inner) + 16).to_bytes(2, "big")
            record = header + crypto.seal(tx.key, tx.iv, header, inner)
        equal(group, oracle.raw("OPEN", tx.key, tx.iv, seq, record), ["ERR", error, "zeroed"], what)


def hybrid_exchange(oracle, rng, cases):
    group = "hybrid key exchange vs FIPS 203"
    for i in range(cases):
        d, z, seed, ours, theirs = (rng.randbytes(32) for _ in range(5))
        ek, dk = ref.MlKem768.keygen(d, z)
        equal(group, oracle.values("KEYGEN", d, z), [ek, dk], f"key {i}")
        public = [crypto.public(crypto.X25519, s) for s in (ours, theirs)]
        ct, ss = ref.MlKem768.encaps(ek, seed)
        want = ss + crypto.x25519(ours, public[1])
        answer = oracle.values("RESPOND", ek + public[0], theirs, public[1], seed)
        equal(group, answer, [ct + public[1], want], f"server {i}")
        equal(group, oracle.values("AGREE", ct + public[1], ours, dk)[0], want, f"client {i}")
        # A changed ciphertext gives FIPS 203's implicit rejection secret, not an error.
        bad = bytearray(ct)
        bad[rng.randrange(1088)] ^= 1
        want = ref.MlKem768.decaps(dk, bytes(bad)) + want[32:]
        equal(group, oracle.values("AGREE", bytes(bad) + public[1], ours, dk)[0], want, f"rejection {i}")
        unreduced = bytearray(ek)
        at = 3 * rng.randrange(384)
        unreduced[at], unreduced[at + 1] = 0xFF, 0xFF
        equal(group, oracle.raw("RESPOND", bytes(unreduced) + public[0], theirs, public[1], seed),
              ["ERR", "IllegalParameter"], f"unreduced {i}")
        equal(group, oracle.raw("RESPOND", ek + bytes(32), theirs, public[1], seed), ["ERR", "IllegalParameter"], "zero")
        equal(group, oracle.raw("AGREE", ct + bytes(32), ours, dk), ["ERR", "IllegalParameter"], "zero")


# Sessions against the reference peer, honest and hostile.


class Arena:
    """Runs the oracle's client or server against a reference peer."""

    def __init__(self, oracle, pki, rng):
        self.oracle, self.pki, self.rng = oracle, pki, rng
        self.now = int(time.time())

    def server(self, chain=None, seed=None, **options):
        chain = chain or [self.pki.leaf, self.pki.inter]
        return ref.Server(crypto, self.rng, chain, seed or self.pki.seed["leaf"], **options)

    def feed(self, flight, root=None, now=None):
        status = None
        for record in flight:
            status = self.oracle.session("C_READ", record, root or self.pki.root, now or self.now)
            if status.error:
                break
        return status

    def alert_of(self, status, rx):
        """The description in an alert, which may be sealed under the reference's reading keys."""
        if status.alert[:1] == b"\x15":
            return status.alert[6]
        rx.seq = 0
        kind, body = rx.open(status.alert)
        assert kind == 21 and body[0] == 2
        return body[1]

    def client(self, what, error, hybrid=False, host=HOST, root=None, now=None, edit=None, **options):
        """One client handshake, which has to end in `error`, or in success if that is None."""
        group = "client vs reference server" if error is None else "client rejects"
        hello = self.oracle.new_client(self.rng, host, hybrid, not hybrid)
        server = self.server(**options)
        flight = server.answer(hello)
        if edit:
            flight = edit(flight, server)
        status = self.feed(flight, root, now)
        equal(group, status.error, error, what)
        if error is None:
            equal(group, status.phase, SEND_FIN, what)
            server.finish(self.oracle.bytes_of("C_FINISHED"))
            return server
        equal(group, status.phase, FAILED, what)
        if error == "PeerAlert":
            equal(group, status.alert, b"", what)
        else:
            equal(group, self.alert_of(status, server.rx), DESCRIPTIONS[error], what + ", alert")
        self.stays_failed(group, "C", what)
        return None

    def stays_failed(self, group, side, what):
        for command, args in (("ENCRYPT", [b"x"]), ("DECRYPT", [bytes([23, 3, 3, 0, 17]) + bytes(17)]),
                              ("KEY_UPDATE", [True]), ("READ", [CCS, b"", 0] if side == "C" else [CCS])):
            status = self.oracle.session(f"{side}_{command}", *args)
            equal(group, (status.error, status.phase, status.alert), ("WrongState", FAILED, b""), f"{what}, then {command}")
            if command == "DECRYPT":
                equal(group, status.fields, ["zeroed"], what)
        if side == "C":
            equal(group, self.oracle.session("C_FINISHED").error, "WrongState", what)

    def accept(self, what, error, group_id=X25519, host=HOST, edit=None, flags=(True, True), tweak=None):
        """One server handshake, where `error` may come from the ClientHello or the second flight."""
        group = "server vs reference client" if error is None else "server rejects"
        peer = ref.Client(crypto, self.rng, group_id, host, tweak)
        self.oracle.raw("S_NEW", *flags)
        hello = peer.hello()
        for record in edit("hello", [hello], peer) if edit else [hello]:
            status = self.oracle.session("S_READ", record)
            if status.error:
                break
        rx = None
        if status.error is None and status.phase == 1:
            equal(group, unhex(status.fields[0]), host, "server_name")
            leaf, inter, seed = self.pki.leaf, self.pki.inter, self.pki.seed["leaf"]
            status = self.oracle.session("S_FLIGHT", leaf, inter, seed, *(self.rng.randbytes(32) for _ in range(3)))
            if status.error is None:
                equal(group, status.phase, 2, "phase after the flight")
                records = peer.finish(unhex(status.fields[0]), [leaf, inter], seed)
                rx = peer.rx
                for record in edit("finished", records, peer) if edit else records:
                    status = self.oracle.session("S_READ", record)
                    if status.error:
                        break
        equal(group, status.error, error, what)
        if error is None:
            equal(group, status.phase, CONNECTED, what)
            return peer
        equal(group, status.phase, FAILED, what)
        if error != "PeerAlert":
            equal(group, self.alert_of(status, rx), DESCRIPTIONS[error], what + ", alert")
        self.stays_failed(group, "S", what)
        return None


def talk(arena, side, peer, group):
    """Data, KeyUpdates, tickets and close_notify between a connected session and the reference."""
    oracle, rng = arena.oracle, arena.rng
    for _ in range(3):
        for size in (0, 1, 1000, 16384):
            data = rng.randbytes(size)
            equal(group, peer.rx.open(oracle.bytes_of(side + "_ENCRYPT", data)), (23, data), "data to the peer")
            status = oracle.session(side + "_DECRYPT", peer.tx.seal(23, data, padding=rng.choice((0, 1, 16384 - size))))
            equal(group, status.fields, ["data", data.hex() or "-"], "data from the peer")
        request = rng.random() < 0.5
        record = oracle.bytes_of(side + "_KEY_UPDATE", request)
        equal(group, peer.rx.open(record), (22, bytes([24, 0, 0, 1, request])), "KeyUpdate to the peer")
        peer.rx.update()
        for request in (0, 1):
            status = oracle.session(side + "_DECRYPT", peer.tx.seal(22, bytes([24, 0, 0, 1, request])))
            equal(group, status.fields, ["control", "-"], "KeyUpdate from the peer")
            peer.tx.update()
        owed, data = split_records(oracle.bytes_of(side + "_ENCRYPT", b"after"))
        equal(group, peer.rx.open(owed), (22, bytes([24, 0, 0, 1, 0])), "the answer to a KeyUpdate")
        peer.rx.update()
        equal(group, peer.rx.open(data), (23, b"after"), "data after the answer")
    if side == "C":
        ticket = message(4, bytes(8) + vec(1, b"n") + vec(2, rng.randbytes(200)) + vec(2, b""))
        for part in (ticket * 2, ticket[:1], ticket[1:9], ticket[9:] + ticket[:100], ticket[100:]):
            equal(group, oracle.session("C_DECRYPT", peer.tx.seal(22, part)).fields, ["control", "-"], "tickets")
    equal(group, oracle.session(side + "_DECRYPT", peer.tx.seal(21, b"\x01\x5a")).fields, ["control", "-"], "user_canceled")
    status = oracle.session(side + "_DECRYPT", peer.tx.seal(21, b"\x01\0"))
    equal(group, (status.fields, status.phase), (["closed", "-"], CLOSED), "close_notify")
    equal(group, peer.rx.open(status.alert), (21, b"\x01\0"), "close_notify in answer")
    equal(group, oracle.session(side + "_ENCRYPT", b"x").error, "Closed", "data after close_notify")


def fragments(size):
    """Cuts the joined flight into record contents of `size` bytes."""
    def pack(messages):
        joined = b"".join(messages)
        return [joined[i : i + size] for i in range(0, len(joined), size)]
    return pack


def honest(arena, rounds):
    for i in range(rounds):
        hybrid = i % 2 == 1
        pack = [None, fragments(1 << 14), fragments(arena.rng.randint(1, 60)), fragments(1)][i % 4]
        talk(arena, "C", arena.client("handshake", None, hybrid, pack=pack), "client vs reference server")
        talk(arena, "S", arena.accept("handshake", None, HYBRID if hybrid else X25519), "server vs reference client")
    pki = arena.pki
    arena.client("root in the chain", None, chain=[pki.leaf, pki.inter, pki.root])
    arena.client("leaf under the root", None, chain=[pki.direct], seed=pki.seed["direct"])
    arena.client("leaf, then the root", None, chain=[pki.direct, pki.root], seed=pki.seed["direct"])

    def split_hello(stage, parts, _peer):
        body = parts[0][5:]
        return [plaintext(22, body[i : i + 50], 0x0301) for i in range(0, len(body), 50)] if stage == "hello" else parts

    arena.accept("a ClientHello in fragments", None, edit=split_hello)
    arena.accept("no server_name", None, host=b"", tweak=lambda n, d: [x for x in d if x[0] != 0] if n == "extensions" else d)
    arena.accept("unknown extensions", None, tweak=lambda n, d: [(0x0A0A, b""), *d, (21, bytes(99))] if n == "extensions" else d)


def replace_fields(**changes):
    return lambda name, data: {**data, **changes} if name == "fields" else data


def hostile_servers(arena):
    pki, rng, reject = arena.pki, arena.rng, arena.client
    share = extension(51, X25519.to_bytes(2, "big") + vec(2, crypto.public(crypto.X25519, rng.randbytes(32))))
    tls13 = extension(43, b"\x03\x04")

    for hybrid in (False, True):
        for tail in (b"\x01", b"\x00"):
            for _ in range(8):
                marked = rng.randbytes(24) + b"DOWNGRD" + tail
                reject("downgrade sentinel", "IllegalParameter", hybrid, tweak=replace_fields(random=marked))
        reject("HelloRetryRequest", "HandshakeFailure", hybrid, tweak=replace_fields(random=ref.SERVER_HELLO_RETRY))
        for old in (b"\x03\x03", b"\x03\x02", b"\x03\x01", b"\x03\0", b"\x7f\x1c"):
            reject("older version", "IllegalParameter", hybrid, tweak=replace_fields(extensions=extension(43, old) + share))
        reject("no supported_versions", "ProtocolVersion", hybrid, tweak=replace_fields(extensions=share))
        reject("no extensions", "ProtocolVersion", hybrid, tweak=replace_fields(extensions=b""))
    reject("no key_share", "MissingExtension", tweak=replace_fields(extensions=tls13))
    reject("twice supported_versions", "IllegalParameter", tweak=replace_fields(extensions=tls13 + tls13 + share))
    reject("twice key_share", "IllegalParameter", tweak=replace_fields(extensions=tls13 + share + share))
    reject("unasked extension", "UnsupportedExtension", tweak=replace_fields(extensions=tls13 + share + extension(41, b"\0\0")))
    for suite in (b"\x13\x01\0", b"\x13\x02\0", b"\xcc\xa8\0", b"\x13\x03\x01"):
        reject("suite or compression", "IllegalParameter", tweak=replace_fields(suite=suite))
    for sid in (b"", bytes(32), rng.randbytes(31)):
        reject("session id", "IllegalParameter", tweak=replace_fields(session_id=sid))
    for group, size in ((X25519, 31), (X25519, 33), (X25519, 0), (HYBRID, 1120), (0x17, 65), (0x1E, 56)):
        bad = extension(51, group.to_bytes(2, "big") + vec(2, rng.randbytes(size)))
        reject("key share", "IllegalParameter", tweak=replace_fields(extensions=tls13 + bad))
    for size in (1119, 1121, 1088, 32):
        bad = extension(51, HYBRID.to_bytes(2, "big") + vec(2, rng.randbytes(size)))
        reject("hybrid share", "IllegalParameter", True, tweak=replace_fields(extensions=tls13 + bad))
    reject("all-zero X25519 result", "IllegalParameter",
           tweak=replace_fields(extensions=tls13 + extension(51, b"\0\x1d" + vec(2, bytes(32)))))

    # Authentication.
    chain = [pki.leaf, pki.inter]
    for host in (b"example.org", b"www.example.com", b"xample.com", b"example.com.evil"):
        reject("wrong name", "BadCertificate", host=host)
    reject("expired", "CertificateExpired", now=arena.now + 60 * 86400)
    reject("not yet valid", "CertificateExpired", now=arena.now - 60 * 86400)
    reject("root of the same name", "BadCertificate", root=pki.other_root)
    reject("no intermediate", "UnknownCa", chain=[pki.leaf])
    reject("CA=false intermediate", "UnknownCa", chain=[pki.under_fake, pki.fake_inter], seed=pki.seed["under"])
    reject("chain of another root", "BadCertificate", chain=[pki.stranger], seed=pki.seed["stranger"])
    reject("key usage without signing", "BadCertificate", chain=[pki.no_sign, pki.inter], seed=pki.seed["nosign"])
    reject("another root in the chain", "UnknownCa", chain=[*chain, pki.other_root])
    reject("four certificates", "UnsupportedCertificate", chain=[*chain, pki.root, pki.root])
    reject("no certificate", "DecodeError", tweak=lambda n, d: message(11, b"\0" + vec(3, b"")) if n == "cert" else d)
    reject("another leaf's key", "DecryptError", seed=pki.seed["direct"])
    for at in (0, 31, 32, 63):
        flip = lambda n, d, at=at: d[: 8 + at] + bytes([d[8 + at] ^ 1]) + d[9 + at :] if n == "cv" else d
        reject("changed signature", "DecryptError", tweak=flip)
    reject("signature scheme", "IllegalParameter", tweak=lambda n, d: d[:4] + b"\x08\x04" + d[6:] if n == "cv" else d)
    reject("signature length", "DecodeError", tweak=lambda n, d: message(15, d[4:6] + vec(2, d[8:-1])) if n == "cv" else d)

    class AsClient(ref.Server):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            self.role = b"client"

    hello = arena.oracle.new_client(rng)
    status = arena.feed(AsClient(crypto, rng, chain, pki.seed["leaf"]).answer(hello))
    equal("client rejects", status.error, "DecryptError", "the client's context string")
    for at in range(0, 32, 5):
        flip = lambda n, d, at=at: d[: 4 + at] + bytes([d[4 + at] ^ 0x80]) + d[5 + at :] if n == "fin" else d
        reject("changed Finished", "DecryptError", tweak=flip)
    reject("short Finished", "DecodeError", tweak=lambda n, d: message(20, d[4:-1]) if n == "fin" else d)

    # EncryptedExtensions.
    for what, error, block in (
        ("twice server_name", "IllegalParameter", extension(0, b"") * 2),
        ("server_name with a body", "DecodeError", extension(0, b"x")),
        ("key_share", "IllegalParameter", extension(51, b"")),
        ("supported_versions", "IllegalParameter", extension(43, b"\x03\x04")),
        ("unasked ALPN", "UnsupportedExtension", extension(16, b"\0\x03\x02h2")),
        ("cut extension", "DecodeError", extension(0, b"")[:-1]),
    ):
        reject(what, error, tweak=lambda n, d, b=block: message(8, vec(2, b)) if n == "ee" else d)
    reject("allowed extensions, then a bad name", "BadCertificate", host=b"other.example",
           tweak=lambda n, d: message(8, vec(2, extension(0, b"") + extension(10, b"\0\x02\0\x1d"))) if n == "ee" else d)

    # The order of messages. Only the right one gets through.
    names = ("ee", "cert", "cv", "fin")
    for size in range(1, 5):
        for order in itertools.permutations(names, size):
            if order != names[:size]:
                reject(f"order {order}", "UnexpectedMessage", order=order)
    for i, name in enumerate(names[:3]):
        reject(f"twice {name}", "UnexpectedMessage", order=names[: i + 1] + names[i:])
    reject("message after Finished", "UnexpectedMessage", order=(*names, message(8, b"\0\0")), pack=fragments(1 << 14))
    for kind in (0, 1, 2, 4, 5, 13, 24, 254):
        reject(f"message type {kind}", "UnexpectedMessage", order=(message(kind, b"\0"),))
    reject("oversized message", "DecodeError", order=(b"\x08\0\x40\0",))

    # Records.
    for i in range(2, 6):
        for at in (5, -1, -17):
            def corrupt(flight, _server, i=i, at=at):
                record = bytearray(flight[i])
                record[at] ^= 1
                return [*flight[:i], bytes(record), *flight[i + 1 :]]
            reject(f"corrupted record {i}", "BadRecordMac", edit=corrupt)
        reject(f"dropped record {i}" if i < 5 else "replayed record", "BadRecordMac",
               edit=lambda f, _s, i=i: f[:i] + f[i + 1 :] if i < 5 else f[:3] + f[2:])

    def insert(at, make):
        return lambda flight, server: [*flight[:at], make(server), *flight[at:]]

    def sealed(kind, data):
        def edit(flight, server):
            tx = ref.Direction(crypto, server.keys.server_hs)
            return [*flight[:2], tx.seal(kind, data)]
        return edit

    reject("application data before Finished", "UnexpectedMessage", edit=sealed(23, b"early"))
    reject("sealed alert", "PeerAlert", edit=sealed(21, b"\x02\x28"))
    reject("sealed alert of one byte", "DecodeError", edit=sealed(21, b"\x02"))
    reject("sealed empty handshake", "DecodeError", edit=sealed(22, b""))
    reject("sealed ChangeCipherSpec", "UnexpectedMessage", edit=sealed(20, b"\x01"))
    reject("no content type", "UnexpectedMessage", edit=sealed(0, b""))
    reject("plaintext alert", "PeerAlert", edit=insert(0, lambda s: plaintext(21, b"\x02\x28")))
    reject("plaintext alert after keys", "UnexpectedMessage", edit=insert(1, lambda s: plaintext(21, b"\x02\x28")))
    reject("plaintext handshake after keys", "UnexpectedMessage", edit=insert(1, lambda s: plaintext(22, message(8, b"\0\0"))))
    reject("application data before keys", "UnexpectedMessage", edit=insert(0, lambda s: plaintext(23, bytes(40))))
    reject("ServerHello with a tail", "UnexpectedMessage",
           edit=lambda f, s: [plaintext(22, f[0][5:] + message(8, b"\0\0")), *f[1:]])
    for what, error, record in (
        ("ChangeCipherSpec of 2", "UnexpectedMessage", bytes([20, 3, 3, 0, 1, 2])),
        ("long ChangeCipherSpec", "UnexpectedMessage", bytes([20, 3, 3, 0, 2, 1, 1])),
        ("content type 24", "UnexpectedMessage", bytes([24, 3, 3, 0, 1, 1])),
        ("record version", "ProtocolVersion", bytes([22, 2, 0, 0, 1, 1])),
        ("empty handshake", "DecodeError", bytes([22, 3, 3, 0, 0])),
        ("empty alert", "DecodeError", bytes([21, 3, 3, 0, 0])),
        ("plaintext of 16385", "RecordOverflow", plaintext(22, bytes(16385))),
        ("ciphertext of 16641", "RecordOverflow", plaintext(23, bytes(16641))),
        ("length that isn't there", "DecodeError", bytes([22, 3, 3, 0, 9, 1])),
        ("no header", "DecodeError", b"\x16\x03"),
    ):
        reject(what, error, edit=insert(0, lambda s, r=record: r))
    for count in (1, 2, 5):
        arena.client("several ChangeCipherSpecs", None, edit=lambda f, s, c=count: [CCS, f[0]] + [CCS] * c + f[2:])


def hostile_clients(arena):
    rng, reject = arena.rng, arena.accept

    def extensions(change):
        return lambda name, data: list(change(dict(data)).items()) if name == "extensions" else data

    def without(kind):
        return extensions(lambda d: {k: v for k, v in d.items() if k != kind})

    def with_(kind, data):
        return extensions(lambda d: {**d, kind: data})

    for versions in (b"\x02\x03\x03", b"\x02\x03\x01", b"\x04\x03\x03\x03\x02"):
        reject("older versions", "ProtocolVersion", tweak=with_(43, versions))
    reject("no supported_versions", "ProtocolVersion", tweak=without(43))
    for kind in (10, 13, 51):
        reject(f"no extension {kind}", "MissingExtension", tweak=without(kind))
    reject("no common suite", "HandshakeFailure", tweak=replace_fields(suites=b"\x13\x01\x13\x02"))
    reject("no Ed25519", "HandshakeFailure", tweak=with_(13, b"\0\x02\x04\x03"))
    reject("compression", "IllegalParameter", tweak=replace_fields(compression=b"\x01\0"))
    reject("legacy version", "ProtocolVersion", tweak=replace_fields(version=b"\x03\x02"))
    reject("long session id", "DecodeError", tweak=replace_fields(session_id=bytes(33)))
    for i in range(5):
        twice = lambda name, data, i=i: [*data, data[i]] if name == "extensions" else data
        reject("twice the same extension", "IllegalParameter", tweak=twice)
    many = lambda name, data: [*data, *((0x1000 + i, b"") for i in range(28))] if name == "extensions" else data
    reject("33 extensions", "DecodeError", tweak=many)
    early = lambda name, data: [(41, b""), *data] if name == "extensions" else data
    reject("pre_shared_key first", "IllegalParameter", tweak=early)
    key = rng.randbytes(32)
    entry = lambda group, share: group.to_bytes(2, "big") + vec(2, share)
    for what, error, shares in (
        ("short share", "IllegalParameter", entry(X25519, key[:31])),
        ("long share", "IllegalParameter", entry(X25519, key + b"x")),
        ("empty share", "DecodeError", entry(X25519, b"")),
        ("twice the same group", "IllegalParameter", entry(X25519, key) * 2),
        ("share of an unlisted group", "IllegalParameter", entry(HYBRID, bytes(1216)) + entry(X25519, key)),
        ("no usable share", "HandshakeFailure", entry(0x17, bytes(65))),
        ("no share", "HandshakeFailure", b""),
        ("all-zero X25519 result", "IllegalParameter", entry(X25519, bytes(32))),
    ):
        reject(what, error, tweak=with_(51, vec(2, shares)))
    reject("unreduced ML-KEM key", "IllegalParameter", HYBRID,
           tweak=lambda n, d: [(k, v[:6] + b"\xff\xff\xff" + v[9:] if k == 51 else v) for k, v in d] if n == "extensions" else d)
    reject("hybrid refused by policy", "HandshakeFailure", HYBRID, flags=(False, True))
    reject("X25519 refused by policy", "HandshakeFailure", X25519, flags=(True, False))
    for what, data in (("empty name", vec(2, b"\0\0\0")), ("two names", vec(2, (b"\0" + vec(2, b"a")) * 2)),
                       ("name type 1", vec(2, b"\x01" + vec(2, b"a"))), ("long name", vec(2, b"\0" + vec(2, b"a" * 256)))):
        reject(what, "DecodeError", tweak=with_(0, data))

    def at(stage, change):
        return lambda now, records, peer: change(records, peer) if now == stage else records

    def resealed(kind, data):
        def change(_records, peer):
            tx = ref.Direction(crypto, peer.hs_secret)
            return [tx.seal(kind, data)]
        return at("finished", change)

    reject("ChangeCipherSpec first", "UnexpectedMessage", edit=at("hello", lambda r, p: [CCS]))
    reject("alert first", "PeerAlert", edit=at("hello", lambda r, p: [plaintext(21, b"\x02\x28")]))
    reject("Finished first", "UnexpectedMessage", edit=at("hello", lambda r, p: [plaintext(22, message(20, bytes(32)))]))
    reject("two ClientHellos", "UnexpectedMessage", edit=at("hello", lambda r, p: [plaintext(22, r[0][5:] * 2)]))
    for i in range(0, 32, 7):
        flip = lambda n, d, i=i: d[: 4 + i] + bytes([d[4 + i] ^ 1]) + d[5 + i :] if n == "fin" else d
        reject("changed Finished", "DecryptError", tweak=flip)
    reject("plaintext alert after the flight", "PeerAlert", edit=at("finished", lambda r, p: [plaintext(21, b"\x02\x2f")]))
    reject("plaintext Finished", "UnexpectedMessage", edit=at("finished", lambda r, p: [plaintext(22, message(20, bytes(32)))]))
    reject("corrupted Finished", "BadRecordMac", edit=at("finished", lambda r, p: [r[0], r[1][:-1] + bytes([r[1][-1] ^ 1])]))
    reject("application data before Finished", "UnexpectedMessage", edit=resealed(23, b"early"))
    reject("KeyUpdate before Finished", "UnexpectedMessage", edit=resealed(22, bytes([24, 0, 0, 1, 0])))
    reject("client certificate", "UnexpectedMessage", edit=resealed(22, message(11, bytes(4))))


def hostile_peers_after_handshake(arena):
    """What a connected session refuses, and how it fails."""
    group = "connected rejects"
    update = lambda request: bytes([24, 0, 0, 1, request])
    ticket = message(4, bytes(8) + vec(1, b"n") + vec(2, b"ticket") + vec(2, b""))
    cases = [
        ("KeyUpdate of 2", "IllegalParameter", lambda p: [p.tx.seal(22, update(2))]),
        ("long KeyUpdate", "DecodeError", lambda p: [p.tx.seal(22, message(24, b"\0\0"))]),
        ("two KeyUpdates in a record", "UnexpectedMessage", lambda p: [p.tx.seal(22, update(0) * 2)]),
        ("data inside a message", "UnexpectedMessage", lambda p: [p.tx.seal(22, ticket[:5]), p.tx.seal(23, b"x")]),
        ("ChangeCipherSpec", "UnexpectedMessage", lambda p: [CCS]),
        ("plaintext alert", "UnexpectedMessage", lambda p: [plaintext(21, b"\x01\0")]),
        ("ClientHello", "UnexpectedMessage", lambda p: [p.tx.seal(22, message(1, b"\0"))]),
        ("Finished", "UnexpectedMessage", lambda p: [p.tx.seal(22, message(20, bytes(32)))]),
        ("empty handshake", "DecodeError", lambda p: [p.tx.seal(22, b"")]),
        ("long alert", "DecodeError", lambda p: [p.tx.seal(21, b"\x02\x28\0")]),
        ("fatal alert", "PeerAlert", lambda p: [p.tx.seal(21, b"\x02\x28")]),
        ("no content type", "UnexpectedMessage", lambda p: [p.tx.seal(0, b"")]),
        ("old key after KeyUpdate", "BadRecordMac", lambda p: [p.tx.seal(22, update(0)), p.tx.seal(23, b"x")]),
        ("replayed record", "BadRecordMac", lambda p: [p.tx.seal(23, b"x")] * 2),
        ("ciphertext of 16641", "RecordOverflow", lambda p: [plaintext(23, bytes(16641))]),
        ("short record", "DecodeError", lambda p: [plaintext(23, bytes(16))]),
    ]
    for side in "CS":
        extra = [("malformed ticket", "DecodeError", lambda p: [p.tx.seal(22, message(4, bytes(12)))])] if side == "C" else [
            ("ticket from a client", "UnexpectedMessage", lambda p: [p.tx.seal(22, ticket)])]
        for what, error, make in cases + extra:
            peer = arena.client(what, None) if side == "C" else arena.accept(what, None)
            for record in make(peer):
                status = arena.oracle.session(side + "_DECRYPT", record)
            equal(group, (status.error, status.phase, status.fields), (error, FAILED, ["zeroed"]), what)
            if error == "PeerAlert":
                equal(group, status.alert, b"", what)
            else:
                equal(group, peer.rx.open(status.alert), (21, bytes([2, DESCRIPTIONS[error]])), what)
            arena.stays_failed(group, side, what)


def mutate(rng, data):
    """A few byte changes, cuts or insertions."""
    data = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        at = rng.randrange(len(data)) if data else 0
        choice = rng.randrange(5)
        if choice == 0 and data:
            data[at] ^= 1 << rng.randrange(8)
        elif choice == 1 and data:
            data[at] = rng.choice((0, 1, 2, 255, rng.randrange(256)))
        elif choice == 2:
            del data[at : at + rng.randint(1, 4)]
        elif choice == 3:
            data[at:at] = rng.randbytes(rng.randint(1, 4))
        else:
            del data[at:]
    return bytes(data)


def fuzz_parsers(arena, cases):
    """The parsers and the reference have to accept exactly the same messages."""
    group, rng = "parser fuzzing vs reference", arena.rng
    verdicts = collections.Counter()
    sid = rng.randbytes(32)
    shares = {X25519: 32, HYBRID: 1120}
    for i in range(cases):
        code = (X25519, HYBRID)[i % 2]
        hello = ref.Client(crypto, rng, X25519).hello()[9:]
        random32 = rng.randbytes(24) + b"DOWNGRD" + bytes([rng.randrange(4)]) if i % 3 == 0 else rng.randbytes(32)
        key = extension(51, code.to_bytes(2, "big") + vec(2, rng.randbytes(shares[code])))
        server_hello = b"\x03\x03" + random32 + vec(1, sid) + b"\x13\x03\0" + vec(2, extension(43, b"\x03\x04") + key)
        extensions = vec(2, extension(0, b"") + extension(10, b"\0\x04\x11\xec\0\x1d"))
        certificate = b"\0" + vec(3, b"".join(vec(3, rng.randbytes(9)) + b"\0\0" for _ in range(rng.randint(0, 4))))
        for command, data, args, judge, given in (
            ("CLIENT_HELLO", hello, (), ref.check_client_hello, ()),
            ("SERVER_HELLO", server_hello, (sid, True, code == X25519), ref.check_server_hello,
             (sid, [HYBRID] + [X25519] * (code == X25519))),
            ("ENCRYPTED_EXTENSIONS", extensions, (), ref.check_encrypted_extensions, ()),
            ("CERTIFICATE", certificate, (), ref.check_certificate, ()),
        ):
            for changed in (data, mutate(rng, data), mutate(rng, data)):
                want = ref.accepts(judge, changed, *given)
                got = arena.oracle.raw(command, changed, *args)[0] == "OK"
                equal(group, got, want, f"{command} {changed.hex()}")
                verdicts[command, want] += 1
    check(group, len(verdicts) == 8, f"a verdict never came up: {verdicts}")


def fuzz_sessions(arena, cases):
    """Changed or random records never connect a session, and never stop the oracle."""
    group, rng = "session fuzzing", arena.rng
    for i in range(cases):
        hello = arena.oracle.new_client(rng, hybrid=i % 8 == 0, classical=i % 8 != 0)
        flight = arena.server().answer(hello)
        at = rng.choice([k for k in range(len(flight)) if k != 1])
        changed = mutate(rng, flight[at]) if i % 5 else rng.randbytes(rng.randint(0, 300))
        if changed == flight[at]:
            continue
        status = arena.feed([*flight[:at], changed, *flight[at + 1 :]])
        check(group, status.error is not None and status.phase == FAILED, f"record {at} as {changed.hex()}: {status}")
        arena.oracle.raw("S_NEW", True, True)
        peer = ref.Client(crypto, rng, X25519)
        peer.hello()
        body = mutate(rng, peer.log)
        status = arena.oracle.session("S_READ", plaintext(22, body[:16384], 0x0301))
        if status.phase == 1:
            status = arena.oracle.session("S_FLIGHT", arena.pki.leaf, b"", arena.pki.seed["leaf"], *(rng.randbytes(32) for _ in range(3)))
            check(group, status.phase in (2, FAILED), status)
            status = arena.oracle.session("S_READ", mutate(rng, plaintext(23, rng.randbytes(53))))
            check(group, status.phase == FAILED, status)
        peer = arena.client("fuzz", None) if i % 4 == 0 else None
        if peer:
            record = mutate(rng, peer.tx.seal(rng.choice((21, 22, 23)), rng.randbytes(rng.randint(1, 99))))
            status = arena.oracle.session("C_DECRYPT", record)
            check(group, status.phase == FAILED and status.fields == ["zeroed"], f"{record.hex()}: {status}")


def self_interop(arena, rounds):
    """The oracle's own client and server, with both groups on offer."""
    group, oracle, rng = "rattle client vs rattle server", arena.oracle, arena.rng
    for i in range(rounds):
        hello = oracle.new_client(rng, hybrid=True, classical=i % 2 == 0)
        oracle.raw("S_NEW", i % 3 != 2 or i % 2 == 1, True)
        equal(group, oracle.bytes_of("S_READ", hello), HOST, "server_name")
        flight = oracle.bytes_of("S_FLIGHT", arena.pki.leaf, arena.pki.inter, arena.pki.seed["leaf"], *(rng.randbytes(32) for _ in range(3)))
        equal(group, arena.feed(split_records(flight)).phase, SEND_FIN, "flight")
        for record in split_records(oracle.bytes_of("C_FINISHED")):
            status = oracle.session("S_READ", record)
        equal(group, status.phase, CONNECTED, "Finished")
        for a, b in ("CS", "SC") * 3:
            data = rng.randbytes(rng.randint(0, 16384))
            equal(group, oracle.session(b + "_DECRYPT", oracle.bytes_of(a + "_ENCRYPT", data)).fields, ["data", data.hex() or "-"], "data")
            oracle.session(b + "_DECRYPT", oracle.bytes_of(a + "_KEY_UPDATE", False))
            counts[group] += 1


def supports_hybrid(openssl):
    result = subprocess.run([openssl, "list", "-kem-algorithms"], capture_output=True, text=True)
    return "X25519MLKEM768" in result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="the tls_oracle executable")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--cases", type=int, default=200)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--only-interop", action="store_true", help="only the live OpenSSL tests")
    parser.add_argument("--require-hybrid", action="store_true", help="fail if openssl has no X25519MLKEM768")
    args = parser.parse_args()
    seed = args.seed if args.seed is not None else random.SystemRandom().getrandbits(32)
    rng = random.Random(seed)
    version = subprocess.run([args.openssl, "version"], capture_output=True, text=True, check=True).stdout.strip()
    print(f"seed {seed}, {version}")
    oracle = Oracle(args.binary)
    hybrid = supports_hybrid(args.openssl)
    if args.require_hybrid and not hybrid:
        sys.exit("this openssl has no X25519MLKEM768")
    with tempfile.TemporaryDirectory() as folder:
        pki = Pki(args.openssl, folder)
        arena = Arena(oracle, pki, rng)
        live_interop(oracle, pki, rng, "X25519", 4)
        openssl_rejects(oracle, pki, rng)
        if hybrid:
            live_interop(oracle, pki, rng, "X25519MLKEM768", 4)
        if not args.only_interop:
            rfc8448(oracle)
            key_schedule(oracle, rng, args.cases)
            records(oracle, rng, args.cases)
            hybrid_exchange(oracle, rng, max(args.cases // 10, 5))
            self_interop(arena, 12)
            honest(arena, 12)
            hostile_servers(arena)
            hostile_clients(arena)
            hostile_peers_after_handshake(arena)
            fuzz_parsers(arena, args.cases)
            fuzz_sessions(arena, args.cases)
    oracle.proc.stdin.close()
    if oracle.proc.wait(10) != 0:
        sys.exit(f"the oracle ended with {oracle.proc.returncode}")
    for group, count in counts.items():
        print(f"  {group:<36} {count:>6} checks")
    if not hybrid:
        print("  (this openssl has no X25519MLKEM768, so that group ran only against the reference)")
    print(f"all {sum(counts.values())} checks passed, 0 mismatches")


if __name__ == "__main__":
    main()
