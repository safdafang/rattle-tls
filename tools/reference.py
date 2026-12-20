"""An independent TLS 1.3 reference for differential tests.

It has ML-KEM-768 after FIPS 203, the key schedule and messages of RFC 8446, and client and
server peers whose messages a test can change. X25519, Ed25519 and ChaCha20-Poly1305 come from
OpenSSL's libcrypto.
"""

import ctypes
import ctypes.util
import hashlib
import hmac

SERVER_HELLO_RETRY = hashlib.sha256(b"HelloRetryRequest").digest()
X25519, HYBRID = 0x001D, 0x11EC
CCS = bytes([20, 3, 3, 0, 1, 1])


class Libcrypto:
    """The few primitives that the reference takes from OpenSSL 3."""

    X25519, ED25519 = 1034, 1087

    def __init__(self):
        lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
        ptr, num, size, buf = ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t, ctypes.c_char_p
        signatures = {
            "EVP_CIPHER_CTX_new": (ptr, []),
            "EVP_CIPHER_CTX_free": (None, [ptr]),
            "EVP_chacha20_poly1305": (ptr, []),
            "EVP_CipherInit_ex": (num, [ptr, ptr, ptr, buf, buf, num]),
            "EVP_CipherUpdate": (num, [ptr, buf, ptr, buf, num]),
            "EVP_CipherFinal_ex": (num, [ptr, buf, ptr]),
            "EVP_CIPHER_CTX_ctrl": (num, [ptr, num, num, ptr]),
            "EVP_PKEY_new_raw_private_key": (ptr, [num, ptr, buf, size]),
            "EVP_PKEY_new_raw_public_key": (ptr, [num, ptr, buf, size]),
            "EVP_PKEY_get_raw_public_key": (num, [ptr, buf, ptr]),
            "EVP_PKEY_free": (None, [ptr]),
            "EVP_PKEY_CTX_new": (ptr, [ptr, ptr]),
            "EVP_PKEY_CTX_free": (None, [ptr]),
            "EVP_PKEY_derive_init": (num, [ptr]),
            "EVP_PKEY_derive_set_peer": (num, [ptr, ptr]),
            "EVP_PKEY_derive": (num, [ptr, buf, ptr]),
            "EVP_MD_CTX_new": (ptr, []),
            "EVP_MD_CTX_free": (None, [ptr]),
            "EVP_DigestSignInit": (num, [ptr, ptr, ptr, ptr, ptr]),
            "EVP_DigestSign": (num, [ptr, buf, ptr, buf, size]),
        }
        for name, (restype, argtypes) in signatures.items():
            function = getattr(lib, name)
            function.restype, function.argtypes = restype, argtypes
        self.lib = lib

    def _aead(self, key, nonce, aad, data, tag):
        lib, done = self.lib, ctypes.c_int(0)
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            assert lib.EVP_CipherInit_ex(ctx, lib.EVP_chacha20_poly1305(), None, key, nonce, tag is None)
            if tag is not None:
                assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, ctypes.create_string_buffer(tag, 16))
            assert lib.EVP_CipherUpdate(ctx, None, ctypes.byref(done), aad, len(aad))
            out = ctypes.create_string_buffer(len(data) + 16)
            assert lib.EVP_CipherUpdate(ctx, out, ctypes.byref(done), data, len(data))
            if lib.EVP_CipherFinal_ex(ctx, ctypes.create_string_buffer(16), ctypes.byref(done)) != 1:
                return None
            if tag is not None:
                return out.raw[: len(data)]
            new_tag = ctypes.create_string_buffer(16)
            assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, new_tag)
            return out.raw[: len(data)] + new_tag.raw
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    def seal(self, key, nonce, aad, data):
        return self._aead(key, nonce, aad, data, None)

    def open(self, key, nonce, aad, sealed):
        return self._aead(key, nonce, aad, sealed[:-16], sealed[-16:])

    def public(self, kind, secret):
        pkey = self.lib.EVP_PKEY_new_raw_private_key(kind, None, secret, 32)
        out, size = ctypes.create_string_buffer(32), ctypes.c_size_t(32)
        assert self.lib.EVP_PKEY_get_raw_public_key(pkey, out, ctypes.byref(size)) == 1
        self.lib.EVP_PKEY_free(pkey)
        return out.raw

    def x25519(self, secret, peer):
        lib = self.lib
        ours = lib.EVP_PKEY_new_raw_private_key(self.X25519, None, secret, 32)
        theirs = lib.EVP_PKEY_new_raw_public_key(self.X25519, None, peer, 32)
        ctx = lib.EVP_PKEY_CTX_new(ours, None)
        out, size = ctypes.create_string_buffer(32), ctypes.c_size_t(32)
        assert lib.EVP_PKEY_derive_init(ctx) == 1
        ok = lib.EVP_PKEY_derive_set_peer(ctx, theirs) == 1 and lib.EVP_PKEY_derive(ctx, out, ctypes.byref(size)) == 1
        lib.EVP_PKEY_CTX_free(ctx)
        lib.EVP_PKEY_free(ours)
        lib.EVP_PKEY_free(theirs)
        return out.raw if ok else bytes(32)

    def sign(self, seed, message):
        pkey = self.lib.EVP_PKEY_new_raw_private_key(self.ED25519, None, seed, 32)
        ctx = self.lib.EVP_MD_CTX_new()
        out, size = ctypes.create_string_buffer(64), ctypes.c_size_t(64)
        assert self.lib.EVP_DigestSignInit(ctx, None, None, None, pkey) == 1
        assert self.lib.EVP_DigestSign(ctx, out, ctypes.byref(size), message, len(message)) == 1
        self.lib.EVP_MD_CTX_free(ctx)
        self.lib.EVP_PKEY_free(pkey)
        return out.raw


class MlKem768:
    """FIPS 203 with k = 3, eta1 = eta2 = 2, du = 10, dv = 4."""

    Q, K = 3329, 3
    ZETAS = [pow(17, int(f"{i:07b}"[::-1], 2), 3329) for i in range(128)]
    GAMMAS = [pow(17, 2 * int(f"{i:07b}"[::-1], 2) + 1, 3329) for i in range(128)]

    @classmethod
    def ntt(cls, f):
        f, i, length = list(f), 1, 128
        while length >= 2:
            for start in range(0, 256, 2 * length):
                zeta, i = cls.ZETAS[i], i + 1
                for j in range(start, start + length):
                    t = zeta * f[j + length] % cls.Q
                    f[j + length], f[j] = (f[j] - t) % cls.Q, (f[j] + t) % cls.Q
            length //= 2
        return f

    @classmethod
    def intt(cls, f):
        f, i, length = list(f), 127, 2
        while length <= 128:
            for start in range(0, 256, 2 * length):
                zeta, i = cls.ZETAS[i], i - 1
                for j in range(start, start + length):
                    t = f[j]
                    f[j], f[j + length] = (t + f[j + length]) % cls.Q, zeta * (f[j + length] - t) % cls.Q
            length *= 2
        return [x * 3303 % cls.Q for x in f]

    @classmethod
    def dot(cls, row, column):
        total = [0] * 256
        for f, g in zip(row, column):
            for i in range(128):
                a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
                total[2 * i] += a0 * b0 + a1 * b1 % cls.Q * cls.GAMMAS[i]
                total[2 * i + 1] += a0 * b1 + a1 * b0
        return [x % cls.Q for x in total]

    @classmethod
    def sample_ntt(cls, seed):
        stream, out, at = hashlib.shake_128(seed).digest(1344), [], 0
        while len(out) < 256:
            a, b, c = stream[at : at + 3]
            at += 3
            out += [d for d in (a + 256 * (b % 16), b // 16 + 16 * c) if d < cls.Q]
        return out[:256]

    @classmethod
    def cbd(cls, seed, n):
        bits = int.from_bytes(hashlib.shake_256(seed + bytes([n])).digest(128), "little")
        bit = lambda i: bits >> i & 1
        return [(bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3)) % cls.Q for i in range(256)]

    @staticmethod
    def pack(values, d):
        return sum(v << (d * i) for i, v in enumerate(values)).to_bytes(32 * d, "little")

    @staticmethod
    def unpack(data, d):
        bits = int.from_bytes(data, "little")
        return [bits >> (d * i) & ((1 << d) - 1) for i in range(256)]

    @classmethod
    def compress(cls, f, d):
        return [((x << d) + cls.Q // 2) // cls.Q % (1 << d) for x in f]

    @classmethod
    def expand(cls, f, d):
        return [(x * cls.Q + (1 << (d - 1))) >> d for x in f]

    @staticmethod
    def add(f, g):
        return [(x + y) % 3329 for x, y in zip(f, g)]

    @classmethod
    def matrix(cls, rho):
        return [[cls.sample_ntt(rho + bytes([j, i])) for j in range(3)] for i in range(3)]

    @classmethod
    def keygen(cls, d, z):
        g = hashlib.sha3_512(d + b"\x03").digest()
        rho, sigma = g[:32], g[32:]
        a = cls.matrix(rho)
        s = [cls.ntt(cls.cbd(sigma, n)) for n in range(3)]
        e = [cls.ntt(cls.cbd(sigma, n + 3)) for n in range(3)]
        t = [cls.add(cls.dot(a[i], s), e[i]) for i in range(3)]
        ek = b"".join(cls.pack(f, 12) for f in t) + rho
        dk = b"".join(cls.pack(f, 12) for f in s) + ek + hashlib.sha3_256(ek).digest() + z
        return ek, dk

    @classmethod
    def encrypt(cls, ek, m, r):
        t = [[x % cls.Q for x in cls.unpack(ek[384 * i : 384 * i + 384], 12)] for i in range(3)]
        a = cls.matrix(ek[1152:])
        y = [cls.ntt(cls.cbd(r, n)) for n in range(3)]
        u = [cls.add(cls.intt(cls.dot([a[j][i] for j in range(3)], y)), cls.cbd(r, i + 3)) for i in range(3)]
        mu = cls.expand(cls.unpack(m, 1), 1)
        v = cls.add(cls.add(cls.intt(cls.dot(t, y)), cls.cbd(r, 6)), mu)
        return b"".join(cls.pack(cls.compress(f, 10), 10) for f in u) + cls.pack(cls.compress(v, 4), 4)

    @classmethod
    def encaps(cls, ek, m):
        g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
        return cls.encrypt(ek, m, g[32:]), g[:32]

    @classmethod
    def decaps(cls, dk, ct):
        s = [cls.unpack(dk[384 * i : 384 * i + 384], 12) for i in range(3)]
        ek, h, z = dk[1152:2336], dk[2336:2368], dk[2368:]
        u = [cls.ntt(cls.expand(cls.unpack(ct[320 * i : 320 * i + 320], 10), 10)) for i in range(3)]
        v = cls.expand(cls.unpack(ct[960:], 4), 4)
        w = [(x - y) % cls.Q for x, y in zip(v, cls.intt(cls.dot(s, u)))]
        m = cls.pack(cls.compress(w, 1), 1)
        g = hashlib.sha3_512(m + h).digest()
        return g[:32] if cls.encrypt(ek, m, g[32:]) == ct else hashlib.shake_256(z + ct).digest(32)


def sha256(data):
    return hashlib.sha256(data).digest()


def extract(salt, ikm):
    return hmac.new(salt, ikm, "sha256").digest()


def expand_label(secret, label, context, size):
    full = b"tls13 " + label
    info = size.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    out, block, i = b"", b"", 1
    while len(out) < size:
        block = hmac.new(secret, block + info + bytes([i]), "sha256").digest()
        out, i = out + block, i + 1
    return out[:size]


def verify_data(secret, transcript_hash):
    return extract(expand_label(secret, b"finished", b"", 32), transcript_hash)


class Schedule:
    """Every secret of RFC 8446 Section 7.1 that has no pre-shared key."""

    def __init__(self, shared, hello_hash):
        self.early = extract(bytes(32), bytes(32))
        self.handshake = extract(expand_label(self.early, b"derived", sha256(b""), 32), shared)
        self.master = extract(expand_label(self.handshake, b"derived", sha256(b""), 32), bytes(32))
        self.client_hs = expand_label(self.handshake, b"c hs traffic", hello_hash, 32)
        self.server_hs = expand_label(self.handshake, b"s hs traffic", hello_hash, 32)

    def application(self, finished_hash):
        return tuple(expand_label(self.master, side + b" ap traffic", finished_hash, 32) for side in (b"c", b"s"))


class Direction:
    """Record protection of one direction (RFC 8446 Section 5)."""

    def __init__(self, crypto, secret):
        self.crypto = crypto
        self.use(secret)

    def use(self, secret):
        self.secret, self.seq = secret, 0
        self.key, self.iv = expand_label(secret, b"key", b"", 32), expand_label(secret, b"iv", b"", 12)

    def update(self):
        self.use(expand_label(self.secret, b"traffic upd", b"", 32))

    def nonce(self):
        self.seq += 1
        return bytes(a ^ b for a, b in zip(self.iv, (self.seq - 1).to_bytes(12, "big")))

    def seal(self, kind, data, padding=0):
        inner = data + bytes([kind]) + bytes(padding)
        header = bytes([23, 3, 3]) + (len(inner) + 16).to_bytes(2, "big")
        return header + self.crypto.seal(self.key, self.nonce(), header, inner)

    def open(self, record):
        inner = self.crypto.open(self.key, self.nonce(), record[:5], record[5:])
        if inner is None:
            return None
        inner = inner.rstrip(b"\0")
        return inner[-1], inner[:-1]


def vec(size, data):
    return len(data).to_bytes(size, "big") + data


def message(kind, body):
    return bytes([kind]) + vec(3, body)


def extension(kind, data):
    return kind.to_bytes(2, "big") + vec(2, data)


def plaintext(kind, data, version=0x0303):
    return bytes([kind]) + version.to_bytes(2, "big") + vec(2, data)


def split_records(stream):
    out = []
    while stream:
        size = 5 + int.from_bytes(stream[3:5], "big")
        out.append(stream[:size])
        stream = stream[size:]
    return out


def signed_content(role, transcript_hash):
    return b" " * 64 + b"TLS 1.3, " + role + b" CertificateVerify\0" + transcript_hash


class Malformed(Exception):
    """The reference parser refuses a message."""


class Reader:
    def __init__(self, data):
        self.data = data

    def take(self, size):
        if len(self.data) < size:
            raise Malformed
        head, self.data = self.data[:size], self.data[size:]
        return head

    def number(self, size):
        return int.from_bytes(self.take(size), "big")

    def vector(self, size):
        return Reader(self.take(self.number(size)))

    def end(self):
        if self.data:
            raise Malformed

    def extensions(self):
        block, out = self.vector(2), []
        self.end()
        while block.data:
            kind = block.number(2)
            if kind in [k for k, _ in out] or len(out) == 32:
                raise Malformed
            out.append((kind, block.vector(2).data))
        return out


def need(condition):
    if not condition:
        raise Malformed


def codes(data, size=2):
    reader = Reader(data)
    body = reader.vector(size).data
    reader.end()
    need(body and len(body) % 2 == 0)
    return [int.from_bytes(body[i : i + 2], "big") for i in range(0, len(body), 2)]


def check_client_hello(body):
    """Raises Malformed unless this library's server has to accept the ClientHello."""
    reader = Reader(body)
    need(reader.number(2) == 0x0303)
    reader.take(32)
    need(len(reader.vector(1).data) <= 32)
    suites = reader.vector(2).data
    need(suites and len(suites) % 2 == 0)
    need(0x1303 in [int.from_bytes(suites[i : i + 2], "big") for i in range(0, len(suites), 2)])
    need(reader.vector(1).data == b"\0")
    items = reader.extensions()
    found = dict(items)
    need({43, 10, 13, 51} <= set(found))
    need(41 not in found or items[-1][0] == 41)
    need(0x0304 in codes(found[43], 1))
    groups = codes(found[10])
    need(0x0807 in codes(found[13]))
    if 0 in found:
        reader = Reader(found[0])
        names = reader.vector(2)
        reader.end()
        need(names.number(1) == 0)
        need(names.vector(2).data)
        names.end()
    reader = Reader(found[51])
    shares, seen = reader.vector(2), []
    reader.end()
    while shares.data:
        group, share = shares.number(2), shares.vector(2).data
        need(share)
        if group in (X25519, HYBRID):
            need(len(share) == (32 if group == X25519 else 1216) and group not in seen and group in groups)
            seen.append(group)


def check_server_hello(body, session_id, offered):
    reader = Reader(body)
    need(reader.number(2) == 0x0303)
    random = reader.take(32)
    need(random[24:31] != b"DOWNGRD" or random[31] > 1)
    need(random != SERVER_HELLO_RETRY)
    need(reader.vector(1).data == session_id)
    need(reader.take(3) == b"\x13\x03\0")
    found = dict(reader.extensions())
    need(set(found) == {43, 51} and found[43] == b"\x03\x04")
    reader = Reader(found[51])
    group, share = reader.number(2), reader.vector(2).data
    reader.end()
    need(group in offered and len(share) == {X25519: 32, HYBRID: 1120}[group])


def check_encrypted_extensions(body):
    for kind, data in Reader(body).extensions():
        need(kind in (0, 10))
        if kind == 0:
            need(not data)
        else:
            codes(data)


def check_certificate(body):
    reader = Reader(body)
    need(reader.number(1) == 0)
    entries, count = reader.vector(3), 0
    reader.end()
    while entries.data:
        need(entries.vector(3).data)
        need(not entries.vector(2).data)
        count += 1
    need(1 <= count <= 3)


def accepts(check, *args):
    try:
        check(*args)
        return True
    except Malformed:
        return False


class Server:
    """A server that follows RFC 8446 except where `tweak(name, message)` changes a message.

    `order` lists the messages that it sends after the ServerHello, and `pack` cuts their bytes
    into record contents. Its transcript covers what it really sends, as an attacker's would.
    """

    def __init__(self, crypto, rng, chain, seed, tweak=None, order=("ee", "cert", "cv", "fin"), pack=None):
        self.crypto, self.rng, self.chain, self.seed = crypto, rng, chain, seed
        self.tweak, self.order = tweak or (lambda name, data: data), order
        self.pack = pack or (lambda messages: messages)
        self.role = b"server"

    def key_exchange(self, hello):
        reader = Reader(hello[4:])
        reader.take(34)
        self.session_id = reader.vector(1).data
        reader.vector(2)
        reader.vector(1)
        shares = Reader(dict(reader.extensions())[51]).vector(2)
        self.group, share = shares.number(2), shares.vector(2).data
        secret = self.rng.randbytes(32)
        dh, public = self.crypto.x25519(secret, share[-32:]), self.crypto.public(Libcrypto.X25519, secret)
        if self.group == X25519:
            return public, dh
        ct, ss = MlKem768.encaps(share[:1184], self.rng.randbytes(32))
        return ct + public, ss + dh

    def build(self, name):
        if name == "ee":
            return message(8, vec(2, b""))
        if name == "cert":
            return message(11, b"\0" + vec(3, b"".join(vec(3, c) + b"\0\0" for c in self.chain)))
        if name == "cv":
            content = signed_content(self.role, sha256(self.log))
            return message(15, b"\x08\x07" + vec(2, self.crypto.sign(self.seed, content)))
        if name == "fin":
            return message(20, verify_data(self.keys.server_hs, sha256(self.log)))
        return name

    def answer(self, hello_record):
        """The records from the ServerHello to the last message of `order`."""
        hello = hello_record[5:]
        share, shared = self.key_exchange(hello)
        fields = {
            "random": self.rng.randbytes(32),
            "session_id": self.session_id,
            "suite": b"\x13\x03\0",
            "extensions": extension(43, b"\x03\x04") + extension(51, self.group.to_bytes(2, "big") + vec(2, share)),
        }
        fields = self.tweak("fields", fields) or fields
        body = b"\x03\x03" + fields["random"] + vec(1, fields["session_id"]) + fields["suite"]
        first = self.tweak("sh", message(2, body + vec(2, fields["extensions"])))
        self.log = hello + first
        self.keys = Schedule(shared, sha256(self.log))
        self.tx, self.rx = Direction(self.crypto, self.keys.server_hs), Direction(self.crypto, self.keys.client_hs)
        messages = []
        for name in self.order:
            data = self.tweak(name, self.build(name))
            messages.append(data)
            self.log += data
        records = [plaintext(22, first), CCS]
        records += [self.tx.seal(22, part) for part in self.pack(messages)]
        self.client_ap, self.server_ap = self.keys.application(sha256(self.log))
        return records

    def finish(self, flight):
        """Checks the client's Finished and moves to application keys."""
        ccs, record = split_records(flight)
        expected = message(20, verify_data(self.keys.client_hs, sha256(self.log)))
        assert ccs == CCS and self.rx.open(record) == (22, expected), "client Finished"
        self.tx.use(self.server_ap)
        self.rx.use(self.client_ap)


class Client:
    """A client whose extensions, ClientHello and Finished a test can change."""

    def __init__(self, crypto, rng, group, host=b"example.com", tweak=None):
        self.crypto, self.rng, self.group = crypto, rng, group
        self.tweak = tweak or (lambda name, data: data)
        self.secret, self.session_id = rng.randbytes(32), rng.randbytes(32)
        share = crypto.public(Libcrypto.X25519, self.secret)
        if group == HYBRID:
            ek, self.dk = MlKem768.keygen(rng.randbytes(32), rng.randbytes(32))
            share = ek + share
        code = group.to_bytes(2, "big")
        self.extensions = {
            0: vec(2, b"\0" + vec(2, host)),
            43: b"\x02\x03\x04",
            10: vec(2, code),
            13: b"\0\x02\x08\x07",
            51: vec(2, code + vec(2, share)),
        }

    def hello(self):
        items = self.tweak("extensions", list(self.extensions.items()))
        fields = {"version": b"\x03\x03", "suites": b"\x13\x03", "compression": b"\0", "session_id": self.session_id}
        fields = self.tweak("fields", fields) or fields
        body = fields["version"] + self.rng.randbytes(32) + vec(1, fields["session_id"]) + vec(2, fields["suites"])
        body += vec(1, fields["compression"]) + vec(2, b"".join(extension(k, d) for k, d in items))
        self.log = self.tweak("ch", message(1, body))
        return plaintext(22, self.log, 0x0301)

    def finish(self, flight, chain, seed):
        """Checks the server's whole flight, and returns the client's CCS and Finished records."""
        first, ccs, *rest = split_records(flight)
        hello = first[5:]
        assert ccs == CCS
        check_server_hello(hello[4:], self.session_id, [self.group])
        # The extensions start after 4 + 2 + 32 + 33 + 3 bytes, with the echoed 32-byte session id.
        share = dict(Reader(hello[74:]).extensions())[51][4:]
        shared = self.crypto.x25519(self.secret, share[-32:])
        if self.group == HYBRID:
            shared = MlKem768.decaps(self.dk, share[:1088]) + shared
        self.log += hello
        keys = Schedule(shared, sha256(self.log))
        self.rx, self.tx = Direction(self.crypto, keys.server_hs), Direction(self.crypto, keys.client_hs)
        opened = [self.rx.open(record) for record in rest]
        assert [kind for kind, _ in opened] == [22] * 4
        expect = Server(self.crypto, self.rng, chain, seed)
        expect.log, expect.keys = self.log, keys
        for name, (_, got) in zip(("ee", "cert", "cv", "fin"), opened):
            assert got == expect.build(name), f"server {name}"
            expect.log += got
        transcript = sha256(expect.log)
        client_ap, server_ap = keys.application(transcript)
        finished = self.tweak("fin", message(20, verify_data(keys.client_hs, transcript)))
        out = [CCS, self.tx.seal(22, finished)]
        self.hs_secret = keys.client_hs
        self.rx.use(server_ap)
        self.tx.use(client_ap)
        return out
