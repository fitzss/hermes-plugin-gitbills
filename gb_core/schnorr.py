"""Schnorr signatures over secp256k1 and BLAKE2b-256 in pure Python stdlib (zero dependencies).

Node twin: gitbills src/schnorr.js.
  signature = a (33-byte compressed point k*G) || z (32 bytes, big-endian)
  e = blake2b256(a || message || public_key), read as a big-endian integer
  z = (k + e*s) mod N, retried until e < 2^255 and 0 < z < 2^255
  verified by z*G == a + e*X
"""
from __future__ import annotations

import hashlib
import re
import secrets

from .text import fail

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
HALF = 1 << 255

_SK_HEX_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_PK_HEX_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_HEX_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)


def blake2b256(*parts: bytes) -> bytes:
    h = hashlib.blake2b(digest_size=32)
    for p in parts:
        h.update(p)
    return h.digest()


def _exact_bytes(value, size: int):
    if isinstance(value, (bytes, bytearray, memoryview)):
        b = bytes(value)
        if len(b) == size:
            return b
    return None


def _pt_double(j):
    if j is None:
        return None
    x, y, z = j
    if y == 0:
        return None
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * pow(y, 4, P)) % P
    return (x3, y3, 2 * y * z % P)


def _pt_add(j1, j2):
    if j1 is None:
        return j2
    if j2 is None:
        return j1
    x1, y1, z1 = j1
    x2, y2, z2 = j2
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _pt_double(j1) if s1 == s2 else None
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3, u1h2 = h * h2 % P, u1 * h2 % P
    x3 = (r * r - h3 - 2 * u1h2) % P
    y3 = (r * (u1h2 - x3) - s1 * h3) % P
    return (x3, y3, h * z1 * z2 % P)


def _affine(j):
    if j is None or j[2] % P == 0:
        return None
    zi = pow(j[2], -1, P)
    zi2 = zi * zi % P
    return (j[0] * zi2 % P, j[1] * zi2 * zi % P)


def _pt_mul(k: int, pt):
    acc, addend = None, (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _pt_add(acc, addend)
        addend = _pt_double(addend)
        k >>= 1
    return acc


def compress_point(pt) -> bytes:
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, 'big')


def decompress_point(b) -> tuple[int, int]:
    raw = _exact_bytes(b, 33)
    if raw is None or raw[0] not in (2, 3):
        fail('invalid_key', 'not a 33-byte compressed secp256k1 point')
    x = int.from_bytes(raw[1:], 'big')
    if x >= P:
        fail('invalid_key', 'point x out of range')
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        fail('invalid_key', 'point is not on secp256k1')
    if (y & 1) != (raw[0] & 1):
        y = P - y
    return (x, y)


def _secret_bytes_of(secret) -> bytes:
    raw = _exact_bytes(secret, 32)
    if raw is not None:
        return raw
    if isinstance(secret, str) and _SK_HEX_RE.match(secret):
        return bytes.fromhex(secret)
    fail('invalid_key', 'secret key must be 32 bytes (64 lowercase hex characters)')


def _scalar_of(secret) -> tuple[bytes, int]:
    sk = _secret_bytes_of(secret)
    s = int.from_bytes(sk, 'big')
    if not 0 < s < N:
        fail('invalid_key', 'secret key scalar out of range [1, N-1]')
    return sk, s


def generate_secret_bytes() -> bytes:
    return (secrets.randbelow(N - 1) + 1).to_bytes(32, 'big')


def generate_secret_key() -> str:
    return generate_secret_bytes().hex()


def public_key_bytes(secret) -> bytes:
    _, s = _scalar_of(secret)
    return compress_point(_affine(_pt_mul(s, G)))


def derive_public_key(secret) -> str:
    return public_key_bytes(secret).hex()


def is_valid_public_key(pubkey) -> bool:
    try:
        raw = _exact_bytes(pubkey, 33)
        if raw is None and isinstance(pubkey, str) and _PK_HEX_RE.match(pubkey):
            raw = bytes.fromhex(pubkey)
        if raw is None:
            return False
        decompress_point(raw)
        return True
    except Exception:
        return False


def _message_bytes(message):
    if isinstance(message, (bytes, bytearray, memoryview)):
        return bytes(message)
    if isinstance(message, str):
        return message.encode('utf-8')
    return None


def schnorr_sign_bytes(message, secret, deterministic: bool = False, pubkey=None) -> bytes:
    msg_bytes = _message_bytes(message)
    if msg_bytes is None:
        fail('invalid_field', 'message must be bytes or a UTF-8 string')
    sk, s = _scalar_of(secret)
    own = compress_point(_affine(_pt_mul(s, G)))
    if pubkey is not None:
        expected = _exact_bytes(pubkey, 33)
        if expected is None and isinstance(pubkey, str) and _PK_HEX_RE.match(pubkey):
            expected = bytes.fromhex(pubkey)
        if expected != own:
            fail('invalid_key', 'secret key does not match public key')
    counter = 0
    while True:
        if deterministic:
            k = int.from_bytes(blake2b256(sk, msg_bytes, counter.to_bytes(4, 'big')), 'big')
            counter += 1
        else:
            k = secrets.randbelow(N - 1) + 1
        if not 0 < k < N:
            continue
        a = compress_point(_affine(_pt_mul(k, G)))
        e_bytes = blake2b256(a, msg_bytes, own)
        e = int.from_bytes(e_bytes, 'big')
        if e_bytes[0] >= 0x80 or e >= N:
            continue
        z = (k + e * s) % N
        if z == 0 or z >= HALF:
            continue
        sig = a + z.to_bytes(32, 'big')
        if not schnorr_verify_bytes(sig, msg_bytes, own):
            continue
        return sig


def schnorr_sign(message, secret, deterministic: bool = False, pubkey=None) -> str:
    return schnorr_sign_bytes(message, secret, deterministic=deterministic, pubkey=pubkey).hex()


def schnorr_verify_bytes(sig, message, pubkey) -> bool:
    try:
        sig_b = _exact_bytes(sig, 65)
        pk_b = _exact_bytes(pubkey, 33)
        msg_b = _message_bytes(message)
        if sig_b is None or pk_b is None or msg_b is None:
            return False
        if sig_b[0] not in (2, 3) or pk_b[0] not in (2, 3):
            return False
        a, z_bytes = sig_b[:33], sig_b[33:]
        if not any(z_bytes) or (z_bytes[0] & 0x80):
            return False
        x_pt = decompress_point(pk_b)
        a_pt = decompress_point(a)
        e_bytes = blake2b256(a, msg_b, pk_b)
        e = int.from_bytes(e_bytes, 'big')
        if (e_bytes[0] & 0x80) or e >= N:
            return False
        z = int.from_bytes(z_bytes, 'big')
        if not (0 < z < HALF and z < N):
            return False
        left = _affine(_pt_mul(z, G))
        right = _affine(_pt_add((a_pt[0], a_pt[1], 1), _pt_mul(e, x_pt)))
        return left is not None and left == right
    except Exception:
        return False


def schnorr_verify(signature, message, pubkey) -> bool:
    try:
        sig_b = _exact_bytes(signature, 65)
        if sig_b is None and isinstance(signature, str) and _SIG_HEX_RE.match(signature):
            sig_b = bytes.fromhex(signature)
        pk_b = _exact_bytes(pubkey, 33)
        if pk_b is None and isinstance(pubkey, str) and _PK_HEX_RE.match(pubkey):
            pk_b = bytes.fromhex(pubkey)
        if sig_b is None or pk_b is None:
            return False
        return schnorr_verify_bytes(sig_b, message, pk_b)
    except Exception:
        return False
