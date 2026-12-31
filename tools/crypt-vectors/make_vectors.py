"""Known-answer vectors for Lysis password encryption (step 6a).

The Rust code composes HKDF, Argon2id, AES-256 Key Wrap and AES-256-GCM-SIV
in the ways docs/design.md ("Encryption") describes. This script builds the
same compositions from an independent implementation (pyca/cryptography and
the standard library's hmac), so the Rust tests can check that both agree.

Inputs are fixed byte strings, never random, so the output is the same on
every run. The DER contexts (KekContext and the rest) are given here as
opaque bytes: their encoding is tested on the Rust side.

    python3 -m pip install -r requirements.txt
    python3 make_vectors.py > ../../crates/lysis/tests/data/crypt-vectors.json
"""

import hashlib
import hmac
import json
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

# Lysis name -> (cryptography hash, hashlib name)
HASHES = {
    "sha2-256": (hashes.SHA256, "sha256"),
    "sha2-384": (hashes.SHA384, "sha384"),
    "sha2-512": (hashes.SHA512, "sha512"),
    "sha3-256": (hashes.SHA3_256, "sha3_256"),
    "sha3-384": (hashes.SHA3_384, "sha3_384"),
    "sha3-512": (hashes.SHA3_512, "sha3_512"),
}


def pattern(n: int, seed: int) -> bytes:
    """n octets that look nothing alike for different seeds."""
    return bytes((seed * 31 + i * 7 + (i >> 3)) % 256 for i in range(n))


def extract(hash_name: str, salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract (RFC 5869) is HMAC(salt, ikm); done with hmac, not HKDF."""
    return hmac.new(salt, ikm, HASHES[hash_name][1]).digest()


def expand(hash_name: str, prk: bytes, info: bytes, length: int) -> bytes:
    return HKDFExpand(HASHES[hash_name][0](), length, info).derive(prk)


# DER, written out by hand from X.690 so that the contexts are checked
# against an encoder that isn't the one Lysis uses.
def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_len(len(content)) + content


def der_int(v: int) -> bytes:
    octets = v.to_bytes(v.bit_length() // 8 + 1, "big")
    return tlv(0x02, octets)


def der_oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def explicit(n: int, inner: bytes) -> bytes:
    return tlv(0xA0 | n, inner)


OID_ARGON2ID = "1.3.6.1.4.1.49974.0.1.2"
OID_AES256_GCM_SIV = "1.3.6.1.4.1.49974.0.1.3"
OID_AES256_WRAP = "2.16.840.1.101.3.4.1.45"
OID_HASH = {"sha2-256": "2.16.840.1.101.3.4.2.1", "sha3-512": "2.16.840.1.101.3.4.2.10"}
ARGON2_DEFAULTS = (2097152, 1, 4, 19)


def argon2id_params(salt: bytes, memory: int, iterations: int, lanes: int) -> bytes:
    parts = [tlv(0x04, salt)]
    for n, (v, d) in enumerate(zip((memory, iterations, lanes, 19), ARGON2_DEFAULTS)):
        if v != d:
            parts.append(explicit(n, der_int(v)))
    return seq(*parts)


def context_vectors():
    out = []
    header = seq(der_int(0), tlv(0x04, pattern(5, 11)))
    for epoch, hash_name, costs in [
        (0, "sha2-256", (12288, 3, 1)),
        (300, "sha3-512", ARGON2_DEFAULTS[:3]),
    ]:
        salt, kek_salt = pattern(32, 12), pattern(32, 13)
        params = argon2id_params(salt, *costs)
        kdf = seq(der_oid(OID_ARGON2ID), params)
        out.append({
            "header": header.hex(),
            "epoch": epoch,
            "hash": hash_name,
            "argon2_salt": salt.hex(),
            "memory_kib": costs[0],
            "iterations": costs[1],
            "parallelism": costs[2],
            "kek_salt": kek_salt.hex(),
            "argon2id_params": params.hex(),
            "commitment_context": seq(header, der_int(epoch)).hex(),
            "kek_context": seq(
                header,
                der_int(epoch),
                der_oid(OID_AES256_GCM_SIV),
                seq(der_oid(OID_AES256_WRAP)),
                seq(der_oid(OID_HASH[hash_name])),
                explicit(1, seq(kdf, tlv(0x04, kek_salt))),
            ).hex(),
        })
    return out


def hkdf_vectors():
    out = []
    for i, name in enumerate(HASHES):
        salt, ikm, info = pattern(32, i + 1), pattern(32, i + 50), pattern(40, i + 90)
        prk = extract(name, salt, ikm)
        out.append({
            "hash": name,
            "salt": salt.hex(),
            "ikm": ikm.hex(),
            "info": info.hex(),
            "prk": prk.hex(),
            "okm39": expand(name, prk, info, 39).hex(),
        })
    return out


def epoch_vectors():
    out = []
    for i, name in enumerate(HASHES):
        ck, ck_salt, ctx = pattern(32, i + 3), pattern(32, i + 4), pattern(57, i + 5)
        prk = extract(name, ck_salt, ck)
        out.append({
            "hash": name,
            "ck": ck.hex(),
            "ck_salt": ck_salt.hex(),
            "commitment_context": ctx.hex(),
            "commitment": expand(name, prk, b"Lysis CK commitment" + ctx, 32).hex(),
            "blob_master": expand(name, prk, b"Lysis blob master key", 32).hex(),
            "manifest_master": expand(name, prk, b"Lysis manifest master key", 32).hex(),
            "index_key": expand(name, prk, b"Lysis index key", HASHES[name][0].digest_size).hex(),
            "chunker_key": expand(name, prk, b"Lysis chunker key", HASHES[name][0].digest_size).hex(),
        })
    return out


def password_vectors():
    out = []
    # owasp-12mib and a two-lane variant, small enough to run in tests.
    for i, (name, m, t, p) in enumerate([("sha2-256", 12288, 3, 1), ("sha3-512", 8192, 2, 2)]):
        password = f"correct horse {i}".encode()
        salt, kek_salt, ctx, ck = pattern(32, i + 7), pattern(32, i + 8), pattern(80, i + 9), pattern(32, i + 10)
        p_out = Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(password)
        kek = expand(name, extract(name, kek_salt, p_out), b"Lysis password KEK" + ctx, 32)
        out.append({
            "hash": name,
            "password": password.hex(),
            "argon2_salt": salt.hex(),
            "memory_kib": m,
            "iterations": t,
            "parallelism": p,
            "kek_salt": kek_salt.hex(),
            "kek_context": ctx.hex(),
            "argon2_output": p_out.hex(),
            "kek": kek.hex(),
            "ck": ck.hex(),
            "wrapped_key": aes_key_wrap(kek, ck).hex(),
        })
    return out


def key_vectors():
    """Master key slots: the KekContext's key arm, the KEK and the wrap."""
    out = []
    header = seq(der_int(0), tlv(0x04, pattern(5, 11)))
    for i, (name, key_len, label, epoch) in enumerate([
        ("sha2-256", 32, None, 0),
        ("sha3-512", 64, b"backup-2027", 7),
    ]):
        key, kek_salt, ck = pattern(key_len, i + 20), pattern(32, i + 21), pattern(32, i + 22)
        arm = ([explicit(0, tlv(0x04, label))] if label else []) + [tlv(0x04, kek_salt)]
        ctx = seq(
            header,
            der_int(epoch),
            der_oid(OID_AES256_GCM_SIV),
            seq(der_oid(OID_AES256_WRAP)),
            seq(der_oid(OID_HASH[name])),
            explicit(2, seq(*arm)),
        )
        kek = expand(name, extract(name, kek_salt, key), b"Lysis key KEK" + ctx, 32)
        out.append({
            "hash": name,
            "header": header.hex(),
            "epoch": epoch,
            "master_key": key.hex(),
            "label": label.hex() if label else None,
            "kek_salt": kek_salt.hex(),
            "kek_context": ctx.hex(),
            "kek": kek.hex(),
            "ck": ck.hex(),
            "wrapped_key": aes_key_wrap(kek, ck).hex(),
        })
    return out


def record_vectors():
    out = []
    for i, (name, label) in enumerate([("sha2-256", b"Lysis blob"), ("sha3-384", b"Lysis manifest")]):
        master, salt, aad = pattern(32, i + 11), pattern(32, i + 12), pattern(70, i + 13)
        okm = expand(name, extract(name, salt, master), label + aad, 39)
        out.append({
            "hash": name,
            "label": label.decode(),
            "master": master.hex(),
            "salt": salt.hex(),
            "aad": aad.hex(),
            "key": okm[:32].hex(),
            "nonce_prefix": okm[32:].hex(),
        })
    return out


def seal(key: bytes, prefix: bytes, aad: bytes, segment_size: int, plaintext: bytes) -> bytes:
    """STREAM: nonce = prefix (7) || counter (4, big-endian) || last (1)."""
    aead = AESGCMSIV(key)
    pieces = [plaintext[i:i + segment_size] for i in range(0, len(plaintext), segment_size)] or [b""]
    out = b""
    for n, piece in enumerate(pieces):
        last = 1 if n == len(pieces) - 1 else 0
        nonce = prefix + n.to_bytes(4, "big") + bytes([last])
        out += aead.encrypt(nonce, piece, aad)
    return out


def stream_vectors():
    key, prefix, aad = pattern(32, 21), pattern(7, 22), pattern(50, 23)
    out = []
    for size in [0, 1, 4095, 4096, 4097, 10000]:
        plaintext = pattern(size, 24 + size % 7)
        ct = seal(key, prefix, aad, 4096, plaintext)
        out.append({
            "segment_size": 4096,
            "key": key.hex(),
            "nonce_prefix": prefix.hex(),
            "aad": aad.hex(),
            "plaintext_len": size,
            "plaintext_seed": 24 + size % 7,
            "ciphertext_len": len(ct),
            "ciphertext_sha256": hashlib.sha256(ct).hexdigest(),
            "ciphertext_head": ct[:48].hex(),
        })
    return out


def main():
    json.dump({
        "about": "made by tools/crypt-vectors/make_vectors.py; regenerate, don't edit",
        "pattern": "byte i of pattern(n, seed) is (seed * 31 + i * 7 + (i >> 3)) % 256",
        "hkdf": hkdf_vectors(),
        "epoch": epoch_vectors(),
        "password": password_vectors(),
        "key": key_vectors(),
        "record": record_vectors(),
        "stream": stream_vectors(),
        "contexts": context_vectors(),
    }, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
