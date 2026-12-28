"""AES-256-GCM using EVP or portable Python (not timing resistant)."""
import ctypes as c
import hmac
import os
import struct
import sys
from pathlib import Path


class CryptoError(ValueError):
    pass


def _check(key, nonce, data, aad, decrypt):
    if not all(isinstance(x, bytes) for x in (key, nonce, data, aad)):
        raise CryptoError("Expected bytes")
    if len(key) != 32 or not nonce or (decrypt and len(data) < 16):
        raise CryptoError("Invalid AES-256-GCM key, nonce or tag length")
    if max(map(len, (nonce, data, aad))) >= 1 << 31:
        raise CryptoError("Input exceeds EVP length limit")


_DOUBLE = bytes((x << 1) ^ (0x11B if x & 128 else 0) for x in range(256))
_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76 ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115 04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84 53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8 51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973 60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479 e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a 703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df 8ca1890dbfe6426841992d0fb054bb16"
)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _round_keys(key):
    words = [key[i:i+4] for i in range(0, 32, 4)]
    rc = 1
    for i in range(8, 60):
        w = words[-1]
        if i % 8 == 0:
            w = _xor((w[1:] + w[:1]).translate(_SBOX), bytes((rc, 0, 0, 0)))
            rc = _DOUBLE[rc]
        elif i % 8 == 4:
            w = w.translate(_SBOX)
        words.append(_xor(words[-8], w))
    return [b"".join(words[i:i+4]) for i in range(0, 60, 4)]


def _block(keys, block):
    state = _xor(block, keys[0])
    for r in range(1, 15):
        sub = state.translate(_SBOX)
        state = bytearray(sub[i] for i in (0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11))
        if r != 14:
            for j in range(0, 16, 4):
                a, b, d, e = state[j:j+4]
                t = a ^ b ^ d ^ e
                state[j] ^= t ^ _DOUBLE[a ^ b]
                state[j+1] ^= t ^ _DOUBLE[b ^ d]
                state[j+2] ^= t ^ _DOUBLE[d ^ e]
                state[j+3] ^= t ^ _DOUBLE[e ^ a]
        state = _xor(state, keys[r])
    return state


def _ghash(h, aad, data):
    y = 0
    for part in (aad, data, struct.pack(">QQ", len(aad)*8, len(data)*8)):
        for i in range(0, len(part), 16):
            x = y ^ int.from_bytes(part[i:i+16].ljust(16, b"\0"), "big")
            y, v = 0, h
            for bit in range(127, -1, -1):
                if (x >> bit) & 1:
                    y ^= v
                v = (v >> 1) ^ ((v & 1) * (0xE1 << 120))
    return y.to_bytes(16, "big")


def _pure(key, nonce, data, aad, decrypt):
    _check(key, nonce, data, aad, decrypt)
    keys = _round_keys(key)
    h = int.from_bytes(_block(keys, bytes(16)), "big")
    j0 = nonce + b"\0\0\0\1" if len(nonce) == 12 else _ghash(h, b"", nonce)

    def tag(ciphertext):
        return _xor(_block(keys, j0), _ghash(h, aad, ciphertext))

    if decrypt:
        data, expected = data[:-16], data[-16:]
        if not hmac.compare_digest(tag(data), expected):
            raise CryptoError("GCM authentication failed")
    counter = int.from_bytes(j0[-4:], "big")
    result = bytearray()
    for i in range(0, len(data), 16):
        counter = (counter + 1) & 0xFFFFFFFF
        stream = _block(keys, j0[:12] + counter.to_bytes(4, "big"))
        result.extend(_xor(data[i:i+16], stream))
    return bytes(result) if decrypt else bytes(result) + tag(result)


def _pure_aes_256_gcm_encrypt(key, nonce, plaintext, aad):
    return _pure(key, nonce, plaintext, aad, False)


def _pure_aes_256_gcm_decrypt(key, nonce, ciphertext_and_tag, aad):
    return _pure(key, nonce, ciphertext_and_tag, aad, True)


def _load_crypto():
    if os.name == "nt":
        names = ("libcrypto-3.dll", "libcrypto-3-x64.dll", "libcrypto-1_1-x64.dll", "libcrypto-1_1.dll")
        paths = [str(Path(sys.base_prefix) / "DLLs" / name) for name in names] + list(names)
    elif sys.platform == "darwin":
        paths = ["libcrypto.3.dylib", "libcrypto.dylib", "libcrypto.1.1.dylib"]
    else:
        paths = ["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so"]
    p, i = c.c_void_p, c.c_int
    for path in paths:
        try:
            lib = c.CDLL(path)
            for name, result, args in (
                ("EVP_CIPHER_CTX_new", p, []), ("EVP_CIPHER_CTX_free", None, [p]),
                ("EVP_aes_256_gcm", p, []), ("EVP_CIPHER_CTX_ctrl", i, [p,i,i,p]),
                ("EVP_CipherInit_ex", i, [p,p,p,p,p,i]),
                ("EVP_CipherUpdate", i, [p,p,c.POINTER(i),p,i]),
                ("EVP_CipherFinal_ex", i, [p,p,c.POINTER(i)]),
            ):
                fn = getattr(lib, name)
                fn.restype, fn.argtypes = result, args
            if lib.EVP_aes_256_gcm():
                return lib
        except (OSError, AttributeError):
            continue
    return None


_LIB = _load_crypto()


def has_native_libcrypto() -> bool:
    return _LIB is not None


def _crypt(key, nonce, data, aad, decrypt):
    lib = _LIB
    if lib is None or (isinstance(nonce, bytes) and len(nonce) > 128):
        return _pure(key, nonce, data, aad, decrypt)
    _check(key, nonce, data, aad, decrypt)
    if decrypt:
        data, tag = data[:-16], data[-16:]
    out = c.create_string_buffer(len(data) + 16)
    n = c.c_int()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoError("EVP context allocation failed")

    def check(rc):
        if rc != 1:
            raise CryptoError("AES-GCM operation or authentication failed")

    try:
        check(lib.EVP_CipherInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None, int(not decrypt)))
        check(lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(nonce), None))  # SET_IVLEN
        check(lib.EVP_CipherInit_ex(ctx, None, None, key, nonce, -1))
        check(lib.EVP_CipherUpdate(ctx, None, c.byref(n), aad, len(aad)))
        check(lib.EVP_CipherUpdate(ctx, out, c.byref(n), data, len(data)))
        used = n.value
        if decrypt:
            check(lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag))  # SET_TAG
        # EVP verifies the tag in constant time before any plaintext is copied out.
        check(lib.EVP_CipherFinal_ex(ctx, c.byref(out, used), c.byref(n)))
        used += n.value
        if not decrypt:
            check(lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, c.byref(out, used)))  # GET_TAG
            used += 16
        return out[:used]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)
        if decrypt:
            c.memset(out, 0, len(out))


def aes_256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return _crypt(key, nonce, plaintext, aad, False)


def aes_256_gcm_decrypt(key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
    return _crypt(key, nonce, ciphertext_and_tag, aad, True)
