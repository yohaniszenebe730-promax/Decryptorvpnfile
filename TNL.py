#!/usr/bin/env python3
"""
TNL Config Decryptor - Mendukung tiga format:
0. Format AES-GCM dengan password list (salt.iv.ciphertext base64)
1. Format lama: seed + length + ciphertext dengan XOR cipher sederhana
2. Format OPL\x02: magic + length + CRC + XOR layer + AES-256-GCM

Usage: python3 tnl_decrypt.py <file.tnl> [password_file]
"""

import sys
import base64
import struct
import re
import json
import binascii
import os
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

# Konstanta format lama
KEY32 = bytes.fromhex(
    "bd561d5a60918ccde642091edd0f754c"
    "3346ecf0d609f161811f8c26c130e287"
)

# Password format OPL\x02
PASSWORD_HEX = "f3a91c4e2d7b05869e4f1a3c8d2e6b07a5c9f2e14d8b3a76e0f5c1d9b4a72e3f"

# Password default format 0
DEFAULT_PASSWORDS = {
    "default": b"B1m93p$$9pZcL9yBs0b$jJwtPM5VG@Vg"
}


def _rol8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _crypt_old(ct: bytes, seedb: bytes) -> bytes:
    """Dekripsi format lama"""
    out = bytearray(len(ct))
    for i, b in enumerate(ct):
        t1 = b ^ ((i * 7 + 13) & 0xFF)
        t2 = _rol8(t1, 5)
        out[i] = t2 ^ KEY32[i % 32] ^ seedb[i % 4]
    return bytes(out)


def xor_decode(data: bytes) -> bytearray:
    """Decode XOR layer format OPL\x02"""
    result = bytearray(data)
    for i in range(len(result)):
        shift = i % 8
        rot = ((0xC3 >> (8 - shift)) | (0xC3 << shift)) & 0xFF if shift else 0xC3
        result[i] = (result[i] ^ rot) ^ (i & 0xFF)
    return result


def load_passwords(path: str) -> dict:
    """Load password list dari file"""
    passwords = DEFAULT_PASSWORDS.copy()
    
    if not os.path.exists(path):
        return passwords
    
    with open(path, 'r') as f:
        for line in f:
            line = line.strip()
            if line and ':' in line:
                try:
                    k, p = line.split(':', 1)
                    passwords[k] = bytes(p, 'utf-8').decode('unicode_escape').encode()
                except:
                    continue
    
    return passwords


def decrypt_format0(data: str, passwords: dict) -> str:
    """Dekripsi format 0 (salt.iv.ciphertext AES-GCM dengan password list)"""
    try:
        parts = list(map(base64.b64decode, data.split('.')))
        if len(parts) != 3:
            raise ValueError("Invalid format 0 structure")
    except:
        raise ValueError("Failed to parse format 0")
    
    salt, iv, ct_tag = parts
    
    for name, pw in passwords.items():
        try:
            key = PBKDF2(pw, salt, dkLen=32, count=10000, hmac_hash_module=SHA256)
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            plaintext = cipher.decrypt_and_verify(ct_tag[:-16], ct_tag[-16:])
            return plaintext.decode('utf-8')
        except:
            continue
    
    raise ValueError("No valid password found for format 0")


def decrypt_format1(data: bytes) -> str:
    """Dekripsi format 1 (seed-based XOR cipher)"""
    s = data.strip()
    
    # Auto detect base64
    if all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r " for c in s):
        s = base64.b64decode(s)
    
    if len(s) < 8:
        raise ValueError("Invalid format 1 file")
    
    seedb = bytes(s[0:4][::-1])
    length = struct.unpack(">I", s[4:8])[0]
    
    if 8 + length > len(s):
        raise ValueError("Corrupted length in format 1")
    
    ciphertext = s[8:8 + length]
    plaintext = _crypt_old(ciphertext, seedb)
    
    return plaintext.decode(errors="ignore")


def decrypt_format2(data: bytes) -> str:
    """Dekripsi format 2 (OPL\x02 AES-GCM)"""
    if data[:4] != b'OPL\x02':
        raise ValueError(f"Invalid magic: {data[:4]}")
    
    # Parse header
    raw_len = struct.unpack('<I', data[4:8])[0]
    data_len = raw_len ^ 0xA7B3C5D1
    
    if data_len != len(data) - 12:
        raise ValueError(f"Length mismatch: {data_len} vs {len(data) - 12}")
    
    # XOR decode
    inner = bytes(xor_decode(data[12:]))
    
    # Verify CRC32
    crc_stored = struct.unpack('<I', data[8:12])[0]
    crc_calc = binascii.crc32(inner) & 0xFFFFFFFF
    
    if crc_stored != crc_calc:
        raise ValueError(f"CRC mismatch: 0x{crc_stored:08X} vs 0x{crc_calc:08X}")
    
    # Parse salt.iv.ciphertext
    inner_str = inner.decode('utf-8')
    parts = inner_str.split('.')
    
    if len(parts) != 3:
        raise ValueError("Invalid format 2 inner structure")
    
    salt = base64.b64decode(parts[0])
    iv = base64.b64decode(parts[1])
    ct_tag = base64.b64decode(parts[2])
    
    # Derive key
    key = PBKDF2(PASSWORD_HEX.encode(), salt, dkLen=32, count=100000, hmac_hash_module=SHA256)
    
    # Decrypt AES-GCM
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    plaintext = cipher.decrypt_and_verify(ct_tag[:-16], ct_tag[-16:])
    
    return plaintext.decode('utf-8')


def parse_entries(text: str) -> str:
    """Parse XML entries menjadi format readable"""
    matches = re.findall(r'<entry key="([^"]+)">(.*?)</entry>', text, re.DOTALL)
    result = []
    
    for key, val in matches:
        val = val.strip()
        try:
            parsed = json.loads(val)
            val = json.dumps(parsed, indent=2)
        except:
            pass
        result.append(f"[ᯤ] [{key}] : {val}")
    
    return "\n".join(result)


def decrypt_tnl(filepath: str, pwfile: str = None) -> str:
    """Auto-detect format dan dekripsi"""
    with open(filepath, 'rb') as f:
        data = f.read()
    
    # Load passwords untuk format 0
    passwords = load_passwords(pwfile) if pwfile else DEFAULT_PASSWORDS
    
    # Detect dan dekripsi berdasarkan format
    plaintext = None
    
    # Cek format 2 (OPL\x02)
    if data[:4] == b'OPL\x02':
        try:
            plaintext = decrypt_format2(data)
        except Exception as e:
            pass
    
    # Cek format 0 (base64 dengan dots)
    if not plaintext:
        try:
            data_str = data.decode('utf-8').strip()
            if data_str.count('.') == 2 and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=.\n\r " for c in data_str):
                plaintext = decrypt_format0(data_str, passwords)
        except:
            pass
    
    # Cek format 1 (seed-based)
    if not plaintext:
        try:
            plaintext = decrypt_format1(data)
        except:
            pass
    
    if not plaintext:
        raise ValueError("Tidak ada format yang cocok atau password salah")
    
    return parse_entries(plaintext)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python {sys.argv[0]} <filepath> [password_file]")
        sys.exit(1)
    
    filepath = sys.argv[1]
    pwfile = sys.argv[2] if len(sys.argv) > 2 else None
    
    try:
        print("="*30)
        result = decrypt_tnl(filepath, pwfile)
        print(result)
        print("="*30)
        print("Bot: @Decode7Bot")
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)