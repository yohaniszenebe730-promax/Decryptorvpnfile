#!/usr/bin/env python3
"""
HTTP Custom .hc Tool – FINAL (sshField & ovpnUserAndPass plaintext in .hc)
Decrypt: ORIGINAL method (unchanged) + detailed per‑field debug
Encrypt: AUTO‑DETECT rule based on decrypt analysis + detailed per‑field debug
BYPASS: Auto‑set specific protection fields (see BYPASS_FIELDS)
Logs saved automatically.

🔐 ALL CRYPTO KEYS ARE LOADED FROM EXTERNAL 'libvpntreo_xd.so' (ChaCha20 encrypted)
"""

import os, sys, json, base64, binascii, random, re, struct, pickle
from collections import Counter, OrderedDict

try:
    from Crypto.Cipher import AES
except ImportError:
    AES = None

from nacl.bindings import (
    crypto_aead_chacha20poly1305_decrypt,
    crypto_aead_chacha20poly1305_encrypt,
)

# ═══════════════════════════════════════════════════════════════
# FUNGSI MEMBACA KUNCI DARI libvpntreo_xd.so
# ═══════════════════════════════════════════════════════════════
def load_keys_from_file():
    """Membaca libvpntreo_xd.so, mendekripsi, mengembalikan dictionary kunci."""
    try:
        with open('libvpntreo_xd.so', 'rb') as f:
            # Baca panjang kunci (4 byte)
            key_len_bytes = f.read(4)
            if len(key_len_bytes) != 4:
                raise ValueError("File libvpntreo_xd.so tidak valid (header key_len)")
            key_len = struct.unpack('<I', key_len_bytes)[0]
            if key_len != 32:
                raise ValueError("Panjang kunci harus 32 byte")

            # Baca kunci ChaCha20 (32 byte)
            encrypt_key = f.read(key_len)
            if len(encrypt_key) != key_len:
                raise ValueError("File libvpntreo_xd.so tidak valid (kunci tidak lengkap)")

            # Baca panjang data terenkripsi (4 byte)
            data_len_bytes = f.read(4)
            if len(data_len_bytes) != 4:
                raise ValueError("File libvpntreo_xd.so tidak valid (header data_len)")
            data_len = struct.unpack('<I', data_len_bytes)[0]

            # Baca data terenkripsi
            encrypted = f.read(data_len)
            if len(encrypted) != data_len:
                raise ValueError("File libvpntreo_xd.so tidak valid (data tidak lengkap)")

    except FileNotFoundError:
        raise FileNotFoundError(
            "❌ File libvpntreo_xd.so tidak ditemukan!\n"
            "   Jalankan generate_keys.py terlebih dahulu untuk membuatnya."
        )

    # Nonce statis (sama dengan yang digunakan saat enkripsi)
    NONCE_STATIC = b'\xdb' * 8

    # Dekripsi dengan ChaCha20-Poly1305
    try:
        pickle_data = crypto_aead_chacha20poly1305_decrypt(
            encrypted, None, NONCE_STATIC, encrypt_key
        )
    except Exception as e:
        raise ValueError(f"Gagal mendekripsi libvpntreo_xd.so: {e}")

    try:
        keys = pickle.loads(pickle_data)
    except Exception as e:
        raise ValueError(f"Gagal memuat pickle dari libvpntreo_xd.so: {e}")

    return keys

# ─── MUAT KUNCI DARI FILE ────────────────────────────────────
print("🔑 Memuat kunci dari libvpntreo_xd.so...")
try:
    keys = load_keys_from_file()
except Exception as e:
    print(e)
    sys.exit(1)

# Ekstrak kunci ke variabel global (seperti semula)
XOR_KEY = keys['XOR_KEY']
NONCE = keys['NONCE']
CHACHA_KEYS = keys['CHACHA_KEYS']
EASYPRO_KEY = keys['EASYPRO_KEY']
LEGACY_PRINTABLE_XOR_KEY = keys['LEGACY_PRINTABLE_XOR_KEY']
LEGACY_INNER_AES_KEYS = keys['LEGACY_INNER_AES_KEYS']

print("✅ Kunci berhasil dimuat.")

# ═══════════════════════════════════════════════════════════════
# KONSTANTA LAINNYA (TIDAK TERMASUK KUNCI)
# ═══════════════════════════════════════════════════════════════
FIELD_NAMES = [
    "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime",
    "noteEnabled", "notes", "sshField", "mobileDataAndLockProvider",
    "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass", "sni",
    "unlockUserAndPass2", "psiphon", "blockedByHwid", "cloudconfig",
    "hwid", "name", "blockArea", "connectionMode", "blockedByPassword",
    "password", "extraSniffer", "psiphon2", "v2rayEnabled", "v2rayConfig",
    "version", "slowdnsEnabled", "slowdnsNameserver", "slowdnsKey",
    "slowdnsServer",
]

# BYPASS FIELDS (tetap)
BYPASS_FIELDS = {
    "lockAllConfig": "false",
    "blockedByRoot": "false",
    "expiryTime": "lifeTime",
    "blockedByHwid": "false",
    "blockArea": "false",
    "blockedByPassword": "false",
    "mobileDataAndLockProvider": "false",
    "unlockUserAndPass": "false",
    "unlockUserAndPass2": "false",
    "extraSniffer": "false",
}

# Default rules (akan di‑override oleh auto‑detect dari decrypt)
DEFAULT_ENCRYPT_RULES = {
    0:  'easypro',   1:  'easypro',   2:  'plaintext',
    3:  'plaintext', 4:  'plaintext', 5:  'plaintext',
    6:  'plaintext', 7:  'easypro',   8:  'plaintext',
    9:  'plaintext', 10: 'chacha8',   11: 'easypro',
    12: 'chacha8',   13: 'plaintext', 14: 'chacha8',
    15: 'plaintext', 16: 'plaintext', 17: 'chacha8',
    18: 'plaintext', 19: 'plaintext', 20: 'plaintext',
    21: 'plaintext', 22: 'chacha8',   23: 'plaintext',
    24: 'embedded',  25: 'plaintext', 26: 'chacha8',
    27: 'plaintext', 28: 'plaintext', 29: 'chacha8',
    30: 'chacha8',   31: 'chacha8',
}

BRAILLE_TO_NIBBLE = {
    '\u2801':0,'\u2803':1,'\u2809':2,'\u2819':3,'\u2811':4,'\u280b':5,'\u281b':6,'\u2813':7,
    '\u280a':8,'\u281a':9,'\u2805':10,'\u2807':11,'\u280d':12,'\u281d':13,'\u2815':14,'\u280f':15,
}
NIBBLE_TO_BRAILLE = {v: k for k, v in BRAILLE_TO_NIBBLE.items()}

PROTECTION_KEYS = {'b':'verCfg','c':'url','d':'blockApps','e':'password'}
PROTECTION_KEYS_REVERSE = {v: k for k, v in PROTECTION_KEYS.items()}
OUTER_FIELD_NAMES = {'bb':'hwid','aa':'isLoginHwid','vw':'verApp','dc':'expiryTime','ed':'areaCode','fe':'area','rq':'pingUrl'}
INVERSE_OUTER = {v:k for k,v in OUTER_FIELD_NAMES.items()}
SPLIT_CONFIG_MARKER = "[splitConfig]"

# ═══════════════════════════════════════════════════════════════
# ─── SEMUA FUNGSI (SAMA PERSIS DENGAN SCRIPT ASLI) ──────────
# ═══════════════════════════════════════════════════════════════
# (Mulai dari sini, semua fungsi tetap seperti yang Anda berikan,
#  karena sudah menggunakan variabel global yang dimuat dari file.)
# ═══════════════════════════════════════════════════════════════

def _h_encode(text):
    return "".join(format(ord(c),"x") for c in text) if text else ""

def _hex2bin_nonce(text, size=8, fill=0xdb):
    out = bytearray([fill]*size)
    clipped = text[:17]
    pos = idx = 0
    while idx < size and pos+1 < len(clipped):
        pair = clipped[pos:pos+2]
        if not all(c in "0123456789abcdefABCDEF" for c in pair): break
        out[idx] = int(pair,16)
        idx += 1; pos += 2
    return bytes(out)

def _is_hex_encrypted(part):
    return len(part) >= 32 and len(part)%2==0 and all(c in '0123456789abcdef' for c in part)

def _pkcs7_pad(data, bs=16):
    pl = bs - (len(data)%bs)
    return data + bytes([pl]*pl)

# ─── XOR ──────────────────────────────────────────────────────
def xor_deobfuscate(raw_bytes):
    text = raw_bytes.decode('utf-8', errors='replace')
    chars = [ord(c) for c in text]
    hex_bytes = bytes(chars[i] ^ XOR_KEY[i % len(XOR_KEY)] for i in range(len(chars)))
    return binascii.unhexlify(hex_bytes)

def xor_obfuscate(data):
    if isinstance(data, str): data = data.encode('utf-8')
    hex_str = binascii.hexlify(data).decode()
    chars = [chr(ord(c) ^ XOR_KEY[i % len(XOR_KEY)]) for i, c in enumerate(hex_str)]
    return ''.join(chars).encode('utf-8')

# ─── CHACHA20 ─────────────────────────────────────────────────
def chacha20_encrypt(plaintext, kv, nonce=None):
    if nonce is None: nonce = NONCE
    if isinstance(plaintext, str): plaintext = plaintext.encode('utf-8')
    return crypto_aead_chacha20poly1305_encrypt(plaintext, None, nonce, CHACHA_KEYS[kv])

def chacha20_decrypt(ciphertext, kv, nonce=None):
    if nonce is None: nonce = NONCE
    return crypto_aead_chacha20poly1305_decrypt(ciphertext, None, nonce, CHACHA_KEYS[kv])

def chacha20_encrypt_hex(plaintext, kv, nonce=None):
    ct = chacha20_encrypt(plaintext, kv, nonce)
    return binascii.hexlify(ct).decode()

def chacha20_decrypt_hex(hex_val, kv, nonce=None):
    ct = bytes.fromhex(hex_val)
    return chacha20_decrypt(ct, kv, nonce).decode('utf-8', 'replace')

def chacha20_decrypt_any(hex_val, nonce=None):
    if nonce is None: nonce = NONCE
    data = bytes.fromhex(hex_val)
    if len(data)<16: return None
    for kv in [8,2,3,4,1,5,6,7]:
        try:
            pt = crypto_aead_chacha20poly1305_decrypt(data, None, nonce, CHACHA_KEYS[kv])
            return kv, pt.decode('utf-8','replace')
        except: pass
    return None

# ─── OUTER ────────────────────────────────────────────────────
def outer_decrypt(ct):
    return crypto_aead_chacha20poly1305_decrypt(ct, None, NONCE, CHACHA_KEYS[6])

def outer_encrypt(pt):
    if isinstance(pt, str): pt = pt.encode('utf-8')
    return crypto_aead_chacha20poly1305_encrypt(pt, None, NONCE, CHACHA_KEYS[6])

# ─── BRAILLE ──────────────────────────────────────────────────
def is_braille_hex(s): return len(s)%2==0 and all(c in BRAILLE_TO_NIBBLE for c in s)

def braille_hex_decode(s):
    res = bytearray()
    for i in range(0,len(s),2):
        hi = BRAILLE_TO_NIBBLE.get(s[i]); lo = BRAILLE_TO_NIBBLE.get(s[i+1])
        if hi is None or lo is None: return s
        res.append((hi<<4)|lo)
    return res.decode('utf-8','replace')

def braille_hex_encode(s):
    if isinstance(s, str): s = s.encode('utf-8')
    result = []
    for byte in s:
        hi = (byte >> 4) & 0x0F; lo = byte & 0x0F
        result.append(NIBBLE_TO_BRAILLE[hi]); result.append(NIBBLE_TO_BRAILLE[lo])
    return ''.join(result)

# ─── EASYPRO ──────────────────────────────────────────────────
def easypro_decode(s):
    xored = base64.b64decode(s)
    inter = bytes(xored[i]^EASYPRO_KEY[i%len(EASYPRO_KEY)] for i in range(len(xored)))
    return base64.b64decode(inter).decode('utf-8','replace')

def easypro_encode(s):
    if isinstance(s, str): s = s.encode('utf-8')
    inner_b64 = base64.b64encode(s)
    xored = bytes(inner_b64[i] ^ EASYPRO_KEY[i % len(EASYPRO_KEY)] for i in range(len(inner_b64)))
    return base64.b64encode(xored).decode('ascii')

def is_easypro_encoded(s):
    return len(s)>=4 and len(s)%4==0 and all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=' for c in s)

# ─── EMBEDDED HEX ─────────────────────────────────────────────
def _should_decrypt_embedded_hex(text, idx):
    if idx in (14,24): return True
    return not bool(re.fullmatch(r"[0-9a-fA-F]{16,}", text or ""))

def _decrypt_embedded_hex(text):
    result = []
    i = 0
    while i < len(text):
        m = re.match(r'[0-9a-f]{32,}', text[i:])
        if not m: result.append(text[i]); i+=1; continue
        hex_run = m.group()
        pos = 0
        while pos < len(hex_run):
            rem = len(hex_run)-pos
            if rem<32: result.append(hex_run[pos:]); break
            found=False
            for bl in range(16, rem//2 +1):
                chunk = hex_run[pos:pos+bl*2]
                try:
                    pt = crypto_aead_chacha20poly1305_decrypt(bytes.fromhex(chunk), None, NONCE, CHACHA_KEYS[8])
                    result.append(pt.decode('utf-8','replace'))
                    pos += bl*2; found=True; break
                except: continue
            if not found: result.append(hex_run[pos:]); break
        i += m.end()
    return ''.join(result)

def _encrypt_embedded_hex(text):
    ct = chacha20_encrypt(text.encode('utf-8') if isinstance(text, str) else text, 8)
    return binascii.hexlify(ct).decode()

# ─── LEGACY EASYPRO ──────────────────────────────────────────
def _model_legacy_easypro_jkl(text, first, second):
    keys = {(1,2): bytes.fromhex("0f0e0d0c0b0a09080706050403020100fffefdfc"),
            (1,3): bytes.fromhex("08090a0b0c0d0e0f1111050403020100fffefdfc"),
            (1,4): bytes.fromhex("edecebeae9e8e7e6e5e4050403020100fffefdfc"),
            (1,5): bytes.fromhex("edecebeae9e8e7e6e5e4d5d4d3d2d1d0cfcecdcc")}
    key = keys.get((first,second))
    if not key: return None
    try: dec = base64.b64decode(text, validate=False)
    except: return None
    xored = bytes(dec[i]^key[i%len(key)] for i in range(len(dec)))
    return bytes(v for v in xored if v<=0x7F).decode('latin-1')

def _model_legacy_easypro_jkl_encode(text, first, second):
    keys = {(1,2): bytes.fromhex("0f0e0d0c0b0a09080706050403020100fffefdfc"),
            (1,3): bytes.fromhex("08090a0b0c0d0e0f1111050403020100fffefdfc"),
            (1,4): bytes.fromhex("edecebeae9e8e7e6e5e4050403020100fffefdfc"),
            (1,5): bytes.fromhex("edecebeae9e8e7e6e5e4d5d4d3d2d1d0cfcecdcc")}
    key = keys.get((first,second))
    if not key: return None
    if isinstance(text, str): text = text.encode('utf-8')
    b64 = base64.b64encode(text)
    xored = bytes(b64[i] ^ key[i % len(key)] for i in range(len(b64)))
    return base64.b64encode(xored).decode('ascii')

# ─── LEGACY AES ───────────────────────────────────────────────
def _legacy_printable_xor_base64_unwrap(content):
    try: printable = content.encode('latin-1')
    except: return None
    xored = bytes(printable[i]^LEGACY_PRINTABLE_XOR_KEY[i%len(LEGACY_PRINTABLE_XOR_KEY)] for i in range(len(printable)))
    try: return base64.b64decode(xored, validate=False)
    except: return None

def _legacy_printable_xor_base64_wrap(data):
    b64 = base64.b64encode(data)
    xored = bytes(b64[i] ^ LEGACY_PRINTABLE_XOR_KEY[i % len(LEGACY_PRINTABLE_XOR_KEY)] for i in range(len(b64)))
    return xored.decode('latin-1')

def _parse_legacy_aes(payload, ver_cfg=None):
    if AES is None: raise RuntimeError("pycryptodome needed")
    if len(payload)%16!=0: return None,None,None
    order = []
    if ver_cfg in LEGACY_INNER_AES_KEYS: order.append(ver_cfg)
    order += [k for k in LEGACY_INNER_AES_KEYS if k not in order]
    for kv in order:
        key = LEGACY_INNER_AES_KEYS[kv]
        dec = AES.new(key, AES.MODE_ECB).decrypt(payload)
        pad = dec[-1]
        if 1 <= pad <= 16 and dec[-pad:] == bytes([pad]*pad):
            pt = dec[:-pad]
            return pt, kv, key
    return None,None,None

def _legacy_aes_encrypt(payload, ver_cfg):
    if AES is None: raise RuntimeError("pycryptodome needed")
    if ver_cfg not in LEGACY_INNER_AES_KEYS: raise ValueError(f"Unknown ver_cfg: {ver_cfg}")
    key = LEGACY_INNER_AES_KEYS[ver_cfg]
    padded = _pkcs7_pad(payload, 16)
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(padded)

# ─── LB4X ─────────────────────────────────────────────────────
def _lb4_x_deobfuscate(encoded, seed=0):
    parts = encoded.split('.')
    if len(parts)<2 or len(parts)%2!=0: return None
    try: numbers = [int(p) for p in parts]
    except ValueError: return None
    n_chars = len(numbers)//2
    shifts = [numbers[2*i+1]-n_chars for i in range(n_chars)]
    if any(s<1 or s>24 for s in shifts): return None
    rng = random.Random(seed)
    result = bytearray()
    for i in range(n_chars):
        combined = numbers[2*i] - n_chars
        _ = rng.randint(-(1<<31),(1<<31)-1)
        _ = rng.randrange(24)+1
        shift = shifts[i]
        result.append((combined >> shift) & 0xFF)
    return result.decode('utf-8','replace')

def _lb4_x_obfuscate(text, seed=0):
    if isinstance(text, str): text = text.encode('utf-8')
    rng = random.Random(seed)
    numbers = []
    n_chars = len(text)
    for i, char in enumerate(text):
        _ = rng.randint(-(1<<31),(1<<31)-1)
        shift = rng.randrange(24) + 1
        combined = (char << shift) + n_chars
        numbers.append(combined); numbers.append(shift + n_chars)
    return '.'.join(str(n) for n in numbers)

def _is_lb4_x_encoded(text):
    if '.' not in text: return False
    parts = text.split('.')
    if len(parts)<2 or len(parts)%2!=0: return False
    dec = _lb4_x_deobfuscate(text)
    return dec is not None and '\ufffd' not in dec and all(32<=ord(c)<127 for c in dec)

# ─── SSH/OVPN OBFUSCATION (hanya untuk decrypt) ──────────────
def _deobfuscate_ssh_field(text):
    if '@' not in text: return text
    host, cred = text.split('@',1)
    if ':' in cred:
        user, pwd = cred.split(':',1)
        u = _lb4_x_deobfuscate(user) if _is_lb4_x_encoded(user) else user
        p = _lb4_x_deobfuscate(pwd) if _is_lb4_x_encoded(pwd) else pwd
        if u is not None and p is not None: return f"{host}@{u}:{p}"
    elif _is_lb4_x_encoded(cred):
        d = _lb4_x_deobfuscate(cred)
        if d: return f"{host}@{d}"
    return text

def _deobfuscate_ovpn_user_pass(text):
    if ':' in text:
        user, pwd = text.split(':',1)
        u = _lb4_x_deobfuscate(user) if _is_lb4_x_encoded(user) else user
        p = _lb4_x_deobfuscate(pwd) if _is_lb4_x_encoded(pwd) else pwd
        if u is not None and p is not None: return f"{u}:{p}"
    elif _is_lb4_x_encoded(text):
        d = _lb4_x_deobfuscate(text)
        if d: return d
    return text

# ─── TEXT SCORE ──────────────────────────────────────────────
def _text_score(text, idx):
    if not text: return -1000
    if any(ord(c)<32 and c not in '\r\n\t' for c in text): return -1000
    printable = sum(32<=ord(c)<127 or c in '\r\n\t' for c in text)
    sc = printable / max(len(text),1)
    if '\ufffd' in text: sc -= 1.0
    if idx==7 and '@' in text and ':' in text.split('@',1)[1]: sc += 10.0
    if idx==12 and re.fullmatch(r"[A-Za-z0-9._-]+", text or ""): sc += 5.0
    if idx==30 and re.fullmatch(r"[0-9a-fA-F]{16,}", text): sc += 5.0
    return sc

# ─── SALT/NONCE DISCOVERY ────────────────────────────────────
def _discover_salt_nonce(parts, outer_json, extra_candidates=None):
    hex_parts = [p for p in parts if _is_hex_encrypted(p)]
    if not hex_parts: return NONCE
    sentinel = Counter(hex_parts).most_common(1)[0][0]
    sdata = bytes.fromhex(sentinel)
    try:
        if chacha20_decrypt_any(sentinel, nonce=NONCE): return NONCE
    except: pass
    candidates = set()
    def add(v):
        if v is None: return
        if isinstance(v, dict):
            for i in v.values(): add(i)
        elif isinstance(v,(list,tuple)):
            for i in v: add(i)
        elif isinstance(v,str) and v not in ('true','false'):
            candidates.add(v)
    if extra_candidates is not None: add(extra_candidates)
    if len(parts)>17: add(parts[17])
    a_dict = outer_json.get('a',{})
    for k,hexv in a_dict.items():
        if k in ('xy','uv'): continue
        try:
            pt = crypto_aead_chacha20poly1305_decrypt(bytes.fromhex(hexv),None,NONCE,CHACHA_KEYS[8]).decode()
            if pt not in ('true','false'): candidates.add(pt)
        except: pass
    for pk in ('b','c','d','e'):
        if pk in outer_json:
            try:
                pt = crypto_aead_chacha20poly1305_decrypt(bytes.fromhex(outer_json[pk]),None,NONCE,CHACHA_KEYS[8]).decode()
                if pt not in ('true','false'): candidates.add(pt)
            except: pass
    for p in parts:
        if p and not _is_hex_encrypted(p) and p not in ('true','false'):
            candidates.add(p)
    if len(parts)>22 and _is_hex_encrypted(parts[22]):
        try: candidates.add(chacha20_decrypt_hex(parts[22],8))
        except: pass
    candidates.add("")
    for v1 in candidates:
        for v2 in candidates:
            salt = _h_encode(v1+v2)
            nonce = _hex2bin_nonce(salt)
            if nonce == NONCE: continue
            try:
                if chacha20_decrypt_any(sentinel, nonce=nonce): return nonce
            except: pass
            try:
                crypto_aead_chacha20poly1305_decrypt(sdata, None, nonce, CHACHA_KEYS[8])
                return nonce
            except: pass
    return NONCE

# ─── AUTO-DETECT ENCRYPT RULE ────────────────────────────────
def detect_encrypt_rule(decrypt_steps):
    status = decrypt_steps.get("status")
    if status == "empty":
        return "chacha8"
    is_hex = decrypt_steps.get("is_hex", False)
    chacha = decrypt_steps.get("chacha20", "")
    easypro = decrypt_steps.get("easypro", "")
    embedded = decrypt_steps.get("embedded_hex", "")
    if not is_hex:
        return "plaintext"
    if "FAILED" in chacha and embedded == "[applied]":
        return "embedded"
    if easypro == "[found]":
        return "easypro"
    return "chacha8"

# ─── DECODE CONFIG PART (ORIGINAL) + DEBUG ──────────────────
def decode_config_part_debug(part, nonce=None, field_index=None):
    steps = OrderedDict()
    if not part:
        steps["status"] = "empty"
        return "", steps
    steps["input"] = part[:100] + "..." if len(part) > 100 else part
    steps["input_len"] = len(part)
    steps["is_hex"] = _is_hex_encrypted(part)
    if _is_hex_encrypted(part):
        use_nonce = NONCE if field_index == 22 else nonce
        r = chacha20_decrypt_any(part, nonce=use_nonce)
        if r is None:
            if use_nonce != NONCE: r = chacha20_decrypt_any(part, nonce=NONCE)
            if r is None:
                inner = _decrypt_embedded_hex(part)
                steps["chacha20"] = "[FAILED] -> embedded hex"
            else:
                _, inner = r
                steps["chacha20"] = f"[key={_}] OK"
        else:
            kv, inner = r
            steps["chacha20"] = f"[key={kv}] OK"
            steps["chacha20_output"] = inner[:200] + "..." if len(inner) > 200 else inner
    else:
        inner = part
        steps["chacha20"] = "[plaintext - skip]"
    legacy = _try_legacy_easypro_decode(inner, field_index)
    steps["legacy_easypro"] = "[found]" if legacy else "[none]"
    if legacy is not None:
        steps["legacy_easypro_output"] = legacy[:200] + "..." if len(legacy) > 200 else legacy
        inner = legacy
    if _should_decrypt_embedded_hex(inner, field_index):
        inner2 = _decrypt_embedded_hex(inner)
        steps["embedded_hex"] = "[applied]"
        steps["embedded_hex_output"] = inner2[:200] + "..." if len(inner2) > 200 else inner2
        inner = inner2
    else:
        steps["embedded_hex"] = "[skip]"
    easypro = _try_easypro_decode(inner, field_index)
    steps["easypro"] = "[found]" if easypro else "[none]"
    if easypro is not None:
        steps["easypro_output"] = easypro[:200] + "..." if len(easypro) > 200 else easypro
        inner = easypro
    if is_braille_hex(inner):
        inner2 = braille_hex_decode(inner)
        steps["braille"] = "[applied]"
        steps["braille_output"] = inner2[:200] + "..." if len(inner2) > 200 else inner2
        inner = inner2
    else:
        steps["braille"] = "[skip]"
    steps["output"] = inner[:200] + "..." if len(inner) > 200 else inner
    steps["output_len"] = len(inner)
    return inner, steps

def _try_legacy_easypro_decode(text, idx):
    if not is_easypro_encoded(text): return None
    for p in [(1,5),(1,4),(1,3),(1,2)]:
        jkl = _model_legacy_easypro_jkl(text, *p)
        if not jkl: continue
        try: decoded = base64.b64decode(jkl, validate=False).decode('utf-8')
        except: continue
        if _text_score(decoded, idx) > 0: return decoded
    return None

def _try_easypro_decode(text, idx):
    if not is_easypro_encoded(text): return None
    if re.fullmatch(r"[0-9a-fA-F]{16,}", text or ""): return None
    try: dec = easypro_decode(text)
    except: return None
    if is_braille_hex(dec): return dec
    if _text_score(dec, idx) <= 0: return None
    return dec

# ─── ENCODE CONFIG PART (with auto‑detected rule) + DEBUG ──
def encode_config_part_debug(plaintext, rule, nonce=None, field_index=None):
    steps = OrderedDict()
    if not plaintext:
        steps["status"] = "empty"
        steps["rule"] = rule
        return "", steps
    if nonce is None: nonce = NONCE
    steps["input"] = plaintext[:100] + "..." if len(plaintext) > 100 else plaintext
    steps["input_len"] = len(plaintext)
    steps["rule"] = rule
    if rule == 'plaintext':
        steps["output"] = plaintext
        return plaintext, steps
    if rule == 'chacha8':
        ct_hex = chacha20_encrypt_hex(plaintext, 8, nonce)
        steps["chacha20_key8_output"] = ct_hex[:100] + "..." if len(ct_hex) > 100 else ct_hex
        steps["output"] = ct_hex
        steps["output_len"] = len(ct_hex)
        return ct_hex, steps
    if rule == 'easypro':
        temp = easypro_encode(plaintext)
        steps["easypro_output"] = temp[:100] + "..." if len(temp) > 100 else temp
        steps["easypro_output_len"] = len(temp)
        ct_hex = chacha20_encrypt_hex(temp, 8, nonce)
        steps["chacha20_key8_output"] = ct_hex[:100] + "..." if len(ct_hex) > 100 else ct_hex
        steps["output"] = ct_hex
        steps["output_len"] = len(ct_hex)
        return ct_hex, steps
    if rule == 'embedded':
        ct_hex = _encrypt_embedded_hex(plaintext)
        steps["embedded_hex_output"] = ct_hex[:100] + "..." if len(ct_hex) > 100 else ct_hex
        steps["output"] = ct_hex
        steps["output_len"] = len(ct_hex)
        return ct_hex, steps
    return plaintext, steps

# ─── PARSE OLD FORMAT (DEBUG + AUTO‑DETECT) ──────────────────
def parse_old_a_dict_debug(a_dict, outer_json):
    xy = a_dict['xy']; uv = a_dict['uv']
    uuid = chacha20_decrypt_hex(uv, 8)
    sep_ct = chacha20_encrypt(uuid.encode(), 8)
    sep = binascii.hexlify(sep_ct).decode()
    xy_pt = chacha20_decrypt(bytes.fromhex(xy), 2).decode()
    parts = xy_pt.split(sep)
    nonce = _discover_salt_nonce(parts, outer_json)
    config = {}
    all_steps = []
    detected_rules = {}
    for i, part in enumerate(parts):
        fname = FIELD_NAMES[i] if i < len(FIELD_NAMES) else f"field{i}"
        val, steps = decode_config_part_debug(part, nonce=nonce, field_index=i)
        config[fname] = val
        steps["index"] = i; steps["field"] = fname
        rule = detect_encrypt_rule(steps)
        steps["detected_rule"] = rule
        detected_rules[i] = rule
        all_steps.append(steps)
    if 'sshField' in config: config['sshField'] = _deobfuscate_ssh_field(config['sshField'])
    if 'ovpnUserAndPass' in config: config['ovpnUserAndPass'] = _deobfuscate_ovpn_user_pass(config['ovpnUserAndPass'])
    return uuid, config, nonce, all_steps, detected_rules

# ─── LOGGER ────────────────────────────────────────────────────
class Logger:
    def __init__(self, filepath=None):
        self.filepath = filepath
        self.lines = []
    def log(self, msg):
        print(msg)
        self.lines.append(msg)
    def save(self):
        if self.filepath:
            os.makedirs(os.path.dirname(os.path.abspath(self.filepath)) or '.', exist_ok=True)
            with open(self.filepath, 'w', encoding='utf-8') as f:
                f.write('\n'.join(self.lines) + '\n')
            print(f"  📝 Log saved to: {self.filepath}")

# ─── DECRYPT ──────────────────────────────────────────────────
def decode_hc_file(filepath, outfile, logfile=None):
    log = Logger(logfile)
    log.log("═"*70)
    log.log("  🔓 DECRYPT FLOW (detailed + auto‑detect rules)")
    log.log("═"*70)
    raw = open(filepath, 'rb').read()
    log.log(f"  [1] XOR deobfuscate ({len(raw)} bytes)")
    encrypted = xor_deobfuscate(raw)
    log.log(f"  [2] Outer ChaCha20 decrypt (key 6)")
    outer_pt = outer_decrypt(encrypted)
    outer = json.loads(outer_pt)
    if 'cfg' in outer:
        log.log("  → New format (cfg) – not fully supported yet")
        log.save()
        return
    if 'a' not in outer:
        raise ValueError("Unknown format")
    a = outer['a']
    protections = {}
    for k, pn in PROTECTION_KEYS.items():
        if k in outer:
            try: protections[pn] = chacha20_decrypt_hex(outer[k], 8)
            except: protections[pn] = outer[k]
    outer_fields = {}
    log.log("  [3] Outer fields:")
    for k, v in a.items():
        if k in ('xy', 'uv'): continue
        dk = OUTER_FIELD_NAMES.get(k, k)
        try:
            outer_fields[dk] = chacha20_decrypt_hex(v, 8)
            log.log(f"      {k} → {dk} = {outer_fields[dk]}")
        except:
            outer_fields[dk] = v
    log.log("  [4] Parse uv → uuid")
    log.log("  [5] Parse xy → decode each field (debug + auto‑detect):")
    uuid, config, nonce, all_steps, detected_rules = parse_old_a_dict_debug(a, outer)
    for step in all_steps:
        idx = step.get("index", "?")
        fname = step.get("field", "?")
        rule = step.get("detected_rule", "?")
        log.log(f"    ┌─ Field [{idx:2d}] {fname}  (detected rule: {rule})")
        for k, v in step.items():
            if k in ("index", "field", "detected_rule"): continue
            log.log(f"    │  {k}: {v}")
        log.log(f"    └─")
    result = {"format": "old", "uuid": uuid, "config": config, "_encrypt_rules": detected_rules}
    if protections: result["protections"] = protections
    if outer_fields: result["metadata"] = outer_fields
    os.makedirs(os.path.dirname(os.path.abspath(outfile)) or '.', exist_ok=True)
    with open(outfile, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False); f.write('\n')
    log.log(f"\n  ✅ Saved: {outfile}")
    log.log(f"  📋 Encrypt rules saved in JSON under '_encrypt_rules'")
    log.save()

# ─── ENCRYPT ──────────────────────────────────────────────────
def encode_hc_file(json_path, hc_path, logfile=None):
    log = Logger(logfile)
    log.log("═"*70)
    log.log("  🔒 ENCRYPT FLOW (plaintext sshField/ovpnUserAndPass)")
    log.log("═"*70)
    with open(json_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    config = data["config"]
    uuid = data["uuid"]
    prot = data.get("protections", {})
    meta = data.get("metadata", {})
    rules = data.get("_encrypt_rules", {})
    rules = {int(k): v for k, v in rules.items()} if rules else DEFAULT_ENCRYPT_RULES

    original_config = config.copy()
    log.log("  [0] BYPASS - Setting protection fields:")
    for field, value in BYPASS_FIELDS.items():
        if field in config:
            old_val = config[field]
            config[field] = value
            log.log(f"      {field}: {old_val} → {value}")

    config_copy = config.copy()
    log.log("  [1] Build XY fields (detailed steps):")
    parts = []
    all_enc_steps = []
    for i, fname in enumerate(FIELD_NAMES):
        original_value = str(original_config.get(fname, ''))
        value = str(config_copy.get(fname, ''))
        rule = rules.get(i, 'plaintext')
        if value:
            encoded, esteps = encode_config_part_debug(value, rule, field_index=i)
        else:
            encoded = ''
            esteps = {"status": "empty", "rule": rule}
        parts.append(encoded)
        esteps["index"] = i
        esteps["field"] = fname
        all_enc_steps.append(esteps)

    for step in all_enc_steps:
        idx = step.get("index", "?")
        fname = step.get("field", "?")
        rule = step.get("rule", "?")
        log.log(f"    ┌─ Field [{idx:2d}] {fname}  (rule: {rule})")
        for k, v in step.items():
            if k in ("index", "field"): continue
            log.log(f"    │  {k}: {v}")
        log.log(f"    └─")

    sep_ct = chacha20_encrypt(uuid.encode('utf-8'), 8)
    sep = binascii.hexlify(sep_ct).decode()
    xy_pt = sep.join(parts)
    log.log("  [2] Encrypt XY (key 2)")
    xy_hex = chacha20_encrypt_hex(xy_pt, 2)
    uv_hex = chacha20_encrypt_hex(uuid, 8)
    a_dict = {"xy": xy_hex, "uv": uv_hex}

    log.log("  [3] Outer metadata (key 8):")
    for k, v in meta.items():
        val_str = str(v).lower()
        encrypted = chacha20_encrypt_hex(val_str, 8)
        if k in INVERSE_OUTER: a_dict[INVERSE_OUTER[k]] = encrypted
        else: a_dict[k] = encrypted
        log.log(f"      {k} = {val_str} → {encrypted[:50]}...")

    ordered_a = OrderedDict()
    desired = ["yz","xy","wx","vw","uv","aa","cb","sr","ts","ut","wv","xw","yx","zy"]
    for key in desired:
        if key in a_dict: ordered_a[key] = a_dict[key]
    for key in a_dict:
        if key not in ordered_a: ordered_a[key] = a_dict[key]
    outer = OrderedDict(); outer["a"] = ordered_a
    for name, code in PROTECTION_KEYS_REVERSE.items():
        if name in prot: outer[code] = chacha20_encrypt_hex(str(prot[name]), 8)

    log.log("  [4] Outer encrypt (key 6) + XOR")
    outer_pt = json.dumps(outer, indent=2, ensure_ascii=False).encode('utf-8')
    enc = outer_encrypt(outer_pt)
    hc_bytes = xor_obfuscate(enc)
    os.makedirs(os.path.dirname(os.path.abspath(hc_path)) or '.', exist_ok=True)
    with open(hc_path, 'wb') as f:
        f.write(hc_bytes)
    size = os.path.getsize(hc_path)
    log.log(f"\n  ✅ Saved: {hc_path} ({size} bytes / {size/1024:.2f} KB)")
    log.save()

# ─── COMPARE ──────────────────────────────────────────────────
def compare_file_sizes(file1, file2):
    s1 = os.path.getsize(file1); s2 = os.path.getsize(file2)
    print(f"\n  File 1: {file1} ({s1} bytes / {s1/1024:.2f} KB)")
    print(f"  File 2: {file2} ({s2} bytes / {s2/1024:.2f} KB)")
    diff = abs(s1 - s2)
    if diff == 0: print("  ✅ IDENTICAL")
    else: print(f"  ❌ DIFFERENCE = {diff} bytes ({diff/1024:.2f} KB)")

# ─── MENU ─────────────────────────────────────────────────────
def main():
    while True:
        print("\n╔══════════════════════════════════════╗")
        print("║   HTTP Custom .hc Tool - FINAL       ║")
        print("╠══════════════════════════════════════╣")
        print("║ 1. 🔓 Decrypt .hc → .json            ║")
        print("║ 2. 🔒 Encrypt .json → .hc (BYPASS)   ║")
        print("║ 3. 📊 Compare two .hc files          ║")
        print("║ 4. 🚪 Exit                           ║")
        print("╚══════════════════════════════════════╝")
        choice = input("Select: ").strip()
        if choice == '1':
            infile = input("  📥 .hc file     : ").strip()
            outfile = input("  📤 .json file   : ").strip()
            logfile = input("  📝 Log file (Enter=auto): ").strip()
            if not logfile:
                logfile = os.path.splitext(outfile)[0] + "_decrypt_log.txt"
            try: decode_hc_file(infile, outfile, logfile)
            except Exception as e:
                print(f"  ❌ ERROR: {e}")
                import traceback; traceback.print_exc()
        elif choice == '2':
            infile = input("  📥 .json file   : ").strip()
            outfile = input("  📤 .hc file     : ").strip()
            logfile = input("  📝 Log file (Enter=auto): ").strip()
            if not logfile:
                logfile = os.path.splitext(outfile)[0] + "_encrypt_log.txt"
            try: encode_hc_file(infile, outfile, logfile)
            except Exception as e:
                print(f"  ❌ ERROR: {e}")
                import traceback; traceback.print_exc()
        elif choice == '3':
            f1 = input("  📁 First .hc : ").strip()
            f2 = input("  📁 Second .hc: ").strip()
            compare_file_sizes(f1, f2)
        elif choice == '4':
            print("  👋 Goodbye!")
            break
        else:
            print("  ❌ Invalid choice.")

if __name__ == "__main__":
    main()