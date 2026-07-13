#!/usr/bin/env python3
"""
TLS Tunnel .tls decryptor → output JSON 
"""

import sys, json, base64
from Crypto.Cipher import AES

KEY = "VxF\u00b03DgKa$\u00a8%\u00b7\u00b0s$5!\u00b2\u00b9\u00ach00k"[::-1].encode("utf-8")
assert len(KEY) == 32

def rev(b): return b[::-1]

def b64dec(s):
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")
    except Exception:
        return s

def decrypt(data: bytes) -> str:
    d = base64.b64decode(rev(data) + b"=" * (-len(data) % 4))
    L = len(d)
    s = ((L - 96) - 36) // 2 + 12
    e = s + 18
    v1 = rev(d[s:e])
    v2 = rev(d[L-102:L-84])
    ct = rev(d[12:s]) + rev(d[e:L-102])
    return AES.new(KEY, AES.MODE_GCM, nonce=v1+v2).decrypt_and_verify(ct[:-16], ct[-16:]).decode()

def main(path):
    raw = open(path, "rb").read()
    idx = raw.find(b":::::")
    if idx == -1:
        sys.exit("[!] ':::::' not found")

    plain = decrypt(raw[:idx])
    f = plain.split(":")

    result = {
        "tlsvpnVersion": int(f[0]),
        "server":        int(f[1]),
        "port":          int(f[2]),
        "pserver":       f[3] == "true",
        "sshuser":       b64dec(f[4]),
        "sshpass":       b64dec(f[5]),
        "sshhost":       b64dec(f[6]),
        "cport":   b64dec(f[7]),
        "sshport":       b64dec(f[9]),
        "metodo":        int(f[10]),
        "upayload":      f[11] == "true",
        "payload":       b64dec(f[12]),
        "usnihost":      f[13] == "true",
        "snihost":       b64dec(f[14]),
        "upayloadat":    f[15] == "true",
        "payloadat":     b64dec(f[16]),
        "uprx":        f[17] == "true",
        "legacy_dns_mode": int(f[26]) if f[26] not in ("true", "false") else (1 if f[26] == "true" else 0),
        "bloqmc":        f[25] == "true",
        "cfgmensagem":      b64dec(f[27]) if len(f) > 27 and f[27] else "",
    }

    
    print(json.dumps(result, indent=4, ensure_ascii=False))
    

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <file.tls>")
        sys.exit(1)
    main(sys.argv[1])