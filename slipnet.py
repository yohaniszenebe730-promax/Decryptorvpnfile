#!/usr/bin/env python3
"""
VPN DECRYPTOR - SLIPNET- (CLI Optimized)
Developer: VPNTREO DECRYPTOR 🚧 
"""

import base64
import json
import re
import sys
import os

# ========== IMPORT LIBRARY AES SEKALI ==========
# Gunakan PyCryptodome (ringan dan cepat), pastikan sudah terinstall: pip install pycryptodome
from Crypto.Cipher import AES

# ========== KONFIGURASI ==========
KEY_HEX = "214f052025b2f949605a5429ec3d5fa80c2022c168ad946e68852d447214dbd3"
KEY = bytes.fromhex(KEY_HEX)
FORMAT_VERSION = 0x01
IV_LENGTH = 12
TAG_LENGTH = 16

# ========== FUNGSI DECRYPT (OPTIMIZED) ==========

def decrypt_data(raw_data: bytes) -> str:
    """
    Dekripsi data biner AES-256-GCM.
    Format: [1 byte versi][IV 12 byte][ciphertext][tag 16 byte]
    """
    if len(raw_data) < 1 + IV_LENGTH + TAG_LENGTH:
        raise ValueError("Encrypted data too short")
    if raw_data[0] != FORMAT_VERSION:
        raise ValueError("Unsupported encrypted format version")

    iv = raw_data[1:1 + IV_LENGTH]
    ciphertext_with_tag = raw_data[1 + IV_LENGTH:]
    ciphertext = ciphertext_with_tag[:-TAG_LENGTH]
    tag = ciphertext_with_tag[-TAG_LENGTH:]

    cipher = AES.new(KEY, AES.MODE_GCM, nonce=iv)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8")


def parse_slipnet_profile(plaintext: str) -> dict:
    """Parsing string profil '|' menjadi dictionary."""
    parts = plaintext.split("|")
    while len(parts) < 33:
        parts.append("")

    link_parts = parts[:]
    link_parts[31] = "0"
    link_parts[32] = ""
    clean_profile = "|".join(link_parts)

    return {
        "version": parts[0],
        "tunnel_type": parts[1],
        "name": parts[2],
        "domain": parts[3],
        "resolvers": parts[4],
        "authoritative_mode": parts[5],
        "keepalive": parts[6],
        "congestion": parts[7],
        "tcp_port": parts[8],
        "tcp_host": parts[9],
        "gso": parts[10],
        "dnstt_key": parts[11],
        "socks_user": parts[12],
        "socks_pass": parts[13],
        "ssh_enabled": parts[14],
        "ssh_user": parts[15],
        "ssh_pass": parts[16],
        "ssh_port": parts[17],
        "ssh_host": parts[19] if len(parts) > 19 else None,
        "dns_transport": parts[22] if len(parts) > 22 else None,
        "ssh_auth_type": parts[23] if len(parts) > 23 else None,
        "naive_port": parts[28] if len(parts) > 28 else None,
        "naive_user": parts[29] if len(parts) > 29 else None,
        "locked": parts[31] if len(parts) > 31 else None,
        "lock_hash": parts[32] if len(parts) > 32 else None,
        "slipnet_link": "slipnet://" + base64.b64encode(clean_profile.encode()).decode()
    }


def parse_slipnet(text: str) -> dict:
    """Memproses multi-baris teks berisi 'slipnet-enc://...'."""
    lines = re.split(r"\r?\n", text.strip())
    profiles = []
    errors = []
    i = 0

    for line in lines:
        i += 1
        line = line.strip()
        if not line:
            continue

        if line.lower().startswith("slipnet-enc://"):
            b64 = line[14:]
            try:
                raw = base64.b64decode(b64)
            except Exception:
                errors.append(f"Line {i}: Failed to base64 decode, skipping")
                continue

            try:
                plain = decrypt_data(raw)
                profile = parse_slipnet_profile(plain)
                profiles.append(profile)
            except Exception as e:
                errors.append(f"Line {i}: Decrypt failed ({e}), skipping")
        else:
            errors.append(f"Line {i}: Invalid format, skipping")

    if not profiles:
        if errors:
            return {"success": False, "error": "No valid profiles found:\n" + "\n".join(errors)}
        return {"success": False, "error": "No valid profiles found"}

    return {
        "success": True,
        "profiles": profiles,
        "warnings": errors
    }

# ========== FUNGSI INPUT ==========
def decrypt_from_file(path: str):
    if not os.path.exists(path):
        print(f"File '{path}' tidak ditemukan.")
        return
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    result = parse_slipnet(content)
    print(json.dumps(result, indent=2, ensure_ascii=False))

def decrypt_from_url(url: str):
    try:
        import requests
    except ImportError:
        print("Install requests: pip install requests")
        return
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        content = resp.text
    except Exception as e:
        print(f"Gagal ambil URL: {e}")
        return
    result = parse_slipnet(content)
    print(json.dumps(result, indent=2, ensure_ascii=False))

def decrypt_from_input():
    print("Masukkan teks (akhiri dengan baris kosong):")
    lines = []
    while True:
        try:
            line = input()
            if line == "":
                break
            lines.append(line)
        except EOFError:
            break
    if not lines:
        print("Tidak ada input.")
        return
    result = parse_slipnet("\n".join(lines))
    print(json.dumps(result, indent=2, ensure_ascii=False))

# ========== MENU & CLI ==========
def main_menu():
    while True:
        print("\n" + "="*50)
        print("  VPN Decrypter (Slipnet) - CLI Menu")
        print("="*50)
        print("1. Decrypt dari file")
        print("2. Decrypt dari URL")
        print("3. Decrypt dari input teks langsung (slipnet-enc://)")
        print("4. Keluar")
        choice = input("Pilih [1-4]: ").strip()

        if choice == "1":
            path = input("Masukkan path file: ").strip()
            decrypt_from_file(path)
        elif choice == "2":
            url = input("Masukkan URL: ").strip()
            decrypt_from_url(url)
        elif choice == "3":
            decrypt_from_input()
        elif choice == "4":
            print("Sampai jumpa!")
            break
        else:
            print("Pilihan tidak valid.")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if os.path.exists(arg):
            print(f"Memproses file: {arg}")
            decrypt_from_file(arg)
        elif arg.startswith("http://") or arg.startswith("https://"):
            print(f"Mengambil dari URL: {arg}")
            decrypt_from_url(arg)
        else:
            text = " ".join(sys.argv[1:])
            print("Memproses teks dari argumen...")
            result = parse_slipnet(text)
            print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        main_menu()