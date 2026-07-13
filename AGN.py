import sys
import json
import re

from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA1
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


PASSWORD = b"SecretKey encoded byte array is null"


def dec_agn(data):
    try:
        # Format:
        # 0..15   = salt
        # 16..31  = iv
        # 32..end = ciphertext

        salt = data[:16]
        iv = data[16:32]
        ciphertext = data[32:]

        # PBKDF2 -> AES key
        key = PBKDF2(
            PASSWORD,
            salt,
            dkLen=32,
            count=65536,
            hmac_hash_module=SHA1
        )

        cipher = AES.new(key, AES.MODE_CBC, iv)

        decrypted = cipher.decrypt(ciphertext)

        plaintext = unpad(decrypted, AES.block_size)

        return plaintext.decode("utf-8", errors="ignore")

    except Exception:
        return None


def fmt_kv(text):
    out = []

    entries = re.findall(
        r'<entry key="([^"]+)">(.*?)</entry>',
        text,
        re.DOTALL
    )

    for k, v in entries:
        v = v.strip()

        try:
            js = json.loads(v)
            v = json.dumps(js, indent=2)
        except:
            pass

        out.append(f"[ᯤ] [{k}] : {v}")

    return '\n'.join(out)


def run(fpath):
    with open(fpath, 'rb') as f:
        raw = f.read()

    res = dec_agn(raw)

    if res:
        print("=" * 30)
        print(fmt_kv(res))
        print("======================")
        print("Bot: @Decode7Bot")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage:")
        print("python agn_dec.py <file.agn>")
        sys.exit(1)

    run(sys.argv[1])