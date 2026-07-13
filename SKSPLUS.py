#!/usr/bin/env python3

import json
import hashlib
import sys
from datetime import datetime, timezone

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


def decrypt_sksplus(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)

    version = data["version"]
    encoded_bytes = bytes([b & 0xFF for b in data["payload"]["encoded"]])
    iv_bytes = bytes([b & 0xFF for b in data["payload"]["iv"]])

    if version == 19:
        key_str = "962exe865948e37ws6d057d4d85604e0 19"
    elif version == 18:
        key_str = "962exe865948e37ws6d057d4d85604e0 18"
    else:
        return None

    # Derive AES key
    md5_digest = hashlib.md5(key_str.encode()).digest()
    bi_value = int.from_bytes(md5_digest, byteorder="big", signed=False)
    bi_hex = format(bi_value, "x")
    bi_padded = bi_hex.zfill(32)
    key = bi_padded.encode("utf-8")

    try:
        cipher = AES.new(key, AES.MODE_CBC, iv_bytes)
        decrypted = cipher.decrypt(encoded_bytes)
        unpadded = unpad(decrypted, AES.block_size)

        config = json.loads(unpadded.decode("utf-8"))

        # Convert timestamp to readable UTC format
        if (
            "lastModified" in config
            and isinstance(config["lastModified"], (int, float))
        ):
            config["lastModified"] = (
                datetime.fromtimestamp(
                    config["lastModified"] / 1000,
                    tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
            )

        return config

    except Exception:
        return None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(1)

    config = decrypt_sksplus(sys.argv[1])

    if config:
        print(json.dumps(config, indent=2, ensure_ascii=False))