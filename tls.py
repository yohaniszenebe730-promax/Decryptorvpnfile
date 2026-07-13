import base64

BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BASE64_TABLE = {c: i for i, c in enumerate(BASE64_CHARS)}

def decode_block(chars):
    n = 0
    pad = chars.count('=')
    vals = []
    for c in chars:
        if c == '=':
            vals.append(0)
        else:
            vals.append(BASE64_TABLE.get(c, 0))
    n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3]
    result = bytearray([
        (n >> 16) & 0xFF,
        (n >> 8) & 0xFF,
        n & 0xFF
    ])
    return result[:3 - pad]

def custom_base64_decode(s):
    s = s[:256]  # this is the limit Set according to the smali code
    output = bytearray()
    block = ""
    for ch in s:
        if ch in BASE64_TABLE or ch == '=':
            block += ch
            if len(block) == 4:
                output.extend(decode_block(block))
                block = ""
    if block:
        block += "=" * (4 - len(block))
        output.extend(decode_block(block))
    return bytes(output)

# Enter your tls config 
encoded = "Replace_With_config"

decoded_bytes = custom_base64_decode(encoded)
print("Bytes décodés :", decoded_bytes)