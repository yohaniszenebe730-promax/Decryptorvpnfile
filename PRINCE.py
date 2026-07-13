#!/usr/bin/env python3
"""
Quick decrypt: python apna.py <filepath>

Decodes APNA-style tweak files (apnalite://, prince://, ursa://, raw hex, etc).
Pretty-prints JSON when possible.

Some apps (e.g. ursa) double-encrypt sensitive fields like payload/host/sausage
with the SAME XOR key. We auto-unwrap any string field whose value is pure hex
and decodes to printable text.
"""
import json
import re
import sys

KEY = b'4%PdXch>fkP]'
_SCHEME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.\-]*://')
_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')


def _xor(buf: bytes) -> bytes:
    return bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(buf))


def decrypt(text: str) -> str:
    text = text.strip()
    m = _SCHEME_RE.match(text)
    if m:
        text = text[m.end():]
    text = re.sub(r'\s+', '', text)
    return _xor(bytes.fromhex(text)).decode('utf-8')


def _looks_printable(b: bytes) -> bool:
    if not b:
        return False
    try:
        s = b.decode('utf-8')
    except UnicodeDecodeError:
        return False
    # accept if mostly printable / common control (tab/newline) chars
    ok = sum(1 for c in s if c.isprintable() or c in '\t\n\r')
    return ok / len(s) >= 0.9


def unwrap_fields(obj):
    """Recursively decode hex-XOR string values that look like wrapped text."""
    if isinstance(obj, dict):
        return {k: unwrap_fields(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [unwrap_fields(v) for v in obj]
    if isinstance(obj, str) and len(obj) >= 4 and len(obj) % 2 == 0 and _HEX_RE.match(obj):
        try:
            inner = _xor(bytes.fromhex(obj))
        except ValueError:
            return obj
        if _looks_printable(inner):
            return inner.decode('utf-8')
    return obj


def main():
    if len(sys.argv) != 2:
        print(f'usage: {sys.argv[0]} <filepath>', file=sys.stderr)
        sys.exit(2)
    path = sys.argv[1]
    data = sys.stdin.read() if path == '-' else open(path).read()
    out = decrypt(data)
    try:
        obj = json.loads(out)
        obj = unwrap_fields(obj)
        print(json.dumps(obj, indent=2, ensure_ascii=False))
    except json.JSONDecodeError:
        print(out)


if __name__ == '__main__':
    main()
