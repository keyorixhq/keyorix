"""totp.py SECRET: print the current 6-digit TOTP code (RFC 6238, SHA1, 30 s) for a base32 secret.

Stands in for the operator's authenticator app in the air-gap proof, where nobody holds a phone
for a throwaway instance. Run with `python3 -I`.
"""
import base64
import hashlib
import hmac
import struct
import sys
import time

key = base64.b32decode(sys.argv[1])
counter = struct.pack(">Q", int(time.time()) // 30)
digest = hmac.new(key, counter, hashlib.sha1).digest()
offset = digest[-1] & 15
print("%06d" % ((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10**6))
