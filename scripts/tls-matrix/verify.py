#!/usr/bin/env python3
"""verify.py -- the Python verifiers of scripts/tls-matrix/run.sh (ADR-126 section 3).

usage: verify.py ssl|requests <trust.pem> <port> <hostname>

Connects to 127.0.0.1:<port> but checks the chain against <trust.pem> only and the
server name against <hostname> (DNS or IP). Prints "accept" (exit 0) or
"reject: <error>" (exit 1). "ssl" is the standard library (the backend requests uses
through urllib3); "requests" needs the requests package and exits 3 without it.
"""
import socket
import ssl
import sys


def main() -> int:
    mode, trust, port, host = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    try:
        if mode == "ssl":
            ctx = ssl.create_default_context(cafile=trust)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    pass
        else:
            try:
                import requests
                from requests.adapters import HTTPAdapter
            except ImportError:
                print("requests is not installed")
                return 3

            class Pinned(HTTPAdapter):
                def init_poolmanager(self, *args, **kwargs):
                    kwargs["assert_hostname"] = host
                    kwargs["server_hostname"] = host
                    super().init_poolmanager(*args, **kwargs)

            s = requests.Session()
            s.mount("https://", Pinned())
            s.get(f"https://127.0.0.1:{port}/", verify=trust, timeout=5)
    except Exception as e:  # noqa: BLE001 -- any failure to connect and verify is a reject
        print(f"reject: {type(e).__name__}: {e}")
        return 1
    print("accept")
    return 0


if __name__ == "__main__":
    sys.exit(main())
