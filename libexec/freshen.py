"""
Swap a fresh auth header onto replayed requests during client-replay.

Runs inside mitmproxy's frozen interpreter alongside `mitmdump -C one.flows`.
Reads NTOOL_FRESH_TOKEN / NTOOL_FRESH_HEADER from the environment. The header
keeps the scheme the recorded request used (`Bearer <old>` becomes
`Bearer <new>`); a header recorded without a scheme, or not recorded at all,
gets the bare token. No-ops if no token is provided.
"""

import os
import re

from mitmproxy import http

AUTH_SCHEME = re.compile(r"^([A-Za-z][\w-]*) \S")


def request(flow: http.HTTPFlow):
    token = os.environ.get("NTOOL_FRESH_TOKEN")
    if not token:
        return
    header = os.environ.get("NTOOL_FRESH_HEADER", "Authorization")
    scheme = AUTH_SCHEME.match(flow.request.headers.get(header, ""))
    flow.request.headers[header] = f"{scheme.group(1)} {token}" if scheme else token
