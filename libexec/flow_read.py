#!/usr/bin/env python3
"""
Reader/formatter for network-tool capture JSONL.

Runs on the system python3 (3.9+) with the standard library only — it never
imports mitmproxy (the cask ships no runnable interpreter). Backs the
`ntool list | show | wire | export` commands.

By default it MASKS credentials (auth headers, cookies, token-looking body
fields, and query strings) so printed output cannot leak a token into a
context that might be filtered/rejected. Pass --raw to reveal everything.

Usage:
  flow_read.py list   <jsonl> [--filter S] [-n N] [--raw]
  flow_read.py show   <jsonl> <id>          [--raw]
  flow_read.py wire   <jsonl> [id ...] [--filter S] [-n N] [--raw]
  flow_read.py export <jsonl> [--trim]      [--raw]
"""

import argparse
import datetime
import http.client
import json
import re
import sys
import urllib.parse

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
}
# Any other header whose lowercased name contains one of these is masked too:
# `x-api-key`, `x-auth-token`, `x-access-token`, a custom `*-authentication` …
SENSITIVE_HEADER_FRAGMENTS = ("authentication", "token", "api-key", "apikey", "secret", "password")
# Body field names are compared after lowercasing and dropping non-alphanumerics,
# so `access_token`, `accessToken` and `access-token` are one name. A name is
# masked when it is in SENSITIVE_KEYS or ends in one of SENSITIVE_KEY_SUFFIXES
# (`accessToken`, `X-Access-Token`, `newPassword`, `clientSecret`, `x-api-key` …).
SENSITIVE_KEYS = {"passwd", "passwordconfirmation", "authorization"}
SENSITIVE_KEY_SUFFIXES = ("token", "password", "secret", "apikey", "authentication")
JSON_STRING_FIELD = re.compile(r'"((?:[^"\\]|\\.)*)"(\s*:\s*)"((?:[^"\\]|\\.)*)"')
FORM_FIELD = re.compile(r'(^|&)([^=&]+)=([^&]*)')
AUTH_SCHEME = re.compile(r'^([A-Za-z][\w-]*) (\S.*)$')


# MARK: - Masking

def mask_value(value):
    return f"<masked:len={len(value or '')}>"


def is_sensitive_key(name):
    normalized = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return normalized in SENSITIVE_KEYS or normalized.endswith(SENSITIVE_KEY_SUFFIXES)


def is_sensitive_header(name):
    lowered = (name or "").lower()
    return lowered in SENSITIVE_HEADERS or any(fragment in lowered for fragment in SENSITIVE_HEADER_FRAGMENTS)


def mask_header(name, value):
    lowered = name.lower()
    if not is_sensitive_header(lowered):
        return value
    if lowered == "cookie":
        return "; ".join(_mask_cookie_pair(pair) for pair in value.split("; "))
    if lowered == "set-cookie":
        pair, separator, attributes = value.partition(";")
        return _mask_cookie_pair(pair) + separator + attributes
    scheme = AUTH_SCHEME.match(value or "")
    if scheme:
        return f"{scheme.group(1)} {mask_value(scheme.group(2))}"
    return mask_value(value)


def _mask_cookie_pair(pair):
    name, separator, value = pair.partition("=")
    return f"{name}={mask_value(value)}" if separator else mask_value(pair)


def mask_form_text(text):
    def replace(match):
        if not is_sensitive_key(urllib.parse.unquote_plus(match.group(2))):
            return match.group(0)
        return f"{match.group(1)}{match.group(2)}={mask_value(match.group(3))}"
    return FORM_FIELD.sub(replace, text)


def mask_url(url):
    if "?" not in url:
        return url
    base, query = url.split("?", 1)
    count = len([p for p in query.split("&") if p])
    return f"{base}?<qs:{count} param{'s' if count != 1 else ''}>"


def mask_path(path):
    if "?" not in path:
        return path
    base = path.split("?", 1)[0]
    return base + "?…"


def mask_path_params(path):
    base, separator, query = path.partition("?")
    return base + separator + mask_form_text(query) if separator else path


def mask_body_text(text):
    if not text:
        return text

    def replace(match):
        if not is_sensitive_key(match.group(1)):
            return match.group(0)
        return f'"{match.group(1)}"{match.group(2)}"{mask_value(match.group(3))}"'

    text = JSON_STRING_FIELD.sub(replace, text)
    if text.lstrip()[:1] not in ("{", "["):
        text = mask_form_text(text)
    return text


# MARK: - Loading

def load(jsonl_path):
    records = []
    try:
        with open(jsonl_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return records


def short_id(flow_id):
    return (flow_id or "").replace("-", "")[:8]


# MARK: - Rendering

def looks_binary(text):
    # Captures from 0.1.0 stored images as latin-1 "text"; same heuristic as the addon.
    sample = (text or "")[:4096]
    if "\x00" in sample:
        return True
    control = sum(1 for char in sample
                  if (ord(char) < 32 and char not in "\t\n\r\f") or 0x7f <= ord(char) < 0xa0)
    return control > len(sample) * 0.1


def pretty_body(body, raw):
    if not body:
        return "(none)"
    if body.get("binary") or looks_binary(body.get("text")):
        return f"<binary {body.get('len', 0)} bytes {body.get('content_type', '')}>".strip()
    text = body.get("text") or ""
    if not raw:
        text = mask_body_text(text)
    try:
        text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except ValueError:
        pass
    if body.get("truncated"):
        text += f"\n… (truncated, full length {body.get('len', 0)})"
    return text


def render_headers(headers, raw):
    if not headers:
        return "  (none)"
    lines = []
    for name, value in headers:
        shown = value if raw else mask_header(name, value)
        lines.append(f"  {name}: {shown}")
    return "\n".join(lines)


def cmd_list(records, args):
    if args.filter:
        needle = args.filter.lower()
        records = [r for r in records
                   if needle in (r.get("url", "") + r.get("method", "") + r.get("host", "")).lower()]
    if args.n:
        records = records[-args.n:]
    for record in records:
        kind = record.get("kind")
        if kind == "ws":
            arrow = "→" if record.get("from_client") else "←"
            preview = (record.get("text") or f"<{record.get('opcode')}>")[:60].replace("\n", " ")
            print(f"{short_id(record['id'])}  WS {arrow}  {record.get('host', '')}  {preview}")
        else:
            status = record.get("status")
            status = str(status) if status is not None else ("ERR" if kind == "error" else "-")
            path = record.get("path", "")
            path = path if args.raw else mask_path(path)
            print(f"{short_id(record['id'])}  {record.get('method', ''):6} {status:>3}  "
                  f"{record.get('host', '')}  {path}")


def cmd_show(records, args):
    matches = [r for r in records if (r.get("id") or "").startswith(args.id)
               or short_id(r.get("id")) == args.id or short_id(r.get("id")).startswith(args.id)]
    if not matches:
        print(f"no flow matching id '{args.id}'", file=sys.stderr)
        return 1
    for record in matches:
        _show_one(record, args.raw)
    return 0


def _show_one(record, raw):
    print("=" * 70)
    if record.get("kind") == "ws":
        arrow = "client → server" if record.get("from_client") else "server → client"
        print(f"WebSocket message ({arrow})  id={record.get('id')}")
        print(f"host: {record.get('host')}")
        print(f"opcode: {record.get('opcode')}  len: {record.get('len')}")
        text = record.get("text")
        if text is not None:
            print("\n" + (text if raw else mask_body_text(text)))
        return
    url = record.get("url", "")
    print(f"{record.get('method', '')} {url if raw else mask_url(url)}")
    print(f"id: {record.get('id')}   client: {record.get('client', '')}   "
          f"replay: {record.get('replay')}   duration_ms: {record.get('duration_ms')}")
    if record.get("error"):
        print(f"error: {record['error']}")
    print("\n--- request headers ---")
    print(render_headers(record.get("req_headers"), raw))
    print("\n--- request body ---")
    print(pretty_body(record.get("req_body"), raw))
    status = record.get("status")
    print(f"\n--- response ({status if status is not None else '-'}) headers ---")
    print(render_headers(record.get("resp_headers"), raw))
    print("\n--- response body ---")
    print(pretty_body(record.get("resp_body"), raw))


# MARK: - Wire Format

def cmd_wire(records, args):
    selected = records
    if args.ids:
        selected = [r for r in selected if any(_id_matches(r.get("id"), wanted) for wanted in args.ids)]
    if args.filter:
        needle = args.filter.lower()
        selected = [r for r in selected
                    if needle in (r.get("url", "") + r.get("method", "") + r.get("host", "")).lower()]
    selected = sorted(selected, key=_started_at)
    if args.n:
        selected = selected[-args.n:]
    if not selected:
        print("no flows matched", file=sys.stderr)
        return 1
    print("\n\n".join(_wire_one(record, args.raw) for record in selected))
    return 0


def _id_matches(flow_id, wanted):
    return (flow_id or "").startswith(wanted) or short_id(flow_id).startswith(wanted)


def _started_at(record):
    if record.get("kind") == "ws":
        return record.get("ts") or 0
    if record.get("req_ts"):
        return record["req_ts"]
    # Older captures only stamped the response time.
    return (record.get("ts") or 0) - (record.get("duration_ms") or 0) / 1000


def _timestamp(seconds):
    moment = datetime.datetime.fromtimestamp(seconds).astimezone()
    return moment.isoformat(timespec="milliseconds")


def _wire_one(record, raw):
    if record.get("kind") == "ws":
        direction = "client → server" if record.get("from_client") else "server → client"
        banner = (f"### {_timestamp(_started_at(record))} · WebSocket {direction} · "
                  f"{record.get('opcode')} · {record.get('len')} bytes")
        text = record.get("text")
        if text is None:
            return f"{banner}\n<<binary frame omitted>>"
        return f"{banner}\n{text if raw else mask_body_text(text)}"

    banner = [f"### {_timestamp(_started_at(record))}"]
    if record.get("duration_ms") is not None:
        banner.append(f"{record['duration_ms']} ms")
    encodings = sorted({value for name, value in (record.get("req_headers") or []) + (record.get("resp_headers") or [])
                        if name.lower() == "content-encoding" and value.lower() != "identity"})
    if encodings:
        banner.append(f"bodies shown decoded from {', '.join(encodings)}")

    version = _wire_version(record.get("http_version"))
    path = record.get("path", "")
    lines = [" · ".join(banner), f"{record.get('method', '')} {path if raw else mask_path_params(path)} {version}"]
    request_headers = list(record.get("req_headers") or [])
    if not any(name.lower() == "host" for name, _ in request_headers):
        # HTTP/2 carries the host as the `:authority` pseudo-header, the equivalent of `Host`.
        request_headers.insert(0, ["host", _authority(record)])
    lines.append(_wire_message(request_headers, record.get("req_body"), raw))

    lines.append("")
    if record.get("status") is None:
        lines.append(f"<<no response: {record.get('error') or 'connection closed'}>>")
        return "\n".join(lines)

    response_version = _wire_version(record.get("resp_http_version") or record.get("http_version"))
    reason = record.get("reason")
    if reason is None and response_version.startswith("HTTP/1"):
        reason = http.client.responses.get(record["status"], "")
    lines.append(f"{response_version} {record['status']} {reason or ''}".rstrip())
    lines.append(_wire_message(record.get("resp_headers"), record.get("resp_body"), raw))
    return "\n".join(lines)


def _wire_version(version):
    if not version:
        return "HTTP/1.1"
    return "HTTP/2" if version == "HTTP/2.0" else version


def _authority(record):
    default_port = {"http": 80, "https": 443}.get(record.get("scheme"))
    port = record.get("port")
    host = record.get("host", "")
    return host if port in (None, default_port) else f"{host}:{port}"


def _wire_message(headers, body, raw):
    lines = [f"{name}: {value if raw else mask_header(name, value)}" for name, value in headers or []]
    lines.append("")
    if not body or not body.get("len"):
        return "\n".join(lines)
    text = body.get("text") or ""
    if body.get("binary") or looks_binary(text):
        content_type = next((value for name, value in headers or [] if name.lower() == "content-type"),
                            body.get("content_type") or "unknown type")
        lines.append(f"<<binary body omitted: {body.get('len')} bytes, {content_type}>>")
        return "\n".join(lines)
    lines.append(text if raw else mask_body_text(text))
    if body.get("truncated"):
        lines.append(f"<<truncated: captured {len(text)} characters of a {body.get('len')}-byte body>>")
    return "\n".join(lines)


def cmd_export(records, args):
    if not args.trim:
        for record in records:
            if not args.raw:
                record = _mask_record(record)
            print(json.dumps(record, ensure_ascii=False))
        return 0
    for record in records:
        if record.get("kind") == "ws":
            arrow = "→" if record.get("from_client") else "←"
            preview = (record.get("text") or f"<{record.get('opcode')}>")[:80].replace("\n", " ")
            print(f"WS {arrow} {record.get('host', '')}  {preview}")
            continue
        url = record.get("url", "")
        status = record.get("status")
        status = str(status) if status is not None else "-"
        line = f"{record.get('method', ''):6} {status:>3}  {url if args.raw else mask_url(url)}"
        resp = record.get("resp_body") or {}
        excerpt = (resp.get("text") or "")[:160].replace("\n", " ")
        if excerpt:
            excerpt = excerpt if args.raw else mask_body_text(excerpt)
            line += f"\n            ↳ {excerpt}"
        print(line)
    return 0


def _mask_record(record):
    clone = dict(record)
    if clone.get("req_headers"):
        clone["req_headers"] = [[n, mask_header(n, v)] for n, v in clone["req_headers"]]
    if clone.get("resp_headers"):
        clone["resp_headers"] = [[n, mask_header(n, v)] for n, v in clone["resp_headers"]]
    if clone.get("url"):
        clone["url"] = mask_url(clone["url"])
    for key in ("req_body", "resp_body"):
        body = clone.get(key)
        if body and body.get("text"):
            body = dict(body)
            body["text"] = mask_body_text(body["text"])
            clone[key] = body
    return clone


# MARK: - Entry

def main(argv):
    parser = argparse.ArgumentParser(prog="flow_read.py")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list")
    p_list.add_argument("jsonl")
    p_list.add_argument("--filter", default=None)
    p_list.add_argument("-n", type=int, default=None)
    p_list.add_argument("--raw", action="store_true")

    p_show = sub.add_parser("show")
    p_show.add_argument("jsonl")
    p_show.add_argument("id")
    p_show.add_argument("--raw", action="store_true")

    p_wire = sub.add_parser("wire")
    p_wire.add_argument("jsonl")
    p_wire.add_argument("ids", nargs="*")
    p_wire.add_argument("--filter", default=None)
    p_wire.add_argument("-n", type=int, default=None)
    p_wire.add_argument("--raw", action="store_true")

    p_export = sub.add_parser("export")
    p_export.add_argument("jsonl")
    p_export.add_argument("--trim", action="store_true")
    p_export.add_argument("--raw", action="store_true")

    args = parser.parse_args(argv)
    records = load(args.jsonl)
    if args.command == "list":
        return cmd_list(records, args) or 0
    if args.command == "show":
        return cmd_show(records, args)
    if args.command == "wire":
        return cmd_wire(records, args)
    if args.command == "export":
        return cmd_export(records, args)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
