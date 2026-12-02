# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-02

### Changed
- `ntool replay --fresh-token` works for any app that keeps its token in
  `UserDefaults`: `--bundle <app bundle id>` and `--key <defaults key>` say where
  the token is (both required), and `--header <name>` picks the header
  (default `Authorization`). The header keeps the scheme the recorded request
  used. It no longer guesses an app and a header from the request's host.
- `ntool hosts` lists the hosts named by URLs inside any JSON response, instead
  of only one handshake path's response.
- Masking covers any header whose name contains `authentication`, `token`,
  `api-key`, `apikey`, `secret` or `password`, and any body field whose name
  ends in `token`, `password`, `secret`, `apikey` or `authentication`
  (`X-Access-Token`, `pushToken`, `clientSecret` …), instead of lists of
  specific names. A JSON document carried inside a JSON string (an echo
  service's `data` field) is still not masked.
- README and `examples/rules.json` use generic app names, hosts and paths. The
  README names the current place to approve mitmproxy's network extension and
  says that iOS-simulator apps need `--proxy`.

## [0.2.0] - 2026-10-18

### Added
- `ntool wire [<id>...] [--filter S] [-n N] [--raw] [--session N]` — print exchanges
  as raw HTTP messages (request line, headers, body, then status line, headers,
  body) with a timestamp banner, for pasting into backend questions and issues.
  WebSocket upgrades are followed by their frames.
- Captures now record the HTTP version, reason phrase and request start time.

### Changed
- Binary bodies are stored as binary instead of latin-1 "text"; multipart bodies
  keep their text fields and replace binary parts with a size note.
- Bodies decode as UTF-8 before falling back to the guessed charset (fixes
  mojibake in non-ASCII form fields).
- Masking covers form-encoded bodies and snake_case keys (`access_token`,
  `password` in `a=b&password=…`), keeps the auth scheme (`Bearer <masked>`) and
  cookie names.

## [0.1.0] - 2026-08-19

### Added
- `ntool capture on|off` — capture iOS-simulator or browser traffic via mitmproxy,
  with `--sim`/`--web` (process-scoped `local` mode, no sudo) or `--proxy`
  (system-wide). Live `mitmweb` UI by default; `--headless` for none.
- `ntool list` / `ntool show` — inspect captured flows, with credential masking by
  default and a `--raw` bypass.
- `ntool rules set|show|clear|edit` — hot-reloaded, declarative request/response
  overrides (`mutate_request`, `replace_response`, `mutate_response`, `block`,
  `kill`, `delay`).
- `ntool replay <id>` — client-replay a captured HTTP request, with `--fresh-token`
  to inject the current simulator auth token.
- `ntool session save|load|list|export` — named snapshots; `--trim` digest and
  `--har` (Charles-compatible) export.
- `ntool view` — browse a saved capture in the mitmweb UI read-only.
- `ntool hosts` — surface wss/CDN hosts discovered from `session/init` responses.
- `ntool setup` / `ntool doctor` — CA trust (simulator + system-wide) and status.
- Homebrew formula and a no-Homebrew `install.sh`.
