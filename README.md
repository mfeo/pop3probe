# pop3probe

A small command-line tool that discovers which port a POP3 server listens on,
detects the commands and capabilities that server supports, and — optionally —
verifies a set of credentials by performing a real login.

It reads the greeting banner, queries advertised capabilities with `CAPA`
(RFC 2449), actively probes a curated list of well-known POP3 commands, and can
authenticate with `USER`/`PASS` or SASL (`AUTH PLAIN` / `AUTH LOGIN`).

## Features

- Scans multiple ports (plaintext `110` and implicit-TLS `995` by default).
- Reads the greeting and confirms the server speaks POP3.
- Lists advertised capabilities via `CAPA`.
- Probes individual commands to see what the server actually recognises — even
  commands it does not advertise.
- **Optional login test** to verify credentials:
  - Mechanisms: `USER`/`PASS`, SASL `AUTH PLAIN`, SASL `AUTH LOGIN`.
  - Automatic mechanism selection based on advertised capabilities.
  - Automatic `STLS` upgrade before a plaintext login when the server supports
    it, so credentials are not sent in the clear.
  - Runs `STAT` on success to report mailbox message count and size.
  - Login runs on a **separate, dedicated connection** so command-probing
    errors cannot poison the authentication (some servers, e.g. Dovecot, drop a
    session after a few protocol errors).
- Human-readable report or machine-readable JSON (`-json`).

## Build

Requires Go (see `go.mod` for the version).

```bash
go build -o pop3probe .
```

Run the tests:

```bash
go test ./...
```

## Usage

```
pop3probe -host <hostname> [flags]
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-host` | *(required)* | Target hostname or IP. |
| `-ports` | `110,995` | Comma-separated ports to scan. |
| `-timeout` | `5s` | Per-operation network timeout. |
| `-json` | `false` | Emit machine-readable JSON instead of a report. |
| `-insecure` | `true` | Skip TLS certificate verification (common when probing). |
| `-user` | *(none)* | If set, attempt a login to verify credentials. |
| `-pass` | *(none)* | Password for `-user`; if empty, read from `$POP3_PASS`. |
| `-auth` | `auto` | Login mechanism: `auto`, `user`, `plain`, or `login`. |

### Credentials

- `-user` enables the login test.
- The password comes from `-pass`, or, if that is empty, from the `POP3_PASS`
  environment variable — prefer the env var so the password does not appear in
  the process list or shell history.
- `-user` with no password from either source is an error.

### `-auth` mechanisms

| Value | Behaviour |
|-------|-----------|
| `auto` (default) | Prefer `USER`/`PASS` when the server advertises `USER`; otherwise fall back to SASL `PLAIN`, then `LOGIN`, based on advertised `SASL` mechanisms. |
| `user` | Force `USER` / `PASS`. |
| `plain` | Force SASL `AUTH PLAIN`. |
| `login` | Force SASL `AUTH LOGIN`. |

## Examples

Probe the default ports:

```bash
pop3probe -host mail.example.com
```

Scan specific ports with a longer timeout:

```bash
pop3probe -host mail.example.com -ports 110,995,1100 -timeout 10s
```

Verify credentials (auto-select mechanism), password via environment variable:

```bash
POP3_PASS='s3cret' pop3probe -host mail.example.com -ports 995 -user alice
```

Force SASL `AUTH PLAIN` on the plaintext port (STLS upgrade happens
automatically if advertised):

```bash
POP3_PASS='s3cret' pop3probe -host mail.example.com -ports 110 -user alice -auth plain
```

Machine-readable output:

```bash
pop3probe -host mail.example.com -json
```

## Sample output

```
POP3 probe for mail.example.com
============================================================

Port 995 (implicit TLS)
----------------------------------------
  POP3 server detected
  banner : +OK Dovecot ready.
  CAPA   : USER, SASL PLAIN LOGIN
  supported commands : AUTH, CAPA, STAT, USER
  rejected commands  : APOP, LIST, NOOP, RSET, STLS, TOP, UIDL, UTF8
  login  : SUCCESS via AUTH PLAIN (over implicit TLS)
  mailbox: 9 message(s), 4096 bytes
```

The same run with `-json`:

```json
{
  "host": "mail.example.com",
  "results": [
    {
      "port": 995,
      "tls": true,
      "open": true,
      "is_pop3": true,
      "banner": "+OK Dovecot ready.",
      "capabilities": ["USER", "SASL PLAIN LOGIN"],
      "supported": ["CAPA", "AUTH", "USER", "STAT"],
      "unsupported": ["UIDL", "TOP", "APOP", "STLS", "LIST", "RSET", "NOOP", "UTF8"],
      "login": {
        "attempted": true,
        "success": true,
        "method": "AUTH PLAIN",
        "upgraded_tls": false,
        "messages": 9,
        "size_bytes": 4096,
        "detail": "authenticated"
      }
    }
  ]
}
```

### Reading the login line

| Report line | Meaning |
|-------------|---------|
| `login : SUCCESS via <mech> (over implicit TLS)` | Authenticated over a 995-style TLS connection. |
| `login : SUCCESS via <mech> (over STLS (upgraded to TLS))` | Plaintext port, upgraded to TLS before login. |
| `login : SUCCESS via <mech> (over plaintext)` | Authenticated with **no** transport encryption — credentials were exposed. |
| `login : FAILED via <mech> — ...` | Server rejected the credentials or the exchange failed. |

## How "supported" is decided

For each probed command, `pop3probe` sends the verb and inspects the reply:

- `+OK ...` → **supported** (multi-line bodies are drained to stay in sync).
- `-ERR` mentioning *unknown / not implemented / invalid / unrecognized / bad
  command* → **unsupported**.
- Any other `-ERR` (wrong state, needs auth, bad argument) → **supported**,
  because the verb is implemented, just not usable in the current state.

This is why commands such as `STAT`, `LIST`, `UIDL`, and `TOP` can appear as
*supported* even though they only work after login: their pre-login `-ERR` is
about protocol state, not about an unknown verb.

## Documentation

- [`docs/pop3-commands.md`](docs/pop3-commands.md) — reference for every POP3
  command the tool probes, with RFCs and protocol states.
- [`docs/pop3-login.md`](docs/pop3-login.md) — full guide to POP3 login:
  transport vs. authentication, every mechanism, wire exchanges, and what
  `pop3probe` implements.

## Notes

- This is a probing/diagnostic tool. `-insecure` defaults to `true` because
  self-signed or mismatched certificates are common on servers you want to
  inspect; set `-insecure=false` to enforce certificate validation.
- The tool never sends destructive commands (`DELE`) or fetches message bodies
  (`RETR`).
