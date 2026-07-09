# POP3 Login (Authentication) — Complete Guide

POP3 authentication happens in the **AUTHORIZATION** state, right after the
greeting and before any mailbox access. This document covers every login method
POP3 defines, the wire exchange for each, their security properties, and which
of them `pop3probe` can exercise.

## Transport vs. authentication

Two separate concerns are easy to conflate:

- **Transport security** — is the *connection* encrypted?
  - **Implicit TLS**: connect straight to a TLS port (995). Encrypted from byte 0.
  - **STLS** (RFC 2595): connect plaintext on 110, then `STLS` upgrades the
    same connection to TLS ("STARTTLS for POP3").
  - **None**: plaintext 110, never upgraded — anything sent is sniffable.
- **Authentication** — how do you *prove who you are*? (`USER`/`PASS`, `APOP`,
  `AUTH <mechanism>`).

A "plaintext" mechanism like `USER`/`PASS` or `AUTH PLAIN` is perfectly safe
**inside** TLS, because TLS already encrypts the bytes. The danger is using them
over an unencrypted link. `pop3probe` therefore prefers to run a plaintext login
only after establishing TLS (implicit, or via STLS when advertised).

---

## 1. USER / PASS — plaintext credentials (RFC 1939)

The original and most widely supported method. Two commands:

```
C: USER alice
S: +OK
C: PASS s3cret
S: +OK Logged in.
```

- Username and password are sent **as-is** (no encoding, no hashing).
- Must be wrapped in TLS to be safe.
- A `-ERR` after `PASS` means bad credentials (or a locked/temporarily-blocked
  mailbox); a `-ERR` after `USER` is rarer and usually means the user is unknown
  or the format is rejected.

Universally implemented — if in doubt, this works.

---

## 2. APOP — digest authentication (RFC 1939)

A challenge-response scheme that avoids putting the password on the wire.

1. The greeting includes a per-connection timestamp token in angle brackets:

   ```
   S: +OK POP3 ready <1896.697170952@example.com>
   ```

2. The client sends the username plus an MD5 digest of *timestamp + shared
   secret*:

   ```
   C: APOP alice c4c9334bac560ecc979e58001b3e22fb
   S: +OK maildrop has 1 message
   ```

**Status: obsolete.** It relies on MD5, requires the server to store the
password in a recoverable form, and offers no protection against an active
man-in-the-middle. A server offers APOP only if its greeting contains a
`<...>` token. Most modern servers (including default Dovecot) disable it.

---

## 3. AUTH / SASL — extensible authentication (RFC 1734, RFC 5034)

The `AUTH` command selects a named **SASL** mechanism, letting POP3 borrow the
whole SASL mechanism registry. With no argument it lists what the server offers
(also visible via `CAPA` as a `SASL ...` line):

```
C: AUTH
S: +OK
S: PLAIN
S: LOGIN
S: .
```

Common mechanisms:

| Mechanism | Secret on the wire? | Needs TLS? | Notes |
|-----------|---------------------|-----------|-------|
| **PLAIN** | Yes (base64, reversible) | **Yes** | `\0user\0pass`, base64-encoded |
| **LOGIN** | Yes (base64, reversible) | **Yes** | Legacy; base64 user then base64 pass |
| **CRAM-MD5** | No (HMAC-MD5 challenge) | Recommended | Password not sent, but MD5 is weak |
| **SCRAM-SHA-1 / SHA-256** | No (salted challenge) | Recommended | Modern, replay-resistant, mutual auth |
| **XOAUTH2 / OAUTHBEARER** | Token, not password | **Yes** | OAuth 2.0 access token; Gmail/Outlook |
| **NTLM / GSSAPI** | Handshake | Varies | Enterprise AD / Kerberos |

### AUTH PLAIN

The credential is a single base64 blob of `authzid \0 authcid \0 password`
(authzid usually empty):

```
C: AUTH PLAIN
S: +                                  (empty challenge, ready for data)
C: AGFsaWNlAHMzY3JldA==               (base64 of "\0alice\0s3cret")
S: +OK Logged in.
```

An "initial response" form is also allowed, sending the blob on the same line:

```
C: AUTH PLAIN AGFsaWNlAHMzY3JldA==
S: +OK Logged in.
```

`pop3probe` uses the two-step form (waits for the `+` challenge) for broad
compatibility.

### AUTH LOGIN

An older, non-standard-but-ubiquitous mechanism that sends username and password
as two separate base64 steps:

```
C: AUTH LOGIN
S: + VXNlcm5hbWU6                     (base64 "Username:")
C: YWxpY2U=                           (base64 "alice")
S: + UGFzc3dvcmQ6                     (base64 "Password:")
C: czNjcmV0                           (base64 "s3cret")
S: +OK Logged in.
```

Both `PLAIN` and `LOGIN` merely base64-encode the credentials — base64 is *not*
encryption — so they must run inside TLS.

---

## What pop3probe implements

`pop3probe` performs a real login when `-user` is given, on a **fresh, dedicated
connection** (separate from the command-probing session, so probe-induced
protocol errors cannot poison the login — some servers such as Dovecot drop a
session after a few `-ERR`s).

Supported mechanisms:

- **`user`** — `USER` / `PASS`
- **`plain`** — SASL `AUTH PLAIN`
- **`login`** — SASL `AUTH LOGIN`

Selected with the `-auth` flag:

| `-auth` value | Behaviour |
|---------------|-----------|
| `auto` (default) | Pick automatically: prefer `USER`/`PASS` when the server advertises `USER`; otherwise fall back to SASL `PLAIN`, then `LOGIN`, based on advertised `SASL` mechanisms. |
| `user` | Force `USER` / `PASS`. |
| `plain` | Force SASL `AUTH PLAIN`. |
| `login` | Force SASL `AUTH LOGIN`. |

Before a plaintext-style login on a non-TLS connection, `pop3probe` issues
`STLS` automatically when the server advertises it, so credentials are protected
in transit. On success it runs `STAT` to report the mailbox message count and
total size.

`APOP`, `CRAM-MD5`, `SCRAM-*`, and `XOAUTH2` are **not** implemented as login
mechanisms (they are only detected/reported, not driven).

## Credential input

- `-user <name>` enables the login test.
- Password comes from `-pass <password>`, or, if that is empty, the `POP3_PASS`
  environment variable (so it need not appear in the process list / shell
  history).
- `-user` with no password from either source is an error.

## Examples

```bash
# Auto-select mechanism, password on the command line
pop3probe -host mail.example.com -ports 995 -user alice -pass 's3cret'

# Password via env var (kept out of ps/history)
POP3_PASS='s3cret' pop3probe -host mail.example.com -user alice

# Force SASL PLAIN on the STLS-upgraded plaintext port
POP3_PASS='s3cret' pop3probe -host mail.example.com -ports 110 -user alice -auth plain
```

## Interpreting login results

| Report line | Meaning |
|-------------|---------|
| `login : SUCCESS ... (via implicit TLS)` | Authenticated over a 995-style TLS connection |
| `login : SUCCESS ... (via STLS (upgraded to TLS))` | Plaintext port, upgraded before login |
| `login : SUCCESS ... (via plaintext)` | Authenticated with **no** transport encryption — credentials were exposed |
| `login : FAILED — authentication failed: -ERR ...` | Server rejected the credentials |
| `login : FAILED — reading ... EOF` | Server closed the connection mid-login (network issue, or server policy) |
