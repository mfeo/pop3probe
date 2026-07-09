# POP3 Commands Reference

This document describes the POP3 commands that `pop3probe` knows about, what
they do, which RFC defines them, and in which protocol *state* they are valid.

## Protocol states

A POP3 session moves through three states (RFC 1939 §3):

| State | When | What is allowed |
|-------|------|-----------------|
| **AUTHORIZATION** | Right after the greeting, before login | Identify and authenticate: `USER`/`PASS`, `APOP`, `AUTH`, `STLS`, `CAPA`, `QUIT` |
| **TRANSACTION** | After a successful login | Read/manage mail: `STAT`, `LIST`, `UIDL`, `TOP`, `RETR`, `DELE`, `RSET`, `NOOP` |
| **UPDATE** | After `QUIT` from TRANSACTION | Server commits deletions and closes |

`pop3probe` does its command probing in the AUTHORIZATION state, so a command
that is only valid after login (e.g. `STAT`, `LIST`, `UIDL`, `TOP`) typically
answers `-ERR` with a "not valid in this state" message. The prober treats such
a reply as **command recognised** (the verb is implemented) rather than
unsupported — only an "unknown command" style `-ERR` counts as unsupported.

## Response format

Every command gets a status line beginning with either:

- `+OK` — positive / success
- `-ERR` — negative / failure

Some commands return **multi-line** responses: the `+OK` status line is followed
by one line per data item and terminated by a line containing a single `.`
(dot). Multi-line commands include `CAPA`, `LIST` (no arg), `UIDL` (no arg),
`TOP`, and `AUTH` (no arg, when listing mechanisms).

## Commands probed by pop3probe

### CAPA — Capabilities (RFC 2449)

Asks the server to list the capabilities it supports (TLS, SASL mechanisms,
`PIPELINING`, `UIDL`, `TOP`, expiry policy, etc.). Multi-line.

```
CAPA
+OK Capability list follows
TOP
USER
UIDL
STLS
SASL PLAIN LOGIN
.
```

This is the single most useful command for a prober: it is how a server *advertises*
what it can do, including which login mechanisms are available.

### USER / PASS — Plaintext login (RFC 1939)

The classic two-step login. `USER` names the mailbox; `PASS` supplies the
password. Both travel in the clear, so they should only be used inside TLS
(implicit on 995, or after `STLS`).

```
USER alice
+OK
PASS secret
+OK Logged in.
```

Valid in AUTHORIZATION state. See [pop3-login.md](pop3-login.md) for the full
login story.

### APOP — Digest login (RFC 1939)

A challenge-response login that avoids sending the password in the clear. The
greeting carries a timestamp token in angle brackets; the client replies with
`MD5(timestamp + shared-secret)`.

```
+OK POP3 ready <1896.697170952@example.com>
APOP alice c4c9334bac560ecc979e58001b3e22fb
+OK
```

Considered obsolete (MD5, requires the server to store recoverable secrets, no
MITM protection). A server supports APOP only if its greeting contains a
`<...>` timestamp.

### STLS — Opportunistic TLS (RFC 2595)

Upgrades a plaintext connection to TLS in place ("STARTTLS for POP3"). After a
`+OK`, both sides perform a TLS handshake and continue encrypted. Used on port
110 to protect credentials without a dedicated implicit-TLS port.

```
STLS
+OK Begin TLS negotiation
<TLS handshake>
```

`pop3probe` uses this automatically before a plaintext login when the server
advertises it.

### AUTH — SASL authentication (RFC 1734 / RFC 5034)

Selects a SASL mechanism (e.g. `PLAIN`, `LOGIN`, `CRAM-MD5`, `SCRAM-*`,
`XOAUTH2`). With no argument it lists the supported mechanisms (multi-line):

```
AUTH
+OK
PLAIN
LOGIN
.
```

See [pop3-login.md](pop3-login.md) for how each mechanism is driven.

### STAT — Mailbox status (RFC 1939)

Returns the number of messages and total octet size of the maildrop. Valid only
in TRANSACTION state (after login).

```
STAT
+OK 3 320
```

`pop3probe` runs `STAT` right after a successful login to report mailbox size.

### LIST — Message sizes (RFC 1939)

With no argument, lists every message number and its size (multi-line); with an
argument, returns the size of one message. TRANSACTION state.

```
LIST
+OK 2 messages
1 200
2 120
.
```

### UIDL — Unique IDs (RFC 1939)

Like `LIST` but reports a persistent unique-id string per message instead of a
size. Used by clients to track already-downloaded mail. TRANSACTION state.

### TOP — Message headers + N lines (RFC 1939)

Returns a message's headers plus the first *n* body lines — used for previews
without downloading the whole message. Multi-line. TRANSACTION state.

```
TOP 1 0
+OK
<headers>
.
```

### RSET — Reset (RFC 1939)

Unmarks any messages marked for deletion in the current session. TRANSACTION
state.

### NOOP — No operation (RFC 1939)

Does nothing but elicit a `+OK`; used as a keepalive. TRANSACTION state.

### UTF8 — Enable UTF-8 mode (RFC 6856)

Requests UTF-8 handling of mailbox names and message data. Many servers do not
implement it and answer "unknown command".

### QUIT — End session (RFC 1939)

Ends the session. From TRANSACTION state it enters UPDATE state and commits any
pending deletions.

```
QUIT
+OK bye
```

## Commands pop3probe does NOT send

These are valid POP3 but destructive or content-fetching, so the prober avoids
them:

| Command | RFC | Why not probed |
|---------|-----|----------------|
| `RETR n` | 1939 | Downloads a full message |
| `DELE n` | 1939 | Marks a message for deletion (destructive) |

## How "supported" is decided

For each probed command `pop3probe` sends the verb and inspects the reply:

- `+OK ...` → **supported** (multi-line bodies are drained to stay in sync).
- `-ERR` mentioning *unknown / not implemented / invalid / unrecognized / bad
  command* → **unsupported**.
- Any other `-ERR` (wrong state, needs auth, bad argument) → **supported**,
  because the verb is clearly implemented, just not usable right now.

This is why commands like `STAT`, `LIST`, `UIDL`, `TOP` show up as *supported*
even though they only work after login: their AUTHORIZATION-state `-ERR` is
about state, not about the verb being unknown.
