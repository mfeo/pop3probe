// Command pop3probe discovers the port a POP3 server listens on and detects
// which commands / capabilities that server supports.
//
// It scans a set of candidate ports (plaintext 110 and implicit-TLS 995 by
// default), reads the greeting banner, queries advertised capabilities with the
// CAPA command (RFC 2449) and additionally probes a curated list of well-known
// POP3 commands to see whether the server recognises them.
//
// Usage:
//
//	pop3probe -host mail.example.com
//	pop3probe -host mail.example.com -ports 110,995,1100 -timeout 5s
//	pop3probe -host mail.example.com -json
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

// probeCommands is the set of POP3 commands we actively probe. These are all
// safe to send in the AUTHORIZATION state (before login): a server that knows
// the command answers +OK or replies with a syntax/state error, while a server
// that does not recognise it typically answers -ERR "unknown command".
//
// Each entry is sent verbatim; arguments are chosen so the command is
// well-formed but harmless.
var probeCommands = []struct {
	name string // canonical command name reported to the user
	line string // exact bytes sent on the wire (without CRLF)
	rfc  string // reference for context in the report
}{
	{"CAPA", "CAPA", "RFC 2449"},
	{"UIDL", "UIDL", "RFC 1939"},
	{"TOP", "TOP 1 0", "RFC 1939"},
	{"APOP", "APOP", "RFC 1939"},
	{"STLS", "STLS", "RFC 2595"},
	{"AUTH", "AUTH", "RFC 1734/5034"},
	{"USER", "USER probe", "RFC 1939"},
	{"STAT", "STAT", "RFC 1939"},
	{"LIST", "LIST", "RFC 1939"},
	{"RSET", "RSET", "RFC 1939"},
	{"NOOP", "NOOP", "RFC 1939"},
	{"UTF8", "UTF8", "RFC 6856"},
}

// portResult holds everything discovered about a single reachable port.
type portResult struct {
	Port         int          `json:"port"`
	TLS          bool         `json:"tls"`             // implicit TLS (connected over TLS from the start)
	Open         bool         `json:"open"`            // TCP connection succeeded
	IsPOP3       bool         `json:"is_pop3"`         // greeting looked like POP3 (+OK)
	Banner       string       `json:"banner"`          // server greeting line
	Capabilities []string     `json:"capabilities"`    // as reported by CAPA
	Supported    []string     `json:"supported"`       // probed commands the server recognised
	Unsupported  []string     `json:"unsupported"`     // probed commands the server rejected
	Login        *loginResult `json:"login,omitempty"` // credential test, if -user was given
	Error        string       `json:"error,omitempty"`
}

// loginResult records the outcome of an authenticated login test.
type loginResult struct {
	Attempted   bool   `json:"attempted"`            // a login was tried on this port
	Success     bool   `json:"success"`              // credentials accepted
	Method      string `json:"method,omitempty"`     // mechanism used (USER/PASS, AUTH PLAIN, AUTH LOGIN)
	UpgradedTLS bool   `json:"upgraded_tls"`         // STLS was used before authenticating
	Messages    int    `json:"messages,omitempty"`   // STAT: message count (on success)
	SizeBytes   int64  `json:"size_bytes,omitempty"` // STAT: mailbox total size (on success)
	Detail      string `json:"detail,omitempty"`     // server response / failure reason
}

type report struct {
	Host    string       `json:"host"`
	Results []portResult `json:"results"`
}

func main() {
	var (
		host     = flag.String("host", "", "target hostname or IP (required)")
		portsCSV = flag.String("ports", "110,995", "comma-separated ports to scan")
		timeout  = flag.Duration("timeout", 5*time.Second, "per-operation network timeout")
		asJSON   = flag.Bool("json", false, "emit machine-readable JSON instead of a report")
		insecure = flag.Bool("insecure", true, "skip TLS certificate verification (common for probing)")
		user     = flag.String("user", "", "if set, attempt a login to verify credentials")
		pass     = flag.String("pass", "", "password for -user; if empty, read from $POP3_PASS")
		authFlag = flag.String("auth", "auto", "login mechanism: auto|user|plain|login")
	)
	flag.Parse()

	if *host == "" {
		fmt.Fprintln(os.Stderr, "error: -host is required")
		flag.Usage()
		os.Exit(2)
	}

	method, err := parseAuthMethod(*authFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid -auth: %v\n", err)
		os.Exit(2)
	}

	// Resolve the login password: an explicit -pass wins, otherwise fall back to
	// the POP3_PASS environment variable so it need not appear in the process
	// list. A -user with no password from either source is an error.
	password := *pass
	if password == "" {
		password = os.Getenv("POP3_PASS")
	}
	if *user != "" && password == "" {
		fmt.Fprintln(os.Stderr, "error: -user given but no password (set -pass or $POP3_PASS)")
		os.Exit(2)
	}
	creds := (*credentials)(nil)
	if *user != "" {
		creds = &credentials{user: *user, pass: password, method: method}
	}

	ports, err := parsePorts(*portsCSV)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid -ports: %v\n", err)
		os.Exit(2)
	}

	rep := report{Host: *host}
	for _, port := range ports {
		// Port 995 is the well-known implicit-TLS port; treat it as TLS by
		// default. Everything else starts as plaintext (STLS may be probed).
		useTLS := port == 995
		rep.Results = append(rep.Results, probePort(*host, port, useTLS, *timeout, *insecure, creds))
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding JSON: %v\n", err)
			os.Exit(1)
		}
		return
	}
	printReport(rep)
}

// parsePorts converts a comma-separated list like "110,995" into ints.
func parsePorts(csv string) ([]int, error) {
	fields := strings.Split(csv, ",")
	ports := make([]int, 0, len(fields))
	seen := map[int]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		var p int
		if _, err := fmt.Sscanf(f, "%d", &p); err != nil {
			return nil, fmt.Errorf("%q is not a number", f)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d out of range", p)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports given")
	}
	return ports, nil
}

// authMethod selects which login mechanism attemptLogin uses.
type authMethod int

const (
	authAuto  authMethod = iota // pick based on advertised capabilities
	authUser                    // USER / PASS (RFC 1939)
	authPlain                   // SASL AUTH PLAIN (RFC 5034)
	authLogin                   // SASL AUTH LOGIN (legacy)
)

// String renders the mechanism as it appears in reports/JSON.
func (m authMethod) String() string {
	switch m {
	case authUser:
		return "USER/PASS"
	case authPlain:
		return "AUTH PLAIN"
	case authLogin:
		return "AUTH LOGIN"
	default:
		return "auto"
	}
}

// parseAuthMethod maps the -auth flag value to an authMethod.
func parseAuthMethod(s string) (authMethod, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return authAuto, nil
	case "user":
		return authUser, nil
	case "plain":
		return authPlain, nil
	case "login":
		return authLogin, nil
	default:
		return authAuto, fmt.Errorf("%q (want auto|user|plain|login)", s)
	}
}

// credentials carries a username/password pair and the desired login mechanism
// for the optional login test.
type credentials struct {
	user   string
	pass   string
	method authMethod
}

// probePort connects to host:port, reads the greeting, and — if it looks like a
// POP3 server — collects capabilities and probes known commands. If creds is
// non-nil it additionally attempts a USER/PASS login on a *separate* connection
// (see attemptLogin).
func probePort(host string, port int, useTLS bool, timeout time.Duration, insecure bool, creds *credentials) portResult {
	res := portResult{Port: port, TLS: useTLS}

	c, greeting, err := connectPOP3(host, port, useTLS, timeout, insecure)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer c.conn.Close()
	res.Open = true
	res.Banner = greeting
	res.IsPOP3 = strings.HasPrefix(greeting, "+OK")
	if !res.IsPOP3 {
		// Port is open but does not speak POP3; report and stop.
		res.Error = "greeting did not start with +OK (not a POP3 server?)"
		return res
	}

	// Ask the server directly what it supports.
	res.Capabilities = c.queryCapa()

	// Actively probe individual commands for a fuller picture (some servers
	// support commands they do not advertise via CAPA).
	for _, pc := range probeCommands {
		ok := c.probe(pc.line)
		if ok {
			res.Supported = append(res.Supported, pc.name)
		} else {
			res.Unsupported = append(res.Unsupported, pc.name)
		}
	}

	// Be polite: close the probing session cleanly.
	_ = c.send("QUIT")
	_, _ = c.readLine()

	// Optional: verify credentials with a real USER/PASS login. This runs on a
	// brand-new connection rather than reusing the one above: some servers
	// (e.g. Dovecot) drop a session after a few protocol errors, and the
	// command probing deliberately provokes such errors — reusing that session
	// would make the login fail with a misleading EOF even when the credentials
	// are correct.
	if creds != nil {
		res.Login = attemptLogin(host, port, useTLS, timeout, insecure, creds, res.Capabilities)
	}

	return res
}

// connectPOP3 dials host:port (optionally over implicit TLS), reads the POP3
// greeting line, and returns a ready pop3Conn plus that greeting.
func connectPOP3(host string, port int, useTLS bool, timeout time.Duration, insecure bool) (*pop3Conn, string, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := dial(addr, host, useTLS, timeout, insecure)
	if err != nil {
		return nil, "", err
	}
	c := &pop3Conn{conn: conn, r: bufio.NewReader(conn), timeout: timeout}
	greeting, err := c.readLine()
	if err != nil {
		conn.Close()
		return nil, "", fmt.Errorf("reading greeting: %v", err)
	}
	return c, greeting, nil
}

// attemptLogin opens a fresh connection and authenticates using the mechanism
// in creds.method (resolving authAuto from caps). If that connection is
// plaintext and the server advertised STLS, it first upgrades to TLS so the
// credentials are not sent in the clear. On success it runs STAT to report the
// mailbox message count and total size.
//
// caps is the CAPA list gathered by the earlier probe; it drives both the STLS
// decision and, for authAuto, the mechanism selection.
func attemptLogin(host string, port int, useTLS bool, timeout time.Duration, insecure bool, creds *credentials, caps []string) *loginResult {
	lr := &loginResult{Attempted: true}

	c, _, err := connectPOP3(host, port, useTLS, timeout, insecure)
	if err != nil {
		lr.Detail = fmt.Sprintf("reconnecting for login: %v", err)
		return lr
	}
	defer c.conn.Close()
	defer func() {
		_ = c.send("QUIT")
		_, _ = c.readLine()
	}()

	// Upgrade to TLS via STLS when we are on a plaintext link and the server
	// supports it, so credentials are protected in transit.
	_, onTLS := c.conn.(*tls.Conn)
	if !onTLS && capsContain(caps, "STLS") {
		if err := c.startTLS(host, insecure); err != nil {
			lr.Detail = fmt.Sprintf("STLS upgrade failed: %v", err)
			return lr
		}
		lr.UpgradedTLS = true
	}

	// Decide which mechanism to actually use and record it for the report.
	method := resolveAuthMethod(creds.method, caps)
	lr.Method = method.String()

	var err2 error
	switch method {
	case authPlain:
		err2 = c.authPlain(creds)
	case authLogin:
		err2 = c.authLogin(creds)
	default: // authUser
		err2 = c.userPass(creds)
	}
	if err2 != nil {
		lr.Detail = err2.Error()
		return lr
	}
	lr.Success = true
	lr.Detail = "authenticated"

	// STAT: report mailbox drop status. Response form is "+OK <count> <size>".
	if err := c.send("STAT"); err == nil {
		if stat, err := c.readLine(); err == nil && strings.HasPrefix(stat, "+OK") {
			var n int
			var size int64
			if _, err := fmt.Sscanf(stat, "+OK %d %d", &n, &size); err == nil {
				lr.Messages = n
				lr.SizeBytes = size
			}
		}
	}

	return lr
}

// resolveAuthMethod turns authAuto into a concrete mechanism based on advertised
// capabilities: prefer USER/PASS when the server advertises USER, otherwise fall
// back to the SASL mechanisms it lists (PLAIN, then LOGIN). Explicit choices are
// returned unchanged. When nothing is advertised, USER/PASS is the safe default.
func resolveAuthMethod(want authMethod, caps []string) authMethod {
	if want != authAuto {
		return want
	}
	if capsContain(caps, "USER") {
		return authUser
	}
	if saslMechAdvertised(caps, "PLAIN") {
		return authPlain
	}
	if saslMechAdvertised(caps, "LOGIN") {
		return authLogin
	}
	return authUser
}

// userPass runs the RFC 1939 USER/PASS exchange. It returns nil on success or a
// descriptive error (unknown user, wrong password, network failure).
func (c *pop3Conn) userPass(creds *credentials) error {
	if err := c.send("USER " + creds.user); err != nil {
		return fmt.Errorf("sending USER: %v", err)
	}
	line, err := c.readLine()
	if err != nil {
		return fmt.Errorf("reading USER response: %v", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("USER rejected: %s", line)
	}
	if err := c.send("PASS " + creds.pass); err != nil {
		return fmt.Errorf("sending PASS: %v", err)
	}
	line, err = c.readLine()
	if err != nil {
		return fmt.Errorf("reading PASS response: %v", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("authentication failed: %s", line)
	}
	return nil
}

// authPlain runs SASL AUTH PLAIN (RFC 5034): a single base64 blob of
// "\0user\0pass" sent after the server's empty "+" challenge.
func (c *pop3Conn) authPlain(creds *credentials) error {
	if err := c.send("AUTH PLAIN"); err != nil {
		return fmt.Errorf("sending AUTH PLAIN: %v", err)
	}
	line, err := c.readLine()
	if err != nil {
		return fmt.Errorf("reading AUTH challenge: %v", err)
	}
	if !strings.HasPrefix(line, "+") {
		return fmt.Errorf("AUTH PLAIN rejected: %s", line)
	}
	blob := base64.StdEncoding.EncodeToString([]byte("\x00" + creds.user + "\x00" + creds.pass))
	if err := c.send(blob); err != nil {
		return fmt.Errorf("sending credentials: %v", err)
	}
	line, err = c.readLine()
	if err != nil {
		return fmt.Errorf("reading auth response: %v", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("authentication failed: %s", line)
	}
	return nil
}

// authLogin runs the legacy SASL AUTH LOGIN mechanism: username and password are
// sent as two separate base64 steps in response to the server's prompts.
func (c *pop3Conn) authLogin(creds *credentials) error {
	if err := c.send("AUTH LOGIN"); err != nil {
		return fmt.Errorf("sending AUTH LOGIN: %v", err)
	}
	// First prompt (typically base64 "Username:").
	line, err := c.readLine()
	if err != nil {
		return fmt.Errorf("reading AUTH challenge: %v", err)
	}
	if !strings.HasPrefix(line, "+") {
		return fmt.Errorf("AUTH LOGIN rejected: %s", line)
	}
	if err := c.send(base64.StdEncoding.EncodeToString([]byte(creds.user))); err != nil {
		return fmt.Errorf("sending username: %v", err)
	}
	// Second prompt (typically base64 "Password:").
	line, err = c.readLine()
	if err != nil {
		return fmt.Errorf("reading password prompt: %v", err)
	}
	if !strings.HasPrefix(line, "+") {
		return fmt.Errorf("authentication failed: %s", line)
	}
	if err := c.send(base64.StdEncoding.EncodeToString([]byte(creds.pass))); err != nil {
		return fmt.Errorf("sending password: %v", err)
	}
	line, err = c.readLine()
	if err != nil {
		return fmt.Errorf("reading auth response: %v", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("authentication failed: %s", line)
	}
	return nil
}

// saslMechAdvertised reports whether the given SASL mechanism (e.g. "PLAIN")
// appears on a CAPA "SASL ..." line.
func saslMechAdvertised(caps []string, mech string) bool {
	for _, c := range caps {
		fields := strings.Fields(c)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "SASL") {
			continue
		}
		for _, m := range fields[1:] {
			if strings.EqualFold(m, mech) {
				return true
			}
		}
	}
	return false
}

// startTLS issues STLS and, on a positive reply, wraps the underlying
// connection in TLS, replacing the reader so subsequent commands run encrypted.
func (c *pop3Conn) startTLS(serverName string, insecure bool) error {
	if err := c.send("STLS"); err != nil {
		return err
	}
	line, err := c.readLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("server refused STLS: %s", line)
	}
	tlsConn := tls.Client(c.conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure, //nolint:gosec // probing tool, cert validation is optional
	})
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	c.conn.SetDeadline(time.Time{}) // clear; per-op deadlines are set elsewhere
	c.conn = tlsConn
	c.r = bufio.NewReader(tlsConn)
	return nil
}

// capsContain reports whether a CAPA token is advertised (case-insensitive,
// matching the first whitespace-separated field of each capability line).
func capsContain(caps []string, want string) bool {
	for _, c := range caps {
		if strings.EqualFold(strings.Fields(c + " ")[0], want) {
			return true
		}
	}
	return false
}

// dial opens a TCP (or TLS) connection with the given timeout.
func dial(addr, serverName string, useTLS bool, timeout time.Duration, insecure bool) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	if !useTLS {
		return d.Dial("tcp", addr)
	}
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure, //nolint:gosec // probing tool, cert validation is optional
	}
	return tls.DialWithDialer(&d, "tcp", addr, tlsCfg)
}

// pop3Conn is a minimal POP3 line protocol helper.
type pop3Conn struct {
	conn    net.Conn
	r       *bufio.Reader
	timeout time.Duration
}

// send writes a command followed by CRLF.
func (c *pop3Conn) send(cmd string) error {
	c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	_, err := c.conn.Write([]byte(cmd + "\r\n"))
	return err
}

// readLine reads a single CRLF-terminated response line.
func (c *pop3Conn) readLine() (string, error) {
	c.conn.SetReadDeadline(time.Now().Add(c.timeout))
	line, err := c.r.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

// probe sends a command and reports whether the server recognised it, i.e.
// answered with a positive (+OK) status. A "-ERR unknown command" (or any -ERR
// implying the verb is not understood) counts as unsupported. Note that some
// -ERR responses mean "known command, wrong state/args"; we treat a response
// that is clearly about an unknown command as unsupported and everything else
// that starts with +OK as supported.
//
// It returns whether the command is supported. Because a bare "+OK" from a
// multi-line command (CAPA, UIDL, LIST, TOP) is followed by a dot-terminated
// body, the second return value indicates that the caller must drain that body
// to keep the stream in sync for the next probe.
func (c *pop3Conn) probe(cmd string) bool {
	if err := c.send(cmd); err != nil {
		return false
	}
	line, err := c.readLine()
	if err != nil {
		return false
	}
	if strings.HasPrefix(line, "+OK") {
		drainMultiline(c, cmd)
		return true
	}
	// A -ERR that names the command as unknown/unimplemented => unsupported.
	low := strings.ToLower(line)
	if strings.Contains(low, "unknown") ||
		strings.Contains(low, "not implemented") ||
		strings.Contains(low, "unimplemented") ||
		strings.Contains(low, "invalid command") ||
		strings.Contains(low, "unrecognized") ||
		strings.Contains(low, "bad command") {
		return false
	}
	// Otherwise the command is recognised but refused (e.g. needs auth, wrong
	// state, or missing argument). That still means the server implements it.
	return true
}

// drainMultiline consumes the "." terminated body that follows a successful
// (+OK) multi-line command, so the reader stays in sync for the next probe.
// Only CAPA, UIDL, LIST and TOP can produce a multi-line body, and even those
// may reply with a single line in the AUTHORIZATION state. To avoid consuming
// the *next* command's response when no body is actually present, each drain
// read uses a short deadline: a real body arrives immediately, whereas a
// missing body simply times out and leaves the stream untouched.
func drainMultiline(c *pop3Conn, cmd string) {
	verb := strings.ToUpper(strings.Fields(cmd + " ")[0])
	switch verb {
	// Commands whose +OK response may be a dot-terminated multi-line body:
	// CAPA/UIDL/LIST/TOP list data (RFC 1939/2449); AUTH with no argument
	// lists SASL mechanisms (RFC 5034).
	case "CAPA", "UIDL", "LIST", "TOP", "AUTH":
	default:
		return // single-line command; nothing to drain
	}
	for {
		c.conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		line, err := c.r.ReadString('\n')
		if err != nil {
			return // timed out or closed: no (further) body present
		}
		if strings.TrimRight(line, "\r\n") == "." {
			return
		}
	}
}

// queryCapa runs CAPA and returns the advertised capability tokens.
func (c *pop3Conn) queryCapa() []string {
	if err := c.send("CAPA"); err != nil {
		return nil
	}
	first, err := c.readLine()
	if err != nil || !strings.HasPrefix(first, "+OK") {
		return nil // server does not implement CAPA
	}
	var caps []string
	for {
		line, err := c.readLine()
		if err != nil || line == "." {
			break
		}
		caps = append(caps, line)
	}
	return caps
}

// printReport renders a human-friendly summary.
func printReport(rep report) {
	fmt.Printf("POP3 probe for %s\n", rep.Host)
	fmt.Println(strings.Repeat("=", 60))

	for _, r := range rep.Results {
		scheme := "plaintext"
		if r.TLS {
			scheme = "implicit TLS"
		}
		fmt.Printf("\nPort %d (%s)\n", r.Port, scheme)
		fmt.Println(strings.Repeat("-", 40))

		if !r.Open {
			fmt.Printf("  closed / unreachable: %s\n", r.Error)
			continue
		}
		if !r.IsPOP3 {
			fmt.Printf("  open, but not POP3: %s\n", r.Error)
			if r.Banner != "" {
				fmt.Printf("  banner: %q\n", r.Banner)
			}
			continue
		}

		fmt.Printf("  POP3 server detected\n")
		fmt.Printf("  banner : %s\n", r.Banner)

		if len(r.Capabilities) > 0 {
			fmt.Printf("  CAPA   : %s\n", strings.Join(r.Capabilities, ", "))
		} else {
			fmt.Printf("  CAPA   : (not advertised)\n")
		}

		sup := append([]string(nil), r.Supported...)
		sort.Strings(sup)
		fmt.Printf("  supported commands : %s\n", strings.Join(sup, ", "))

		unsup := append([]string(nil), r.Unsupported...)
		sort.Strings(unsup)
		if len(unsup) > 0 {
			fmt.Printf("  rejected commands  : %s\n", strings.Join(unsup, ", "))
		}

		if r.Login != nil {
			l := r.Login
			switch {
			case l.Success:
				via := "plaintext"
				if r.TLS {
					via = "implicit TLS"
				}
				if l.UpgradedTLS {
					via = "STLS (upgraded to TLS)"
				}
				fmt.Printf("  login  : SUCCESS via %s (over %s)\n", l.Method, via)
				fmt.Printf("  mailbox: %d message(s), %d bytes\n", l.Messages, l.SizeBytes)
			default:
				if l.Method != "" {
					fmt.Printf("  login  : FAILED via %s — %s\n", l.Method, l.Detail)
				} else {
					fmt.Printf("  login  : FAILED — %s\n", l.Detail)
				}
			}
		}
	}
}
