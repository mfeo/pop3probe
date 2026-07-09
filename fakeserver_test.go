package main

import (
	"bufio"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"
)

// startFakePOP3 launches a minimal POP3 server on a random port that answers a
// fixed set of commands, so we can verify the prober end to end.
func startFakePOP3(t *testing.T) (host string, port int) {
	return startFakePOP3Opts(t, fakeOpts{advertiseSTLS: true, advertiseUSER: true, saslMechs: "PLAIN LOGIN"})
}

// startFakePOP3Opts is startFakePOP3 with configurable server behaviour.
func startFakePOP3Opts(t *testing.T, opts fakeOpts) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeWith(conn, opts)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

// fakeOpts tunes the behaviour of the fake POP3 server for a given test.
type fakeOpts struct {
	wantUser      string // if set, USER/AUTH must match to be accepted
	wantPass      string // if set, PASS/AUTH must match to authenticate
	advertiseSTLS bool   // include STLS in CAPA and accept it (no real TLS)
	advertiseUSER bool   // include USER in CAPA (governs auto mechanism choice)
	saslMechs     string // e.g. "PLAIN LOGIN"; advertised as "SASL <mechs>" and accepted
}

func serveFake(conn net.Conn) {
	serveFakeWith(conn, fakeOpts{advertiseSTLS: true, advertiseUSER: true, saslMechs: "PLAIN LOGIN"})
}

func serveFakeWith(conn net.Conn, opts fakeOpts) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	w := func(s string) { conn.Write([]byte(s + "\r\n")) }

	var lastUser string // remembered between USER and PASS
	authed := false

	w("+OK Fake POP3 ready <1234@fake>")
	for {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "CAPA":
			w("+OK Capability list follows")
			w("TOP")
			if opts.advertiseUSER {
				w("USER")
			}
			w("UIDL")
			if opts.advertiseSTLS {
				w("STLS")
			}
			if opts.saslMechs != "" {
				w("SASL " + opts.saslMechs)
			}
			w(".")
		case "UIDL", "TOP", "LIST":
			// Known commands, but require an authenticated session first.
			w("-ERR command is not valid in this state")
		case "STAT":
			if authed {
				w("+OK 3 320")
			} else {
				w("-ERR command is not valid in this state")
			}
		case "STLS":
			if opts.advertiseSTLS {
				w("+OK Begin TLS negotiation")
			} else {
				w("-ERR unknown command")
			}
		case "USER":
			lastUser = ""
			if len(fields) > 1 {
				lastUser = fields[1]
			}
			w("+OK")
		case "PASS":
			gotPass := ""
			if len(fields) > 1 {
				gotPass = fields[1]
			}
			userOK := opts.wantUser == "" || lastUser == opts.wantUser
			passOK := opts.wantPass == "" || gotPass == opts.wantPass
			if userOK && passOK {
				authed = true
				w("+OK logged in")
			} else {
				w("-ERR authentication failed")
			}
		case "RSET", "NOOP":
			w("+OK")
		case "AUTH":
			// Drive the SASL exchange for PLAIN and LOGIN; a bare AUTH lists
			// mechanisms. readCont reads one client continuation line.
			readCont := func() (string, bool) {
				conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				l, err := r.ReadString('\n')
				if err != nil {
					return "", false
				}
				return strings.TrimSpace(l), true
			}
			mech := ""
			if len(fields) > 1 {
				mech = strings.ToUpper(fields[1])
			}
			switch mech {
			case "PLAIN":
				w("+ ") // empty challenge
				resp, ok := readCont()
				if !ok {
					return
				}
				gotUser, gotPass := decodePlain(resp)
				if authMatches(opts, gotUser, gotPass) {
					authed = true
					w("+OK logged in")
				} else {
					w("-ERR authentication failed")
				}
			case "LOGIN":
				w("+ " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				uResp, ok := readCont()
				if !ok {
					return
				}
				w("+ " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				pResp, ok := readCont()
				if !ok {
					return
				}
				gotUser := b64decode(uResp)
				gotPass := b64decode(pResp)
				if authMatches(opts, gotUser, gotPass) {
					authed = true
					w("+OK logged in")
				} else {
					w("-ERR authentication failed")
				}
			default:
				// List advertised mechanisms.
				w("+OK")
				if opts.saslMechs != "" {
					for _, m := range strings.Fields(opts.saslMechs) {
						w(m)
					}
				}
				w(".")
			}
		case "APOP":
			w("-ERR authentication failed") // known command, refused
		case "QUIT":
			w("+OK bye")
			return
		default:
			w("-ERR unknown command")
		}
	}
}

func TestProbePortAgainstFakeServer(t *testing.T) {
	host, port := startFakePOP3(t)

	res := probePort(host, port, false, 3*time.Second, true, nil)

	if !res.Open {
		t.Fatalf("expected port open, error=%q", res.Error)
	}
	if !res.IsPOP3 {
		t.Fatalf("expected POP3 detection, banner=%q", res.Banner)
	}
	if !strings.HasPrefix(res.Banner, "+OK") {
		t.Errorf("unexpected banner: %q", res.Banner)
	}

	wantCaps := []string{"TOP", "USER", "UIDL", "STLS", "SASL PLAIN LOGIN"}
	if strings.Join(res.Capabilities, "|") != strings.Join(wantCaps, "|") {
		t.Errorf("CAPA mismatch:\n got  %v\n want %v", res.Capabilities, wantCaps)
	}

	// Commands the fake server recognises (either +OK or a non-"unknown" -ERR).
	mustSupport := []string{"CAPA", "UIDL", "TOP", "APOP", "STLS", "AUTH", "USER", "STAT", "LIST", "RSET", "NOOP"}
	for _, cmd := range mustSupport {
		if !contains(res.Supported, cmd) {
			t.Errorf("expected %s to be reported as supported; supported=%v", cmd, res.Supported)
		}
	}

	// UTF8 is not implemented by the fake server -> unknown command -> unsupported.
	if !contains(res.Unsupported, "UTF8") {
		t.Errorf("expected UTF8 unsupported; unsupported=%v", res.Unsupported)
	}
}

// TestLoginSuccess drives a full USER/PASS login against a server that does not
// advertise STLS, so the login stays plaintext (no real TLS handshake needed),
// and checks that STAT results are captured.
func TestLoginSuccess(t *testing.T) {
	host, port := startFakePOP3Opts(t, fakeOpts{advertiseUSER: true, wantUser: "alice", wantPass: "s3cret"})

	res := probePort(host, port, false, 3*time.Second, true, &credentials{user: "alice", pass: "s3cret"})

	if res.Login == nil {
		t.Fatal("expected a login result")
	}
	if !res.Login.Success {
		t.Fatalf("expected login success, got detail=%q", res.Login.Detail)
	}
	if res.Login.Method != "USER/PASS" {
		t.Errorf("expected auto to pick USER/PASS, got %q", res.Login.Method)
	}
	if res.Login.UpgradedTLS {
		t.Error("did not expect STLS upgrade (server does not advertise STLS)")
	}
	if res.Login.Messages != 3 || res.Login.SizeBytes != 320 {
		t.Errorf("STAT mismatch: got %d msgs / %d bytes, want 3 / 320",
			res.Login.Messages, res.Login.SizeBytes)
	}
}

// TestLoginSASLPlain forces AUTH PLAIN and checks the base64 credential exchange
// authenticates and captures STAT.
func TestLoginSASLPlain(t *testing.T) {
	host, port := startFakePOP3Opts(t, fakeOpts{saslMechs: "PLAIN LOGIN", wantUser: "alice", wantPass: "s3cret"})

	res := probePort(host, port, false, 3*time.Second, true,
		&credentials{user: "alice", pass: "s3cret", method: authPlain})

	if res.Login == nil || !res.Login.Success {
		t.Fatalf("expected AUTH PLAIN success, got %+v", res.Login)
	}
	if res.Login.Method != "AUTH PLAIN" {
		t.Errorf("expected method AUTH PLAIN, got %q", res.Login.Method)
	}
	if res.Login.Messages != 3 {
		t.Errorf("expected STAT after PLAIN login, got %d messages", res.Login.Messages)
	}
}

// TestLoginSASLLogin forces AUTH LOGIN (two-step base64) and checks it works.
func TestLoginSASLLogin(t *testing.T) {
	host, port := startFakePOP3Opts(t, fakeOpts{saslMechs: "PLAIN LOGIN", wantUser: "alice", wantPass: "s3cret"})

	res := probePort(host, port, false, 3*time.Second, true,
		&credentials{user: "alice", pass: "s3cret", method: authLogin})

	if res.Login == nil || !res.Login.Success {
		t.Fatalf("expected AUTH LOGIN success, got %+v", res.Login)
	}
	if res.Login.Method != "AUTH LOGIN" {
		t.Errorf("expected method AUTH LOGIN, got %q", res.Login.Method)
	}
}

// TestLoginAutoSelectsSASL verifies auto-mode picks a SASL mechanism when the
// server does not advertise USER but does advertise SASL PLAIN.
func TestLoginAutoSelectsSASL(t *testing.T) {
	host, port := startFakePOP3Opts(t, fakeOpts{saslMechs: "PLAIN", wantUser: "alice", wantPass: "s3cret"})

	res := probePort(host, port, false, 3*time.Second, true,
		&credentials{user: "alice", pass: "s3cret", method: authAuto})

	if res.Login == nil || !res.Login.Success {
		t.Fatalf("expected auto login success, got %+v", res.Login)
	}
	if res.Login.Method != "AUTH PLAIN" {
		t.Errorf("expected auto to pick AUTH PLAIN (no USER advertised), got %q", res.Login.Method)
	}
}

// TestSASLWrongPassword confirms a bad password over AUTH PLAIN is a clean
// failure, not success.
func TestSASLWrongPassword(t *testing.T) {
	host, port := startFakePOP3Opts(t, fakeOpts{saslMechs: "PLAIN", wantUser: "alice", wantPass: "s3cret"})

	res := probePort(host, port, false, 3*time.Second, true,
		&credentials{user: "alice", pass: "nope", method: authPlain})

	if res.Login == nil {
		t.Fatal("expected a login result")
	}
	if res.Login.Success {
		t.Fatal("expected AUTH PLAIN to fail with wrong password")
	}
}

// TestLoginFailure checks that a wrong password is reported as a failed login
// rather than a success or an error.
func TestLoginFailure(t *testing.T) {
	host, port := startFakePOP3Opts(t, fakeOpts{advertiseUSER: true, wantUser: "alice", wantPass: "s3cret"})

	res := probePort(host, port, false, 3*time.Second, true, &credentials{user: "alice", pass: "wrong"})

	if res.Login == nil {
		t.Fatal("expected a login result")
	}
	if res.Login.Success {
		t.Fatal("expected login to fail with a wrong password")
	}
	if !strings.Contains(res.Login.Detail, "authentication failed") {
		t.Errorf("expected failure detail to mention authentication, got %q", res.Login.Detail)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts(" 110, 995 ,110, 1100 ")
	if err != nil {
		t.Fatalf("parsePorts: %v", err)
	}
	want := []int{110, 995, 1100} // dedup + trim
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}

	if _, err := parsePorts("abc"); err == nil {
		t.Error("expected error for non-numeric port")
	}
	if _, err := parsePorts("70000"); err == nil {
		t.Error("expected error for out-of-range port")
	}
}

func TestParseAuthMethod(t *testing.T) {
	cases := map[string]authMethod{
		"":      authAuto,
		"auto":  authAuto,
		"USER":  authUser,
		"plain": authPlain,
		"Login": authLogin,
	}
	for in, want := range cases {
		got, err := parseAuthMethod(in)
		if err != nil {
			t.Errorf("parseAuthMethod(%q): unexpected error %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseAuthMethod(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := parseAuthMethod("cram-md5"); err == nil {
		t.Error("expected error for unsupported mechanism")
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// b64decode decodes a base64 string, returning "" on error.
func b64decode(s string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return string(b)
}

// decodePlain unpacks a SASL PLAIN blob ("[authzid]\0authcid\0passwd").
func decodePlain(s string) (user, pass string) {
	parts := strings.Split(b64decode(s), "\x00")
	if len(parts) == 3 {
		return parts[1], parts[2]
	}
	return "", ""
}

// authMatches reports whether the supplied credentials satisfy opts.
func authMatches(opts fakeOpts, user, pass string) bool {
	userOK := opts.wantUser == "" || user == opts.wantUser
	passOK := opts.wantPass == "" || pass == opts.wantPass
	return userOK && passOK
}
