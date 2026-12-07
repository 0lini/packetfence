package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inverse-inc/go-utils/log"
	"github.com/inverse-inc/packetfence/go/config/pfcrypt"
	"github.com/inverse-inc/packetfence/go/pfconfigdriver"
	"github.com/inverse-inc/packetfence/go/tacacs"
)

const testSecret = "testing123"

type fakeBackend struct {
	mu      sync.Mutex
	err     error
	logins  []LoginRequest
	lookups int
}

// Users: alice/alicepw -> admin, bob/bobpw -> operator, carol/carolpw needs
// the code 123456 -> admin, dave/davepw has no profile, erin -> missing profile
func (b *fakeBackend) Login(ctx context.Context, req *LoginRequest) (*Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.logins = append(b.logins, *req)
	if b.err != nil {
		return nil, b.err
	}
	switch {
	case req.Username == "alice" && req.Password == "alicepw":
		return &Result{Status: StatusPass, Profile: "admin"}, nil
	case req.Username == "bob" && req.Password == "bobpw":
		return &Result{Status: StatusPass, Profile: "operator"}, nil
	case req.Username == "carol" && req.Password == "carolpw":
		if req.OTP == "" {
			return &Result{Status: StatusOTPRequired, Prompt: "Code: "}, nil
		}
		if req.OTP == "123456" {
			return &Result{Status: StatusPass, Profile: "admin"}, nil
		}
		return &Result{Status: StatusFail, Reason: "bad code"}, nil
	case req.Username == "erin" && req.Password == "erinpw":
		return &Result{Status: StatusPass, Profile: "missing"}, nil
	}
	return &Result{Status: StatusFail, Reason: "bad credentials"}, nil
}

func (b *fakeBackend) Lookup(ctx context.Context, username, switchID string) (*Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lookups++
	if b.err != nil {
		return nil, b.err
	}
	switch username {
	case "alice", "carol":
		return &Result{Status: StatusPass, Profile: "admin"}, nil
	case "bob":
		return &Result{Status: StatusPass, Profile: "operator"}, nil
	}
	return &Result{Status: StatusFail, Reason: "no rule matched"}, nil
}

type fakeAudit struct {
	mu      sync.Mutex
	records []AuditRecord
}

func (a *fakeAudit) Record(r *AuditRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.records = append(a.records, *r)
}

func (a *fakeAudit) last(t *testing.T) AuditRecord {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.records) == 0 {
		t.Fatal("no audit record")
	}
	return a.records[len(a.records)-1]
}

type testEnv struct {
	server  *Server
	backend *fakeBackend
	audit   *fakeAudit
	addr    string
	tlsAddr string
	tlsConf *tls.Config
}

func testSnapshot(clients ...pfconfigdriver.TacacsClient) *Snapshot {
	ctx := log.LoggerNewContext(context.Background())
	return NewSnapshot(ctx, clients, map[string]pfconfigdriver.TacacsProfile{
		"admin": {PrivilegeLevel: 15, DefaultAction: "permit", Attributes: []string{"idletime*10", "[junos-exec] local-user-name=super"}},
		"operator": {PrivilegeLevel: 1, DefaultAction: "deny", Commands: []string{
			"deny show running-config.*", "permit show .*", "permit ping \\S+", "permit exit"}},
		"broken": {PrivilegeLevel: 15, DefaultAction: "permit", Commands: []string{"permit ("}},
	})
}

func newTestEnv(t *testing.T, withTLS bool) *testEnv {
	t.Helper()
	ctx := log.LoggerNewContext(context.Background())
	ctx = log.LoggerSetLevel(ctx, "ERROR")
	settings := DefaultSettings()
	settings.LoginTimeout = 2 * time.Second
	settings.IdleTimeout = 2 * time.Second
	env := &testEnv{backend: &fakeBackend{}, audit: &fakeAudit{}}
	env.server = NewServer(ctx, settings, env.backend, env.audit)
	env.server.SetSnapshot(testSnapshot(pfconfigdriver.TacacsClient{ID: "127.0.0.1", Secret: pfcrypt.CryptString(testSecret)}))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	env.addr = l.Addr().String()
	go env.server.Serve(l, false)

	if withTLS {
		cert, pool := testCertificate(t)
		tl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		env.tlsAddr = tl.Addr().String()
		env.tlsConf = &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
		go env.server.Serve(tl, true)
	}
	t.Cleanup(env.server.Shutdown)
	return env
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// testClient is a minimal TACACS+ client
type testClient struct {
	t      *testing.T
	nc     net.Conn
	secret []byte
	flags  uint8
	nextID uint32
}

func dial(t *testing.T, addr string) *testClient {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	return &testClient{t: t, nc: nc, secret: []byte(testSecret), nextID: 1000}
}

type clientSession struct {
	c     *testClient
	id    uint32
	typ   uint8
	minor uint8
	seq   uint8
}

func (c *testClient) session(typ, minor uint8) *clientSession {
	c.nextID++
	return &clientSession{c: c, id: c.nextID, typ: typ, minor: minor}
}

func (s *clientSession) send(body []byte, err error) {
	s.c.t.Helper()
	if err != nil {
		s.c.t.Fatal(err)
	}
	s.seq++
	p := &tacacs.Packet{Header: tacacs.Header{Version: tacacs.MakeVersion(s.minor), Type: s.typ, SeqNo: s.seq, Flags: s.c.flags, SessionID: s.id}, Body: body}
	if err := tacacs.WritePacket(s.c.nc, p, s.c.secret); err != nil {
		s.c.t.Fatal(err)
	}
}

func (s *clientSession) read() (*tacacs.Packet, error) {
	s.c.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	p, err := tacacs.ReadPacket(s.c.nc, s.c.secret, 0)
	if err != nil {
		return nil, err
	}
	s.seq = p.Header.SeqNo
	return p, nil
}

func (s *clientSession) recv() *tacacs.Packet {
	s.c.t.Helper()
	p, err := s.read()
	if err != nil {
		s.c.t.Fatalf("reading the reply: %v", err)
	}
	if p.Header.SessionID != s.id || p.Header.Type != s.typ || p.Header.SeqNo%2 != 0 {
		s.c.t.Fatalf("unexpected reply header %+v", p.Header)
	}
	return p
}

func (s *clientSession) authenReply() *tacacs.AuthenReply {
	s.c.t.Helper()
	r, err := tacacs.ParseAuthenReply(s.recv().Body)
	if err != nil {
		s.c.t.Fatal(err)
	}
	return r
}

func (c *testClient) pap(user, password string) *tacacs.AuthenReply {
	c.t.Helper()
	s := c.session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, PrivLvl: 1, AuthenType: tacacs.AuthenTypePAP,
		AuthenService: tacacs.AuthenServiceLogin, User: user, Port: "vty0", RemAddr: "192.0.2.10", Data: []byte(password)}).Marshal())
	return s.authenReply()
}

func (c *testClient) author(user string, args ...string) *tacacs.AuthorReply {
	c.t.Helper()
	s := c.session(tacacs.TypeAuthor, 0)
	s.send((&tacacs.AuthorRequest{AuthenMethod: tacacs.AuthenMethodTacacsPlus, PrivLvl: 1, AuthenType: tacacs.AuthenTypeASCII,
		AuthenService: tacacs.AuthenServiceLogin, User: user, Port: "vty0", RemAddr: "192.0.2.10", Args: args}).Marshal())
	r, err := tacacs.ParseAuthorReply(s.recv().Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return r
}

func (c *testClient) expectClosed() {
	c.t.Helper()
	c.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.nc.Read(make([]byte, 1)); err == nil {
		c.t.Fatal("expected the server to close the connection")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		c.t.Fatal("the server kept the connection open")
	}
}

func TestPAPLogin(t *testing.T) {
	env := newTestEnv(t, false)
	if r := dial(t, env.addr).pap("alice", "alicepw"); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("expected PASS, got %#x %q", r.Status, r.ServerMsg)
	}
	rec := env.audit.last(t)
	if rec.Type != AuditAuthentication || rec.Action != "login" || rec.Result != "pass" || rec.User != "alice" || rec.Profile != "admin" ||
		rec.SwitchID != "127.0.0.1" || rec.RemAddr != "192.0.2.10" || rec.Port != "vty0" {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	if got := env.backend.logins[0]; got.Interactive || got.SwitchID != "127.0.0.1" || got.SwitchIP != "127.0.0.1" {
		t.Fatalf("unexpected login request %+v", got)
	}

	c := dial(t, env.addr)
	if r := c.pap("alice", "wrong"); r.Status != tacacs.AuthenStatusFail || r.ServerMsg != msgAuthFailed {
		t.Fatalf("expected FAIL, got %#x %q", r.Status, r.ServerMsg)
	}
	if rec := env.audit.last(t); rec.Result != "fail" || rec.Reason != "bad credentials" {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	// Without single connection mode the connection is closed after the session
	c.expectClosed()

	// A code can't be asked with PAP
	if r := dial(t, env.addr).pap("carol", "carolpw"); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("expected FAIL, got %#x", r.Status)
	}
	// A user whose profile doesn't exist is refused
	if r := dial(t, env.addr).pap("erin", "erinpw"); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("expected FAIL, got %#x", r.Status)
	}
}

func TestBackendErrorIsReportedAsError(t *testing.T) {
	env := newTestEnv(t, false)
	env.backend.err = errors.New("api down")
	if r := dial(t, env.addr).pap("alice", "alicepw"); r.Status != tacacs.AuthenStatusError {
		t.Fatalf("expected ERROR, got %#x", r.Status)
	}
	if r := dial(t, env.addr).author("alice", "service=shell", "cmd="); r.Status != tacacs.AuthorStatusError {
		t.Fatalf("expected ERROR, got %#x", r.Status)
	}
}

func asciiStart(user string, service, privLvl uint8) ([]byte, error) {
	return (&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, PrivLvl: privLvl, AuthenType: tacacs.AuthenTypeASCII,
		AuthenService: service, User: user, Port: "vty1", RemAddr: "192.0.2.11"}).Marshal()
}

func cont(msg string) ([]byte, error) { return (&tacacs.AuthenContinue{UserMsg: msg}).Marshal() }

func TestASCIILogin(t *testing.T) {
	env := newTestEnv(t, false)
	s := dial(t, env.addr).session(tacacs.TypeAuthen, 0)
	s.send(asciiStart("", tacacs.AuthenServiceLogin, 1))
	if r := s.authenReply(); r.Status != tacacs.AuthenStatusGetUser || r.ServerMsg != promptUsername {
		t.Fatalf("expected GETUSER, got %+v", r)
	}
	s.send(cont("bob"))
	if r := s.authenReply(); r.Status != tacacs.AuthenStatusGetPass || r.Flags&tacacs.AuthenReplyFlagNoEcho == 0 {
		t.Fatalf("expected GETPASS without echo, got %+v", r)
	}
	s.send(cont("bobpw"))
	if r := s.authenReply(); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("expected PASS, got %+v", r)
	}
	if rec := env.audit.last(t); rec.User != "bob" || rec.Profile != "operator" || rec.Result != "pass" {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	if got := env.backend.logins[0]; !got.Interactive || got.Username != "bob" {
		t.Fatalf("unexpected login request %+v", got)
	}
}

func TestASCIILoginWithOTP(t *testing.T) {
	env := newTestEnv(t, false)
	for code, want := range map[string]uint8{"123456": tacacs.AuthenStatusPass, "000000": tacacs.AuthenStatusFail} {
		s := dial(t, env.addr).session(tacacs.TypeAuthen, 0)
		s.send(asciiStart("carol", tacacs.AuthenServiceLogin, 1))
		if r := s.authenReply(); r.Status != tacacs.AuthenStatusGetPass {
			t.Fatalf("expected GETPASS, got %+v", r)
		}
		s.send(cont("carolpw"))
		if r := s.authenReply(); r.Status != tacacs.AuthenStatusGetData || r.ServerMsg != "Code: " {
			t.Fatalf("expected GETDATA, got %+v", r)
		}
		s.send(cont(code))
		if r := s.authenReply(); r.Status != want {
			t.Fatalf("code %s: expected %#x, got %+v", code, want, r)
		}
	}
}

func TestASCIIAbort(t *testing.T) {
	env := newTestEnv(t, false)
	c := dial(t, env.addr)
	s := c.session(tacacs.TypeAuthen, 0)
	s.send(asciiStart("alice", tacacs.AuthenServiceLogin, 1))
	s.authenReply()
	s.send((&tacacs.AuthenContinue{Flags: tacacs.AuthenContinueFlagAbort}).Marshal())
	c.expectClosed()
	if len(env.backend.logins) != 0 {
		t.Fatal("the backend must not be called after an abort")
	}
}

func TestEnable(t *testing.T) {
	env := newTestEnv(t, false)
	enable := func(user, password string, lvl uint8) uint8 {
		s := dial(t, env.addr).session(tacacs.TypeAuthen, 0)
		s.send(asciiStart(user, tacacs.AuthenServiceEnable, lvl))
		r := s.authenReply()
		if r.Status != tacacs.AuthenStatusGetPass {
			return r.Status
		}
		s.send(cont(password))
		return s.authenReply().Status
	}
	if got := enable("alice", "alicepw", 15); got != tacacs.AuthenStatusPass {
		t.Fatalf("alice must be able to enable at 15, got %#x", got)
	}
	if rec := env.audit.last(t); rec.Action != "enable" || rec.PrivLvl != 15 {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	if got := enable("bob", "bobpw", 15); got != tacacs.AuthenStatusFail {
		t.Fatalf("bob must not be able to enable at 15, got %#x", got)
	}
	if got := enable("bob", "bobpw", 1); got != tacacs.AuthenStatusPass {
		t.Fatalf("bob must be able to enable at 1, got %#x", got)
	}
	if got := enable("$enab15$", "x", 15); got != tacacs.AuthenStatusFail {
		t.Fatalf("enable without a username must fail, got %#x", got)
	}
}

func TestUnsupportedAuthentication(t *testing.T) {
	env := newTestEnv(t, false)
	s := dial(t, env.addr).session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, AuthenType: tacacs.AuthenTypeCHAP, AuthenService: tacacs.AuthenServiceLogin,
		User: "alice", Data: []byte("0123456789abcdef0123456789abcdef0")}).Marshal())
	if r := s.authenReply(); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("CHAP must fail, got %+v", r)
	}
	s = dial(t, env.addr).session(tacacs.TypeAuthen, 0)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionChpass, AuthenType: tacacs.AuthenTypeASCII, AuthenService: tacacs.AuthenServiceLogin, User: "alice"}).Marshal())
	if r := s.authenReply(); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("CHPASS must fail, got %+v", r)
	}
	if len(env.backend.logins) != 0 {
		t.Fatal("the backend must not be called")
	}
}

func TestAuthorization(t *testing.T) {
	env := newTestEnv(t, false)

	// Session authorization, the profile comes from a backend lookup
	r := dial(t, env.addr).author("alice", "service=shell", "cmd=")
	if r.Status != tacacs.AuthorStatusPassAdd || !reflect.DeepEqual(r.Args, []string{"priv-lvl=15", "idletime*10"}) {
		t.Fatalf("unexpected shell authorization %+v", r)
	}
	if rec := env.audit.last(t); rec.Type != AuditAuthorization || rec.Action != "session" || rec.Result != "pass" || rec.Profile != "admin" || rec.Service != "shell" {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	r = dial(t, env.addr).author("alice", "service=junos-exec")
	if r.Status != tacacs.AuthorStatusPassAdd || !reflect.DeepEqual(r.Args, []string{"idletime*10", "local-user-name=super"}) {
		t.Fatalf("unexpected junos authorization %+v", r)
	}
	if env.backend.lookups != 1 {
		t.Fatalf("the profile must be cached, %d lookups", env.backend.lookups)
	}

	cases := []struct {
		user   string
		args   []string
		status uint8
	}{
		{"alice", []string{"service=shell", "cmd=reload", "cmd-arg=<cr>"}, tacacs.AuthorStatusPassAdd},
		{"bob", []string{"service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"}, tacacs.AuthorStatusPassAdd},
		{"bob", []string{"service=shell", "cmd=show", "cmd-arg=running-config", "cmd-arg=<cr>"}, tacacs.AuthorStatusFail},
		{"bob", []string{"service=shell", "cmd=ping", "cmd-arg=192.0.2.1", "cmd-arg=<cr>"}, tacacs.AuthorStatusPassAdd},
		{"bob", []string{"service=shell", "cmd=ping", "cmd-arg=192.0.2.1", "cmd-arg=repeat", "cmd-arg=1000"}, tacacs.AuthorStatusFail},
		{"bob", []string{"service=shell", "cmd=configure", "cmd-arg=terminal", "cmd-arg=<cr>"}, tacacs.AuthorStatusFail},
		{"bob", []string{"service=shell", "cmd=exit"}, tacacs.AuthorStatusPassAdd},
		{"bob", []string{"service=shell", "cmd=exit-not"}, tacacs.AuthorStatusFail},
		{"dave", []string{"service=shell", "cmd="}, tacacs.AuthorStatusFail},
		{"", []string{"service=shell", "cmd="}, tacacs.AuthorStatusFail},
	}
	for _, c := range cases {
		if r := dial(t, env.addr).author(c.user, c.args...); r.Status != c.status {
			t.Errorf("%s %v: expected %#x, got %#x", c.user, c.args, c.status, r.Status)
		}
	}
	rec := env.audit.records[4]
	if rec.Action != "command" || rec.Command != "show running-config" || rec.Result != "fail" || rec.Reason != "deny show running-config.*" || rec.Profile != "operator" {
		t.Fatalf("unexpected audit record %+v", rec)
	}

	// A login primes the cache, no lookup is needed afterwards
	env.server.authz.Flush()
	before := env.backend.lookups
	dial(t, env.addr).pap("bob", "bobpw")
	if r := dial(t, env.addr).author("bob", "service=shell", "cmd="); r.Status != tacacs.AuthorStatusPassAdd || !reflect.DeepEqual(r.Args, []string{"priv-lvl=1"}) {
		t.Fatalf("unexpected shell authorization %+v", r)
	}
	if env.backend.lookups != before {
		t.Fatal("a lookup was done after a login")
	}
}

func TestBrokenProfileDeniesEverything(t *testing.T) {
	p := testSnapshot().Profiles["broken"]
	if p.Broken == nil {
		t.Fatal("the profile must be broken")
	}
	if ok, _ := p.AuthorizeCommand("show version"); ok {
		t.Fatal("a broken profile must deny the commands")
	}
}

func TestAccounting(t *testing.T) {
	env := newTestEnv(t, false)
	acct := func(flags uint8, args ...string) *tacacs.AcctReply {
		s := dial(t, env.addr).session(tacacs.TypeAcct, 0)
		s.send((&tacacs.AcctRequest{Flags: flags, AuthenMethod: tacacs.AuthenMethodTacacsPlus, PrivLvl: 1, AuthenType: tacacs.AuthenTypeASCII,
			AuthenService: tacacs.AuthenServiceLogin, User: "bob", Port: "vty0", RemAddr: "192.0.2.10", Args: args}).Marshal())
		r, err := tacacs.ParseAcctReply(s.recv().Body)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := acct(tacacs.AcctFlagStop, "task_id=42", "service=shell", "priv-lvl=15", "cmd=show version <cr>"); r.Status != tacacs.AcctStatusSuccess {
		t.Fatalf("expected SUCCESS, got %+v", r)
	}
	rec := env.audit.last(t)
	if rec.Type != AuditAccounting || rec.Action != "stop" || rec.Result != "logged" || rec.TaskID != "42" || rec.Command != "show version" ||
		rec.PrivLvl != 15 || rec.User != "bob" || len(rec.Args) != 4 {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	if r := acct(tacacs.AcctFlagStart, "task_id=43", "service=shell"); r.Status != tacacs.AcctStatusSuccess {
		t.Fatalf("expected SUCCESS, got %+v", r)
	}
	if rec := env.audit.last(t); rec.Action != "start" || rec.Command != "" {
		t.Fatalf("unexpected audit record %+v", rec)
	}
	if r := acct(tacacs.AcctFlagStart | tacacs.AcctFlagStop); r.Status != tacacs.AcctStatusError {
		t.Fatalf("expected ERROR on invalid flags, got %+v", r)
	}
}

func TestSingleConnect(t *testing.T) {
	env := newTestEnv(t, false)
	c := dial(t, env.addr)
	c.flags = tacacs.FlagSingleConnect

	s := c.session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, AuthenType: tacacs.AuthenTypePAP, AuthenService: tacacs.AuthenServiceLogin,
		User: "alice", Data: []byte("alicepw")}).Marshal())
	p := s.recv()
	if !p.Header.SingleConnect() {
		t.Fatal("the server must acknowledge single connection mode")
	}
	for i := 0; i < 5; i++ {
		if r := c.author("alice", "service=shell", "cmd=show", "cmd-arg=clock"); r.Status != tacacs.AuthorStatusPassAdd {
			t.Fatalf("request %d failed: %+v", i, r)
		}
	}

	// Two sessions interleaved on the connection
	a1 := c.session(tacacs.TypeAuthen, 0)
	a1.send(asciiStart("bob", tacacs.AuthenServiceLogin, 1))
	if r := a1.authenReply(); r.Status != tacacs.AuthenStatusGetPass {
		t.Fatalf("expected GETPASS, got %+v", r)
	}
	if r := c.author("alice", "service=shell", "cmd="); r.Status != tacacs.AuthorStatusPassAdd {
		t.Fatalf("interleaved authorization failed: %+v", r)
	}
	a1.send(cont("bobpw"))
	if r := a1.authenReply(); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("expected PASS, got %+v", r)
	}
}

func TestConnectionsAreRefused(t *testing.T) {
	env := newTestEnv(t, false)

	// Wrong secret: the body can't be decoded, the connection is closed
	c := dial(t, env.addr)
	c.secret = []byte("not the secret")
	s := c.session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, AuthenType: tacacs.AuthenTypePAP, AuthenService: tacacs.AuthenServiceLogin,
		User: "alice", Port: "vty0", RemAddr: "192.0.2.10", Data: []byte("alicepw")}).Marshal())
	c.expectClosed()

	// Unencrypted packets are refused without TLS
	c = dial(t, env.addr)
	c.flags = tacacs.FlagUnencrypted
	s = c.session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, AuthenType: tacacs.AuthenTypePAP, AuthenService: tacacs.AuthenServiceLogin,
		User: "alice", Data: []byte("alicepw")}).Marshal())
	c.expectClosed()

	// A session can't start in the middle
	c = dial(t, env.addr)
	s = c.session(tacacs.TypeAuthen, 0)
	s.seq = 2
	s.send(cont("alicepw"))
	c.expectClosed()

	// A second session needs single connection mode
	c = dial(t, env.addr)
	s = c.session(tacacs.TypeAuthen, 0)
	s.send(asciiStart("alice", tacacs.AuthenServiceLogin, 1))
	s.authenReply()
	s2 := c.session(tacacs.TypeAuthor, 0)
	s2.send((&tacacs.AuthorRequest{User: "alice", Args: []string{"service=shell", "cmd="}}).Marshal())
	c.expectClosed()

	if len(env.backend.logins) != 0 {
		t.Fatal("the backend must not be called")
	}

	// Unknown devices are refused, as well as the ones without a secret
	env.server.SetSnapshot(testSnapshot(pfconfigdriver.TacacsClient{ID: "192.0.2.0/24", Secret: pfcrypt.CryptString(testSecret)}))
	dial(t, env.addr).expectClosed()
	env.server.SetSnapshot(testSnapshot(pfconfigdriver.TacacsClient{ID: "127.0.0.0/8"}))
	dial(t, env.addr).expectClosed()
}

func TestTLS(t *testing.T) {
	env := newTestEnv(t, true)
	dialTLS := func() *testClient {
		nc, err := tls.Dial("tcp", env.tlsAddr, env.tlsConf)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nc.Close() })
		return &testClient{t: t, nc: nc, secret: []byte(testSecret), nextID: 5000, flags: tacacs.FlagUnencrypted}
	}

	c := dialTLS()
	s := c.session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, AuthenType: tacacs.AuthenTypePAP, AuthenService: tacacs.AuthenServiceLogin,
		User: "alice", Data: []byte("alicepw")}).Marshal())
	p := s.recv()
	if !p.Header.Unencrypted() {
		t.Fatal("replies over TLS must not be obfuscated")
	}
	if r, err := tacacs.ParseAuthenReply(p.Body); err != nil || r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("expected PASS, got %+v %v", r, err)
	}

	// Obfuscated packets are refused over TLS
	c = dialTLS()
	c.flags = 0
	s = c.session(tacacs.TypeAuthen, tacacs.MinorVersionOne)
	s.send((&tacacs.AuthenStart{Action: tacacs.AuthenActionLogin, AuthenType: tacacs.AuthenTypePAP, AuthenService: tacacs.AuthenServiceLogin,
		User: "alice", Data: []byte("alicepw")}).Marshal())
	if _, err := s.read(); err == nil {
		t.Fatal("expected the connection to be closed")
	}

	// TLS 1.2 is refused
	conf := env.tlsConf.Clone()
	conf.MinVersion, conf.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if nc, err := tls.Dial("tcp", env.tlsAddr, conf); err == nil {
		nc.Close()
		t.Fatal("TLS 1.2 must be refused")
	}
}

func TestClientTable(t *testing.T) {
	ctx := log.LoggerNewContext(context.Background())
	table := NewClientTable(ctx, []pfconfigdriver.TacacsClient{
		{ID: "10.0.0.0/8", Secret: "wide"}, {ID: "10.1.0.0/16", Secret: "narrow"}, {ID: "10.1.2.3", Secret: "host"},
		{ID: "2001:db8::/32", Secret: "v6"}, {ID: "00:11:22:33:44:55", Secret: "mac"},
	})
	if table.Len() != 4 {
		t.Fatalf("expected 4 entries, got %d", table.Len())
	}
	for ip, want := range map[string]string{"10.1.2.3": "host", "10.1.2.4": "narrow", "10.2.0.1": "wide", "::ffff:10.1.2.3": "host", "2001:db8::1": "v6", "192.0.2.1": ""} {
		addr, _ := netipParse(ip)
		c := table.Lookup(addr)
		got := ""
		if c != nil {
			got = string(c.Secret)
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}
}

func TestAuditInsert(t *testing.T) {
	query, args := auditInsert([]*AuditRecord{{Time: time.Unix(0, 0).UTC(), Type: AuditAccounting, User: "bob", Args: []string{"a=b"}}, {Type: AuditAuthorization}})
	if strings.Count(query, auditPlaceholders) != 2 || len(args) != 34 {
		t.Fatalf("unexpected insert %q with %d args", query, len(args))
	}
	if strings.Count(auditColumns, ",")+1 != strings.Count(auditPlaceholders, "?") {
		t.Fatal("columns and placeholders don't match")
	}
	if args[16] != `["a=b"]` || args[33] != "[]" {
		t.Fatalf("unexpected args encoding %v %v", args[16], args[33])
	}
}

func TestSettingsFromConfig(t *testing.T) {
	s := SettingsFromConfig(&pfconfigdriver.PfConfTacacs{})
	if !reflect.DeepEqual(s, DefaultSettings()) {
		t.Fatalf("an empty section must give the defaults, got %+v", s)
	}
	s = SettingsFromConfig(&pfconfigdriver.PfConfTacacs{Port: "4949", TLS: "enabled", TLSPort: "3000", AuthorizationCacheTTL: "0",
		LoginTimeout: "30", AuditLog: "disabled", SyslogServer: "192.0.2.1:514", SyslogProtocol: "TCP", TLSClientCA: "/tmp/ca.pem"})
	if s.Port != 4949 || !s.TLSEnabled || s.TLSPort != 3000 || s.AuthzCacheTTL != 0 || s.LoginTimeout != 30*time.Second || s.AuditLog ||
		s.SyslogServer != "192.0.2.1:514" || s.SyslogProtocol != "tcp" || s.TLSClientCA != "/tmp/ca.pem" {
		t.Fatalf("unexpected settings %+v", s)
	}
}

func TestDecodeResult(t *testing.T) {
	for _, raw := range []string{`{"status":"pass","profile":"admin"}`, `[{"status":"pass","profile":"admin"}]`} {
		r, err := decodeResult("m", []byte(raw))
		if err != nil || r.Profile != "admin" {
			t.Fatalf("%s: %+v %v", raw, r, err)
		}
	}
	for _, raw := range []string{`null`, `{}`, `[]`, `{"status":"error","reason":"boom"}`, `"x"`} {
		if _, err := decodeResult("m", []byte(raw)); err == nil {
			t.Fatalf("%s must be an error", raw)
		}
	}
}

var _ = io.EOF

func netipParse(s string) (netip.Addr, error) { return netip.ParseAddr(s) }
