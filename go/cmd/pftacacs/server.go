package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cache "github.com/fdurand/go-cache"
	"github.com/inverse-inc/go-utils/log"
	"github.com/inverse-inc/packetfence/go/tacacs"
)

// Server is a TACACS+ server.
type Server struct {
	Settings Settings
	Backend  Backend
	Audit    AuditSink

	snapshot atomic.Pointer[Snapshot]
	// authz remembers the profile of the users, by device
	authz *cache.Cache

	ctx       context.Context
	cancel    context.CancelFunc
	connSem   chan struct{}
	wg        sync.WaitGroup
	mu        sync.Mutex
	listeners []net.Listener
	conns     map[*conn]struct{}
}

// NewServer creates a server, SetSnapshot has to be called before serving.
func NewServer(ctx context.Context, settings Settings, backend Backend, audit AuditSink) *Server {
	if audit == nil {
		audit = nopAudit{}
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Server{
		Settings: settings,
		Backend:  backend,
		Audit:    audit,
		authz:    cache.New(settings.AuthzCacheTTL, time.Minute),
		ctx:      ctx,
		cancel:   cancel,
		connSem:  make(chan struct{}, maxConnections),
		conns:    map[*conn]struct{}{},
	}
	s.snapshot.Store(&Snapshot{Clients: &ClientTable{}, Profiles: map[string]*Profile{}})
	return s
}

// SetSnapshot replaces the clients and the profiles. The cached profile of the
// users is dropped as the rules that produced it may have changed too.
func (s *Server) SetSnapshot(snapshot *Snapshot) {
	s.snapshot.Store(snapshot)
	s.authz.Flush()
}

// Serve accepts the connections of a listener until it is closed. secure has
// to be true when the listener does TLS.
func (s *Server) Serve(l net.Listener, secure bool) error {
	s.mu.Lock()
	s.listeners = append(s.listeners, l)
	s.mu.Unlock()
	for {
		nc, err := l.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.LoggerWContext(s.ctx).Error("Accept failed: " + err.Error())
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case s.connSem <- struct{}{}:
		default:
			log.LoggerWContext(s.ctx).Warn(fmt.Sprintf("Too many connections, refusing %s", nc.RemoteAddr()))
			nc.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.connSem }()
			s.handleConn(nc, secure)
		}()
	}
}

// Shutdown stops the listeners and closes the connections.
func (s *Server) Shutdown() {
	s.cancel()
	s.mu.Lock()
	for _, l := range s.listeners {
		l.Close()
	}
	for c := range s.conns {
		c.nc.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func remoteIP(addr net.Addr) (netip.Addr, bool) {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(tcp.IP); ok {
			return ip.Unmap(), true
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// conn is a connection from a device, it carries one session, or several in
// single connection mode.
type conn struct {
	server   *Server
	nc       net.Conn
	client   *Client
	remoteIP string
	secure   bool
	ctx      context.Context
	cancel   context.CancelFunc

	wmu sync.Mutex

	mu            sync.Mutex
	sessions      map[uint32]*session
	singleConnect bool
	seenSessions  int
	wg            sync.WaitGroup
}

// session is a TACACS+ session, identified by its id on a connection.
type session struct {
	c       *conn
	id      uint32
	typ     uint8
	version uint8
	// seq is the sequence number of the last packet seen or sent
	seq uint8
	in  chan *tacacs.Packet
}

var errProtocol = errors.New("protocol error")

func (s *Server) handleConn(nc net.Conn, secure bool) {
	defer nc.Close()
	ip, ok := remoteIP(nc.RemoteAddr())
	if !ok {
		return
	}
	client := s.snapshot.Load().Clients.Lookup(ip)
	if client == nil {
		log.LoggerWContext(s.ctx).Warn(fmt.Sprintf("Connection from %s refused: it isn't a switch with TACACS+ enabled", ip))
		return
	}
	// A device without a shared secret is only identified by its certificate
	if len(client.Secret) == 0 && !(secure && s.Settings.TLSClientCA != "") {
		log.LoggerWContext(s.ctx).Warn(fmt.Sprintf("Connection from %s refused: switch %s has no tacacsSecret, it can only connect over TLS with a client certificate", ip, client.ID))
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	ctx = log.AddToLogContext(ctx, "switch", client.ID, "ip", ip.String())
	c := &conn{server: s, nc: nc, client: client, remoteIP: ip.String(), secure: secure, ctx: ctx, cancel: cancel, sessions: map[uint32]*session{}}
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		cancel()
		nc.Close()
		c.wg.Wait()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()

	if err := c.readLoop(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
		log.LoggerWContext(ctx).Warn("Closing connection: " + err.Error())
	}
}

func (c *conn) readLoop() error {
	for {
		c.mu.Lock()
		active := len(c.sessions)
		c.mu.Unlock()
		timeout := c.server.Settings.LoginTimeout
		if active == 0 && c.singleConnect {
			timeout = c.server.Settings.IdleTimeout
		}
		c.nc.SetReadDeadline(time.Now().Add(timeout))

		h, err := tacacs.ReadHeader(c.nc)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}
		// Over TLS the obfuscation must not be used, without TLS it must be.
		if c.secure != h.Unencrypted() {
			if c.secure {
				return fmt.Errorf("%w: obfuscated packet received on a TLS connection", errProtocol)
			}
			return fmt.Errorf("%w: unencrypted packet received on a non TLS connection", errProtocol)
		}
		body, err := tacacs.ReadBody(c.nc, h, c.client.Secret, 0)
		if err != nil {
			return err
		}
		if h.SeqNo%2 == 0 {
			return fmt.Errorf("%w: even sequence number %d from the client", errProtocol, h.SeqNo)
		}
		pkt := &tacacs.Packet{Header: h, Body: body}

		c.mu.Lock()
		sess := c.sessions[h.SessionID]
		if sess != nil {
			c.mu.Unlock()
			select {
			case sess.in <- pkt:
			default:
				return fmt.Errorf("%w: packet received while the previous one is being processed", errProtocol)
			}
			continue
		}
		if h.SeqNo != 1 {
			c.mu.Unlock()
			return fmt.Errorf("%w: sequence number %d for an unknown session", errProtocol, h.SeqNo)
		}
		if c.seenSessions == 0 {
			c.singleConnect = h.SingleConnect()
		} else if !c.singleConnect {
			c.mu.Unlock()
			return fmt.Errorf("%w: second session on a connection that isn't in single connection mode", errProtocol)
		}
		if len(c.sessions) >= maxSessionsPerConnection {
			c.mu.Unlock()
			return fmt.Errorf("%w: too many concurrent sessions", errProtocol)
		}
		c.seenSessions++
		sess = &session{c: c, id: h.SessionID, typ: h.Type, version: h.Version, seq: h.SeqNo, in: make(chan *tacacs.Packet, 1)}
		c.sessions[h.SessionID] = sess
		c.wg.Add(1)
		c.mu.Unlock()

		go func() {
			defer c.wg.Done()
			err := sess.handle(pkt)
			c.mu.Lock()
			delete(c.sessions, sess.id)
			single := c.singleConnect
			c.mu.Unlock()
			if err != nil {
				if c.ctx.Err() == nil {
					log.LoggerWContext(c.ctx).Warn(fmt.Sprintf("Session %d aborted: %s", sess.id, err))
				}
				c.nc.Close()
				return
			}
			if !single {
				c.nc.Close()
			}
		}()
	}
}

func (s *session) handle(first *tacacs.Packet) error {
	switch s.typ {
	case tacacs.TypeAuthen:
		return s.authenticate(first)
	case tacacs.TypeAuthor:
		return s.authorize(first)
	case tacacs.TypeAcct:
		return s.account(first)
	}
	return fmt.Errorf("%w: unknown packet type %d", errProtocol, s.typ)
}

// malformed explains a body that can't be decoded.
func (s *session) malformed(err error) error {
	if s.c.secure {
		return err
	}
	return fmt.Errorf("%w, the shared secret of the device probably doesn't match tacacsSecret", err)
}

// send writes a reply of the session.
func (s *session) send(body []byte) error {
	if s.seq == 255 {
		return fmt.Errorf("%w: sequence number wrapped", errProtocol)
	}
	s.seq++
	h := tacacs.Header{Version: s.version, Type: s.typ, SeqNo: s.seq, SessionID: s.id}
	if s.c.secure {
		h.Flags |= tacacs.FlagUnencrypted
	}
	if s.c.singleConnect {
		h.Flags |= tacacs.FlagSingleConnect
	}
	wire := (&tacacs.Packet{Header: h, Body: body}).Marshal(s.c.client.Secret)
	s.c.wmu.Lock()
	defer s.c.wmu.Unlock()
	s.c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := s.c.nc.Write(wire)
	return err
}

// recv waits for the next packet of the session.
func (s *session) recv() (*tacacs.Packet, error) {
	timer := time.NewTimer(s.c.server.Settings.LoginTimeout)
	defer timer.Stop()
	select {
	case pkt := <-s.in:
		if pkt.Header.Type != s.typ || pkt.Header.SeqNo != s.seq+1 {
			return nil, fmt.Errorf("%w: unexpected packet type %d sequence %d", errProtocol, pkt.Header.Type, pkt.Header.SeqNo)
		}
		s.seq = pkt.Header.SeqNo
		return pkt, nil
	case <-timer.C:
		return nil, errors.New("timeout waiting for the client")
	case <-s.c.ctx.Done():
		return nil, s.c.ctx.Err()
	}
}

func (s *session) record(r *AuditRecord) {
	r.SwitchID = s.c.client.ID
	r.SwitchIP = s.c.remoteIP
	r.SessionID = s.id
	s.c.server.Audit.Record(r)
	log.LoggerWContext(s.c.ctx).Info(r.String())
}

func authzKey(switchID, user string) string {
	return switchID + "\x00" + strings.ToLower(user)
}

type cachedProfile struct {
	// id is empty when the user has no profile
	id     string
	reason string
}

func (s *Server) rememberProfile(switchID, user, profile string) {
	if s.Settings.AuthzCacheTTL <= 0 {
		return
	}
	s.authz.Set(authzKey(switchID, user), cachedProfile{id: profile}, s.Settings.AuthzCacheTTL)
}

// resolveProfile finds the profile of a user on a device. The profile is nil
// when the user has none, the reason says why. An error means the backend
// couldn't answer.
func (s *Server) resolveProfile(ctx context.Context, switchID, user string) (*Profile, string, error) {
	var entry cachedProfile
	if v, ok := s.authz.Get(authzKey(switchID, user)); ok {
		entry = v.(cachedProfile)
	} else {
		res, err := s.Backend.Lookup(ctx, user, switchID)
		if err != nil {
			return nil, "", err
		}
		ttl := s.Settings.AuthzCacheTTL
		if res.Status == StatusPass && res.Profile != "" {
			entry = cachedProfile{id: res.Profile}
		} else {
			entry = cachedProfile{reason: res.Reason}
			if entry.reason == "" {
				entry.reason = "no TACACS+ profile matched the user"
			}
			if ttl > negativeAuthzCacheTTL {
				ttl = negativeAuthzCacheTTL
			}
		}
		if ttl > 0 {
			s.authz.Set(authzKey(switchID, user), entry, ttl)
		}
	}
	if entry.id == "" {
		return nil, entry.reason, nil
	}
	profile := s.snapshot.Load().Profiles[entry.id]
	if profile == nil {
		return nil, fmt.Sprintf("TACACS+ profile %s doesn't exist", entry.id), nil
	}
	return profile, "", nil
}
