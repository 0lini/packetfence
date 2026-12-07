package main

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/inverse-inc/go-utils/log"
	"github.com/inverse-inc/packetfence/go/pfconfigdriver"
)

const (
	defaultPort              = 49
	defaultTLSPort           = 300
	defaultAuthzCacheTTL     = 5 * time.Minute
	defaultLoginTimeout      = 60 * time.Second
	defaultIdleTimeout       = 5 * time.Minute
	configRefreshInterval    = 5 * time.Second
	defaultTLSCert           = "/usr/local/pf/conf/ssl/server.crt"
	defaultTLSKey            = "/usr/local/pf/conf/ssl/server.key"
	negativeAuthzCacheTTL    = 15 * time.Second
	maxSessionsPerConnection = 64
	maxConnections           = 4096
	writeTimeout             = 10 * time.Second
)

// Settings are the daemon settings, read once at startup from the tacacs
// section of pf.conf.
type Settings struct {
	Port           int
	TLSEnabled     bool
	TLSPort        int
	TLSCert        string
	TLSKey         string
	TLSClientCA    string
	AuthzCacheTTL  time.Duration
	LoginTimeout   time.Duration
	IdleTimeout    time.Duration
	AuditLog       bool
	SyslogServer   string
	SyslogProtocol string
}

// DefaultSettings returns the settings used when pf.conf doesn't say otherwise.
func DefaultSettings() Settings {
	return Settings{
		Port:           defaultPort,
		TLSPort:        defaultTLSPort,
		TLSCert:        defaultTLSCert,
		TLSKey:         defaultTLSKey,
		AuthzCacheTTL:  defaultAuthzCacheTTL,
		LoginTimeout:   defaultLoginTimeout,
		IdleTimeout:    defaultIdleTimeout,
		AuditLog:       true,
		SyslogProtocol: "udp",
	}
}

func isEnabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "enabled", "enable", "yes", "y", "true", "1", "on":
		return true
	}
	return false
}

func positiveInt(v string, def int) int {
	i, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || i <= 0 {
		return def
	}
	return i
}

// seconds parses a duration in seconds, zero is a valid value.
func seconds(v string, def time.Duration) time.Duration {
	i, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || i < 0 {
		return def
	}
	return time.Duration(i) * time.Second
}

// SettingsFromConfig converts the pf.conf section in settings.
func SettingsFromConfig(c *pfconfigdriver.PfConfTacacs) Settings {
	s := DefaultSettings()
	s.Port = positiveInt(c.Port, s.Port)
	s.TLSEnabled = isEnabled(c.TLS)
	s.TLSPort = positiveInt(c.TLSPort, s.TLSPort)
	if v := strings.TrimSpace(c.TLSCert); v != "" {
		s.TLSCert = v
	}
	if v := strings.TrimSpace(c.TLSKey); v != "" {
		s.TLSKey = v
	}
	s.TLSClientCA = strings.TrimSpace(c.TLSClientCA)
	s.AuthzCacheTTL = seconds(c.AuthorizationCacheTTL, s.AuthzCacheTTL)
	if d := seconds(c.LoginTimeout, s.LoginTimeout); d > 0 {
		s.LoginTimeout = d
	}
	if d := seconds(c.IdleTimeout, s.IdleTimeout); d > 0 {
		s.IdleTimeout = d
	}
	if strings.TrimSpace(c.AuditLog) != "" {
		s.AuditLog = isEnabled(c.AuditLog)
	}
	s.SyslogServer = strings.TrimSpace(c.SyslogServer)
	if v := strings.ToLower(strings.TrimSpace(c.SyslogProtocol)); v == "tcp" || v == "udp" {
		s.SyslogProtocol = v
	}
	return s
}

// Client is a network device allowed to use the server.
type Client struct {
	ID          string
	Secret      []byte
	Group       string
	Type        string
	Description string
}

type clientNet struct {
	prefix netip.Prefix
	client *Client
}

// ClientTable finds the client matching the source address of a connection.
type ClientTable struct {
	hosts map[netip.Addr]*Client
	nets  []clientNet
}

// NewClientTable indexes the clients by address and by network.
func NewClientTable(ctx context.Context, list []pfconfigdriver.TacacsClient) *ClientTable {
	t := &ClientTable{hosts: map[netip.Addr]*Client{}}
	for _, e := range list {
		c := &Client{ID: e.ID, Secret: []byte(e.Secret.String()), Group: e.Group, Type: e.Type, Description: e.Description}
		if addr, err := netip.ParseAddr(e.ID); err == nil {
			t.hosts[addr.Unmap()] = c
			continue
		}
		if prefix, err := netip.ParsePrefix(e.ID); err == nil {
			t.nets = append(t.nets, clientNet{prefix: prefix.Masked(), client: c})
			continue
		}
		log.LoggerWContext(ctx).Debug(fmt.Sprintf("Ignoring TACACS+ client %s: it isn't an IP address or a network", e.ID))
	}
	// Most specific network first
	sort.SliceStable(t.nets, func(i, j int) bool { return t.nets[i].prefix.Bits() > t.nets[j].prefix.Bits() })
	return t
}

// Lookup returns the client for an address, nil when the device is unknown.
func (t *ClientTable) Lookup(addr netip.Addr) *Client {
	if t == nil {
		return nil
	}
	addr = addr.Unmap()
	if c, ok := t.hosts[addr]; ok {
		return c
	}
	for _, n := range t.nets {
		if n.prefix.Contains(addr) {
			return n.client
		}
	}
	return nil
}

// Len returns the number of entries of the table.
func (t *ClientTable) Len() int { return len(t.hosts) + len(t.nets) }

// Snapshot is an immutable view of the configuration that changes at runtime.
type Snapshot struct {
	Clients  *ClientTable
	Profiles map[string]*Profile
}

// NewSnapshot builds a snapshot from the pfconfig data.
func NewSnapshot(ctx context.Context, clients []pfconfigdriver.TacacsClient, profiles map[string]pfconfigdriver.TacacsProfile) *Snapshot {
	s := &Snapshot{Clients: NewClientTable(ctx, clients), Profiles: map[string]*Profile{}}
	for id, p := range profiles {
		profile := CompileProfile(id, p)
		if profile.Broken != nil {
			log.LoggerWContext(ctx).Error(fmt.Sprintf("TACACS+ profile %s is invalid and will deny everything: %s", id, profile.Broken))
		}
		s.Profiles[id] = profile
	}
	return s
}

// configLoader keeps the server snapshot in sync with pfconfig.
type configLoader struct {
	clients  pfconfigdriver.TacacsClients
	profiles pfconfigdriver.TacacsProfiles
}

// refresh reloads what changed in pfconfig, it returns a new snapshot when
// something was reloaded.
func (l *configLoader) refresh(ctx context.Context) (*Snapshot, error) {
	clientsReloaded, err := pfconfigdriver.FetchDecodeSocketCache(ctx, &l.clients)
	if err != nil {
		return nil, fmt.Errorf("unable to load the TACACS+ clients: %w", err)
	}
	profilesReloaded, err := pfconfigdriver.FetchDecodeSocketCache(ctx, &l.profiles)
	if err != nil {
		return nil, fmt.Errorf("unable to load the TACACS+ profiles: %w", err)
	}
	if !clientsReloaded && !profilesReloaded {
		return nil, nil
	}
	return NewSnapshot(ctx, l.clients.Element, l.profiles.Element), nil
}

// run refreshes the server configuration until the context is done.
func (l *configLoader) run(ctx context.Context, s *Server) {
	ticker := time.NewTicker(configRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snapshot, err := l.refresh(ctx)
			if err != nil {
				log.LoggerWContext(ctx).Error(err.Error())
				continue
			}
			if snapshot != nil {
				s.SetSnapshot(snapshot)
				log.LoggerWContext(ctx).Info(fmt.Sprintf("Configuration reloaded: %d clients, %d profiles", snapshot.Clients.Len(), len(snapshot.Profiles)))
			}
		}
	}
}
