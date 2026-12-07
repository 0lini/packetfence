package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"flag"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/coreos/go-systemd/daemon"
	_ "github.com/go-sql-driver/mysql"
	"github.com/inverse-inc/go-utils/log"
	"github.com/inverse-inc/go-utils/sharedutils"
	"github.com/inverse-inc/packetfence/go/db"
	"github.com/inverse-inc/packetfence/go/pfconfigdriver"
)

var logLevel = flag.String("log-level", "", "Log level (DEBUG, INFO, WARN, ERROR). Defaults to INFO. Can also be set via LOG_LEVEL env var.")

func main() {
	flag.Parse()
	log.SetProcessName("pftacacs")
	level := sharedutils.EnvOrDefault("LOG_LEVEL", "INFO")
	if *logLevel != "" {
		level = *logLevel
	}
	ctx := log.LoggerNewContext(context.Background())
	ctx = log.LoggerSetLevel(ctx, level)

	var conf pfconfigdriver.PfConfTacacs
	if err := pfconfigdriver.FetchDecodeSocket(ctx, &conf); err != nil {
		log.LoggerWContext(ctx).Warn("Unable to read the tacacs section of pf.conf, using the defaults: " + err.Error())
	}
	settings := SettingsFromConfig(&conf)

	audit, closeAudit := setupAudit(ctx, settings)
	server := NewServer(ctx, settings, newAPIBackend(ctx), audit)

	loader := &configLoader{}
	snapshot, err := loader.refresh(ctx)
	for err != nil || snapshot == nil {
		if err != nil {
			log.LoggerWContext(ctx).Error(err.Error())
		}
		time.Sleep(5 * time.Second)
		snapshot, err = loader.refresh(ctx)
	}
	server.SetSnapshot(snapshot)
	log.LoggerWContext(ctx).Info(fmt.Sprintf("Configuration loaded: %d clients, %d profiles", snapshot.Clients.Len(), len(snapshot.Profiles)))
	go loader.run(server.ctx, server)

	listen(ctx, server, settings)

	daemon.SdNotify(false, "READY=1")
	go func() {
		interval, err := daemon.SdWatchdogEnabled(false)
		if err != nil || interval == 0 {
			return
		}
		for {
			daemon.SdNotify(false, "WATCHDOG=1")
			time.Sleep(interval / 3)
		}
	}()

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	<-c
	daemon.SdNotify(false, "STOPPING=1")
	server.Shutdown()
	closeAudit()
}

// listen opens the listeners, the daemon exits when the clear text one can't
// be opened as it would be useless.
func listen(ctx context.Context, server *Server, settings Settings) {
	addr := net.JoinHostPort("", strconv.Itoa(settings.Port))
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.LoggerWContext(ctx).Error("Unable to listen on " + addr + ": " + err.Error())
		os.Exit(1)
	}
	log.LoggerWContext(ctx).Info("Listening for TACACS+ on " + addr)
	go server.Serve(l, false)

	if !settings.TLSEnabled {
		return
	}
	tlsConfig, err := newTLSConfig(settings)
	if err != nil {
		log.LoggerWContext(ctx).Error("TACACS+ over TLS is disabled: " + err.Error())
		return
	}
	addr = net.JoinHostPort("", strconv.Itoa(settings.TLSPort))
	tl, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		log.LoggerWContext(ctx).Error("Unable to listen on " + addr + ": " + err.Error())
		return
	}
	log.LoggerWContext(ctx).Info("Listening for TACACS+ over TLS on " + addr)
	go server.Serve(tl, true)
}

// newTLSConfig builds the TLS 1.3 configuration required by RFC 9887. The
// certificate of the devices is verified when a CA is configured.
func newTLSConfig(settings Settings) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(settings.TLSCert, settings.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("unable to load the certificate: %w", err)
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if settings.TLSClientCA != "" {
		pem, err := os.ReadFile(settings.TLSClientCA)
		if err != nil {
			return nil, fmt.Errorf("unable to read the client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificate found in %s", settings.TLSClientCA)
		}
		c.ClientCAs = pool
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return c, nil
}

// setupAudit creates the audit sink from the settings. The returned function
// flushes it.
func setupAudit(ctx context.Context, settings Settings) (AuditSink, func()) {
	var database *sql.DB
	if settings.AuditLog {
		var err error
		database, err = db.DbFromConfig(ctx)
		if err != nil {
			log.LoggerWContext(ctx).Error("TACACS+ audit records won't be saved in the database: " + err.Error())
			database = nil
		} else {
			database.SetMaxOpenConns(2)
			database.SetConnMaxLifetime(5 * time.Minute)
		}
	}
	var sw *syslog.Writer
	if settings.SyslogServer != "" {
		var err error
		sw, err = syslog.Dial(settings.SyslogProtocol, settings.SyslogServer, syslog.LOG_INFO|syslog.LOG_AUTH, "pftacacs")
		if err != nil {
			log.LoggerWContext(ctx).Error("TACACS+ audit records won't be forwarded to syslog: " + err.Error())
			sw = nil
		}
	}
	if database == nil && sw == nil {
		return nopAudit{}, func() {}
	}
	a := newAuditor(ctx, database, sw)
	return a, a.Close
}
