package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/syslog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/inverse-inc/go-utils/log"
)

// Audit record types
const (
	AuditAuthentication = "authentication"
	AuditAuthorization  = "authorization"
	AuditAccounting     = "accounting"
)

// AuditRecord is one line of the TACACS+ audit log.
type AuditRecord struct {
	Time time.Time
	// Type is authentication, authorization or accounting
	Type string
	// Action is login, enable, session, command, start, stop or watchdog
	Action string
	// Result is pass, fail, error for the first two types and logged for accounting
	Result    string
	User      string
	SwitchID  string
	SwitchIP  string
	RemAddr   string
	Port      string
	PrivLvl   int
	Service   string
	Command   string
	Profile   string
	SessionID uint32
	TaskID    string
	Reason    string
	Args      []string
}

// AuditSink receives the audit records. Record must never block.
type AuditSink interface {
	Record(r *AuditRecord)
}

type nopAudit struct{}

func (nopAudit) Record(*AuditRecord) {}

const (
	auditQueueSize     = 10000
	auditBatchSize     = 200
	auditFlushInterval = time.Second
	auditColumns       = "(created_at, type, action, result, user_name, switch_id, switch_ip, rem_addr, port, priv_lvl, service, command, profile, session_id, task_id, reason, args)"
	auditPlaceholders  = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

// auditor writes the records to the database and to syslog from a queue, so a
// slow database never delays an answer to a device.
type auditor struct {
	ctx     context.Context
	queue   chan *AuditRecord
	db      *sql.DB
	syslog  *syslog.Writer
	dropped atomic.Int64
	done    sync.WaitGroup
}

// newAuditor starts the writer. db and sw can be nil to disable an output.
func newAuditor(ctx context.Context, db *sql.DB, sw *syslog.Writer) *auditor {
	a := &auditor{ctx: ctx, queue: make(chan *AuditRecord, auditQueueSize), db: db, syslog: sw}
	a.done.Add(1)
	go a.run()
	return a
}

func (a *auditor) Record(r *AuditRecord) {
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	select {
	case a.queue <- r:
	default:
		a.dropped.Add(1)
	}
}

// Close flushes the queue and stops the writer.
func (a *auditor) Close() {
	close(a.queue)
	a.done.Wait()
}

func (a *auditor) run() {
	defer a.done.Done()
	ticker := time.NewTicker(auditFlushInterval)
	defer ticker.Stop()
	batch := make([]*AuditRecord, 0, auditBatchSize)
	flush := func() {
		if len(batch) > 0 {
			a.write(batch)
			batch = batch[:0]
		}
		if n := a.dropped.Swap(0); n > 0 {
			log.LoggerWContext(a.ctx).Error(fmt.Sprintf("Dropped %d TACACS+ audit records because the audit queue was full", n))
		}
	}
	for {
		select {
		case r, ok := <-a.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, r)
			if len(batch) >= auditBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (a *auditor) write(batch []*AuditRecord) {
	if a.syslog != nil {
		for _, r := range batch {
			if err := a.syslog.Info(r.String()); err != nil {
				log.LoggerWContext(a.ctx).Warn("Unable to forward a TACACS+ audit record to syslog: " + err.Error())
				break
			}
		}
	}
	if a.db == nil {
		return
	}
	query, args := auditInsert(batch)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := a.db.ExecContext(ctx, query, args...); err != nil {
		log.LoggerWContext(a.ctx).Error(fmt.Sprintf("Unable to save %d TACACS+ audit records: %s", len(batch), err))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// auditInsert builds the multi-row insert for a batch.
func auditInsert(batch []*AuditRecord) (string, []interface{}) {
	var sb strings.Builder
	sb.WriteString("INSERT INTO tacacs_audit_log " + auditColumns + " VALUES ")
	args := make([]interface{}, 0, len(batch)*17)
	for i, r := range batch {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(auditPlaceholders)
		rawArgs, _ := json.Marshal(r.Args)
		if r.Args == nil {
			rawArgs = []byte("[]")
		}
		args = append(args,
			r.Time.Format("2006-01-02 15:04:05"), r.Type, r.Action, r.Result,
			truncate(r.User, 255), truncate(r.SwitchID, 255), truncate(r.SwitchIP, 45),
			truncate(r.RemAddr, 255), truncate(r.Port, 255), r.PrivLvl,
			truncate(r.Service, 64), r.Command, truncate(r.Profile, 255),
			r.SessionID, truncate(r.TaskID, 64), truncate(r.Reason, 255), string(rawArgs),
		)
	}
	return sb.String(), args
}

// String formats the record as key=value pairs for syslog.
func (r *AuditRecord) String() string {
	var sb strings.Builder
	add := func(k, v string) {
		if v == "" {
			return
		}
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(fmt.Sprintf("%q", v))
	}
	add("type", r.Type)
	add("action", r.Action)
	add("result", r.Result)
	add("user", r.User)
	add("switch_id", r.SwitchID)
	add("switch_ip", r.SwitchIP)
	add("rem_addr", r.RemAddr)
	add("port", r.Port)
	add("priv_lvl", fmt.Sprint(r.PrivLvl))
	add("service", r.Service)
	add("command", r.Command)
	add("profile", r.Profile)
	add("session_id", fmt.Sprint(r.SessionID))
	add("task_id", r.TaskID)
	add("reason", r.Reason)
	return sb.String()
}
