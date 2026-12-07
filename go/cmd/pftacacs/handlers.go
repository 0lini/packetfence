package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/inverse-inc/go-utils/log"
	"github.com/inverse-inc/packetfence/go/tacacs"
)

const (
	msgAuthFailed  = "Authentication failed"
	msgUnavailable = "Authentication service unavailable"
	promptUsername = "Username: "
	promptPassword = "Password: "
	promptOTP      = "Verification code: "
)

func (s *session) authenReply(status, flags uint8, msg string) error {
	body, err := (&tacacs.AuthenReply{Status: status, Flags: flags, ServerMsg: msg}).Marshal()
	if err != nil {
		return err
	}
	return s.send(body)
}

// prompt sends a GETUSER, GETPASS or GETDATA reply and returns what the user typed.
func (s *session) prompt(status, flags uint8, msg string) (string, error) {
	if err := s.authenReply(status, flags, msg); err != nil {
		return "", err
	}
	pkt, err := s.recv()
	if err != nil {
		return "", err
	}
	cont, err := tacacs.ParseAuthenContinue(pkt.Body)
	if err != nil {
		return "", s.malformed(err)
	}
	if cont.Abort() {
		return "", errAborted
	}
	return cont.UserMsg, nil
}

var errAborted = fmt.Errorf("authentication aborted by the client")

func (s *session) authenticate(first *tacacs.Packet) error {
	start, err := tacacs.ParseAuthenStart(first.Body)
	if err != nil {
		return s.malformed(err)
	}
	rec := &AuditRecord{Type: AuditAuthentication, Action: "login", User: start.User, RemAddr: start.RemAddr, Port: start.Port, PrivLvl: int(start.PrivLvl)}
	enable := start.AuthenService == tacacs.AuthenServiceEnable
	if enable {
		rec.Action = "enable"
	}
	finish := func(status uint8, result, msg, reason string) error {
		rec.Result, rec.Reason = result, reason
		s.record(rec)
		return s.authenReply(status, 0, msg)
	}
	fail := func(reason string) error { return finish(tacacs.AuthenStatusFail, "fail", msgAuthFailed, reason) }

	if start.Action != tacacs.AuthenActionLogin {
		return fail(fmt.Sprintf("unsupported authentication action %d", start.Action))
	}

	minor := first.Header.MinorVersion()
	req := &LoginRequest{Username: start.User, SwitchID: s.c.client.ID, SwitchIP: s.c.remoteIP, RemAddr: start.RemAddr, Port: start.Port}
	switch {
	case start.AuthenType == tacacs.AuthenTypeASCII && minor == tacacs.MinorVersionDefault:
		req.Interactive = true
	case start.AuthenType == tacacs.AuthenTypePAP && minor == tacacs.MinorVersionOne:
		req.Password = string(start.Data)
	default:
		return fail(fmt.Sprintf("unsupported authentication type %d (minor version %d), only ASCII and PAP are supported", start.AuthenType, minor))
	}

	if enable && (req.Username == "" || strings.HasPrefix(req.Username, "$enab")) {
		return fail("enable authentication without a username isn't supported")
	}

	if req.Interactive {
		if req.Username == "" {
			if req.Username, err = s.prompt(tacacs.AuthenStatusGetUser, 0, promptUsername); err != nil {
				return s.authenAborted(rec, err)
			}
			req.Username = strings.TrimSpace(req.Username)
			rec.User = req.Username
		}
		if req.Password, err = s.prompt(tacacs.AuthenStatusGetPass, tacacs.AuthenReplyFlagNoEcho, promptPassword); err != nil {
			return s.authenAborted(rec, err)
		}
	}
	if req.Username == "" {
		return fail("no username")
	}
	if req.Password == "" {
		return fail("no password")
	}

	res, err := s.c.server.Backend.Login(s.c.ctx, req)
	if err == nil && res.Status == StatusOTPRequired {
		if !req.Interactive {
			return fail("a verification code is required and can't be asked with this authentication type")
		}
		msg := res.Prompt
		if msg == "" {
			msg = promptOTP
		}
		if res.Message != "" {
			msg = res.Message + "\n" + msg
		}
		if req.OTP, err = s.prompt(tacacs.AuthenStatusGetData, tacacs.AuthenReplyFlagNoEcho, msg); err != nil {
			return s.authenAborted(rec, err)
		}
		if req.OTP == "" {
			return fail("no verification code")
		}
		res, err = s.c.server.Backend.Login(s.c.ctx, req)
		if err == nil && res.Status == StatusOTPRequired {
			return fail("the verification code wasn't accepted")
		}
	}
	if err != nil {
		log.LoggerWContext(s.c.ctx).Error("Authentication backend error: " + err.Error())
		// ERROR rather than FAIL lets the device use its next server or method
		return finish(tacacs.AuthenStatusError, "error", msgUnavailable, "backend error: "+err.Error())
	}

	rec.Profile = res.Profile
	if res.Status != StatusPass {
		reason := res.Reason
		if reason == "" {
			reason = "rejected by the authentication sources"
		}
		msg := res.Message
		if msg == "" {
			msg = msgAuthFailed
		}
		return finish(tacacs.AuthenStatusFail, "fail", msg, reason)
	}
	profile := s.c.server.snapshot.Load().Profiles[res.Profile]
	if profile == nil {
		return fail(fmt.Sprintf("TACACS+ profile %q doesn't exist", res.Profile))
	}
	if profile.Broken != nil {
		return fail("TACACS+ profile " + profile.ID + " is invalid: " + profile.Broken.Error())
	}
	if enable && int(start.PrivLvl) > profile.PrivLvl {
		return fail(fmt.Sprintf("privilege level %d requested, profile %s allows %d", start.PrivLvl, profile.ID, profile.PrivLvl))
	}
	s.c.server.rememberProfile(s.c.client.ID, req.Username, profile.ID)
	return finish(tacacs.AuthenStatusPass, "pass", res.Message, "")
}

// authenAborted records a login that ended before the backend was asked.
func (s *session) authenAborted(rec *AuditRecord, err error) error {
	rec.Result, rec.Reason = "fail", err.Error()
	s.record(rec)
	if err == errAborted {
		// The session is over, nothing is sent after an abort
		return nil
	}
	return err
}

func (s *session) authorReply(status uint8, msg string, args []string) error {
	body, err := (&tacacs.AuthorReply{Status: status, ServerMsg: msg, Args: args}).Marshal()
	if err != nil {
		return err
	}
	return s.send(body)
}

func (s *session) authorize(first *tacacs.Packet) error {
	req, err := tacacs.ParseAuthorRequest(first.Body)
	if err != nil {
		return s.malformed(err)
	}
	args := parseRequestArgs(req.Args)
	rec := &AuditRecord{Type: AuditAuthorization, Action: "session", User: req.User, RemAddr: req.RemAddr, Port: req.Port,
		PrivLvl: int(req.PrivLvl), Service: args.Service, Args: req.Args}
	if args.IsCommand() {
		rec.Action = "command"
		rec.Command = args.CommandLine()
	}
	finish := func(status uint8, result, msg, reason string, reply []string) error {
		rec.Result, rec.Reason = result, reason
		s.record(rec)
		return s.authorReply(status, msg, reply)
	}
	if req.User == "" {
		return finish(tacacs.AuthorStatusFail, "fail", "Authorization failed", "no username", nil)
	}

	profile, reason, err := s.c.server.resolveProfile(s.c.ctx, s.c.client.ID, req.User)
	if err != nil {
		log.LoggerWContext(s.c.ctx).Error("Authorization backend error: " + err.Error())
		return finish(tacacs.AuthorStatusError, "error", "Authorization service unavailable", "backend error: "+err.Error(), nil)
	}
	if profile == nil {
		return finish(tacacs.AuthorStatusFail, "fail", "Authorization failed", reason, nil)
	}
	rec.Profile = profile.ID
	if profile.Broken != nil {
		return finish(tacacs.AuthorStatusFail, "fail", "Authorization failed", "invalid profile: "+profile.Broken.Error(), nil)
	}

	if args.IsCommand() {
		permit, rule := profile.AuthorizeCommand(rec.Command)
		if !permit {
			return finish(tacacs.AuthorStatusFail, "fail", "Command not permitted", rule, nil)
		}
		return finish(tacacs.AuthorStatusPassAdd, "pass", "", rule, nil)
	}
	return finish(tacacs.AuthorStatusPassAdd, "pass", "", "", profile.SessionArgs(args.Service))
}

func (s *session) account(first *tacacs.Packet) error {
	req, err := tacacs.ParseAcctRequest(first.Body)
	if err != nil {
		return s.malformed(err)
	}
	reply := func(status uint8, msg string) error {
		body, err := (&tacacs.AcctReply{Status: status, ServerMsg: msg}).Marshal()
		if err != nil {
			return err
		}
		return s.send(body)
	}
	recordType, ok := req.RecordType()
	if !ok {
		log.LoggerWContext(s.c.ctx).Warn(fmt.Sprintf("Accounting request with invalid flags %#x", req.Flags))
		return reply(tacacs.AcctStatusError, "Invalid accounting flags")
	}
	args := parseRequestArgs(req.Args)
	rec := &AuditRecord{Type: AuditAccounting, Action: recordType, Result: "logged", User: req.User, RemAddr: req.RemAddr, Port: req.Port,
		PrivLvl: int(req.PrivLvl), Service: args.Service, TaskID: args.TaskID, Args: req.Args}
	if lvl, err := strconv.Atoi(args.PrivLvl); err == nil && lvl >= 0 && lvl <= 15 {
		rec.PrivLvl = lvl
	}
	if args.HasCmd {
		rec.Command = args.CommandLine()
	}
	if v, ok := s.c.server.authz.Get(authzKey(s.c.client.ID, req.User)); ok {
		rec.Profile = v.(cachedProfile).id
	}
	s.record(rec)
	return reply(tacacs.AcctStatusSuccess, "")
}
