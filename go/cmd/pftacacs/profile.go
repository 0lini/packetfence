package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/inverse-inc/packetfence/go/pfconfigdriver"
	"github.com/inverse-inc/packetfence/go/tacacs"
)

type commandRule struct {
	permit bool
	re     *regexp.Regexp
	raw    string
}

type profileAttr struct {
	// service restricts the attribute to a service, empty means every service
	service string
	arg     tacacs.Arg
}

// Profile is what a user is allowed to do on a device: a privilege level,
// the attributes returned when a session starts and the commands rules.
type Profile struct {
	ID            string
	PrivLvl       int
	DefaultPermit bool
	attrs         []profileAttr
	rules         []commandRule
	// Broken is set when the profile couldn't be compiled, such a profile
	// denies everything.
	Broken error
}

var attrLineRE = regexp.MustCompile(`^(?:\[([^\]\s]+)\]\s*)?(\S.*)$`)

// CompileProfile converts a tacacs_profiles.conf section in a profile.
//
// Attributes are written one per line as "name=value" (mandatory) or
// "name*value" (optional), optionally prefixed by "[service]" to only send
// them for that service.
//
// Commands rules are written one per line as "permit <regex>" or
// "deny <regex>". The regular expression has to match the whole command line.
// The first matching rule wins, default_action applies when none matches.
func CompileProfile(id string, c pfconfigdriver.TacacsProfile) *Profile {
	p := &Profile{ID: id, PrivLvl: c.PrivilegeLevel}
	fail := func(format string, a ...interface{}) *Profile {
		p.Broken = fmt.Errorf(format, a...)
		return p
	}
	if p.PrivLvl < 0 || p.PrivLvl > 15 {
		return fail("privilege level %d isn't between 0 and 15", p.PrivLvl)
	}
	switch strings.ToLower(strings.TrimSpace(c.DefaultAction)) {
	case "permit":
		p.DefaultPermit = true
	case "deny", "":
	default:
		return fail("unknown default action %q", c.DefaultAction)
	}

	for _, line := range c.Attributes {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := attrLineRE.FindStringSubmatch(line)
		if m == nil || !strings.ContainsAny(m[2], "=*") {
			return fail("invalid attribute %q", line)
		}
		arg := tacacs.ParseArg(m[2])
		if arg.Name == "" || len(arg.String()) > 255 {
			return fail("invalid attribute %q", line)
		}
		p.attrs = append(p.attrs, profileAttr{service: m[1], arg: arg})
	}

	for _, line := range c.Commands {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		action, expr, _ := strings.Cut(line, " ")
		expr = strings.TrimSpace(expr)
		rule := commandRule{raw: line}
		switch strings.ToLower(action) {
		case "permit":
			rule.permit = true
		case "deny":
		default:
			return fail("invalid command rule %q: it must start with permit or deny", line)
		}
		if expr == "" {
			return fail("invalid command rule %q: no regular expression", line)
		}
		re, err := regexp.Compile(`^(?:` + expr + `)$`)
		if err != nil {
			return fail("invalid command rule %q: %s", line, err)
		}
		rule.re = re
		p.rules = append(p.rules, rule)
	}
	return p
}

// AuthorizeCommand tells if a command line is permitted, and the rule that
// decided.
func (p *Profile) AuthorizeCommand(cmdline string) (bool, string) {
	if p.Broken != nil {
		return false, "invalid profile"
	}
	for _, r := range p.rules {
		if r.re.MatchString(cmdline) {
			return r.permit, r.raw
		}
	}
	if p.DefaultPermit {
		return true, "default permit"
	}
	return false, "default deny"
}

// SessionArgs returns the attribute-value pairs sent when a session of the
// given service is authorized. The privilege level is added for the shell
// service unless the profile already defines it.
func (p *Profile) SessionArgs(service string) []string {
	args := []string{}
	hasPrivLvl := false
	for _, a := range p.attrs {
		if a.service != "" && a.service != service {
			continue
		}
		if a.arg.Name == "priv-lvl" {
			hasPrivLvl = true
		}
		args = append(args, a.arg.String())
	}
	if service == "shell" && !hasPrivLvl {
		args = append([]string{fmt.Sprintf("priv-lvl=%d", p.PrivLvl)}, args...)
	}
	return args
}

// requestArgs is the part of the authorization and accounting arguments the
// server cares about.
type requestArgs struct {
	Service string
	// HasCmd is true when a cmd attribute is present, even if empty
	HasCmd  bool
	Cmd     string
	CmdArgs []string
	TaskID  string
	PrivLvl string
}

func parseRequestArgs(raw []string) requestArgs {
	var r requestArgs
	for _, s := range raw {
		a := tacacs.ParseArg(s)
		switch a.Name {
		case "service":
			r.Service = a.Value
		case "cmd":
			r.HasCmd = true
			r.Cmd = a.Value
		case "cmd-arg":
			r.CmdArgs = append(r.CmdArgs, a.Value)
		case "task_id":
			r.TaskID = a.Value
		case "priv-lvl":
			r.PrivLvl = a.Value
		}
	}
	return r
}

// IsCommand tells if the request is about a command rather than a session.
func (r requestArgs) IsCommand() bool { return r.HasCmd && strings.TrimSpace(r.Cmd) != "" }

// CommandLine rebuilds the command typed by the user: the command and its
// arguments separated by single spaces, without the trailing <cr>.
func (r requestArgs) CommandLine() string {
	parts := strings.Fields(r.Cmd)
	for _, a := range r.CmdArgs {
		parts = append(parts, strings.Fields(a)...)
	}
	if n := len(parts); n > 0 && parts[n-1] == "<cr>" {
		parts = parts[:n-1]
	}
	return strings.Join(parts, " ")
}
