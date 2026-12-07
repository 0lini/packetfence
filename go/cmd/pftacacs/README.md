# pftacacs

TACACS+ server of PacketFence. It authenticates the administrators of the
network devices, authorizes their sessions and commands, and records what they
do.

## How it fits together

| Piece | Where |
|---|---|
| Packet codec (RFC 8907) | `go/tacacs` |
| Daemon | `go/cmd/pftacacs` |
| Devices allowed to connect | `tacacsAccess` / `tacacsSecret` in `switches.conf` (switch or switch group), exposed by `resource::tacacs_clients` |
| Profiles (privilege level, attributes, command rules) | `conf/tacacs_profiles.conf`, `config::TacacsProfiles`, API `config/tacacs_profiles` |
| User to profile mapping | `set_tacacs_profile` action of an administration rule of an authentication source |
| Login and profile lookup | `pf::tacacs`, called through `pf::api` (`tacacs_login`, `tacacs_authorize`) on the AAA JSON-RPC endpoint |
| Audit log | table `tacacs_audit_log`, API `tacacs_audit_logs`, pfcron task `tacacs_audit_log_cleanup` |
| Settings | `[tacacs]` in `pf.conf`, `services.pftacacs` (disabled by default) |

## Behaviour

- **Transport**: TCP 49 with the shared secret obfuscation, and TLS 1.3 on TCP
  300 when `tacacs.tls` is enabled (RFC 9887: no obfuscation over TLS). Single
  connection mode is supported on both. Ports and TLS settings are read at
  startup; switches and profiles are reloaded live.
- **Devices** are identified by the source address of the connection, matched
  against the switch IP addresses and networks (most specific first). Switches
  declared by MAC address can't be matched. A device without a secret is only
  accepted over TLS when `tacacs.tls_client_ca` is set.
- **Authentication**: ASCII and PAP logins. CHAP, MS-CHAP, password change and
  SENDAUTH are refused. Enable authentication uses the password of the user
  and is capped by the privilege level of the profile; enable without a
  username (`$enab15$`) is refused.
- **MFA**: when the authentication rule matching the user has a
  `trigger_radius_mfa` action, an ASCII login prompts for the code. With PAP
  the code has to follow the password, separated by the split character of
  the MFA configuration. Push methods need no code.
- **Authorization**: the profile found at login is cached per device and user
  for `tacacs.authorization_cache_ttl` seconds. On a miss the profile is looked
  up without a password (`tacacs_authorize`). No profile means deny. A profile
  that can't be compiled denies everything.
- **Commands**: the command and its arguments are joined with single spaces,
  the trailing `<cr>` is dropped, and the rules are tried in order. The regular
  expressions use the Go (RE2) syntax and have to match the whole line.
- **Backend failures** are answered with the ERROR status rather than FAIL, so
  the devices can fall back to their next server or local method.
- **Audit**: records are queued and written in batches; when the queue is full
  they are dropped and counted in the log rather than delaying the devices.

## Known limits

- Local PacketFence users (the SQL source) can't get a profile: their actions
  come from the password table, not from rules. Use an LDAP, Active Directory,
  RADIUS, htpasswd or similar source.
- No StatsD metrics yet.
- The SMS and phone MFA methods are written from the RADIUS flow and have
  never been run.

## Tests

```bash
cd go && LOG_OUTPUT=stdout PF_SYSTEM_INIT_KEY=$(cat ../t/data/system_init_key) go test -race ./tacacs/ ./cmd/pftacacs/
```

The Go tests cover the codec and the daemon against a fake backend. Everything
on the Perl side, the admin interface and the packaging was written without a
PacketFence installation and has only been syntax checked.

## Lab checklist

Nothing below has been run yet.

1. **Install**: apply `db/upgrade-X.X-X.Y.sql` (or the new schema), check the
   table `tacacs_audit_log` exists and `conf/tacacs_profiles.conf` was created
   from the example. Restart `pfconfig`, `httpd.aaa`, `pfperl-api`,
   `api-frontend` and `pfcron`.
2. **Perl loads**: `perl -c` on `lib/pf/tacacs.pm`, `lib/pf/api.pm`,
   `lib/pf/services/manager/pftacacs.pm`, `lib/pf/iptables.pm`,
   `lib/pf/UnifiedApi.pm` and the new forms; run
   `t/unittest/UnifiedApi/Controller/Config/OPTIONS.t` and `t/config.t`.
3. **pfconfig**: `pfconfig/cmd.pl get resource::tacacs_clients` and
   `config::TacacsProfiles` return the enabled switches and the profiles, with
   `attributes` and `commands` as lists.
4. **API**: CRUD on `config/tacacs_profiles`; invalid rules are refused; a
   source administration rule accepts `set_tacacs_profile`; `config/base/tacacs`
   reads and writes; `tacacs_audit_logs/search` works; a user without
   `TACACS_LOG_READ` or `SWITCHES_*` is refused.
5. **Service**: set `services.pftacacs=enabled`, start it with
   `pfcmd service pftacacs start`, check it binds 49 (and 300 with TLS), the
   firewall rules exist on the management interface, and
   `logs/pftacacs.log` is written. Check it stays stopped when disabled.
6. **Login** with a source that has rules (not local users):
   PAP and ASCII pass and fail, wrong shared secret, unknown device, device with
   `tacacsAccess=N`, user without a profile.
7. **Authorization**: shell start returns `priv-lvl` and the attributes;
   permitted and denied commands; default action; a `[service]` scoped
   attribute; authorization after restarting pftacacs (cache miss path).
8. **Accounting**: start, stop and command records appear in the audit log and
   on the syslog server when `tacacs.syslog_server` is set.
9. **MFA**: TOTP with an ASCII login (prompt) and with PAP (password and code).
10. **TLS**: TLS 1.3 login on port 300, with and without `tls_client_ca`. The
    container only mounts `conf/ssl`, the certificate files have to be there.
11. **Live reload**: change a secret, a profile and a rule and check they apply
    without restarting pftacacs.
12. **Real devices**: Cisco IOS/IOS-XE, NX-OS (`shell:roles`), Arista and Junos
    (`local-user-name`), including single connection mode and enable.
13. **Admin interface**: switch and switch group TACACS+ tab, profiles,
    settings, the rule action, the audit log views. It was linted but never
    built.
14. **Cluster**: the service runs on every node, a profile change reaches all
    of them, and audit records from all nodes land in the table.
15. **Packages**: RPM and Debian builds include the binary, the unit, the
    wrapper and the container image.
