from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

from .colours import C, color
from .discovery import discover, run_audit
from .exporters import EXPORTERS
from .findings import MTAS, sev_at_least
from .render import grade_color, render_compact
from .rules import RULES
from .ui import err, info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# REFERENCE CONFIGURATIONS (demo + hardening templates)
# ═══════════════════════════════════════════════════════════════

_WEAK_FILES: Dict[str, Tuple[str, int]] = {
    "etc/postfix/main.cf": ("""# weak lab Postfix configuration — DO NOT DEPLOY
myhostname = mx.weak.example
mydomain = weak.example
mynetworks = 127.0.0.0/8 0.0.0.0/0
smtpd_banner = $myhostname ESMTP $mail_name $mail_version
smtpd_relay_restrictions =
smtpd_recipient_restrictions = permit_mynetworks,
    permit_mx_backup,
    permit
disable_vrfy_command = no
smtpd_tls_security_level = may
smtpd_tls_cert_file = /etc/ssl/certs/mx.pem
smtpd_tls_key_file = /etc/ssl/private/mx.key
smtpd_tls_protocols = !SSLv2
smtpd_tls_mandatory_ciphers = export
smtpd_sasl_auth_enable = yes
smtpd_tls_auth_only = no
soft_bounce = yes
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
""", 0o644),
    "etc/postfix/master.cf": ("""# service type  private unpriv  chroot  wakeup  maxproc command + args
smtp      inet  n       -       y       -       -       smtpd
submission inet n       -       y       -       -       smtpd
  -o syslog_name=postfix/submission
  -o smtpd_recipient_restrictions=permit
#smtps     inet  n       -       y       -       -       smtpd
pickup    unix  n       -       y       60      1       pickup
""", 0o644),
    "etc/postfix/sasl_passwd": ("[smtp.provider.example]:587 relayuser:S3cr3tRelayPass\n", 0o644),
    "etc/ssl/private/mx.key": ("-----BEGIN PRIVATE KEY-----\nDEMO-NOT-A-REAL-KEY\n-----END PRIVATE KEY-----\n", 0o644),
    "etc/exim4/exim4.conf": ("""# weak lab Exim configuration — DO NOT DEPLOY
primary_hostname = mx.weak.example
domainlist local_domains = @ : localhost
hostlist relay_from_hosts = 127.0.0.1 : 0.0.0.0/0
acl_smtp_rcpt = acl_check_rcpt
acl_smtp_vrfy = acl_check_vrfy
tls_advertise_hosts =
smtp_banner = $smtp_active_hostname ESMTP Exim $version_number $tod_full
untrusted_set_sender = *

begin acl

acl_check_rcpt:
  accept  hosts = *
  accept  hosts = +relay_from_hosts
  require verify = recipient

acl_check_vrfy:
  accept

begin authenticators

plain_server:
  driver = plaintext
  public_name = PLAIN
  server_condition = ${if and {{eq{$auth2}{admin}}{eq{$auth3}{Winter2026}}}}
  server_set_id = $auth2
""", 0o644),
    "etc/exim4/update-exim4.conf.conf": ("""dc_eximconfig_configtype='internet'
dc_other_hostnames='weak.example'
dc_local_interfaces=''
dc_relay_domains='*'
dc_relay_nets='0.0.0.0/0'
dc_use_split_config='false'
""", 0o644),
    "etc/mail/smtpd.conf": ("""# weak lab OpenSMTPD configuration — DO NOT DEPLOY
table secrets file:/etc/mail/secrets
listen on 0.0.0.0
listen on 0.0.0.0 port 587 tls auth <secrets>
action "relay" relay
match from any for any action "relay"
""", 0o644),
    "etc/mail/secrets": ("relayuser $2b$08$DEMOHASHDEMOHASHDEMOHASHDEMOHASHDEMOHAS\n", 0o644),
    "etc/mail/sendmail.mc": ("""divert(-1)dnl
OSTYPE(`linux')dnl
define(`confPRIVACY_FLAGS', `authwarnings')dnl
define(`confSMTP_LOGIN_MSG', `$j Sendmail $v/$Z; $b')dnl
FEATURE(`promiscuous_relay')dnl
FEATURE(`relay_based_on_MX')dnl
TRUST_AUTH_MECH(`LOGIN PLAIN')dnl
define(`confAUTH_MECHANISMS', `LOGIN PLAIN')dnl
MAILER(`smtp')dnl
""", 0o644),
    "etc/mail/access": ("Connect:localhost RELAY\nConnect:12 RELAY\nFrom:ceo@weak.example RELAY\n", 0o644),
}

_HARDENED_FILES: Dict[str, Tuple[str, int]] = {
    "etc/postfix/main.cf": ("""# hardened Postfix reference (OSmtpX)
myhostname = mx.example.org
mydomain = example.org
mynetworks = 127.0.0.0/8 [::1]/128 192.168.10.0/24
smtpd_banner = $myhostname ESMTP
disable_vrfy_command = yes
smtpd_helo_required = yes
smtpd_helo_restrictions = permit_mynetworks, reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname
smtpd_sender_restrictions = reject_non_fqdn_sender, reject_unknown_sender_domain
smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination
smtpd_recipient_restrictions = reject_unauth_destination, reject_unlisted_recipient
smtpd_tls_security_level = may
smtpd_tls_chain_files = /etc/postfix/tls/key.pem, /etc/postfix/tls/fullchain.pem
smtpd_tls_protocols = >=TLSv1.2
smtpd_tls_mandatory_protocols = >=TLSv1.2
smtpd_tls_mandatory_ciphers = high
smtpd_tls_exclude_ciphers = aNULL, eNULL, EXPORT, DES, 3DES, RC4, MD5, PSK, SRP
smtpd_tls_auth_only = yes
smtp_tls_security_level = may
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
soft_bounce = no
message_size_limit = 52428800
""", 0o644),
    "etc/postfix/master.cf": ("""# service type  private unpriv  chroot  wakeup  maxproc command + args
smtp      inet  n       -       y       -       -       smtpd
submission inet n       -       y       -       -       smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_tls_auth_only=yes
  -o smtpd_client_restrictions=permit_sasl_authenticated,reject
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
  -o smtpd_client_auth_rate_limit=10
submissions inet n      -       y       -       -       smtpd
  -o syslog_name=postfix/submissions
  -o smtpd_tls_wrappermode=yes
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_client_restrictions=permit_sasl_authenticated,reject
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
pickup    unix  n       -       y       60      1       pickup
""", 0o644),
    "etc/postfix/sasl_passwd": ("[smtp.provider.example]:587 relayuser:demo-only\n", 0o600),
    "etc/postfix/tls/key.pem": ("-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n", 0o600),
    "etc/exim4/exim4.conf": ("""# hardened Exim reference (OSmtpX)
primary_hostname = mx.example.org
domainlist local_domains = @ : localhost
domainlist relay_to_domains =
hostlist relay_from_hosts = <; 127.0.0.1 ; ::1 ; 192.168.10.0/24
acl_smtp_rcpt = acl_check_rcpt
acl_smtp_helo = acl_check_helo
acl_smtp_mail = acl_check_mail
tls_advertise_hosts = *
tls_certificate = /etc/exim4/exim.crt
tls_privatekey = /etc/exim4/exim.key
openssl_options = +no_sslv2 +no_sslv3 +no_tlsv1 +no_tlsv1_1
tls_require_ciphers = ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5
auth_advertise_hosts = ${if eq{$tls_in_cipher}{}{}{*}}
smtp_banner = $smtp_active_hostname ESMTP
smtp_accept_max = 100

begin acl

acl_check_helo:
  deny    condition = ${if isip{$sender_helo_name}}
  accept

acl_check_mail:
  require verify = sender
  accept

acl_check_rcpt:
  accept  hosts = :
  deny    message = Restricted characters in address
          local_parts = ^[.] : ^.*[@%!/|]
  accept  hosts = +relay_from_hosts
  accept  authenticated = *
  require message = relay not permitted
          domains = +local_domains : +relay_to_domains
  require verify = recipient
  accept

begin authenticators

plain_server:
  driver = plaintext
  public_name = PLAIN
  server_condition = ${if pam{$auth2:$auth3}}
  server_advertise_condition = ${if def:tls_in_cipher}
  server_set_id = $auth2
""", 0o644),
    "etc/exim4/exim.key": ("-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n", 0o600),
    "etc/exim4/update-exim4.conf.conf": ("""dc_eximconfig_configtype='internet'
dc_other_hostnames='example.org'
dc_local_interfaces='192.0.2.25 ; 127.0.0.1 ; ::1'
dc_relay_domains=''
dc_relay_nets='192.168.10.0/24'
dc_use_split_config='false'
""", 0o644),
    "etc/mail/smtpd.conf": ("""# hardened OpenSMTPD reference (OSmtpX)
pki mx.example.org cert "/etc/ssl/mx.example.org.crt"
pki mx.example.org key "/etc/ssl/private/mx.example.org.key"
table secrets file:/etc/mail/secrets
listen on lo
listen on egress tls pki mx.example.org
listen on egress port submission tls-require pki mx.example.org auth <secrets>
action "local_mail" maildir
action "outbound" relay
match from any for domain "example.org" action "local_mail"
match from local for any action "outbound"
match auth from any for any action "outbound"
""", 0o644),
    "etc/mail/secrets": ("relayuser $2b$08$DEMOHASHDEMOHASHDEMOHASHDEMOHASHDEMOHAS\n", 0o600),
    "etc/ssl/private/mx.example.org.key": ("-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n", 0o600),
    "etc/mail/sendmail.mc": ("""divert(-1)dnl
OSTYPE(`linux')dnl
define(`confPRIVACY_FLAGS', `authwarnings,goaway,restrictqrun')dnl
define(`confSMTP_LOGIN_MSG', `$j ESMTP')dnl
define(`confAUTH_OPTIONS', `A p y')dnl
TRUST_AUTH_MECH(`LOGIN PLAIN')dnl
define(`confAUTH_MECHANISMS', `LOGIN PLAIN')dnl
define(`confSERVER_CERT', `/etc/mail/tls/server.crt')dnl
define(`confSERVER_KEY', `/etc/mail/tls/server.key')dnl
define(`confSERVER_SSL_OPTIONS', `+SSL_OP_NO_SSLv2 +SSL_OP_NO_SSLv3 +SSL_OP_NO_TLSv1 +SSL_OP_NO_TLSv1_1')dnl
FEATURE(`access_db')dnl
MAILER(`smtp')dnl
""", 0o644),
    "etc/mail/tls/server.key": ("-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n", 0o600),
    "etc/mail/access": ("Connect:localhost RELAY\nConnect:127.0.0.1 RELAY\nConnect:192.168.10 RELAY\n", 0o644),
}

_DEMO_EXPECTED: List[str] = [
    "PF001", "PF003", "PF004", "PF005", "PF006", "PF009", "PF010", "PF011", "PF018", "PF019",
    "PM002", "PM005", "EX001", "EX002", "EX003", "EX004", "EX005", "EX007", "EX008", "EX009",
    "EX014", "DC001", "DC002", "OS001", "OS002", "OS003", "SM001", "SM002", "SM003", "SM004",
    "SM005", "SM006", "SM008", "SM010", "FS001", "FS004",
]

_TEMPLATE_MAP: Dict[str, List[str]] = {
    "postfix":   ["etc/postfix/main.cf", "etc/postfix/master.cf"],
    "exim":      ["etc/exim4/exim4.conf", "etc/exim4/update-exim4.conf.conf"],
    "opensmtpd": ["etc/mail/smtpd.conf"],
    "sendmail":  ["etc/mail/sendmail.mc", "etc/mail/access"],
}

def write_tree(root: Path, files: Dict[str, Tuple[str, int]]) -> None:
    for rel, (content, mode) in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        os.chmod(p, mode)

def hardened_template(mta: str) -> str:
    mta = mta.lower()
    keys = list(_TEMPLATE_MAP) if mta == "all" else [mta]
    out: List[str] = []
    for k in keys:
        for rel in _TEMPLATE_MAP.get(k, []):
            out.append("# " + "─" * 60)
            out.append("# /" + rel + "   (" + MTAS.get(k, k) + ")")
            out.append("# " + "─" * 60)
            out.append(_HARDENED_FILES[rel][0].rstrip())
            out.append("")
    return "\n".join(out) + "\n"

def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened trees in a temp dir, audit both, verify, clean up."""
    tmp = Path(tempfile.mkdtemp(prefix="osmtpx-demo-"))
    rc = 0
    try:
        weak_root, hard_root = tmp / "weak", tmp / "hardened"
        write_tree(weak_root, _WEAK_FILES)
        write_tree(hard_root, _HARDENED_FILES)
        if verbose:
            print_header("OSmtpX Self-Test (demo)")
            info("Temporary lab: " + str(tmp))
        weak = run_audit(discover(weak_root), weak_root)
        hard = run_audit(discover(hard_root), hard_root)
        got = {f["rule"] for f in weak["findings"]}
        missing = [r for r in _DEMO_EXPECTED if r not in got]
        hard_bad = [f for f in hard["findings"] if sev_at_least(f["severity"], "high")]
        hard_hits = sorted({f["rule"] for f in hard["findings"]} & set(_DEMO_EXPECTED))
        export_ok = True
        try:
            for name, (fn, _ext) in EXPORTERS.items():
                txt = fn(weak, "info")
                if name in ("json", "sarif"):
                    json.loads(txt)
                if not txt.strip():
                    export_ok = False
        except Exception as e:
            export_ok = False
            if verbose:
                err("Exporter failure: " + str(e))
        if verbose:
            section("Weak lab (" + str(len(weak["targets"])) + " files)")
            rows = []
            for rid in _DEMO_EXPECTED:
                hit = rid in got
                rows.append([color("DETECTED", C.GREEN) if hit else color("MISSED", C.RED + C.BOLD),
                             rid, RULES[rid]["title"], RULES[rid]["severity"]])
            table(["Status", "Rule", "Title", "Sev"], rows, max_col=60)
            print("  │ weak score " + str(weak["score"]) + "/100 grade " + grade_color(weak["grade"])
                  + "  (" + str(len(weak["findings"])) + " findings)")
            section("Hardened lab (" + str(len(hard["targets"])) + " files)")
            if hard["findings"]:
                render_compact(hard)
            else:
                ok("No findings.")
            print("  │ hardened score " + str(hard["score"]) + "/100 grade " + grade_color(hard["grade"]))
            print()
        if missing:
            rc = 3
            if verbose:
                err("Missed detections: " + ", ".join(missing))
        if hard_bad or hard_hits:
            rc = 3
            if verbose:
                err("Hardened set produced high/critical or expected-weak findings: "
                    + ", ".join(sorted({f["rule"] for f in hard_bad} | set(hard_hits))))
        if not export_ok:
            rc = 3
        if rc == 0 and verbose:
            ok("All " + str(len(_DEMO_EXPECTED)) + " expected weaknesses detected; hardened set clean "
               "(no high/critical); exporters OK.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if verbose:
            info("Temporary lab removed.")
    return rc
