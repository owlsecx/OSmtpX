from __future__ import annotations

from typing import Dict

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════

RULES: Dict[str, Dict[str, str]] = {}

_MITRE_NAMES: Dict[str, str] = {
    "T1090":     "Proxy",
    "T1566":     "Phishing",
    "T1656":     "Impersonation",
    "T1589.002": "Gather Victim Identity Information: Email Addresses",
    "T1592.002": "Gather Victim Host Information: Software",
    "T1557":     "Adversary-in-the-Middle",
    "T1040":     "Network Sniffing",
    "T1110":     "Brute Force",
    "T1110.003": "Brute Force: Password Spraying",
    "T1078":     "Valid Accounts",
    "T1499":     "Endpoint Denial of Service",
    "T1498":     "Network Denial of Service",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.004": "Unsecured Credentials: Private Keys",
    "T1565.002": "Data Manipulation: Transmitted Data Manipulation",
    "T1584":     "Compromise Infrastructure",
    "T1114":     "Email Collection",
}

def _r(rid: str, mta: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
       desc: str, fix: str) -> None:
    RULES[rid] = {
        "id": rid, "mta": mta, "category": cat, "severity": sev, "title": title,
        "cwe": cwe, "mitre": mitre, "description": desc, "fix": fix,
    }

# ── Postfix main.cf ───────────────────────────────────────────
_r("PF001", "postfix", "relay", "critical", "mynetworks trusts an overly broad network", "CWE-441", "T1090; T1566",
   "Every client inside mynetworks is allowed to relay through permit_mynetworks. A world or very large public range turns the server into an open "
   "relay for spammers and phishers.",
   "Restrict mynetworks to loopback and the exact internal subnets that must relay, e.g. 'mynetworks = 127.0.0.0/8 [::1]/128 192.0.2.0/28'. Let "
   "remote users relay only after SMTP AUTH.")
_r("PF002", "postfix", "relay", "medium", "mynetworks_style trusts the whole subnet/class", "CWE-284", "T1090",
   "With mynetworks unset, mynetworks_style=class trusts the entire legacy class A/B/C network of every interface and 'subnet' trusts every attached "
   "subnet — often far more hosts than intended.",
   "Set 'mynetworks_style = host' or define an explicit 'mynetworks' list.")
_r("PF003", "postfix", "relay", "critical", "No reject_unauth_destination in relay/recipient restrictions", "CWE-441", "T1090; T1566",
   "Neither smtpd_relay_restrictions nor smtpd_recipient_restrictions blocks mail for foreign domains from unauthenticated clients. The server will "
   "relay mail for anyone (open relay).",
   "Use 'smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination' (or defer_unauth_destination) and keep "
   "it before any 'permit'.")
_r("PF004", "postfix", "relay", "high", "Unconditional 'permit' precedes the destination check", "CWE-863", "T1090",
   "A bare 'permit' in a restriction list ends evaluation before reject_unauth_destination is reached, so that list no longer protects against "
   "relaying.",
   "Remove the bare 'permit' or move it after reject_unauth_destination.")
_r("PF005", "postfix", "relay", "medium", "permit_mx_backup is used", "CWE-441", "T1090; T1566",
   "permit_mx_backup accepts mail for any domain whose DNS MX lists this host — anyone can publish such an MX record and abuse the server as a "
   "relay/backscatter source. Postfix documents it as deprecated.",
   "Remove permit_mx_backup; list backup domains explicitly in relay_domains with relay_recipient_maps, or set permit_mx_backup_networks if it must "
   "stay.")
_r("PF006", "postfix", "enum", "medium", "VRFY command enabled (disable_vrfy_command = no)", "CWE-200", "T1589.002",
   "SMTP VRFY lets unauthenticated clients test whether mailbox names exist, enabling user enumeration for phishing and password spraying.",
   "Set 'disable_vrfy_command = yes'.")
_r("PF007", "postfix", "tls", "high", "STARTTLS not offered for inbound SMTP", "CWE-319", "T1040; T1557",
   "smtpd_tls_security_level is unset/none, so inbound mail and any credentials travel in cleartext.",
   "Set 'smtpd_tls_security_level = may' on port 25 with a valid smtpd_tls_chain_files/cert and key.")
_r("PF008", "postfix", "tls", "low", "Outbound SMTP never uses TLS (smtp_tls_security_level)", "CWE-319", "T1040",
   "smtp_tls_security_level is unset/none: mail relayed to other servers is never encrypted, even when the receiving MTA supports STARTTLS.",
   "Set 'smtp_tls_security_level = may' (or 'dane'/'encrypt' for known partners).")
_r("PF009", "postfix", "tls", "high", "Outdated SSL/TLS protocol versions allowed", "CWE-327", "T1557",
   "The protocol list still accepts SSLv2/SSLv3 or TLSv1.0/1.1, which are deprecated (RFC 8996) and vulnerable to downgrade and padding-oracle "
   "attacks.",
   "Use 'smtpd_tls_mandatory_protocols = >=TLSv1.2' and 'smtpd_tls_protocols = >=TLSv1.2' (or '!SSLv2, !SSLv3, !TLSv1, !TLSv1.1' on Postfix < 3.6).")
_r("PF010", "postfix", "tls", "high", "Weak cipher grade or weak cipher list configured", "CWE-326", "T1557",
   "export/low cipher grades or cipher lists containing NULL, EXPORT, RC4, DES, 3DES or MD5 allow trivially breakable or unauthenticated encryption.",
   "Use 'smtpd_tls_mandatory_ciphers = high' and 'smtpd_tls_exclude_ciphers = aNULL, eNULL, EXPORT, DES, 3DES, RC4, MD5, PSK, SRP'.")
_r("PF011", "postfix", "auth", "high", "SMTP AUTH allowed before TLS (plaintext credentials)", "CWE-523", "T1040; T1078",
   "SASL is enabled but smtpd_tls_auth_only is not 'yes', so AUTH PLAIN/LOGIN can be used over an unencrypted session on port 25 and passwords can be"
   " sniffed.",
   "Set 'smtpd_tls_auth_only = yes' and offer AUTH only on submission (587) / submissions (465).")
_r("PF012", "postfix", "auth", "medium", "SMTP AUTH enabled on the public MX port (25)", "CWE-307", "T1110; T1110.003",
   "smtpd_sasl_auth_enable=yes in main.cf applies to the port-25 smtpd. Internet-facing AUTH on the MX is a magnet for password spraying.",
   "Leave smtpd_sasl_auth_enable=no in main.cf and enable it with -o overrides only for submission/submissions in master.cf.")
_r("PF013", "postfix", "auth", "medium", "Anonymous SASL mechanisms not excluded", "CWE-287", "T1078",
   "smtpd_sasl_security_options was set without 'noanonymous', allowing ANONYMOUS SASL login and therefore relay via permit_sasl_authenticated.",
   "Set 'smtpd_sasl_security_options = noanonymous, noplaintext' and 'smtpd_sasl_tls_security_options = noanonymous'.")
_r("PF014", "postfix", "auth", "low", "No SMTP AUTH rate limiting", "CWE-307", "T1110",
   "SASL is enabled but smtpd_client_auth_rate_limit is 0/unset, so a client can try unlimited passwords (anvil does not throttle AUTH).",
   "Set e.g. 'smtpd_client_auth_rate_limit = 10' and use fail2ban/postscreen.")
_r("PF015", "postfix", "policy", "low", "HELO/EHLO not required (smtpd_helo_required = no)", "CWE-20", "T1566",
   "Clients may skip HELO/EHLO, defeating HELO-based restrictions and simplifying spam bots.",
   "Set 'smtpd_helo_required = yes'.")
_r("PF016", "postfix", "policy", "low", "smtpd_helo_restrictions missing", "CWE-20", "T1566",
   "No HELO restrictions are configured; malformed or forged HELO names are accepted.",
   "Set 'smtpd_helo_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname'.")
_r("PF017", "postfix", "policy", "medium", "No sender restrictions", "CWE-290", "T1566; T1656",
   "Neither smtpd_sender_restrictions nor the recipient restrictions validate the envelope sender (reject_unknown_sender_domain, "
   "reject_non_fqdn_sender, reject_sender_login_mismatch), allowing forged and non-existent senders.",
   "Set 'smtpd_sender_restrictions = reject_non_fqdn_sender, reject_unknown_sender_domain' and use reject_sender_login_mismatch on submission.")
_r("PF018", "postfix", "resilience", "medium", "soft_bounce = yes left enabled", "CWE-400", "T1499",
   "soft_bounce converts every permanent rejection into a temporary one. Senders retry forever, queues and logs grow, and backscatter increases. It "
   "is meant only for short testing windows.",
   "Set 'soft_bounce = no' (default).")
_r("PF019", "postfix", "disclosure", "low", "SMTP banner discloses software version", "CWE-200", "T1592.002",
   "smtpd_banner contains $mail_version (or a literal version) which helps attackers match exploits to the exact MTA build.",
   "Use 'smtpd_banner = $myhostname ESMTP'.")
_r("PF020", "postfix", "tls", "high", "TLS enabled without a server certificate/key", "CWE-295", "T1557",
   "TLS is requested but no smtpd_tls_chain_files / smtpd_tls_cert_file is configured — STARTTLS will fail or Postfix will silently disable it.",
   "Configure 'smtpd_tls_chain_files = /etc/postfix/key.pem, /etc/postfix/fullchain.pem'.")
_r("PF021", "postfix", "relay", "high", "allow_untrusted_routing = yes", "CWE-441", "T1090",
   "Sender-specified routing (user@domain@relay, user%domain@relay, !-paths) from untrusted clients is honoured, a classic open-relay bypass of "
   "relay_domains.",
   "Set 'allow_untrusted_routing = no' (default).")
_r("PF022", "postfix", "relay", "critical", "relay_domains accepts every domain", "CWE-441", "T1090; T1566",
   "relay_domains is a wildcard / static:all, so permit_auth_destination authorises relaying to any domain.",
   "List only the domains you are an MX backup/gateway for, e.g. 'relay_domains = example.org'.")
_r("PF023", "postfix", "resilience", "low", "Unlimited message size (message_size_limit = 0)", "CWE-770", "T1499",
   "message_size_limit=0 removes the per-message cap; a single client can exhaust disk and queue.",
   "Set a bounded size such as 'message_size_limit = 52428800'.")
_r("PF024", "postfix", "resilience", "low", "Excessive recipients per message", "CWE-770", "T1499",
   "smtpd_recipient_limit is 0 or very large, easing bulk-spam and backscatter amplification.",
   "Keep 'smtpd_recipient_limit' at 1000 or lower.")
_r("PF025", "postfix", "enum", "low", "Unknown recipients accepted (smtpd_reject_unlisted_recipient = no)", "CWE-204", "T1589.002",
   "Mail for non-existent local users is accepted and bounced later (backscatter); differences in later handling still allow enumeration.",
   "Set 'smtpd_reject_unlisted_recipient = yes' (default).")
_r("PF026", "postfix", "disclosure", "low", "Debug peer logging enabled", "CWE-532", "T1114",
   "debug_peer_list/debug_peer_level cause verbose session logging that can contain message data and AUTH exchanges.",
   "Remove debug_peer_list and keep debug_peer_level at 2 after troubleshooting.")
_r("PF027", "postfix", "disclosure", "low", "Authenticated username added to Received headers", "CWE-200", "T1589.002",
   "smtpd_sasl_authenticated_header = yes leaks SASL login names to every recipient.",
   "Set 'smtpd_sasl_authenticated_header = no'.")
_r("PF028", "postfix", "tls", "info", "TLS mandatory on public port 25", "CWE-16", "",
   "smtpd_tls_security_level=encrypt on the public MX violates RFC 3207 §4 and will refuse mail from senders without STARTTLS. Usually only "
   "appropriate for submission.",
   "Use 'may' on port 25 and 'encrypt' only via master.cf for submission.")
_r("PF029", "postfix", "tls", "low", "Opportunistic TLS still accepts TLSv1.0/1.1 (defaults)", "CWE-327", "T1557",
   "Protocol lists are left at their defaults which still permit TLSv1.0/1.1 for opportunistic STARTTLS sessions.",
   "Set 'smtpd_tls_protocols = >=TLSv1.2' if your peers allow; at minimum keep mandatory >=TLSv1.2.")
# ── Postfix master.cf ─────────────────────────────────────────
_r("PM001", "postfix", "auth", "info", "No submission (587) or submissions (465) service", "CWE-16", "",
   "master.cf defines no enabled submission/submissions service; users likely authenticate on port 25 instead.",
   "Enable 'submission inet n - y - - smtpd' with -o smtpd_tls_security_level=encrypt and -o smtpd_sasl_auth_enable=yes.")
_r("PM002", "postfix", "tls", "high", "Submission service does not enforce TLS", "CWE-319", "T1040; T1557",
   "The submission service inherits smtpd_tls_security_level=may/none. Clients can authenticate and submit mail without encryption (STARTTLS "
   "stripping).",
   "Add '-o smtpd_tls_security_level=encrypt' to the submission service.")
_r("PM003", "postfix", "auth", "medium", "Submission service lacks an AUTH-only relay policy", "CWE-284", "T1078",
   "submission should accept mail only from authenticated users ('permit_sasl_authenticated, reject'). Without it the port behaves like port 25.",
   "Add '-o smtpd_sasl_auth_enable=yes' and '-o smtpd_client_restrictions=permit_sasl_authenticated,reject'.")
_r("PM004", "postfix", "tls", "high", "submissions/smtps (465) without TLS wrapper mode", "CWE-319", "T1040",
   "Port 465 expects implicit TLS. Without '-o smtpd_tls_wrappermode=yes' the service speaks cleartext SMTP on the 'secure' port.",
   "Add '-o smtpd_tls_wrappermode=yes' to the submissions/smtps service.")
_r("PM005", "postfix", "relay", "critical", "master.cf override turns a service into an open relay", "CWE-441", "T1090; T1566",
   "A -o smtpd_relay_restrictions/smtpd_recipient_restrictions override on a network service permits without reject_unauth_destination or SASL — "
   "anyone reaching that port can relay.",
   "Use '-o smtpd_relay_restrictions=permit_sasl_authenticated,reject' on submission ports.")
_r("PM006", "postfix", "disclosure", "low", "Verbose (-v) logging on an SMTP service", "CWE-532", "T1114",
   "smtpd runs with -v; logs will contain full protocol exchanges, potentially AUTH data.",
   "Remove '-v' from the service command line.")
_r("PM007", "postfix", "auth", "medium", "Service overrides weaken AUTH/TLS coupling", "CWE-523", "T1040",
   "A service enables SASL via -o but explicitly sets smtpd_tls_auth_only=no, so passwords can be sent before STARTTLS on that port.",
   "Set '-o smtpd_tls_auth_only=yes' (or remove the override).")
# ── Exim ──────────────────────────────────────────────────────
_r("EX001", "exim", "relay", "critical", "RCPT ACL accepts from any host (hosts = *)", "CWE-441", "T1090; T1566",
   "An 'accept hosts = *' statement in the RCPT ACL accepts every recipient from every client before the relay check — an open relay.",
   "Replace with 'accept hosts = +relay_from_hosts' and keep 'require message = relay not permitted  domains = +local_domains : +relay_to_domains'.")
_r("EX002", "exim", "relay", "critical", "relay_from_hosts is overly broad", "CWE-441", "T1090",
   "hostlist relay_from_hosts includes the whole Internet or a large public range; hosts in it may relay to any domain.",
   "Set 'hostlist relay_from_hosts = <; 127.0.0.1 ; ::1' plus exact internal subnets.")
_r("EX003", "exim", "relay", "high", "RCPT ACL has no relay (domains) restriction", "CWE-284", "T1090",
   "No 'require domains = +local_domains : +relay_to_domains' or 'deny !domains = …' statement is present in the RCPT ACL. Unless every accept is "
   "tightly scoped the server may relay.",
   "Add 'require message = relay not permitted  domains = +local_domains : +relay_to_domains'.")
_r("EX004", "exim", "enum", "medium", "VRFY/EXPN ACL accepts requests", "CWE-200", "T1589.002",
   "acl_smtp_vrfy/acl_smtp_expn point to an ACL that accepts, so anyone can verify or expand local addresses and aliases.",
   "Remove acl_smtp_vrfy/acl_smtp_expn (Exim then refuses VRFY/EXPN) or restrict to localhost.")
_r("EX005", "exim", "tls", "high", "STARTTLS not advertised / no certificate", "CWE-319", "T1040; T1557",
   "tls_advertise_hosts is empty or no tls_certificate is configured, so sessions are cleartext.",
   "Set 'tls_advertise_hosts = *', 'tls_certificate' and 'tls_privatekey'.")
_r("EX006", "exim", "tls", "high", "Weak TLS protocols or ciphers (Exim)", "CWE-327", "T1557",
   "tls_require_ciphers / openssl_options re-enable SSLv3/TLSv1.0/1.1 or weak cipher families.",
   "Use 'openssl_options = +no_sslv2 +no_sslv3 +no_tlsv1 +no_tlsv1_1' and a modern tls_require_ciphers (e.g. "
   "'ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5').")
_r("EX007", "exim", "auth", "high", "Plaintext authenticator advertised without TLS", "CWE-523", "T1040; T1078",
   "A PLAIN/LOGIN authenticator has no server_advertise_condition tied to TLS and auth_advertise_hosts is not restricted, so passwords can be sent in"
   " cleartext.",
   "Add 'server_advertise_condition = ${if def:tls_in_cipher}' or set 'auth_advertise_hosts = ${if eq{$tls_in_cipher}{}{}{*}}'.")
_r("EX008", "exim", "auth", "medium", "Hardcoded credential in authenticator", "CWE-798", "T1552.001",
   "server_condition compares $auth2/$auth3 against literal strings, storing a password in the configuration file.",
   "Look credentials up in a protected file (lsearch) with crypteq hashes or use Dovecot/Cyrus.")
_r("EX009", "exim", "disclosure", "low", "smtp_banner discloses Exim version", "CWE-200", "T1592.002",
   "The greeting includes $version_number, revealing the exact Exim release (many have public RCEs).",
   "Use 'smtp_banner = $smtp_active_hostname ESMTP'.")
_r("EX010", "exim", "policy", "low", "No HELO/EHLO verification policy", "CWE-20", "T1566",
   "acl_smtp_helo is unset and no helo_verify/helo_try_verify hosts are configured, or helo_accept_junk_hosts allows everything.",
   "Add an acl_smtp_helo that rejects syntactically invalid or IP-literal HELO names.")
_r("EX011", "exim", "policy", "low", "No sender verification in RCPT/MAIL ACLs", "CWE-290", "T1566; T1656",
   "Neither 'verify = sender' nor a MAIL ACL is used, so non-existent or forged sender domains are accepted.",
   "Add 'require verify = sender' (or a deny for unroutable sender domains).")
_r("EX012", "exim", "resilience", "low", "Unlimited concurrent SMTP connections", "CWE-770", "T1499",
   "smtp_accept_max = 0 removes the connection cap.",
   "Set 'smtp_accept_max = 100' and 'smtp_accept_max_per_host = 10'.")
_r("EX013", "exim", "tls", "medium", "Port 465 listed without tls_on_connect_ports", "CWE-319", "T1040",
   "daemon_smtp_ports includes 465/smtps but tls_on_connect_ports does not, so that port speaks cleartext SMTP.",
   "Set 'tls_on_connect_ports = 465'.")
_r("EX014", "exim", "policy", "medium", "untrusted_set_sender allows forging envelope senders", "CWE-290", "T1656",
   "untrusted_set_sender = * lets any local user set an arbitrary envelope sender.",
   "Remove untrusted_set_sender or limit it to specific patterns.")
_r("EX015", "exim", "resilience", "low", "SMTP synchronisation checks disabled", "CWE-20", "T1566",
   "smtp_enforce_sync is false; clients that pipeline without negotiation (spam bots) are not rejected.",
   "Remove 'no_smtp_enforce_sync' (default true).")
_r("EX016", "exim", "relay", "critical", "Unconditional accept in RCPT ACL", "CWE-441", "T1090; T1566",
   "A bare 'accept' with no conditions precedes the relay check, accepting every recipient.",
   "Remove the bare 'accept' or scope it with hosts/authenticated/domains conditions.")
_r("EX017", "exim", "relay", "high", "RCPT ACL accepts based only on the sender address", "CWE-290", "T1090; T1656",
   "An accept statement trusts 'senders = …' (or sender_domains) without host or auth checks. The envelope sender is attacker-controlled, so forging "
   "it allows relaying.",
   "Add 'authenticated = *' or 'hosts = +relay_from_hosts' to that statement.")
_r("EX018", "exim", "relay", "info", "No RCPT ACL configured", "CWE-16", "",
   "acl_smtp_rcpt is unset; Exim then refuses all incoming recipients. Verify this host is meant to be send-only.",
   "Set 'acl_smtp_rcpt = acl_check_rcpt' if the host must receive mail.")
_r("EX019", "exim", "relay", "medium", "relay_from_hosts includes a large network", "CWE-284", "T1090",
   "relay_from_hosts contains a large public prefix; every host inside may relay.",
   "Narrow the hostlist to the exact relay clients.")
# ── Debian update-exim4.conf.conf ─────────────────────────────
_r("DC001", "debian-exim", "relay", "critical", "dc_relay_nets trusts an overly broad network", "CWE-441", "T1090; T1566",
   "dc_relay_nets feeds relay_from_hosts. A world/large public range creates an open relay.",
   "Set dc_relay_nets='' or only exact internal subnets, then run update-exim4.conf.")
_r("DC002", "debian-exim", "relay", "critical", "dc_relay_domains is a wildcard", "CWE-441", "T1090",
   "dc_relay_domains='*' makes every domain a relay_to_domain.",
   "List only the domains this host relays for.")
_r("DC003", "debian-exim", "relay", "info", "Internet MTA listening on all interfaces", "CWE-16", "",
   "dc_eximconfig_configtype='internet' with empty dc_local_interfaces listens on every address. Expected for an MX, but confirm the host is meant to"
   " be public.",
   "Set dc_local_interfaces='127.0.0.1 ; ::1' for local-only hosts.")
_r("DC004", "debian-exim", "auth", "medium", "Smarthost credentials file permissions not verifiable", "CWE-522", "T1552.001",
   "A smarthost is configured; /etc/exim4/passwd.client must be mode 0640 root:Debian-exim.",
   "chmod 640 /etc/exim4/passwd.client && chown root:Debian-exim /etc/exim4/passwd.client")
# ── OpenSMTPD ─────────────────────────────────────────────────
_r("OS001", "opensmtpd", "tls", "high", "Public listener without TLS", "CWE-319", "T1040; T1557",
   "A 'listen on' directive for a non-loopback interface has neither tls, tls-require nor smtps, so STARTTLS is never offered.",
   'Use \'pki mx.example.org cert "…" key "…"\' and \'listen on egress tls pki mx.example.org\'.')
_r("OS002", "opensmtpd", "auth", "high", "AUTH offered without mandatory TLS", "CWE-523", "T1040; T1078",
   "The listener enables auth/auth-optional but not tls-require/smtps; credentials may be sent in cleartext.",
   "Use 'listen on egress port submission tls-require pki NAME auth'.")
_r("OS003", "opensmtpd", "relay", "critical", "Open relay: match from any for any → relay action", "CWE-441", "T1090; T1566",
   "A rule relays mail from any source to any destination without requiring authentication.",
   'Use \'match from any for domain <local> action "local"\' and \'match auth from any for any action "relay"\' (or \'from local\').')
_r("OS004", "opensmtpd", "relay", "high", "Relay rule trusts an overly broad source network", "CWE-441", "T1090",
   "A relay rule matches 'from src' with a world or large public network.",
   "Restrict 'from src' to exact internal subnets or require auth.")
_r("OS005", "opensmtpd", "tls", "medium", "TLS listener without a pki", "CWE-295", "T1557",
   "The listener asks for TLS but names no pki and no pki block exists for its hostname.",
   "Declare 'pki NAME cert … key …' and add 'pki NAME' to the listener.")
_r("OS006", "opensmtpd", "tls", "high", "Weak protocols/ciphers on listener", "CWE-327", "T1557",
   "protocols/ciphers enable TLSv1.0/1.1 or weak cipher families.",
   'Use \'protocols "tlsv1.2,tlsv1.3"\' and \'ciphers "secure"\'.')
_r("OS007", "opensmtpd", "tls", "medium", "Submission port uses opportunistic TLS", "CWE-319", "T1040",
   "Port 587 listener uses 'tls' rather than 'tls-require'; STARTTLS can be stripped.",
   "Use 'tls-require' on the submission listener.")
_r("OS008", "opensmtpd", "auth", "medium", "AUTH enabled on port 25 listener", "CWE-307", "T1110; T1110.003",
   "SMTP AUTH on the MX port invites password spraying.",
   "Offer auth only on 'port submission' or 'smtps'.")
_r("OS009", "opensmtpd", "auth", "medium", "Inline credentials table in smtpd.conf", "CWE-798", "T1552.001",
   "A table defines user/password pairs inline in the main configuration file.",
   "Move credentials to a 0640 file table (table creds file:/etc/mail/secrets) with bcrypt hashes.")
_r("OS010", "opensmtpd", "relay", "critical", "Legacy 'accept from any for any relay' rule", "CWE-441", "T1090; T1566",
   "Pre-6.4 grammar accepting from any source for any destination and relaying.",
   "Rewrite using 'match auth from any for any action relay'.")
# ── Sendmail ──────────────────────────────────────────────────
_r("SM001", "sendmail", "enum", "medium", "VRFY not disabled (PrivacyOptions lacks novrfy/goaway)", "CWE-200", "T1589.002",
   "Without novrfy, SMTP VRFY reveals valid local users.",
   "define(`confPRIVACY_FLAGS', `authwarnings,goaway,restrictqrun')dnl")
_r("SM002", "sendmail", "enum", "medium", "EXPN not disabled (PrivacyOptions lacks noexpn/goaway)", "CWE-200", "T1589.002",
   "EXPN expands aliases and mailing lists, disclosing internal recipients.",
   "Add noexpn (or goaway) to confPRIVACY_FLAGS.")
_r("SM003", "sendmail", "relay", "critical", "FEATURE(promiscuous_relay) enabled", "CWE-441", "T1090; T1566",
   "promiscuous_relay disables all relay checks — an open relay.",
   "Remove FEATURE(`promiscuous_relay') and rebuild sendmail.cf.")
_r("SM004", "sendmail", "relay", "high", "Risky relay FEATURE enabled", "CWE-441", "T1090",
   "relay_based_on_MX, loose_relay_check, relay_local_from or relay_mail_from allow relaying controlled by DNS or forgeable sender data.",
   "Remove the FEATURE and authorise relaying via access-map 'Connect:' entries or SMTP AUTH.")
_r("SM005", "sendmail", "auth", "high", "AUTH PLAIN/LOGIN allowed without TLS (AuthOptions lacks 'p')", "CWE-523", "T1040",
   "Plaintext mechanisms are trusted but AuthOptions lacks 'p', so they are offered before STARTTLS.",
   "define(`confAUTH_OPTIONS', `A p y')dnl")
_r("SM006", "sendmail", "disclosure", "low", "Greeting discloses Sendmail version", "CWE-200", "T1592.002",
   "SmtpGreetingMessage contains $v/$Z (version macros).",
   "define(`confSMTP_LOGIN_MSG', `$j ESMTP')dnl")
_r("SM007", "sendmail", "tls", "high", "Weak SSL/TLS options or cipher list (Sendmail)", "CWE-327", "T1557",
   "ServerSSLOptions re-enables SSLv2/SSLv3 or CipherList contains weak families.",
   "define(`confSERVER_SSL_OPTIONS', `+SSL_OP_NO_SSLv2 +SSL_OP_NO_SSLv3 +SSL_OP_NO_TLSv1 +SSL_OP_NO_TLSv1_1')dnl and a modern confCIPHER_LIST.")
_r("SM008", "sendmail", "tls", "high", "No STARTTLS server certificate configured", "CWE-319", "T1040; T1557",
   "confSERVER_CERT/confSERVER_KEY (ServerCertFile/ServerKeyFile) are not set, so STARTTLS is unavailable.",
   "define(`confSERVER_CERT', `/etc/mail/tls/server.crt') and confSERVER_KEY.")
_r("SM009", "sendmail", "policy", "medium", "Sender checks relaxed by FEATURE", "CWE-290", "T1566; T1656",
   "accept_unresolvable_domains / accept_unqualified_senders disable envelope sender validation.",
   "Remove these FEATUREs.")
_r("SM010", "sendmail", "relay", "high", "access map grants RELAY to a broad or forgeable key", "CWE-441", "T1090",
   "An access-map entry grants RELAY to a large public network or to a 'From:' sender key (sender addresses are forgeable).",
   "Grant RELAY only to 'Connect:' entries for exact internal hosts/subnets.")
_r("SM011", "sendmail", "tls", "low", "TLSv1.0/1.1 not disabled (Sendmail defaults)", "CWE-327", "T1557",
   "STARTTLS is configured but ServerSSLOptions does not disable TLSv1.0/1.1.",
   "Add +SSL_OP_NO_TLSv1 +SSL_OP_NO_TLSv1_1 to confSERVER_SSL_OPTIONS.")
# ── Filesystem / secrets ──────────────────────────────────────
_r("FS001", "filesystem", "perms", "critical", "World-readable SASL password map / credential file", "CWE-732", "T1552.001",
   "A credential store (sasl_passwd, sasldb2, OpenSMTPD secrets, Exim passwd.client, authinfo) is readable by every local user.",
   "chmod 600 (or 640 with the MTA group) and chown root on the file and its compiled .db/.lmdb.")
_r("FS002", "filesystem", "perms", "high", "World-writable credential file", "CWE-732", "T1552.001",
   "Any local user can replace stored credentials, hijacking relay authentication.",
   "chmod o-w and restore ownership to root.")
_r("FS003", "filesystem", "perms", "high", "World-writable MTA configuration file", "CWE-732", "T1565.002",
   "Any local user can rewrite relay/TLS policy (or add pipe deliveries that run commands).",
   "chmod 644 (or stricter) and chown root:root.")
_r("FS004", "filesystem", "perms", "critical", "TLS private key readable by everyone", "CWE-522", "T1552.004",
   "The MTA's TLS private key is world-readable, allowing impersonation and decryption of non-PFS sessions.",
   "chmod 600 the key (640 root:mail-group if the MTA drops privileges).")
_r("FS005", "filesystem", "perms", "low", "Credential file readable by a non-root group", "CWE-732", "T1552.001",
   "Group read access is granted to a non-root group; ensure only the MTA belongs to it.",
   "Restrict to the MTA's own group (e.g. postfix / Debian-exim / _smtpd).")
_r("FS006", "filesystem", "perms", "info", "Referenced secret file not present under root", "CWE-16", "",
   "A configuration references a credential/key file that was not found under the audit root (may live elsewhere in the real system).",
   "Verify the path on the live host and check its permissions.")
