from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .context import AuditContext, Target
from .exim_parse import exim_expand_macros, exim_line, exim_opt
from .net_breadth import classify_network, exim_list, weak_cipher_terms

# ═══════════════════════════════════════════════════════════════
# EXIM RULE ENGINE
# ═══════════════════════════════════════════════════════════════

_EXIM_RELAY_CONDS = ("domains", "!domains")
_EXIM_SCOPE_CONDS = ("hosts", "authenticated", "domains", "!domains", "local_parts", "recipients",
                     "verify", "condition", "acl", "encrypted", "dnslists")

def _acl_named(cfg: Dict[str, Any], name: Optional[str]) -> Optional[List[Dict[str, Any]]]:
    if not name:
        return None
    name = name.strip()
    if name in cfg["acls"]:
        return cfg["acls"][name]
    return None

def _cond_map(stmt: Dict[str, Any]) -> Dict[str, str]:
    return {k: v for k, v in stmt["conds"]}

def audit_exim(t: Target, ctx: AuditContext) -> None:
    cfg: Dict[str, Any] = t.parsed
    M = "exim"

    # ── relay_from_hosts breadth ──
    rfh = cfg["lists"].get("relay_from_hosts")
    if rfh:
        val = exim_expand_macros(cfg, rfh[1], cfg.get("_dc_macros"))
        bad = False
        for item in exim_list(val):
            lvl, why = classify_network(item)
            if lvl in ("world", "huge"):
                ctx.add("EX002", t, rfh[2], "hostlist relay_from_hosts = " + rfh[1],
                        "Item '" + item + "' " + why + ".")
                bad = True
            elif lvl == "large":
                ctx.add("EX019", t, rfh[2], "hostlist relay_from_hosts = " + rfh[1],
                        "Item '" + item + "' is a " + why + ".")
                bad = True
        if not bad:
            ctx.ok(M, "relay_from_hosts limited to narrow networks", t.display)

    # ── RCPT ACL ──
    rcpt_name = exim_opt(cfg, "acl_smtp_rcpt")
    rcpt = _acl_named(cfg, rcpt_name)
    if rcpt_name is None:
        ctx.add("EX018", t, 0, "acl_smtp_rcpt unset")
    elif rcpt is None:
        ctx.notes.append("acl_smtp_rcpt = " + rcpt_name + " (inline or undefined ACL — not analysed)")
    else:
        blocked = False
        open_found = False
        for st in rcpt:
            cm = _cond_map(st)
            names = set(cm)
            if st["verb"] in ("require", "deny", "drop", "defer"):
                if st["verb"] == "require" and "domains" in names:
                    blocked = True; break
                if st["verb"] in ("deny", "drop", "defer") and "!domains" in names:
                    blocked = True; break
                continue
            if st["verb"] != "accept":
                continue
            real = names - {"message", "log_message", "logwrite", "control", "set", "endpass",
                            "delay", "add_header", "remove_header"}
            if not real:
                ctx.add("EX016", t, st["line"], st["text"])
                open_found = True
                continue
            hosts = cm.get("hosts")
            if hosts is not None:
                items = exim_list(exim_expand_macros(cfg, hosts, cfg.get("_dc_macros")))
                worldish = any(classify_network(i)[0] == "world" for i in items)
                if worldish and not (real & {"authenticated", "domains", "local_parts", "recipients",
                                             "verify", "encrypted", "condition"}):
                    ctx.add("EX001", t, st["line"], st["text"])
                    open_found = True
                continue
            if (real & {"senders", "sender_domains"}) and not (real & {"authenticated", "hosts", "domains",
                                                                       "local_parts", "recipients",
                                                                       "condition", "encrypted"}):
                ctx.add("EX017", t, st["line"], st["text"])
                open_found = True
        if not blocked:
            ctx.add("EX003", t, rcpt[0]["line"] if rcpt else 0, "ACL " + str(rcpt_name)
                    + " (" + str(len(rcpt)) + " statements, none restrict domains)")
        elif not open_found:
            ctx.ok(M, "RCPT ACL restricts relaying to local/relay domains", t.display)
        has_sender_verify = any(("verify", "sender") == (k, v.split("/")[0].strip()) or
                                (k == "verify" and v.startswith("sender"))
                                for st in rcpt for k, v in st["conds"])
        if not has_sender_verify and exim_opt(cfg, "acl_smtp_mail") is None:
            ctx.add("EX011", t, rcpt[0]["line"] if rcpt else 0, "no 'verify = sender' in " + str(rcpt_name))

    # ── VRFY / EXPN ──
    for key in ("acl_smtp_vrfy", "acl_smtp_expn"):
        v = exim_opt(cfg, key)
        if v is None:
            continue
        vv = v.strip().lower()
        acl = _acl_named(cfg, v)
        if vv == "accept" or (acl and acl[0]["verb"] == "accept" and
                              not (set(_cond_map(acl[0])) & {"hosts", "authenticated"})):
            ctx.add("EX004", t, exim_line(cfg, key), key + " = " + v)
        elif acl and acl[0]["verb"] == "accept":
            ctx.add("EX004", t, exim_line(cfg, key), key + " = " + v,
                    "VRFY/EXPN accepted for a restricted host set — confirm it is internal only.",
                    severity="low")
    if exim_opt(cfg, "acl_smtp_vrfy") is None:
        ctx.ok(M, "VRFY refused (no acl_smtp_vrfy)", t.display)

    # ── TLS ──
    tah = exim_opt(cfg, "tls_advertise_hosts")
    cert = exim_opt(cfg, "tls_certificate")
    if tah is not None and (tah.strip() in ("", ":", "!*", "! *")):
        ctx.add("EX005", t, exim_line(cfg, "tls_advertise_hosts"), "tls_advertise_hosts = " + tah)
        tls_on = False
    elif not cert:
        ctx.add("EX005", t, exim_line(cfg, "tls_advertise_hosts"), "tls_certificate unset",
                "No tls_certificate configured; STARTTLS cannot be offered (or falls back to a "
                "self-signed auto certificate on newer releases).")
        tls_on = False
    else:
        tls_on = True
        ctx.ok(M, "STARTTLS configured", t.display)
        if cert.startswith("/"):
            pk = exim_opt(cfg, "tls_privatekey") or cert
            if pk.startswith("/"):
                ctx.ref(pk, "key", t.display + ":tls_privatekey")
    oo = exim_opt(cfg, "openssl_options") or ""
    trc = exim_opt(cfg, "tls_require_ciphers") or ""
    weak_tls: List[str] = []
    for flag in re.findall(r"([+-])(no_sslv2|no_sslv3|no_tlsv1|no_tlsv1_1)\b", oo, re.I):
        if flag[0] == "-":
            weak_tls.append("-" + flag[1])
    weak_tls += weak_cipher_terms(trc)
    if weak_tls:
        sev = "high" if any(("ssl" in w.lower() or "RC4" in w.upper() or "NULL" in w.upper()
                             or "EXP" in w.upper() or "DES" in w.upper()) for w in weak_tls) else "medium"
        ln = exim_line(cfg, "tls_require_ciphers") or exim_line(cfg, "openssl_options")
        ctx.add("EX006", t, ln, ("openssl_options = " + oo + " ; " if oo else "")
                + ("tls_require_ciphers = " + trc if trc else ""),
                "Enables: " + ", ".join(weak_tls) + ".", severity=sev)
    elif tls_on and oo and not re.search(r"\+no_tlsv1\b", oo):
        ctx.add("EX006", t, exim_line(cfg, "openssl_options"), "openssl_options = " + oo,
                "TLSv1.0/1.1 are not explicitly disabled.", severity="low")
    ports = (exim_opt(cfg, "daemon_smtp_ports") or "") + ":" + (exim_opt(cfg, "daemon_smtp_port") or "")
    port_list = [x.strip() for x in exim_list(ports)]
    if any(p in ("465", "smtps", "submissions") for p in port_list):
        toc = exim_list(exim_opt(cfg, "tls_on_connect_ports") or "")
        if not any(p in ("465", "smtps", "submissions") for p in toc):
            ctx.add("EX013", t, exim_line(cfg, "daemon_smtp_ports"), "daemon_smtp_ports = " + ports.strip(":"))

    # ── AUTH ──
    aah = exim_opt(cfg, "auth_advertise_hosts")
    global_tls_gate = bool(aah and re.search(r"tls_(in_)?cipher|encrypted", aah))
    if aah is not None and aah.strip() in ("", ":"):
        global_tls_gate = True                       # AUTH never advertised
    for a in cfg["authenticators"]:
        opts = a["opts"]
        drv = opts.get("driver", ("", 0))[0].strip().lower()
        pub = opts.get("public_name", ("", 0))[0].strip().upper()
        plaintext = drv == "plaintext" or pub in ("PLAIN", "LOGIN")
        if not plaintext:
            continue
        if drv == "plaintext" and "server_condition" not in opts:
            continue                                 # client side only, never advertised
        sac = opts.get("server_advertise_condition", ("", 0))[0]
        if not global_tls_gate and not re.search(r"tls_(in_)?cipher|encrypted", sac):
            ctx.add("EX007", t, a["line"], a["name"] + ": driver=" + drv + " public_name=" + pub
                    + (" server_advertise_condition=" + sac if sac else ""),
                    severity="critical" if not tls_on else "high")
        sc = opts.get("server_condition", ("", 0))
        if re.search(r"eq\s*\{\s*\$auth[123]\s*\}\s*\{\s*[^$}{\s][^}]*\}", sc[0]):
            masked = re.sub(r"(eq\s*\{\s*\$auth[23]\s*\}\s*\{)([^}]*)\}", r"\1****}", sc[0])
            ctx.add("EX008", t, sc[1], a["name"] + ": server_condition = " + masked[:120])
        for k, (v, _ln) in opts.items():
            for pth in re.findall(r"(?:lsearch|dbm|cdb)[^;{]*;\s*(/[\w./-]+)", v):
                ctx.ref(pth, "secret", t.display + ":" + a["name"])
    # ── HELO policy ──
    helo_acl = exim_opt(cfg, "acl_smtp_helo")
    hv = exim_opt(cfg, "helo_verify_hosts") or exim_opt(cfg, "helo_try_verify_hosts")
    junk = exim_opt(cfg, "helo_accept_junk_hosts")
    if junk and "*" in exim_list(junk):
        ctx.add("EX010", t, exim_line(cfg, "helo_accept_junk_hosts"), "helo_accept_junk_hosts = " + junk,
                severity="medium")
    elif helo_acl is None and not hv:
        ctx.add("EX010", t, 0, "acl_smtp_helo / helo_verify_hosts unset")

    # ── misc ──
    uss = exim_opt(cfg, "untrusted_set_sender")
    if uss and "*" in exim_list(uss):
        ctx.add("EX014", t, exim_line(cfg, "untrusted_set_sender"), "untrusted_set_sender = " + uss)
    sam = exim_opt(cfg, "smtp_accept_max")
    if sam is not None and sam.strip() == "0":
        ctx.add("EX012", t, exim_line(cfg, "smtp_accept_max"), "smtp_accept_max = 0")
    ses = exim_opt(cfg, "smtp_enforce_sync")
    if ses is not None and ses.strip().lower() in ("false", "no"):
        ctx.add("EX015", t, exim_line(cfg, "smtp_enforce_sync"), "no_smtp_enforce_sync")
    sb = cfg["main"].get("smtp_banner")
    if sb and re.search(r"\$\{?version_number|\$\{?exim_version|\$\{?version_string", sb[0]):
        ctx.add("EX009", t, sb[1], "smtp_banner = " + sb[0])

    for path in ("/etc/exim4/passwd", "/etc/exim4/passwd.client"):
        ctx.ref(path, "secret-optional", t.display)

def audit_debian_exim(t: Target, ctx: AuditContext) -> None:
    dc: Dict[str, Tuple[str, int]] = t.parsed
    M = "debian-exim"
    nets = dc.get("dc_relay_nets")
    if nets and nets[0].strip():
        bad = False
        for item in [x for x in re.split(r"[;:\s]+", nets[0].replace("::", "\x00")) if x]:
            item = item.replace("\x00", "::")
            lvl, why = classify_network(item)
            if lvl in ("world", "huge"):
                ctx.add("DC001", t, nets[1], "dc_relay_nets='" + nets[0] + "'", "Item '" + item + "' " + why + ".")
                bad = True
            elif lvl == "large":
                ctx.add("DC001", t, nets[1], "dc_relay_nets='" + nets[0] + "'", "Item '" + item + "' is a " + why + ".",
                        severity="high")
                bad = True
        if not bad:
            ctx.ok(M, "dc_relay_nets limited", t.display)
    rd = dc.get("dc_relay_domains")
    if rd and "*" in [x.strip() for x in re.split(r"[:;,\s]+", rd[0])]:
        ctx.add("DC002", t, rd[1], "dc_relay_domains='" + rd[0] + "'")
    ct = dc.get("dc_eximconfig_configtype", ("", 0))[0]
    li = dc.get("dc_local_interfaces")
    if ct == "internet" and (li is None or not li[0].strip()):
        ctx.add("DC003", t, li[1] if li else 0, "dc_eximconfig_configtype='internet', dc_local_interfaces=''")
    sh = dc.get("dc_smarthost")
    if sh and sh[0].strip():
        ctx.ref("/etc/exim4/passwd.client", "secret-smarthost", t.display + ":dc_smarthost")
