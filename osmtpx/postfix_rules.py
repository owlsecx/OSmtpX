from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .context import AuditContext, Target, map_path
from .net_breadth import classify_network, split_tokens, weak_cipher_terms
from .postfix_parse import pf_bool, pf_expand, pf_get, pf_line, pf_list_blocks, pf_raw
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# POSTFIX RULE ENGINE
# ═══════════════════════════════════════════════════════════════

_PF_RESTRICTION_PARAMS = [
    "smtpd_client_restrictions", "smtpd_helo_restrictions", "smtpd_sender_restrictions",
    "smtpd_relay_restrictions", "smtpd_recipient_restrictions", "smtpd_data_restrictions",
    "smtpd_etrn_restrictions",
]

_PF_PROTO_ORDER = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]

def pf_allowed_protocols(spec: Optional[str], default: str) -> List[str]:
    """Resolve a Postfix *_protocols value into the list of allowed protocol names."""
    value = default if spec is None else spec
    toks = [t for t in re.split(r"[\s,:]+", value) if t]
    allowed = list(_PF_PROTO_ORDER)
    positives = [t for t in toks if not t.startswith(("!", ">=", "<="))]
    if positives:
        allowed = [p for p in _PF_PROTO_ORDER if any(p.lower() == t.lower() for t in positives)]
    for t in toks:
        tl = t.lower()
        if t.startswith("!"):
            allowed = [p for p in allowed if p.lower() != tl[1:]]
        elif t.startswith(">="):
            want = t[2:]
            idx = next((i for i, p in enumerate(_PF_PROTO_ORDER) if p.lower() == want.lower()), 0)
            allowed = [p for p in allowed if _PF_PROTO_ORDER.index(p) >= idx]
        elif t.startswith("<="):
            want = t[2:]
            idx = next((i for i, p in enumerate(_PF_PROTO_ORDER) if p.lower() == want.lower()),
                       len(_PF_PROTO_ORDER) - 1)
            allowed = [p for p in allowed if _PF_PROTO_ORDER.index(p) <= idx]
    return allowed

def audit_postfix_main(t: Target, ctx: AuditContext) -> None:
    p: Dict[str, Tuple[str, int]] = t.parsed
    M = "postfix"

    # ── relay: mynetworks ──
    mn_raw = pf_raw(p, "mynetworks")
    if mn_raw is not None:
        mn = pf_expand(p, mn_raw)
        worst = None
        for tok in split_tokens(mn):
            path = map_path(tok)
            if path:
                ctx.notes.append("mynetworks references table " + path + " — review manually")
                continue
            lvl, why = classify_network(tok)
            if lvl in ("world", "huge"):
                ctx.add("PF001", t, pf_line(p, "mynetworks"), "mynetworks = " + mn_raw,
                        "Entry '" + tok + "' " + why + ". " + RULES["PF001"]["description"])
                worst = "bad"
            elif lvl == "large":
                ctx.add("PF001", t, pf_line(p, "mynetworks"), "mynetworks = " + mn_raw,
                        "Entry '" + tok + "' is a " + why + ".", severity="high")
                worst = "bad"
        if worst is None:
            ctx.ok(M, "mynetworks limited to narrow/private networks", t.display)
    else:
        style = pf_get(p, "mynetworks_style", "host").lower()
        if style == "class":
            ctx.add("PF002", t, pf_line(p, "mynetworks_style"), "mynetworks_style = class")
        elif style == "subnet":
            ctx.add("PF002", t, pf_line(p, "mynetworks_style"), "mynetworks_style = subnet",
                    severity="low")
        else:
            ctx.ok(M, "mynetworks_style = host (only this machine trusted)", t.display)

    # ── relay: restriction lists ──
    relay_set = "smtpd_relay_restrictions" in p
    relay_val = pf_get(p, "smtpd_relay_restrictions") if relay_set else None
    rcpt_val = pf_get(p, "smtpd_recipient_restrictions") if "smtpd_recipient_restrictions" in p else None
    if relay_set:
        relay_blocks, relay_bare = pf_list_blocks(relay_val)
    else:
        relay_blocks, relay_bare = True, False        # Postfix ≥ 2.10 default ends with defer_unauth_destination
        ctx.notes.append("smtpd_relay_restrictions unset — assuming Postfix ≥ 2.10 default "
                         "(permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination)")
    rcpt_blocks, rcpt_bare = pf_list_blocks(rcpt_val)
    if not (relay_blocks or rcpt_blocks):
        ev = []
        if relay_set:
            ev.append("smtpd_relay_restrictions = " + (pf_raw(p, "smtpd_relay_restrictions") or "(empty)"))
        if rcpt_val is not None:
            ev.append("smtpd_recipient_restrictions = " + (pf_raw(p, "smtpd_recipient_restrictions") or ""))
        ln = pf_line(p, "smtpd_recipient_restrictions") or pf_line(p, "smtpd_relay_restrictions")
        ctx.add("PF003", t, ln, " | ".join(ev) or "no relay restrictions")
    else:
        ctx.ok(M, "relay is blocked by reject/defer_unauth_destination", t.display)
    for key, bare in (("smtpd_relay_restrictions", relay_bare), ("smtpd_recipient_restrictions", rcpt_bare)):
        if bare:
            other_blocks = rcpt_blocks if key == "smtpd_relay_restrictions" else relay_blocks
            ctx.add("PF004", t, pf_line(p, key), key + " = " + (pf_raw(p, key) or ""),
                    severity="high" if not other_blocks else "medium")

    # permit_mx_backup anywhere
    for key in _PF_RESTRICTION_PARAMS:
        v = pf_get(p, key) if key in p else ""
        if "permit_mx_backup" in split_tokens(v.lower()):
            sev = "medium" if pf_raw(p, "permit_mx_backup_networks") else "high"
            ctx.add("PF005", t, pf_line(p, key), key + " = " + (pf_raw(p, key) or ""), severity=sev)

    rd = pf_get(p, "relay_domains").lower()
    if any(x in split_tokens(rd) for x in ("*", "static:all", "static:*")):
        ctx.add("PF022", t, pf_line(p, "relay_domains"), "relay_domains = " + (pf_raw(p, "relay_domains") or ""))
    if pf_bool(p, "allow_untrusted_routing", False):
        ctx.add("PF021", t, pf_line(p, "allow_untrusted_routing"), "allow_untrusted_routing = yes")

    # ── enumeration ──
    if not pf_bool(p, "disable_vrfy_command", False):
        ev = ("disable_vrfy_command = " + (pf_raw(p, "disable_vrfy_command") or "")) \
            if "disable_vrfy_command" in p else "disable_vrfy_command unset (Postfix default: no)"
        ctx.add("PF006", t, pf_line(p, "disable_vrfy_command"), ev)
    else:
        ctx.ok(M, "VRFY disabled", t.display)
    if "smtpd_reject_unlisted_recipient" in p and not pf_bool(p, "smtpd_reject_unlisted_recipient", True):
        ctx.add("PF025", t, pf_line(p, "smtpd_reject_unlisted_recipient"),
                "smtpd_reject_unlisted_recipient = no")

    # ── TLS ──
    level = pf_get(p, "smtpd_tls_security_level").strip().lower()
    legacy_use = pf_bool(p, "smtpd_use_tls", False)
    legacy_enf = pf_bool(p, "smtpd_enforce_tls", False)
    if not level:
        level = "encrypt" if legacy_enf else ("may" if legacy_use else "none")
    tls_on = level in ("may", "encrypt")
    if not tls_on:
        ctx.add("PF007", t, pf_line(p, "smtpd_tls_security_level"),
                "smtpd_tls_security_level = " + (pf_raw(p, "smtpd_tls_security_level") or "(unset)"))
    else:
        ctx.ok(M, "inbound STARTTLS offered (smtpd_tls_security_level=" + level + ")", t.display)
        if level == "encrypt":
            ctx.add("PF028", t, pf_line(p, "smtpd_tls_security_level"), "smtpd_tls_security_level = encrypt")
        has_cert = any(pf_get(p, k) for k in ("smtpd_tls_chain_files", "smtpd_tls_cert_file",
                                               "smtpd_tls_eccert_file", "smtpd_tls_dcert_file"))
        if not has_cert:
            ctx.add("PF020", t, pf_line(p, "smtpd_tls_security_level"),
                    "no smtpd_tls_chain_files / smtpd_tls_cert_file")
        # protocols
        explicit_weak = False
        for key, default in (("smtpd_tls_protocols", "!SSLv2, !SSLv3"),
                             ("smtpd_tls_mandatory_protocols", "!SSLv2, !SSLv3")):
            raw = pf_raw(p, key)
            allowed = pf_allowed_protocols(pf_expand(p, raw) if raw is not None else None, default)
            old_ssl = [x for x in allowed if x.startswith("SSL")]
            old_tls = [x for x in allowed if x in ("TLSv1", "TLSv1.1")]
            if old_ssl:
                ctx.add("PF009", t, pf_line(p, key), key + " = " + (raw if raw is not None else "(default)"),
                        "Allows " + ", ".join(old_ssl + old_tls) + ". " + RULES["PF009"]["description"],
                        severity="high")
                explicit_weak = True
            elif old_tls and raw is not None:
                ctx.add("PF009", t, pf_line(p, key), key + " = " + raw,
                        "Allows " + ", ".join(old_tls) + " (deprecated by RFC 8996).", severity="medium")
                explicit_weak = True
        if not explicit_weak:
            if pf_raw(p, "smtpd_tls_protocols") is None or pf_raw(p, "smtpd_tls_mandatory_protocols") is None:
                ctx.add("PF029", t, 0, "smtpd_tls_protocols / smtpd_tls_mandatory_protocols at defaults")
            else:
                ctx.ok(M, "TLS protocol floor is TLSv1.2+", t.display)
        # ciphers
        weak_cipher = False
        for key in ("smtpd_tls_ciphers", "smtpd_tls_mandatory_ciphers"):
            v = pf_get(p, key).strip().lower()
            if v in ("export", "low", "null"):
                ctx.add("PF010", t, pf_line(p, key), key + " = " + v,
                        severity="critical" if v == "null" else "high")
                weak_cipher = True
        for key in ("tls_export_cipherlist", "tls_low_cipherlist", "tls_medium_cipherlist",
                    "tls_high_cipherlist", "tls_null_cipherlist"):
            if key in p and key != "tls_null_cipherlist":
                bad = weak_cipher_terms(pf_get(p, key))
                if bad and key in ("tls_high_cipherlist", "tls_medium_cipherlist"):
                    ctx.add("PF010", t, pf_line(p, key), key + " = " + pf_raw(p, key),  # type: ignore[operator]
                            "Cipher list enables: " + ", ".join(bad))
                    weak_cipher = True
        if not weak_cipher:
            ctx.ok(M, "no export/low/NULL cipher grades configured", t.display)
    smtp_lvl = pf_get(p, "smtp_tls_security_level").strip().lower()
    if not smtp_lvl and not pf_bool(p, "smtp_use_tls", False) and not pf_bool(p, "smtp_enforce_tls", False):
        ctx.add("PF008", t, 0, "smtp_tls_security_level unset (default: none)")
    elif smtp_lvl == "none":
        ctx.add("PF008", t, pf_line(p, "smtp_tls_security_level"), "smtp_tls_security_level = none")

    # ── AUTH ──
    sasl = pf_bool(p, "smtpd_sasl_auth_enable", False)
    if sasl:
        ctx.add("PF012", t, pf_line(p, "smtpd_sasl_auth_enable"), "smtpd_sasl_auth_enable = yes (main.cf)")
        if not pf_bool(p, "smtpd_tls_auth_only", False):
            sev = "critical" if not tls_on else "high"
            ctx.add("PF011", t, pf_line(p, "smtpd_tls_auth_only") or pf_line(p, "smtpd_sasl_auth_enable"),
                    "smtpd_tls_auth_only = " + (pf_raw(p, "smtpd_tls_auth_only") or "no (default)"),
                    ("TLS is not even offered — every AUTH is cleartext. " if not tls_on else "")
                    + RULES["PF011"]["description"], severity=sev)
        so = pf_raw(p, "smtpd_sasl_security_options")
        if so is not None and "noanonymous" not in so.lower():
            ctx.add("PF013", t, pf_line(p, "smtpd_sasl_security_options"),
                    "smtpd_sasl_security_options = " + so)
        rl = pf_get(p, "smtpd_client_auth_rate_limit", "0").strip()
        if rl in ("", "0"):
            ctx.add("PF014", t, pf_line(p, "smtpd_client_auth_rate_limit"),
                    "smtpd_client_auth_rate_limit = " + (rl or "0"))
    if pf_bool(p, "smtpd_sasl_authenticated_header", False):
        ctx.add("PF027", t, pf_line(p, "smtpd_sasl_authenticated_header"), "smtpd_sasl_authenticated_header = yes")
    for key in ("smtp_sasl_password_maps", "lmtp_sasl_password_maps"):
        for spec in split_tokens(pf_get(p, key)):
            path = map_path(spec)
            if path:
                ctx.ref(path, "secret", t.display + ":" + key)
    for key in ("smtpd_tls_key_file", "smtpd_tls_eckey_file", "smtpd_tls_dkey_file",
                "smtp_tls_key_file"):
        v = pf_get(p, key).strip()
        if v.startswith("/"):
            ctx.ref(v, "key", t.display + ":" + key)
    chain = split_tokens(pf_get(p, "smtpd_tls_chain_files"))
    if chain:
        ctx.ref(chain[0], "key", t.display + ":smtpd_tls_chain_files")

    # ── HELO / sender ──
    if not pf_bool(p, "smtpd_helo_required", False):
        ctx.add("PF015", t, pf_line(p, "smtpd_helo_required"),
                "smtpd_helo_required = " + (pf_raw(p, "smtpd_helo_required") or "no (default)"))
    if not pf_get(p, "smtpd_helo_restrictions").strip():
        ctx.add("PF016", t, pf_line(p, "smtpd_helo_restrictions"), "smtpd_helo_restrictions empty/unset")
    sender_checks = ("reject_unknown_sender_domain", "reject_non_fqdn_sender",
                     "reject_sender_login_mismatch", "reject_unlisted_sender",
                     "reject_unauthenticated_sender_login_mismatch", "reject_unverified_sender",
                     "check_sender_access", "check_policy_service")
    sender_tokens = split_tokens(pf_get(p, "smtpd_sender_restrictions").lower()) + \
        split_tokens((rcpt_val or "").lower()) + split_tokens((relay_val or "").lower())
    if not any(s in sender_tokens for s in sender_checks):
        ctx.add("PF017", t, pf_line(p, "smtpd_sender_restrictions"),
                "smtpd_sender_restrictions = " + (pf_raw(p, "smtpd_sender_restrictions") or "(unset)"))
    else:
        ctx.ok(M, "envelope sender validation present", t.display)

    # ── resilience ──
    if pf_bool(p, "soft_bounce", False):
        ctx.add("PF018", t, pf_line(p, "soft_bounce"), "soft_bounce = " + (pf_raw(p, "soft_bounce") or ""))
    if pf_get(p, "message_size_limit").strip() == "0":
        ctx.add("PF023", t, pf_line(p, "message_size_limit"), "message_size_limit = 0")
    rl = pf_get(p, "smtpd_recipient_limit").strip()
    if rl.isdigit() and (int(rl) == 0 or int(rl) > 1000):
        ctx.add("PF024", t, pf_line(p, "smtpd_recipient_limit"), "smtpd_recipient_limit = " + rl)

    # ── disclosure ──
    banner_raw = pf_raw(p, "smtpd_banner")
    if banner_raw is not None:
        if "$mail_version" in banner_raw or "${mail_version}" in banner_raw or \
                re.search(r"\b\d+\.\d+\.\d+\b", banner_raw):
            ctx.add("PF019", t, pf_line(p, "smtpd_banner"), "smtpd_banner = " + banner_raw)
        elif "$mail_name" in banner_raw or "postfix" in banner_raw.lower():
            ctx.add("PF019", t, pf_line(p, "smtpd_banner"), "smtpd_banner = " + banner_raw,
                    "Banner names the MTA product (no version).", severity="info")
    if pf_get(p, "debug_peer_list").strip():
        ctx.add("PF026", t, pf_line(p, "debug_peer_list"), "debug_peer_list = " + pf_get(p, "debug_peer_list"))
    dl = pf_get(p, "debug_peer_level").strip()
    if dl.isdigit() and int(dl) > 2:
        ctx.add("PF026", t, pf_line(p, "debug_peer_level"), "debug_peer_level = " + dl)

def audit_postfix_master(t: Target, ctx: AuditContext, main: Optional[Dict[str, Tuple[str, int]]]) -> None:
    mp = t.parsed
    M = "postfix"
    main = main or {}
    services = [s for s in mp["services"] if s["type"] == "inet" and s["command"] == "smtpd"]
    names = {s["name"].rsplit(":", 1)[-1] for s in services}
    if not (names & {"submission", "submissions", "smtps", "587", "465"}):
        ctx.add("PM001", t, 0, "enabled inet smtpd services: " + (", ".join(sorted(names)) or "none")
                + ("; commented: " + ", ".join(mp["commented"]) if mp["commented"] else ""))
    main_level = pf_get(main, "smtpd_tls_security_level").strip().lower() if main else ""
    for s in services:
        ov = s["overrides"]
        port = s["port"]
        ev_head = s["name"] + " inet … smtpd " + " ".join(s["args"])[:160]
        if s["verbose"]:
            ctx.add("PM006", t, s["line"], ev_head)
        # effective helpers
        def eff(k: str, default: str = "") -> str:
            if k in ov:
                return pf_expand(main, ov[k])
            return pf_get(main, k, default) if main else default
        sasl = eff("smtpd_sasl_auth_enable", "no").lower() in ("yes", "true")
        level = eff("smtpd_tls_security_level").lower()
        wrapper = eff("smtpd_tls_wrappermode", "no").lower() in ("yes", "true")
        # overrides that open relay
        for key in ("smtpd_relay_restrictions", "smtpd_recipient_restrictions"):
            if key in ov:
                blocks, bare = pf_list_blocks(pf_expand(main, ov[key]))
                toks = split_tokens(ov[key].lower())
                if not blocks and "reject" not in toks and "permit_sasl_authenticated" not in toks:
                    other = "smtpd_recipient_restrictions" if key == "smtpd_relay_restrictions" \
                        else "smtpd_relay_restrictions"
                    oth_val = ov.get(other)
                    if oth_val is None and main:
                        oth_val = pf_raw(main, other)
                    oth_blocks = pf_list_blocks(oth_val)[0] if oth_val is not None else \
                        (other == "smtpd_relay_restrictions")
                    if bare or not oth_blocks:
                        ctx.add("PM005", t, s["line"], s["name"] + ": -o " + key + "=" + ov[key])
        if port in ("587",):
            if level != "encrypt" and not wrapper:
                ctx.add("PM002", t, s["line"], ev_head,
                        "submission effective smtpd_tls_security_level = " + (level or "none") + ". "
                        + RULES["PM002"]["description"])
            else:
                ctx.ok(M, "submission enforces TLS", t.display)
            restr = (ov.get("smtpd_client_restrictions", "") + " " + ov.get("smtpd_relay_restrictions", "")
                     + " " + ov.get("smtpd_recipient_restrictions", "")).lower()
            if not sasl or not re.search(r"permit_sasl_authenticated\s*,?\s*reject\b", restr):
                ctx.add("PM003", t, s["line"], ev_head)
        if port == "465" or s["name"].endswith(("smtps", "submissions")):
            if not wrapper:
                ctx.add("PM004", t, s["line"], ev_head)
            else:
                ctx.ok(M, "submissions uses TLS wrapper mode", t.display)
        if sasl and "smtpd_tls_auth_only" in ov and ov["smtpd_tls_auth_only"].lower() in ("no", "false") \
                and not wrapper:
            ctx.add("PM007", t, s["line"], s["name"] + ": -o smtpd_tls_auth_only=" + ov["smtpd_tls_auth_only"])
        if port == "25" and "smtpd_sasl_auth_enable" in ov and sasl:
            ctx.add("PF012", t, s["line"], s["name"] + ": -o smtpd_sasl_auth_enable=yes", path=t.display)
        if main_level == "" and port == "25" and "smtpd_tls_security_level" in ov and \
                ov["smtpd_tls_security_level"].lower() in ("may", "encrypt"):
            ctx.notes.append("port-25 smtpd enables TLS via master.cf override")
