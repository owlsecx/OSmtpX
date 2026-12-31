<h1 align="center">🦉 OSmtpX</h1>

<p align="center"><b>Offline SMTP / MTA Config Auditor</b><br/>
Postfix · Exim · OpenSMTPD · Sendmail · relay · VRFY · TLS · AUTH · HELO · sender · secrets</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSmtpX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OSmtpX only reads configuration files on disk —
> **nothing is ever sent on the wire.** Audit only systems you own or are
> authorised to assess.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OSmtpX is an **offline, read-only auditor** for mail transfer agent
configuration. It parses **Postfix** (`main.cf` continuations + `$param`
expansion + documented defaults, and `master.cf` with per-service `-o`
overrides), **Exim** (main options, macros, host/domain lists, an ACL statement
engine, authenticators, plus Debian `update-exim4.conf.conf` and `conf.d`
trees), **OpenSMTPD** (`smtpd.conf` macros, tables, pki, listen/action/match)
and **Sendmail** (`.mc` m4 FEATURE/define and `.cf` O-option excerpts). It then
runs an **open-relay engine** and checks for VRFY/EXPN, STARTTLS and
cipher/protocol strength, plaintext AUTH, HELO/sender policy, banner disclosure
and **world-readable SASL/TLS secrets**.

Findings come from **70+ rules** mapped to **CWE** and **MITRE ATT&CK**, each
with severity and concrete remediation, plus a score + grade, a severity
filter, a `--fail-on` CI gate and export to **HTML / TXT / Markdown / JSON / CSV /
SARIF 2.1.0**.

## 💭 Why I built this

Mail servers leak in quiet, configuration-shaped ways: a `mynetworks` that's a
little too wide, a missing `reject_unauth_destination`, STARTTLS that silently
accepts a weak cipher, a `sasl_passwd` map left world-readable. None of that
shows up in a port scan. I wanted an auditor that reads the actual config the
way the MTA does — continuations, macros, ACL order and all — and tells me what
an attacker would find, offline, without ever touching the live service.

## ✨ Features

- **Parsers** — Postfix, Exim (+ Debian `dc_*`), OpenSMTPD, Sendmail, faithful to each syntax
- **Open relay** — `mynetworks` / `relay_from_hosts` / `dc_relay_nets` breadth, restriction order, unconditional accepts
- **Protocol** — VRFY/EXPN, STARTTLS, cipher/protocol strength, plaintext AUTH, HELO/sender policy, limits
- **Secrets** — world-readable `sasl_passwd`, `sasldb2`, OpenSMTPD secrets, Exim `passwd.client`, referenced TLS keys
- **70+ rules** mapped to CWE + MITRE ATT&CK with severity and remediation
- **Scoring** — score + grade, severity filter, `--fail-on` CI gate
- **Export** — HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0
- Hardened reference snippets per MTA, `--demo` self-test, interactive menu and full CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any mail server setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSmtpX.git
cd OSmtpX
pip install .           # installs the `OSmtpX` command
# or: python3 -m osmtpx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OSmtpX                           # interactive menu
OSmtpX --scan                    # auto-discover and audit local MTA config
OSmtpX --main-cf /etc/postfix/main.cf    # audit a specific Postfix tree
OSmtpX --exim /etc/exim4 --format sarif -o report.sarif
OSmtpX --demo                    # built-in self-test (weak + hardened sets)
OSmtpX --explain PF001           # explain a rule
OSmtpX --fail-on high            # CI gate
OSmtpX --version
OSmtpX --root ./image -o report.html            # the file name decides the format
OSmtpX --root ./image --accept accepted.json    # known exceptions, see below
OSmtpX --root ./image --baseline old.json       # new and resolved findings
OSmtpX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a mail server configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "PF001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`osmtpx/`): `identity`, `colours`, `ui`, `config`,
`findings`, `rules`, `context`, `net_breadth`, the `*_parse` and `*_rules`
engines (Postfix / Exim / OpenSMTPD / Sendmail), `debian_exim`,
`secrets_sweep`, `discovery`, `scoring`, `render`, `exporters`, `templates`,
`rules_view`, `save_helpers`, `modules`, `menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSmtpX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
