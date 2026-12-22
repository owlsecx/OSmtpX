<h1 align="center">🦉 OSmtpX</h1>

<p align="center"><b>Offline SMTP / MTA Config Auditor</b><br/>
Postfix · Exim · OpenSMTPD · Sendmail · relay · VRFY · TLS · AUTH · HELO · sender · secrets</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OSmtpX only reads configuration files on disk —
> **nothing is ever sent on the wire.** Audit only systems you own or are
> authorised to assess.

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
filter, a `--fail-on` CI gate and export to **TXT / Markdown / JSON / CSV /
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
- **Export** — TXT / Markdown / JSON / CSV / SARIF 2.1.0
- Hardened reference snippets per MTA, `--demo` self-test, interactive menu and full CLI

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
OSmtpX --postfix /etc/postfix    # audit a specific Postfix tree
OSmtpX --exim /etc/exim4 --format sarif -o report.sarif
OSmtpX --demo                    # built-in self-test (weak + hardened sets)
OSmtpX --explain PF001           # explain a rule
OSmtpX --fail-on high            # CI gate
OSmtpX --version
```

## 🗂️ Project layout

A Python package (`osmtpx/`): `identity`, `colours`, `ui`, `config`,
`findings`, `rules`, `context`, `net_breadth`, the `*_parse` and `*_rules`
engines (Postfix / Exim / OpenSMTPD / Sendmail), `debian_exim`,
`secrets_sweep`, `discovery`, `scoring`, `render`, `exporters`, `templates`,
`rules_view`, `save_helpers`, `modules`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSmtpX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
