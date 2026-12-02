<h1 align="center">🦉 OLDAPEnum</h1>

<p align="center"><b>LDAP / AD Enumerator</b><br/>
offline LDIF / CSV / JSON · UAC · roastable · privileged RIDs · attack paths</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLDAPEnum/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Enumerate only Active Directory / LDAP directories you are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLDAPEnum is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Hand OLDAPEnum a directory dump — users, groups, computers, GPOs — and it reads Active Directory the way an assessor does. It decodes `userAccountControl`, surfaces kerberoastable SPNs and AS-REP-roastable accounts, flags privileged RIDs, `PASSWD_NOTREQD` / `DONT_EXPIRE_PASSWORD`, stale logons and nested-group exposure, and traces attack-path hints from a roastable account toward privilege. Then it grades the directory's hygiene and tags findings to MITRE ATT&CK.

---

## 💭 Why I built this

AD dumps are huge and the interesting accounts hide in attributes. I wanted an offline LDAP/LDIF enumerator that surfaces roastable, privileged and stale accounts and feeds tools like OKerberang. That is OLDAPEnum.

— Khaled.s.Haddad

---

## ✨ Features

- **Offline LDAP / LDIF / CSV** Active Directory enumeration
- **Roastable / privileged / stale** account spotting
- **Attack-path hints** that pair with OKerberang
- Graph-friendly exports and SID helpers
- txt / md / json / SARIF reports
- Interactive menu, demo and built-in self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLDAPEnum` from the
[v1.0 release](https://github.com/owlsecx/OLDAPEnum/releases/tag/v1.0):

```bash
chmod +x OLDAPEnum
./OLDAPEnum
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLDAPEnum.git
cd OLDAPEnum
go build -o OLDAPEnum .
./OLDAPEnum
# or install it into your Go bin directory:
go install github.com/owlsecx/OLDAPEnum@latest
```

---

## 🚀 Usage

```bash
# interactive menu
oldapenum

# analyse an LDIF export, SARIF out
oldapenum --input export.ldif --format sarif --output out.sarif

# export just the roastable accounts (feeds OKerberang)
oldapenum --input dir.csv --roastable --output roast.csv

# accounts stale beyond 180 days
oldapenum --input dir.json --stale 180

# attack-path hints: roastable → privilege
oldapenum --input export.ldif --paths
```

Run `OLDAPEnum` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and usage
ui.go        colours, banner, prompts and tables
report.go    finding model, grading, histograms and txt/md/json/csv/sarif export
ldif.go      LDIF / CSV / JSON directory parsing and auto-detection
ldap.go      UAC decoding, account classification, roastable / stale / attack-path analysis
sid.go       SID / RID parsing and well-known / privileged RID lookup
graph.go     a small graph for reachability and shortest-path hints
mitre.go     ATT&CK reference, tagging and tallies
howto.go     the reference catalog, demo result and how-to sections
util.go      encoders, hashing, regex, little-endian readers and parsing helpers
tui.go       interactive menu and actions
selftest.go  built-in self-tests
```

---

## 🔍 Transparency

OLDAPEnum is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OLDAPEnum/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OLDAPEnum is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
