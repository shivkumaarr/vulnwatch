<h1 align="center">VulnWatch</h1>

<p align="center">
  <b>Live terminal-log vulnerability watcher for Kali Linux, written in pure C.</b><br>
  Watches every terminal in real time, spots vulnerable software and CVEs automatically,<br>
  and shows severity, ExploitDB links and remediation, with TXT / XML / PDF export.
</p>

<p align="center">
  <img alt="Language" src="https://img.shields.io/badge/language-C-00599C?logo=c&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux%20%7C%20Kali-557C94?logo=kalilinux&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-2ea44f">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="Mode" src="https://img.shields.io/badge/mode-passive%20(read--only)-orange">
</p>

<p align="center"><img src="docs/demo.svg" alt="VulnWatch live demo" width="900"></p>

---

## Table of contents
1. [Overview](#overview)
2. [Features](#features)
3. [How it works](#how-it-works)
4. [Installation](#installation)
5. [Quick start](#quick-start)
6. [Watching all your terminals](#watching-all-your-terminals)
7. [Command-line options](#command-line-options)
8. [Output and reports](#output-and-reports)
9. [Detection engine](#detection-engine)
10. [Extending the signature database](#extending-the-signature-database)
11. [Project structure](#project-structure)
12. [Testing](#testing)
13. [Limitations](#limitations)
14. [Roadmap](#roadmap)
15. [Legal and ethical use](#legal-and-ethical-use)
16. [License and author](#license-and-author)

## Overview
During a penetration test, tool output scrolls past quickly: `nmap -sV`, `nikto`, `nuclei`, `linpeas`, banner grabs, web logs. Important findings such as an old `vsftpd 2.3.4` or a `CVE-2021-41773` line are easy to miss.

**VulnWatch** runs in its own terminal and reads the logs of your other terminals live. When something vulnerable appears it immediately prints a structured alert (CVE, CVSS score, severity, description, NVD / ExploitDB links and how to fix it) and keeps a report file up to date for your documentation.

It is **passive**: it only reads text that already exists. It never scans, connects to targets or runs exploits.

## Features
- **Live monitoring** of a directory of terminal logs, individual files, or piped stdin.
- **Automatic detection** of vulnerable products by *version range* (not just string match), CVE IDs found in any tool output, and scanner `VULNERABLE` flags.
- **Rich alerts**: CVE, CVSS, severity (Critical / High / Medium / Low), description, NVD, CVE.org and ExploitDB links, remediation, and the exact log line that triggered it.
- **Exports** to **TXT**, **XML** and **PDF**, rewritten after every new finding so nothing is lost on a crash.
- **Optional enrichment** with Kali's local `searchsploit` (`-e`).
- **Extensible**: load your own signatures from a plain text file (`-D`).
- **Single C file, zero dependencies.** Even the PDF writer is built in.
- Handles log rotation / truncation, ANSI colour codes, and ignores its own output to avoid feedback loops.

## How it works
<p align="center"><img src="docs/architecture.svg" alt="VulnWatch architecture" width="720"></p>

1. **Log watcher** polls the sources, reads only newly appended bytes, strips ANSI escape sequences and builds clean text lines.
2. **Detection engine** checks each line against the signature database (product + version range, or text pattern), extracts any `CVE-YYYY-NNNN` identifiers and recognises scanner "VULNERABLE" states.
3. **Dedup and enrich** removes repeats and optionally adds ExploitDB entries from `searchsploit`.
4. **Output**: a colour-coded alert in the terminal and updated TXT / XML / PDF reports.

## Installation
```bash
git clone https://github.com/shivkumaarr/vulnwatch.git
cd vulnwatch
make                 # builds ./vulnwatch
sudo make install    # optional: installs to /usr/local/bin
```
Requirements: `gcc` (or any C99/POSIX compiler) and `make`. Optional: `searchsploit` (preinstalled on Kali) for `-e`.

## Quick start
```bash
# 1. Analyse an existing log and write all three report formats
./vulnwatch -a -f examples/sample.log -o report.pdf -o report.xml -o report.txt

# 2. Pipe a live scan straight into it
nmap -sV 10.10.10.5 | ./vulnwatch - -o scan.pdf

# 3. Watch all terminal logs live, with searchsploit enrichment
VW_LOGGING= ./vulnwatch -d ~/termlogs -e -o report.pdf
```
Press `Ctrl+C` to stop; the final report is written on exit.

## Watching all your terminals
A normal program cannot read other terminals' screens, so each terminal is logged with the standard `script` utility. Run the helper once:
```bash
./scripts/setup-termlog.sh            # edits ~/.zshrc (pass ~/.bashrc for bash)
```
It adds this block, so every new terminal writes to `~/termlogs/`:
```bash
if [[ $- == *i* && -z "$VW_LOGGING" ]]; then
  export VW_LOGGING=1; mkdir -p ~/termlogs
  exec script -q -f "$HOME/termlogs/term_$(date +%Y%m%d_%H%M%S)_$$.log"
fi
```
Start VulnWatch with `VW_LOGGING=` so the watcher terminal itself is not logged. New log files are picked up automatically while it runs.

## Command-line options
| Option | Description |
|---|---|
| `-d DIR` | Watch every file in `DIR` (repeatable). Default: `~/termlogs` |
| `-f FILE` | Watch a single file (repeatable) |
| `-` | Also read from stdin (`nmap ... \| vulnwatch -`) |
| `-o FILE` | Export report; format from extension: `.xml`, `.txt`, `.pdf` (repeatable) |
| `-D FILE` | Load additional signatures (see below) |
| `-a` | Also analyse content that already exists (default: new output only) |
| `-e` | Enrich CVEs with local `searchsploit` results |
| `-i MS` | Poll interval in milliseconds (default 1000) |
| `-n` | Disable colours |
| `-h` | Help |

## Output and reports
Terminal alert:
```text
+-[ #1 CRITICAL  CVSS 9.8 ]- CVE-2011-2523 - 2026-12-04 12:11:29
| Title       : vsftpd 2.3.4 backdoor command execution
| Detected by : signature
| Source      : sample.log
| Matched line: 21/tcp open ftp vsftpd 2.3.4
| Details     : A trojaned vsftpd 2.3.4 source tarball (July 2011) opens a command shell on TCP/6200 ...
| NVD         : https://nvd.nist.gov/vuln/detail/CVE-2011-2523
| CVE.org     : https://www.cve.org/CVERecord?id=CVE-2011-2523
| ExploitDB   : https://www.exploit-db.com/exploits/49757 (EDB-ID 49757)
| EDB search  : https://www.exploit-db.com/search?cve=2011-2523
| Remediation : Remove this build. Install vsftpd from your distribution's signed packages ...
+---
```
Example XML fragment:
```xml
<finding id="1" timestamp="2026-12-04T12:11:29">
  <cve>CVE-2011-2523</cve>
  <severity>CRITICAL</severity>
  <cvss>9.8</cvss>
  <title>vsftpd 2.3.4 backdoor command execution</title>
  <references>
    <nvd>https://nvd.nist.gov/vuln/detail/CVE-2011-2523</nvd>
    <exploitdb id="49757">https://www.exploit-db.com/exploits/49757</exploitdb>
  </references>
</finding>
```
Ready-made samples: [`examples/sample-report.pdf`](examples/sample-report.pdf), [`.xml`](examples/sample-report.xml), [`.txt`](examples/sample-report.txt).

Severity follows CVSS v3 ranges: **Critical** 9.0-10.0, **High** 7.0-8.9, **Medium** 4.0-6.9, **Low** 0.1-3.9. Findings without a local score are shown as **UNRATED** with a link to NVD.

## Detection engine
Three independent detectors run on every line:

| Detector | What it catches | Example |
|---|---|---|
| **Signature** | Product + version inside a vulnerable range, or a known attack/exploit string | `Apache httpd 2.4.49`, `${jndi:` |
| **CVE reference** | Any `CVE-YYYY-NNNN` text; enriched from the local DB when known | `nmap --script vulners` output |
| **Scanner flag** | `State: VULNERABLE` and similar markers | Nmap NSE `smb-vuln-*` scripts |

Versions are compared numerically, including patch levels (`9.2p1`, `1.9.5p2`) and letter suffixes (`1.0.1f`), so **patched releases are not flagged** (for example `sudo 1.9.5p2`, `OpenSSL 1.0.1g`).

Built-in starter database (15 CVEs, 21 signature entries): vsftpd 2.3.4 backdoor, Apache httpd 2.4.49 / 2.4.50 (CVE-2021-41773 / 42013), OpenSSH regreSSHion (CVE-2024-6387) and username enumeration (CVE-2018-15473), Heartbleed, ProFTPD mod_copy, Samba usermap_script and SambaCry, sudo Baron Samedit, Exim CVE-2019-10149, Tomcat Ghostcat, UnrealIRCd backdoor, Shellshock, Log4Shell, and MS17-010.

## Extending the signature database
Add your own entries in a pipe-separated text file and load it with `-D`:
```text
# product;alt|vmin|vmax|pattern|CVE-ID|cvss|title|edb-id|description|remediation
nginx|1.3.9|1.4.0||CVE-2013-2028|9.8|nginx chunked transfer overflow|0|Stack overflow in ...|Upgrade nginx to 1.4.1 or later.
```
- Use `product` (several names separated by `;`) with `vmin` / `vmax` for version matching, **or** `pattern` for plain-text matching (all case-insensitive).
- `edb-id` of `0` means "no direct ExploitDB ID known"; a search link is still generated.

See [`examples/vulndb.sample.txt`](examples/vulndb.sample.txt).

## Project structure
```text
vulnwatch/
├── src/vulnwatch.c            # the whole program
├── Makefile                   # build / test / install
├── scripts/setup-termlog.sh   # enables per-terminal logging
├── examples/                  # sample log, custom DB, sample reports
├── tests/run_tests.sh         # regression tests
├── docs/                      # architecture + demo images
├── LICENSE
└── CONTRIBUTING.md
```

## Testing
```bash
make test
```
The test suite runs VulnWatch against `examples/sample.log` and checks that vulnerable versions are detected, **patched versions are not flagged**, all three report formats are written, and custom signatures load.

## Limitations
- Detection is based on **banners, versions and text in logs**. Linux distributions often back-port security fixes without changing the version string, so findings are *leads to verify*, not proof of exploitability.
- The built-in database is a starter set that works offline. Use `-D` to add more or `-e` to pull ExploitDB entries from `searchsploit`.
- Live NVD lookups are intentionally not included, to keep the tool dependency-free.
- ExploitDB IDs should be verified through the generated links before being quoted in a formal report.

## Roadmap
- [ ] Import the CISA KEV catalogue and NVD JSON feeds into a local database
- [ ] EPSS score and "known exploited" flag in alerts
- [ ] JSON and SARIF export
- [ ] inotify-based watching (instead of polling)
- [ ] Optional HTML report with filtering

## Legal and ethical use
VulnWatch analyses text that you already have. Use it only on systems and networks you own or are explicitly authorised to test. The author accepts no liability for misuse.

## License and author
Released under the [MIT License](LICENSE).

**Shiv Kumar**, entry-level penetration tester (VAPT) · GitHub: [@shivkumaarr](https://github.com/shivkumaarr)

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).
