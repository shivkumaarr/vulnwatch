#!/bin/sh
# Regression test: run VulnWatch on the sample log and check what is / is not detected.
set -u
cd "$(dirname "$0")/.."
BIN=./vulnwatch
OUT=$(mktemp -d)
fail=0

check() {   # check "description" "pattern" expect(1=present,0=absent)
  if grep -q -- "$2" "$OUT/run.txt"; then got=1; else got=0; fi
  if [ "$got" = "$3" ]; then echo "  ok   - $1"; else echo "  FAIL - $1"; fail=1; fi
}

echo "== sample.log =="
$BIN -a -n -f examples/sample.log -o "$OUT/r.txt" -o "$OUT/r.xml" -o "$OUT/r.pdf" -i 100 > "$OUT/run.txt" 2>&1 &
PID=$!; sleep 1; kill -INT $PID; wait $PID 2>/dev/null

check "vsftpd 2.3.4 backdoor detected"        "CVE-2011-2523" 1
check "OpenSSH 9.2p1 regreSSHion detected"    "CVE-2024-6387" 1
check "Apache 2.4.49 detected"                "CVE-2021-41773" 1
check "Samba 3.0.20 detected"                 "CVE-2007-2447" 1
check "Tomcat 9.0.30 Ghostcat detected"       "CVE-2020-1938" 1
check "OpenSSL 1.0.1e Heartbleed detected"    "CVE-2014-0160" 1
check "Log4Shell string detected"             "CVE-2021-44228" 1
check "scanner VULNERABLE flag detected"      "Scanner reported a VULNERABLE" 1
check "patched sudo 1.9.5p2 NOT flagged"      "CVE-2021-3156" 0
check "Exim 4.94 (patched) NOT flagged"       "CVE-2019-10149" 0
check "Apache 2.4.48 NOT flagged as 2.4.49"   "CVE-2021-42013" 0

[ -s "$OUT/r.txt" ] && echo "  ok   - TXT report written" || { echo "  FAIL - TXT report"; fail=1; }
[ -s "$OUT/r.xml" ] && echo "  ok   - XML report written" || { echo "  FAIL - XML report"; fail=1; }
head -c 8 "$OUT/r.pdf" | grep -q "%PDF-1.4" && echo "  ok   - PDF report written" || { echo "  FAIL - PDF report"; fail=1; }

echo "== custom DB (-D) =="
printf "Server: nginx/1.4.0\n" > "$OUT/n.log"
$BIN -a -n -D examples/vulndb.sample.txt -f "$OUT/n.log" -i 100 > "$OUT/run.txt" 2>&1 &
PID=$!; sleep 1; kill -INT $PID; wait $PID 2>/dev/null
check "custom nginx signature works"          "CVE-2013-2028" 1

rm -rf "$OUT"
[ "$fail" = 0 ] && echo "ALL TESTS PASSED" || { echo "SOME TESTS FAILED"; exit 1; }
