/*
 * vulnwatch.c  -  Live terminal-log vulnerability watcher for Kali Linux
 * ---------------------------------------------------------------------
 * Watches terminal logs (a directory of `script` logs, specific files, or
 * stdin) in real time, detects known-vulnerable software versions and CVE
 * references in tool output (nmap, nikto, nuclei, linpeas, banners, ...),
 * and prints CVE details, severity, ExploitDB / NVD links and remediation.
 * Reports are exported live to TXT, XML and/or PDF.
 *
 * It is PASSIVE: it only reads text. It never scans, connects or exploits.
 *
 * Build : gcc -O2 -Wall -Wextra -o vulnwatch vulnwatch.c
 * Usage : ./vulnwatch -d ~/termlogs -o report.xml -o report.txt -o report.pdf
 *         nmap -sV target | ./vulnwatch - -o scan.pdf
 *         ./vulnwatch -h
 *
 * Extra DB file (-D), one entry per line, '|' separated, '#' = comment:
 *   product;alt|vmin|vmax|pattern|CVE-ID|cvss|title|edb-id|description|remediation
 *   (use product+vmin/vmax for version matching, OR pattern for plain text)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>

#define VW_VERSION "1.0"
#define MAXSIG   2048
#define MAXFIND  5000
#define MAXSRC   256
#define MAXLIST  16
#define LINEMAX  4096

/* ------------------------------------------------------------------ */
/* data types                                                          */
/* ------------------------------------------------------------------ */
typedef struct {
    char product[96], vmin[32], vmax[32], pattern[96], cve[24];
    double cvss;
    char title[128], desc[400], fix[320];
    int edb;
} Sig;

typedef struct {
    time_t ts;
    int sig;                 /* index into db, or -1 */
    char cve[24], kind[20], src[200], line[400], key[400], edbx[1200];
} Finding;

typedef struct {
    char path[PATH_MAX];
    off_t off;
    int init, from_start, is_stdin, esc;
    char line[LINEMAX];
    size_t len;
} Src;

typedef struct { int n[6]; int cnt; } Ver;
typedef struct { const char *title, *desc, *fix; double cvss; int edb; } Res;

typedef struct {
    const char *product, *vmin, *vmax, *pattern, *cve;
    double cvss;
    const char *title, *desc;
    int edb;
    const char *fix;
} BSig;

/* ------------------------------------------------------------------ */
/* built-in starter database (extend with -D file)                     */
/* ------------------------------------------------------------------ */
static const BSig builtin[] = {
 {"vsftpd","2.3.4","2.3.4",NULL,"CVE-2011-2523",9.8,
  "vsftpd 2.3.4 backdoor command execution",
  "A trojaned vsftpd 2.3.4 source tarball (July 2011) opens a command shell on TCP/6200 when a username ending in \":)\" is sent.",
  49757,"Remove this build. Install vsftpd from your distribution's signed packages, verify checksums/signatures of anything built from source, and firewall FTP if it is not needed."},
 {"apache;apache httpd","2.4.49","2.4.49",NULL,"CVE-2021-41773",7.5,
  "Apache httpd 2.4.49 path traversal / RCE",
  "Path normalisation flaw allows reading files outside the document root and, with mod_cgi enabled, remote code execution (CVSS 9.8 in that case).",
  50383,"Upgrade to Apache httpd 2.4.51 or later. Make sure 'Require all denied' is set for directories outside the web root."},
 {"apache;apache httpd","2.4.50","2.4.50",NULL,"CVE-2021-42013",9.8,
  "Apache httpd 2.4.50 path traversal / RCE (incomplete fix)",
  "The fix for CVE-2021-41773 was incomplete; double-encoded traversal still works and can lead to remote code execution with mod_cgi.",
  50406,"Upgrade to Apache httpd 2.4.51 or later."},
 {"openssh","8.5","9.7p1",NULL,"CVE-2024-6387",8.1,
  "OpenSSH regreSSHion - sshd signal handler race condition",
  "Race condition in sshd's SIGALRM handler can allow unauthenticated remote code execution as root on glibc-based Linux (OpenSSH 8.5p1 - 9.7p1). Exploitation is hard but possible.",
  0,"Upgrade to OpenSSH 9.8p1+ or your distro's patched package. Temporary mitigation: set 'LoginGraceTime 0' in sshd_config (exposes sshd to connection-exhaustion DoS) and restart sshd."},
 {"openssh","2.3","7.7p1",NULL,"CVE-2018-15473",5.3,
  "OpenSSH username enumeration",
  "sshd answers malformed authentication packets differently for valid and invalid users, letting a remote attacker enumerate usernames.",
  45233,"Upgrade to OpenSSH 7.8 or later. Use key-only auth and fail2ban/rate limiting to reduce the value of enumerated users."},
 {"openssl","1.0.1","1.0.1f",NULL,"CVE-2014-0160",7.5,
  "OpenSSL Heartbleed information disclosure",
  "Missing bounds check in the TLS heartbeat extension lets a remote attacker read up to 64 KB of process memory per request (private keys, session data, credentials).",
  32764,"Upgrade to OpenSSL 1.0.1g or later, then revoke and reissue TLS certificates, rotate private keys and reset credentials/sessions that may have leaked."},
 {"proftpd","1.3.5","1.3.5",NULL,"CVE-2015-3306",9.8,
  "ProFTPD 1.3.5 mod_copy unauthenticated file copy / RCE",
  "SITE CPFR/CPTO commands in mod_copy work without authentication, allowing arbitrary file copy and, via the web root, remote code execution.",
  36742,"Upgrade ProFTPD to a current release or disable mod_copy (remove LoadModule mod_copy.c)."},
 {"samba;samba smbd","3.0.20","3.0.25",NULL,"CVE-2007-2447",6.0,
  "Samba 'username map script' command injection",
  "Shell metacharacters in the username are passed to /bin/sh when 'username map script' is set, giving remote command execution.",
  16320,"Upgrade Samba to 3.0.25rc3 or later and do not use 'username map script' with untrusted input."},
 {"samba;samba smbd","3.5.0","4.4.13",NULL,"CVE-2017-7494",9.8,
  "SambaCry - arbitrary shared library load",
  "A client with write access to a share can upload a shared library and make smbd load it, giving remote code execution (fixed in 4.4.14, 4.5.10, 4.6.4).",
  42060,"Upgrade to Samba 4.4.14 / 4.5.10 / 4.6.4 or later. Workaround: set 'nt pipe support = no' (may break Windows clients)."},
 {"samba;samba smbd","4.5.0","4.5.9",NULL,"CVE-2017-7494",9.8,
  "SambaCry - arbitrary shared library load",
  "A client with write access to a share can upload a shared library and make smbd load it, giving remote code execution.",
  42060,"Upgrade to Samba 4.5.10 or later. Workaround: set 'nt pipe support = no'."},
 {"samba;samba smbd","4.6.0","4.6.3",NULL,"CVE-2017-7494",9.8,
  "SambaCry - arbitrary shared library load",
  "A client with write access to a share can upload a shared library and make smbd load it, giving remote code execution.",
  42060,"Upgrade to Samba 4.6.4 or later. Workaround: set 'nt pipe support = no'."},
 {"sudo version","1.8.2","1.8.31p2",NULL,"CVE-2021-3156",7.8,
  "sudo Baron Samedit heap overflow",
  "Heap-based buffer overflow in sudoedit/sudo -s argument unescaping lets any local user gain root without a password.",
  49521,"Upgrade sudo to 1.9.5p2 or later (or your distro's patched package)."},
 {"sudo version","1.9.0","1.9.5p1",NULL,"CVE-2021-3156",7.8,
  "sudo Baron Samedit heap overflow",
  "Heap-based buffer overflow in sudoedit/sudo -s argument unescaping lets any local user gain root without a password.",
  49521,"Upgrade sudo to 1.9.5p2 or later (or your distro's patched package)."},
 {"exim;exim smtpd","4.87","4.91",NULL,"CVE-2019-10149",9.8,
  "Exim 'The Return of the WIZard' remote command execution",
  "Improper validation of the recipient address in deliver_message() allows remote command execution as root.",
  46996,"Upgrade Exim to 4.92 or later."},
 {"tomcat","9.0.0","9.0.30",NULL,"CVE-2020-1938",9.8,
  "Apache Tomcat Ghostcat AJP file read / inclusion",
  "The AJP connector (TCP/8009) trusts request attributes, allowing arbitrary file read from the webapp tree and RCE if file upload is possible.",
  48143,"Upgrade to Tomcat 9.0.31+ / 8.5.51+ / 7.0.100+. Disable the AJP connector or bind it to localhost and set a 'secret'."},
 {"tomcat","8.5.0","8.5.50",NULL,"CVE-2020-1938",9.8,
  "Apache Tomcat Ghostcat AJP file read / inclusion",
  "The AJP connector (TCP/8009) trusts request attributes, allowing arbitrary file read from the webapp tree and RCE if file upload is possible.",
  48143,"Upgrade to Tomcat 8.5.51 or later. Disable the AJP connector or require a 'secret'."},
 {"tomcat","7.0.0","7.0.99",NULL,"CVE-2020-1938",9.8,
  "Apache Tomcat Ghostcat AJP file read / inclusion",
  "The AJP connector (TCP/8009) trusts request attributes, allowing arbitrary file read from the webapp tree and RCE if file upload is possible.",
  48143,"Upgrade to Tomcat 7.0.100 or later. Disable the AJP connector or require a 'secret'."},
 {"unrealircd","3.2.8.1","3.2.8.1",NULL,"CVE-2010-2075",9.8,
  "UnrealIRCd 3.2.8.1 backdoor command execution",
  "The distributed 3.2.8.1 tarball contained a backdoor that executes attacker-supplied commands sent after the 'AB;' trigger.",
  16922,"Replace with a clean, signature-verified UnrealIRCd release (3.2.8.1 from the official site was re-issued; prefer a current 6.x)."},
 {NULL,NULL,NULL,"() { :;","CVE-2014-6271",9.8,
  "Bash Shellshock environment-variable code injection",
  "A function definition string in an environment variable (often via CGI headers) is followed by trailing commands that bash executes. This string was observed in the log - either a probe/attack or a test.",
  34900,"Update bash to a patched version (4.3 patch 25+ / distro update), remove legacy CGI scripts, and review web logs for exploitation."},
 {NULL,NULL,NULL,"${jndi:","CVE-2021-44228",10.0,
  "Log4Shell JNDI lookup string observed",
  "A ${jndi:...} lookup string was seen. Vulnerable Log4j 2.x (2.0-beta9 to 2.14.1) resolves it and loads remote code. This indicates an attack attempt or a Log4Shell test.",
  0,"Upgrade Log4j to 2.17.1+ (Java 8) or newer; remove JndiLookup.class if you cannot upgrade; egress-filter outbound LDAP/RMI; check for compromise."},
 {NULL,NULL,NULL,"smbv1 servers (ms17-010)","CVE-2017-0144",8.1,
  "MS17-010 EternalBlue SMBv1 remote code execution",
  "Scanner output indicates a host vulnerable to the SMBv1 RCE flaws exploited by EternalBlue / WannaCry.",
  42315,"Install Microsoft security update MS17-010, disable SMBv1, block TCP/445 at the perimeter."},
};

/* ------------------------------------------------------------------ */
/* globals                                                             */
/* ------------------------------------------------------------------ */
static Sig db[MAXSIG];
static int nsig;
static Finding *F;
static int nF;
static Src srcs[MAXSRC];
static int nsrc;
static char *dirs[MAXLIST], *files[MAXLIST], *outs[MAXLIST];
static int ndirs, nfiles, nouts;
static int opt_all, opt_enrich, opt_color = 1, opt_interval = 1000;
static int use_stdin, stdin_open;
static volatile sig_atomic_t running = 1;
static time_t started;

static void on_sig(int s) { (void)s; running = 0; }

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */
static void lower(char *s) { for (; *s; s++) *s = (char)tolower((unsigned char)*s); }

static int valid_cve(const char *c) {
    if (strncmp(c, "CVE-", 4) != 0) return 0;
    const char *p = c + 4; int i;
    for (i = 0; i < 4; i++) if (!isdigit((unsigned char)p[i])) return 0;
    if (p[4] != '-') return 0;
    p += 5; int k = 0;
    while (isdigit((unsigned char)p[k])) k++;
    return k >= 4 && k <= 7 && p[k] == '\0';
}

static const char *sev_name(double c) {
    if (c <= 0) return "UNRATED";
    if (c >= 9.0) return "CRITICAL";
    if (c >= 7.0) return "HIGH";
    if (c >= 4.0) return "MEDIUM";
    return "LOW";
}
static const char *sev_color(const char *s) {
    if (!strcmp(s, "CRITICAL")) return "\033[1;97;41m";
    if (!strcmp(s, "HIGH"))     return "\033[1;31m";
    if (!strcmp(s, "MEDIUM"))   return "\033[1;33m";
    if (!strcmp(s, "LOW"))      return "\033[1;36m";
    return "\033[1;37m";
}

static void add_sig(const char *product, const char *vmin, const char *vmax,
                    const char *pattern, const char *cve, double cvss,
                    const char *title, const char *desc, int edb, const char *fix) {
    if (nsig >= MAXSIG) return;
    Sig *s = &db[nsig++];
    memset(s, 0, sizeof *s);
    if (product) snprintf(s->product, sizeof s->product, "%s", product);
    if (vmin)    snprintf(s->vmin, sizeof s->vmin, "%s", vmin);
    if (vmax)    snprintf(s->vmax, sizeof s->vmax, "%s", vmax);
    if (pattern) snprintf(s->pattern, sizeof s->pattern, "%s", pattern);
    if (cve && valid_cve(cve)) snprintf(s->cve, sizeof s->cve, "%s", cve);
    s->cvss = cvss;
    snprintf(s->title, sizeof s->title, "%s", title ? title : "");
    snprintf(s->desc, sizeof s->desc, "%s", desc ? desc : "");
    snprintf(s->fix, sizeof s->fix, "%s", fix ? fix : "");
    s->edb = edb;
    lower(s->product); lower(s->pattern);
}

static int load_db(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char l[4096]; int n = 0;
    while (fgets(l, sizeof l, f)) {
        l[strcspn(l, "\r\n")] = 0;
        if (!l[0] || l[0] == '#') continue;
        char *fld[10]; int k = 0; char *p = l, *b;
        fld[k++] = p;
        while (k < 10 && (b = strchr(p, '|'))) { *b = 0; p = b + 1; fld[k++] = p; }
        if (k < 10) continue;
        add_sig(fld[0], fld[1], fld[2], fld[3], fld[4], atof(fld[5]),
                fld[6], fld[8], atoi(fld[7]), fld[9]);
        n++;
    }
    fclose(f);
    return n;
}

/* ------------------------------------------------------------------ */
/* version parsing / matching                                          */
/* ------------------------------------------------------------------ */
static int parse_ver(const char *s, Ver *v) {
    memset(v, 0, sizeof *v);
    if (!isdigit((unsigned char)*s)) return 0;
    for (;;) {
        if (v->cnt >= 6) break;
        int x = 0;
        while (isdigit((unsigned char)*s)) { if (x < 100000) x = x * 10 + (*s - '0'); s++; }
        v->n[v->cnt++] = x;
        if (*s == '.' && isdigit((unsigned char)s[1])) { s++; continue; }
        break;
    }
    if (v->cnt < 6) {
        if ((*s == 'p' || *s == 'P') && isdigit((unsigned char)s[1])) {      /* 9.2p1, 1.9.5p2 */
            int x = 0; s++;
            while (isdigit((unsigned char)*s)) { if (x < 100000) x = x * 10 + (*s - '0'); s++; }
            v->n[v->cnt++] = x;
        } else if (isalpha((unsigned char)*s) && !isalnum((unsigned char)s[1])) { /* 1.0.1f */
            v->n[v->cnt++] = tolower((unsigned char)*s) - 'a' + 1;
        }
    }
    return v->cnt;
}
static int ver_cmp(const Ver *a, const Ver *b) {
    for (int i = 0; i < 6; i++) if (a->n[i] != b->n[i]) return a->n[i] < b->n[i] ? -1 : 1;
    return 0;
}
static int in_range(const Ver *v, const Sig *s) {
    Ver t;
    if (s->vmin[0] && parse_ver(s->vmin, &t) && ver_cmp(v, &t) < 0) return 0;
    if (s->vmax[0] && parse_ver(s->vmax, &t) && ver_cmp(v, &t) > 0) return 0;
    return 1;
}

static int matches_sig(const Sig *s, const char *low) {
    if (s->product[0]) {
        char tmp[sizeof s->product], *save = NULL;
        snprintf(tmp, sizeof tmp, "%.*s", (int)sizeof tmp - 1, s->product);
        for (char *tok = strtok_r(tmp, ";", &save); tok; tok = strtok_r(NULL, ";", &save)) {
            size_t tl = strlen(tok);
            const char *p = low;
            while (tl && (p = strstr(p, tok))) {
                const char *q = p + tl; int skip = 0;
                while (*q && skip < 8 && strchr(" /_-:=v", *q)) { q++; skip++; }
                Ver v;
                if (parse_ver(q, &v) && in_range(&v, s)) return 1;
                p++;
            }
        }
        return 0;
    }
    if (s->pattern[0]) return strstr(low, s->pattern) != NULL;
    return 0;
}

static int find_sig_by_cve(const char *cve) {
    for (int i = 0; i < nsig; i++) if (db[i].cve[0] && !strcasecmp(db[i].cve, cve)) return i;
    return -1;
}

/* ------------------------------------------------------------------ */
/* result resolution + formatting                                      */
/* ------------------------------------------------------------------ */
static Res resolve(const Finding *f) {
    Res r;
    if (f->sig >= 0) {
        const Sig *s = &db[f->sig];
        r.title = s->title; r.desc = s->desc; r.fix = s->fix; r.cvss = s->cvss; r.edb = s->edb;
    } else if (!strcmp(f->kind, "scanner-flag")) {
        r.title = "Scanner reported a VULNERABLE state";
        r.desc  = "A scanner (for example an Nmap NSE script) flagged the target as vulnerable. Check the surrounding output for the exact CVE / advisory ID.";
        r.fix   = "Identify the exact issue from the scanner output, then apply the vendor patch or mitigation.";
        r.cvss = 0; r.edb = 0;
    } else {
        r.title = "CVE referenced in tool output (not in local database)";
        r.desc  = "No local details are available. Open the NVD link for the CVSS score, affected versions and references.";
        r.fix   = "Read the NVD / vendor advisory and apply the vendor patch or documented mitigation. Confirm the affected version really is in use.";
        r.cvss = 0; r.edb = 0;
    }
    return r;
}

static void wrapf(FILE *o, const char *first, const char *rest, const char *text, int width) {
    const char *p = text; int col = 0;
    fputs(first, o);
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *e = p; while (*e && *e != ' ') e++;
        int wl = (int)(e - p);
        if (col > 0 && col + 1 + wl > width) { fputc('\n', o); fputs(rest, o); col = 0; }
        if (col > 0) { fputc(' ', o); col++; }
        fwrite(p, 1, (size_t)wl, o); col += wl; p = e;
    }
    fputc('\n', o);
}

/* P = line prefix ("vw" on terminal so the tool ignores its own output, "" in reports) */
static void fmt_finding(FILE *o, int id, const Finding *f, int color, const char *P) {
    Res r = resolve(f);
    const char *sev = sev_name(r.cvss);
    const char *c0 = color ? sev_color(sev) : "", *rs = color ? "\033[0m" : "";
    char ts[32], first[64], rest[64], buf[600];
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", localtime(&f->ts));
    if (r.cvss > 0) fprintf(o, "%s+-[ #%d %s%s  CVSS %.1f %s]- %s - %s\n", P, id, c0, sev, r.cvss, rs, f->cve[0] ? f->cve : "no-CVE", ts);
    else            fprintf(o, "%s+-[ #%d %s%s%s ]- %s - %s\n", P, id, c0, sev, rs, f->cve[0] ? f->cve : "no-CVE", ts);

#define FIELD(label, text) do { \
        snprintf(first, sizeof first, "%s| %-12s: ", P, label); \
        snprintf(rest,  sizeof rest,  "%s|               ", P); \
        wrapf(o, first, rest, text, 78); } while (0)

    FIELD("Title", r.title);
    FIELD("Detected by", f->kind);
    FIELD("Source", f->src);
    FIELD("Matched line", f->line);
    FIELD("Details", r.desc);
    if (f->cve[0]) {
        snprintf(buf, sizeof buf, "https://nvd.nist.gov/vuln/detail/%s", f->cve);          FIELD("NVD", buf);
        snprintf(buf, sizeof buf, "https://www.cve.org/CVERecord?id=%s", f->cve);          FIELD("CVE.org", buf);
    }
    if (r.edb) { snprintf(buf, sizeof buf, "https://www.exploit-db.com/exploits/%d (EDB-ID %d)", r.edb, r.edb); FIELD("ExploitDB", buf); }
    if (f->cve[0]) { snprintf(buf, sizeof buf, "https://www.exploit-db.com/search?cve=%s", f->cve + 4); FIELD("EDB search", buf); }
    else FIELD("ExploitDB", "https://www.exploit-db.com/ (search by the product / CVE shown in the scan output)");
    if (f->edbx[0]) {
        char tmp[sizeof f->edbx]; snprintf(tmp, sizeof tmp, "%s", f->edbx);
        char *sv = NULL;
        for (char *ln = strtok_r(tmp, "\n", &sv); ln; ln = strtok_r(NULL, "\n", &sv)) FIELD("Searchsploit", ln);
    }
    FIELD("Remediation", r.fix);
#undef FIELD
    fprintf(o, "%s+---\n", P);
}

/* ------------------------------------------------------------------ */
/* searchsploit enrichment (-e)                                        */
/* ------------------------------------------------------------------ */
static const char *json_get(const char *p, const char *key, char *out, size_t n) {
    char pat[48]; snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *k = strstr(p, pat);
    if (!k) return NULL;
    k += strlen(pat);
    while (*k == ' ' || *k == ':' || *k == '\t' || *k == '\n') k++;
    if (*k == '"') k++;
    size_t i = 0;
    while (*k && *k != '"' && i + 1 < n) { if (*k == '\\' && k[1]) k++; out[i++] = *k++; }
    out[i] = 0;
    return k;
}
static void enrich(Finding *f) {
    if (!valid_cve(f->cve)) return;                       /* only digits/dash reach the shell */
    char cmd[128];
    snprintf(cmd, sizeof cmd, "searchsploit --json --cve %s 2>/dev/null", f->cve + 4);
    FILE *p = popen(cmd, "r");
    if (!p) return;
    size_t cap = 1 << 20, len = 0;
    char *buf = malloc(cap);
    if (!buf) { pclose(p); return; }
    size_t n;
    while (len + 1 < cap && (n = fread(buf + len, 1, cap - len - 1, p)) > 0) len += n;
    buf[len] = 0;
    pclose(p);
    const char *c = buf; int cnt = 0; size_t used = 0;
    while (cnt < 5) {
        char t[200], id[24];
        const char *e = json_get(c, "Title", t, sizeof t);
        if (!e) break;
        const char *e2 = json_get(e, "EDB-ID", id, sizeof id);
        if (!e2) break;
        int w = snprintf(f->edbx + used, sizeof f->edbx - used,
                         "EDB-%s: %s - https://www.exploit-db.com/exploits/%s\n", id, t, id);
        if (w < 0 || used + (size_t)w >= sizeof f->edbx) break;
        used += (size_t)w; c = e2; cnt++;
    }
    free(buf);
}

/* ------------------------------------------------------------------ */
/* exporters                                                           */
/* ------------------------------------------------------------------ */
static void count_sev(int c[5]) {
    memset(c, 0, 5 * sizeof(int));
    for (int i = 0; i < nF; i++) {
        const char *s = sev_name(resolve(&F[i]).cvss);
        if (!strcmp(s, "CRITICAL")) c[0]++; else if (!strcmp(s, "HIGH")) c[1]++;
        else if (!strcmp(s, "MEDIUM")) c[2]++; else if (!strcmp(s, "LOW")) c[3]++; else c[4]++;
    }
}
static void gen_time(char *b, size_t n) { time_t t = time(NULL); strftime(b, n, "%Y-%m-%d %H:%M:%S", localtime(&t)); }

static void write_txt(FILE *o) {
    char g[32]; int c[5]; gen_time(g, sizeof g); count_sev(c);
    fprintf(o, "==============================================================================\n");
    fprintf(o, " VulnWatch %s - Live terminal log vulnerability report\n", VW_VERSION);
    fprintf(o, " Generated : %s\n", g);
    fprintf(o, " Findings  : %d  (Critical %d, High %d, Medium %d, Low %d, Unrated %d)\n", nF, c[0], c[1], c[2], c[3], c[4]);
    for (int i = 0; i < ndirs; i++)  fprintf(o, " Watched dir : %s\n", dirs[i]);
    for (int i = 0; i < nfiles; i++) fprintf(o, " Watched file: %s\n", files[i]);
    if (use_stdin) fprintf(o, " Watched     : stdin\n");
    fprintf(o, "==============================================================================\n\n");
    if (!nF) fprintf(o, "No vulnerabilities detected yet.\n\n");
    for (int i = 0; i < nF; i++) { fmt_finding(o, i + 1, &F[i], 0, ""); fputc('\n', o); }
    fprintf(o, "Note: detections are based on banners/versions and CVE text in the logs. Distro\n"
               "back-ported patches can cause false positives - verify before reporting.\n");
}

static void xml_esc(FILE *o, const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
            case '&': fputs("&amp;", o); break;
            case '<': fputs("&lt;", o); break;
            case '>': fputs("&gt;", o); break;
            case '"': fputs("&quot;", o); break;
            case '\'': fputs("&apos;", o); break;
            default: if (c >= 0x20 || c == '\t') fputc(c, o); else fputc('?', o);
        }
    }
}
#define TAG(name, val) do { fprintf(o, "      <%s>", name); xml_esc(o, val); fprintf(o, "</%s>\n", name); } while (0)

static void write_xml(FILE *o) {
    char g[32]; int c[5]; gen_time(g, sizeof g); count_sev(c);
    fprintf(o, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    fprintf(o, "<vulnwatch version=\"%s\" generated=\"%s\" total=\"%d\">\n", VW_VERSION, g, nF);
    fprintf(o, "  <summary critical=\"%d\" high=\"%d\" medium=\"%d\" low=\"%d\" unrated=\"%d\"/>\n", c[0], c[1], c[2], c[3], c[4]);
    for (int i = 0; i < nF; i++) {
        const Finding *f = &F[i]; Res r = resolve(f); char ts[32], b[300];
        strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%S", localtime(&f->ts));
        fprintf(o, "  <finding id=\"%d\" timestamp=\"%s\">\n", i + 1, ts);
        TAG("cve", f->cve); TAG("severity", sev_name(r.cvss));
        snprintf(b, sizeof b, "%.1f", r.cvss); TAG("cvss", r.cvss > 0 ? b : "");
        TAG("title", r.title); TAG("detected_by", f->kind); TAG("source", f->src);
        TAG("matched_line", f->line); TAG("description", r.desc); TAG("remediation", r.fix);
        fprintf(o, "      <references>\n");
        if (f->cve[0]) {
            snprintf(b, sizeof b, "https://nvd.nist.gov/vuln/detail/%s", f->cve);  fprintf(o, "        <nvd>"); xml_esc(o, b); fprintf(o, "</nvd>\n");
            snprintf(b, sizeof b, "https://www.cve.org/CVERecord?id=%s", f->cve);  fprintf(o, "        <cve_org>"); xml_esc(o, b); fprintf(o, "</cve_org>\n");
            snprintf(b, sizeof b, "https://www.exploit-db.com/search?cve=%s", f->cve + 4); fprintf(o, "        <exploitdb_search>"); xml_esc(o, b); fprintf(o, "</exploitdb_search>\n");
        }
        if (r.edb) { snprintf(b, sizeof b, "https://www.exploit-db.com/exploits/%d", r.edb);
            fprintf(o, "        <exploitdb id=\"%d\">", r.edb); xml_esc(o, b); fprintf(o, "</exploitdb>\n"); }
        fprintf(o, "      </references>\n");
        if (f->edbx[0]) {
            char tmp[sizeof f->edbx]; snprintf(tmp, sizeof tmp, "%s", f->edbx); char *sv = NULL;
            fprintf(o, "      <searchsploit>\n");
            for (char *ln = strtok_r(tmp, "\n", &sv); ln; ln = strtok_r(NULL, "\n", &sv)) { fprintf(o, "        <entry>"); xml_esc(o, ln); fprintf(o, "</entry>\n"); }
            fprintf(o, "      </searchsploit>\n");
        }
        fprintf(o, "  </finding>\n");
    }
    fprintf(o, "</vulnwatch>\n");
}
#undef TAG

/* minimal dependency-free PDF writer (Courier text pages) */
#define PDF_COLS 100
#define PDF_ROWS 74
static void pdf_str(FILE *o, const char *s, size_t n) {
    fputc('(', o);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '(' || c == ')' || c == '\\') { fputc('\\', o); fputc(c, o); }
        else if (c >= 0x20 && c < 0x7f) fputc(c, o);
        else fputc('?', o);
    }
    fputc(')', o);
}
static int write_pdf(const char *path, const char *text) {
    /* split + hard-wrap into lines */
    size_t cap = 256, nl = 0;
    const char **ls = malloc(cap * sizeof *ls); size_t *ln = malloc(cap * sizeof *ln);
    if (!ls || !ln) { free(ls); free(ln); return -1; }
    const char *p = text;
    while (1) {
        const char *e = strchr(p, '\n'); size_t len = e ? (size_t)(e - p) : strlen(p);
        if (!e && len == 0) break;
        size_t off = 0; int firstseg = 1;
        do {
            size_t seg = len - off > (size_t)(firstseg ? PDF_COLS : PDF_COLS - 2) ? (size_t)(firstseg ? PDF_COLS : PDF_COLS - 2) : len - off;
            if (nl == cap) { cap *= 2; ls = realloc(ls, cap * sizeof *ls); ln = realloc(ln, cap * sizeof *ln); }
            ls[nl] = p + off; ln[nl] = seg; nl++;
            off += seg; firstseg = 0;
        } while (off < len);
        if (!e) break;
        p = e + 1;
    }
    size_t np = (nl + PDF_ROWS - 1) / PDF_ROWS; if (!np) np = 1;
    long *off = calloc(3 + 2 * np + 2, sizeof *off);
    FILE *o = fopen(path, "wb");
    if (!o || !off) { if (o) fclose(o); free(ls); free(ln); free(off); return -1; }
    fprintf(o, "%%PDF-1.4\n");
    off[1] = ftell(o); fprintf(o, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    off[2] = ftell(o); fprintf(o, "2 0 obj\n<< /Type /Pages /Count %zu /Kids [", np);
    for (size_t i = 0; i < np; i++) fprintf(o, "%zu 0 R ", 4 + 2 * i);
    fprintf(o, "] >>\nendobj\n");
    off[3] = ftell(o); fprintf(o, "3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n");
    for (size_t pg = 0; pg < np; pg++) {
        size_t po = 4 + 2 * pg, co = 5 + 2 * pg;
        char *cs = NULL; size_t cl = 0;
        FILE *m = open_memstream(&cs, &cl);
        fprintf(m, "BT /F1 8 Tf 10 TL 40 800 Td\n");
        for (size_t i = pg * PDF_ROWS; i < nl && i < (pg + 1) * PDF_ROWS; i++) {
            if (ln[i] && ls[i][0] != '\0') { pdf_str(m, ls[i], ln[i]); fprintf(m, " Tj T*\n"); }
            else fprintf(m, "T*\n");
        }
        fprintf(m, "ET\n"); fclose(m);
        off[po] = ftell(o);
        fprintf(o, "%zu 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents %zu 0 R >>\nendobj\n", po, co);
        off[co] = ftell(o);
        fprintf(o, "%zu 0 obj\n<< /Length %zu >>\nstream\n", co, cl);
        fwrite(cs, 1, cl, o);
        fprintf(o, "endstream\nendobj\n");
        free(cs);
    }
    size_t nobj = 3 + 2 * np + 1;
    long xr = ftell(o);
    fprintf(o, "xref\n0 %zu\n0000000000 65535 f \n", nobj);
    for (size_t i = 1; i < nobj; i++) fprintf(o, "%010ld 00000 n \n", off[i]);
    fprintf(o, "trailer\n<< /Size %zu /Root 1 0 R >>\nstartxref\n%ld\n%%%%EOF\n", nobj, xr);
    fclose(o); free(ls); free(ln); free(off);
    return 0;
}

static int has_ext(const char *p, const char *ext) {
    size_t a = strlen(p), b = strlen(ext);
    return a >= b && !strcasecmp(p + a - b, ext);
}
static void export_all(void) {
    for (int i = 0; i < nouts; i++) {
        const char *path = outs[i]; char tmp[PATH_MAX + 8];
        snprintf(tmp, sizeof tmp, "%s.tmp", path);
        if (has_ext(path, ".xml")) {
            FILE *o = fopen(tmp, "w"); if (!o) { perror(path); continue; }
            write_xml(o); fclose(o); rename(tmp, path);
        } else {
            char *buf = NULL; size_t sz = 0; FILE *m = open_memstream(&buf, &sz);
            write_txt(m); fclose(m);
            if (has_ext(path, ".pdf")) { if (write_pdf(tmp, buf) == 0) rename(tmp, path); else perror(path); }
            else { FILE *o = fopen(tmp, "w"); if (o) { fwrite(buf, 1, sz, o); fclose(o); rename(tmp, path); } else perror(path); }
            free(buf);
        }
    }
}

/* ------------------------------------------------------------------ */
/* detection                                                           */
/* ------------------------------------------------------------------ */
static void add_finding(const char *src, const char *line, int sig, const char *cve, const char *kind) {
    char key[400];
    snprintf(key, sizeof key, "%s|%s|%.100s", cve[0] ? cve : kind, src, line);
    for (int i = 0; i < nF; i++) if (!strcmp(F[i].key, key)) return;     /* de-duplicate */
    if (nF >= MAXFIND) return;
    Finding *f = &F[nF++];
    memset(f, 0, sizeof *f);
    f->ts = time(NULL); f->sig = sig;
    snprintf(f->cve, sizeof f->cve, "%s", cve);
    snprintf(f->kind, sizeof f->kind, "%s", kind);
    snprintf(f->src, sizeof f->src, "%s", src);
    snprintf(f->line, sizeof f->line, "%s", line);
    snprintf(f->key, sizeof f->key, "%s", key);
    if (opt_enrich && f->cve[0]) enrich(f);
    fputc('\a', stdout);
    fmt_finding(stdout, nF, f, opt_color, "vw");
    fflush(stdout);
    export_all();
}

static void process_line(const char *src, char *line) {
    while (*line == ' ') line++;
    size_t len = strlen(line);
    while (len && line[len - 1] == ' ') line[--len] = 0;
    if (len < 5) return;
    if (!strncmp(line, "vw|", 3) || !strncmp(line, "vw+", 3) || !strncmp(line, "[vw]", 4)) return; /* own output */
    char low[LINEMAX]; snprintf(low, sizeof low, "%s", line); lower(low);

    for (int i = 0; i < nsig; i++)
        if (matches_sig(&db[i], low)) add_finding(src, line, i, db[i].cve, "signature");

    const char *p = low;
    while ((p = strstr(p, "cve-"))) {
        const char *y = p + 4; int ok = 1;
        for (int i = 0; i < 4; i++) if (!isdigit((unsigned char)y[i])) { ok = 0; break; }
        if (ok && y[4] == '-') {
            const char *d = y + 5; int k = 0;
            while (isdigit((unsigned char)d[k]) && k < 7) k++;
            if (k >= 4) {
                char cve[24]; snprintf(cve, sizeof cve, "CVE-%.4s-%.*s", y, k, d);
                add_finding(src, line, find_sig_by_cve(cve), cve, "cve-reference");
            }
        }
        p += 4;
    }
    if (strstr(low, "state: vulnerable") || !strncmp(low, "vulnerable:", 11) || !strncmp(low, "|_vulnerable", 12))
        add_finding(src, line, -1, "", "scanner-flag");
}

/* ------------------------------------------------------------------ */
/* log source handling                                                 */
/* ------------------------------------------------------------------ */
static void flush_line(Src *s) {
    s->line[s->len] = 0;
    if (s->len) process_line(s->path, s->line);
    s->len = 0;
}
static void feed(Src *s, const char *buf, ssize_t n) {
    for (ssize_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        switch (s->esc) {                      /* strip ANSI escape sequences */
            case 1:
                if (c == '[') s->esc = 2;
                else if (c == ']') s->esc = 3;
                else if (c == '(' || c == ')' || c == '#') s->esc = 5;
                else s->esc = 0;
                continue;
            case 2: if (c >= 0x40 && c <= 0x7e) s->esc = 0; continue;
            case 3: if (c == 7) s->esc = 0; else if (c == 0x1b) s->esc = 4; continue;
            case 4: case 5: s->esc = 0; continue;
        }
        if (c == 0x1b) { s->esc = 1; continue; }
        if (c == '\n' || c == '\r') { flush_line(s); continue; }
        if (c == 8) { if (s->len) s->len--; continue; }
        if (c == '\t') c = ' ';
        if (c < 0x20 || c == 0x7f) continue;
        s->line[s->len++] = (char)c;
        if (s->len >= LINEMAX - 1) flush_line(s);
    }
}

static Src *add_src(const char *path, int from_start, int is_stdin) {
    if (nsrc >= MAXSRC) return NULL;
    Src *s = &srcs[nsrc++];
    memset(s, 0, sizeof *s);
    snprintf(s->path, sizeof s->path, "%s", path);
    s->from_start = from_start; s->is_stdin = is_stdin;
    return s;
}
static void poll_src(Src *s) {
    if (s->is_stdin) return;
    struct stat st;
    if (stat(s->path, &st) != 0 || !S_ISREG(st.st_mode)) return;
    if (!s->init) { s->init = 1; s->off = (opt_all || s->from_start) ? 0 : st.st_size; }
    if (st.st_size < s->off) { s->off = 0; s->len = 0; }          /* truncated / rotated */
    if (st.st_size == s->off) return;
    int fd = open(s->path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return;
    char buf[65536]; ssize_t n; size_t total = 0;
    while (total < (8u << 20) && (n = pread(fd, buf, sizeof buf, s->off)) > 0) {
        s->off += n; total += (size_t)n; feed(s, buf, n);
    }
    close(fd);
}
static void scan_dir(const char *dir, int first) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char path[PATH_MAX];
        if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= (int)sizeof path) continue;
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        int known = 0;
        for (int i = 0; i < nsrc; i++) if (!strcmp(srcs[i].path, path)) { known = 1; break; }
        if (known) continue;
        if (add_src(path, !first, 0)) { printf("[vw] new log source: %s\n", path); fflush(stdout); }
    }
    closedir(d);
}

/* ------------------------------------------------------------------ */
static void usage(const char *a) {
    printf("VulnWatch %s - live terminal log vulnerability watcher\n\n"
           "Usage: %s [options] [-]\n"
           "  -d DIR    watch every file in DIR (repeatable; default ~/termlogs)\n"
           "  -f FILE   watch one file (repeatable)\n"
           "  -         also read stdin   (e.g.  nmap -sV host | %s -)\n"
           "  -o FILE   export report; format from extension .xml / .txt / .pdf (repeatable)\n"
           "  -D FILE   load extra vulnerability DB (see header of vulnwatch.c)\n"
           "  -a        also analyse existing content (default: only new output)\n"
           "  -e        enrich CVEs with local `searchsploit` results\n"
           "  -i MS     poll interval in ms (default 1000)\n"
           "  -n        no colours\n"
           "  -h        help\n\n"
           "Capture ALL terminals: add this to ~/.zshrc (or ~/.bashrc):\n"
           "  if [[ $- == *i* && -z \"$VW_LOGGING\" ]]; then export VW_LOGGING=1; mkdir -p ~/termlogs;\n"
           "    exec script -q -f \"$HOME/termlogs/term_$(date +%%Y%%m%%d_%%H%%M%%S)_$$.log\"; fi\n"
           "Run VulnWatch itself from a terminal where VW_LOGGING is set to empty (VW_LOGGING= ).\n", VW_VERSION, a, a);
}

int main(int argc, char **argv) {
    int ch;
    while ((ch = getopt(argc, argv, "d:f:o:D:i:aenh")) != -1) {
        switch (ch) {
            case 'd': if (ndirs < MAXLIST) dirs[ndirs++] = optarg; break;
            case 'f': if (nfiles < MAXLIST) files[nfiles++] = optarg; break;
            case 'o': if (nouts < MAXLIST) outs[nouts++] = optarg; break;
            case 'D': break;                       /* handled after built-ins are loaded */
            case 'i': opt_interval = atoi(optarg); if (opt_interval < 100) opt_interval = 100; break;
            case 'a': opt_all = 1; break;
            case 'e': opt_enrich = 1; break;
            case 'n': opt_color = 0; break;
            default: usage(argv[0]); return ch == 'h' ? 0 : 1;
        }
    }
    for (int i = optind; i < argc; i++) if (!strcmp(argv[i], "-")) use_stdin = 1;

    for (size_t i = 0; i < sizeof builtin / sizeof *builtin; i++) {
        const BSig *b = &builtin[i];
        add_sig(b->product, b->vmin, b->vmax, b->pattern, b->cve, b->cvss, b->title, b->desc, b->edb, b->fix);
    }
    optind = 1;
    while ((ch = getopt(argc, argv, "d:f:o:D:i:aenh")) != -1) {
        if (ch == 'D') {
            int n = load_db(optarg);
            if (n < 0) fprintf(stderr, "[vw] cannot open DB file %s\n", optarg);
            else printf("[vw] loaded %d extra signatures from %s\n", n, optarg);
        }
    }

    if (!isatty(1)) opt_color = 0;
    F = calloc(MAXFIND, sizeof *F);
    if (!F) { perror("calloc"); return 1; }
    if (!ndirs && !nfiles && !use_stdin) {
        static char def[PATH_MAX];
        const char *h = getenv("HOME");
        snprintf(def, sizeof def, "%s/termlogs", h ? h : ".");
        mkdir(def, 0700);
        dirs[ndirs++] = def;
    }

    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_sig;
    sigaction(SIGINT, &sa, NULL); sigaction(SIGTERM, &sa, NULL);
    started = time(NULL);

    printf("[vw] VulnWatch %s started - %d signatures loaded. Ctrl+C to stop.\n", VW_VERSION, nsig);
    for (int i = 0; i < ndirs; i++)  printf("[vw] watching dir : %s\n", dirs[i]);
    for (int i = 0; i < nfiles; i++) {
        struct stat st; int exists = stat(files[i], &st) == 0;
        add_src(files[i], !exists, 0);
        printf("[vw] watching file: %s\n", files[i]);
    }
    if (use_stdin) { add_src("stdin", 1, 1); stdin_open = 1; printf("[vw] reading stdin\n"); }
    for (int i = 0; i < nouts; i++) printf("[vw] exporting to : %s\n", outs[i]);
    fflush(stdout);
    for (int i = 0; i < ndirs; i++) scan_dir(dirs[i], 1);
    export_all();

    Src *in = NULL;
    for (int i = 0; i < nsrc; i++) if (srcs[i].is_stdin) in = &srcs[i];

    while (running) {
        for (int i = 0; i < ndirs; i++) scan_dir(dirs[i], 0);
        for (int i = 0; i < nsrc; i++) poll_src(&srcs[i]);
        if (stdin_open) {
            struct pollfd pf = { 0, POLLIN, 0 };
            int r = poll(&pf, 1, opt_interval);
            if (r > 0) {
                char buf[16384]; ssize_t n = read(0, buf, sizeof buf);
                if (n > 0) feed(in, buf, n);
                else if (n == 0) {
                    flush_line(in); stdin_open = 0;
                    if (!ndirs && !nfiles) running = 0;
                }
            }
        } else usleep((useconds_t)opt_interval * 1000);
    }

    export_all();
    int c[5]; count_sev(c);
    printf("\n[vw] stopped. %d finding(s): %d critical, %d high, %d medium, %d low, %d unrated.\n",
           nF, c[0], c[1], c[2], c[3], c[4]);
    free(F);
    return 0;
}
