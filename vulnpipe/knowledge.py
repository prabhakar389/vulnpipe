"""Turns technical findings into plain English a business owner can act on.

Three jobs:
  1. service_findings(): flag risky open services Nmap discovered (Telnet, RDP, databases...)
  2. eol_findings():     flag software versions that are old/unsupported or known-backdoored
  3. enrich():           fill in the "what / why it matters / what to do" text for any finding

Text is written for someone who runs a business, not a network. Edit freely.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, Tuple

from .cvss import base_score
from .models import Finding, Host, Service, Severity, slugify
from .safety import sanitize_text


# --------------------------------------------------------------------------- service rules


@dataclass(frozen=True)
class ServiceRule:
    key: str
    title: str
    vector: str  # CVSS v3.1 vector -> score is calculated, not guessed
    what: str
    risk: str
    fix: str
    ports: Tuple[int, ...] = ()
    names: Tuple[str, ...] = ()


_DB_RISK = (
    "Databases usually hold your most sensitive records (customers, invoices, staff). If this one can "
    "be reached from across the network, anyone who gets onto it can try to guess the password or "
    "exploit a flaw and copy or erase the data."
)
_DB_FIX = (
    "Make the database accept connections only from the one server that needs it (a firewall rule or "
    "the database's 'bind address' setting), and make sure it has a strong, unique password."
)

SERVICE_RULES: List[ServiceRule] = [
    ServiceRule(
        "svc-telnet", "Telnet remote login is open", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "A device lets people log in remotely using Telnet, an old method that sends passwords with no encryption.",
        "Anyone on your network can read the username and password as they travel, then take full control of the device.",
        "Turn Telnet off and use SSH instead. If the device cannot do that, replace it or block it with the firewall.",
        ports=(23,), names=("telnet",),
    ),
    ServiceRule(
        "svc-ftp", "Unencrypted file-transfer (FTP) service is open", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "A file-transfer service is running that sends files and passwords without encryption.",
        "Passwords and documents sent through it can be read by anyone able to watch your network traffic.",
        "Switch to SFTP (file transfer over SSH) or FTPS, and turn plain FTP off. If nobody uses it, disable it completely.",
        ports=(21,), names=("ftp",),
    ),
    ServiceRule(
        "svc-smb", "Windows file sharing (SMB) is reachable", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "The device offers Windows file sharing to the network. This is normal on file servers but dangerous on desktops.",
        "File sharing has been the entry point for major ransomware outbreaks. If it is out of date, an attacker can spread from one computer to all of them.",
        "Make sure every Windows update is installed, turn off the old SMBv1 protocol, and allow file sharing only on machines that truly need it.",
        ports=(445, 139), names=("microsoft-ds", "netbios-ssn", "smb"),
    ),
    ServiceRule(
        "svc-rdp", "Remote Desktop (RDP) is reachable", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Remote Desktop is switched on, which lets someone operate this computer from elsewhere.",
        "Attackers constantly try common passwords against Remote Desktop. A successful guess gives them full control, and it is a leading way ransomware gets in.",
        "Turn it off if you do not use it. If you do, put it behind a VPN, require strong passwords and two-step login, and never expose it directly to the internet.",
        ports=(3389,), names=("ms-wbt-server", "rdp"),
    ),
    ServiceRule(
        "svc-vnc", "Remote screen-sharing (VNC) is reachable", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Remote screen-sharing software (VNC) is running, which often has weak or no passwords.",
        "Someone who reaches it can watch and control the screen as if they were sitting at the computer.",
        "Turn it off, or protect it with a strong password and a VPN. Use a modern remote-support tool with two-step login instead.",
        ports=(5900, 5901), names=("vnc",),
    ),
    ServiceRule("svc-mysql", "Database (MySQL) is reachable from the network", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A MySQL database is accepting connections from other devices.", _DB_RISK, _DB_FIX, ports=(3306,), names=("mysql", "mariadb")),
    ServiceRule("svc-postgres", "Database (PostgreSQL) is reachable from the network", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A PostgreSQL database is accepting connections from other devices.", _DB_RISK, _DB_FIX, ports=(5432,), names=("postgresql",)),
    ServiceRule("svc-mssql", "Database (SQL Server) is reachable from the network", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A Microsoft SQL Server database is accepting connections from other devices.", _DB_RISK, _DB_FIX, ports=(1433,), names=("ms-sql-s",)),
    ServiceRule("svc-mongodb", "Database (MongoDB) is reachable from the network", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "A MongoDB database is accepting connections from other devices. Many installs have no password at all.", _DB_RISK, _DB_FIX, ports=(27017,), names=("mongod", "mongodb")),
    ServiceRule("svc-redis", "Data store (Redis) is reachable from the network", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "A Redis data store is accepting connections from other devices. By default it has no password.", _DB_RISK, _DB_FIX, ports=(6379,), names=("redis",)),
    ServiceRule("svc-memcached", "Cache service (Memcached) is reachable from the network", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H",
        "A memcached service has no login and is open to the network.", "Anyone can read what it has stored or use it to knock services offline.",
        "Restrict it to the server that uses it using the firewall or the service's bind-address setting.", ports=(11211,), names=("memcached",)),
    ServiceRule("svc-docker", "Docker control interface is exposed", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "The Docker management interface is open to the network with no login.",
        "This is equivalent to handing over administrator access to the whole machine.",
        "Close the port immediately. Docker should only be managed locally or over a protected SSH or TLS connection.", ports=(2375,), names=("docker",)),
    ServiceRule("svc-nfs", "Network file system (NFS/rpcbind) is reachable", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "A Unix/Linux file-sharing service is open to the network.", "If it is not locked down, other devices may be able to read or change shared files.",
        "Limit it to the specific computers that need it, or turn it off if it is unused.", ports=(2049, 111), names=("nfs", "rpcbind")),
    ServiceRule("svc-tftp", "TFTP (no-password file transfer) is open", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "A file-transfer service that requires no login is running.", "Anyone can download or upload files, including device configuration files that contain passwords.",
        "Disable TFTP unless you actively use it for device set-up, and then only on a protected network.", ports=(69,), names=("tftp",)),
    ServiceRule("svc-snmp", "Network monitoring (SNMP) is reachable", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "A device-monitoring service (SNMP) is open to the network. Older versions rely on simple shared passwords called community strings.",
        "If SNMP uses a default or weak password (like 'public' or 'private'), anyone can map your network devices or even alter their settings.",
        "Disable SNMP if unused, or switch to SNMPv3 with encryption and strong credentials, restricted by firewall rules.", ports=(161,), names=("snmp",)),
    ServiceRule("svc-ldap", "Unencrypted directory service (LDAP) is reachable", "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "A directory service (LDAP) is accepting unencrypted connections on the network.",
        "User lookups and logins sent over plain LDAP can be intercepted or tampered with by someone watching the network.",
        "Switch clients to encrypted LDAPS (port 636) or StartTLS, and restrict port 389 with the firewall.", ports=(389,), names=("ldap",)),
    ServiceRule("svc-rsync", "File-sync service (rsync) is reachable", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "An rsync file-synchronisation daemon is open to the network, which often allows anonymous access to shared folders.",
        "Someone who reaches it may be able to browse, download, or overwrite backups and source files.",
        "Disable the rsync daemon and run rsync over SSH instead, or restrict access to specific IPs with authentication.", ports=(873,), names=("rsync",)),
    ServiceRule("svc-couchdb", "Database (CouchDB) is reachable from the network", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "A CouchDB database is accepting connections from other devices.", _DB_RISK, _DB_FIX, ports=(5984,), names=("couchdb",)),
    ServiceRule("svc-elasticsearch", "Search engine (Elasticsearch) is reachable from the network", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "An Elasticsearch database/search service is reachable from the network. Many internal installs lack authentication.",
        "Anyone who reaches it can read, export, or delete indexed logs and business data.",
        "Enable authentication and TLS, bind Elasticsearch to localhost or an internal network, and block port 9200 with the firewall.", ports=(9200,), names=("elasticsearch",)),
    ServiceRule("svc-prometheus", "Monitoring endpoint (Prometheus) is reachable", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A Prometheus monitoring interface is open to the network, typically with no login required.",
        "It exposes internal host names, software versions, and service metrics that help attackers map your infrastructure.",
        "Bind Prometheus to localhost or protect it behind a reverse proxy with authentication and HTTPS.", ports=(9090,), names=("prometheus",)),
    ServiceRule("svc-k8s-api", "Kubernetes control interface is exposed", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "A Kubernetes API server port is reachable from the scanned network.",
        "Any misconfiguration or leaked token against the cluster control plane can give attackers control over every container and workload.",
        "Restrict access to the Kubernetes API to trusted admin IPs or a VPN, enforce RBAC, and disable anonymous access.", ports=(6443,), names=("kubernetes",)),
    ServiceRule("svc-kubelet", "Kubernetes worker interface (kubelet) is reachable", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "A Kubernetes kubelet management port (10250) is open to the network.",
        "If anonymous authentication is enabled, attackers can inspect logs or run commands inside running containers.",
        "Disable anonymous kubelet auth, require webhook authorization, and block port 10250 from non-control-plane networks.", ports=(10250,), names=("kubelet",)),
]

_UNENCRYPTED_WEB = ServiceRule(
    "svc-http-only", "Web interface has no encryption (HTTP only)", "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "A device or website is served over plain HTTP, and no secure (HTTPS) version was found.",
    "Logins and data typed into it travel unencrypted and could be read by someone else on the network.",
    "If it has a login page, enable HTTPS in its settings. For printers and other devices that cannot, keep them on a separate, restricted network.",
)


def _rule_for(service: Service) -> Optional[ServiceRule]:
    for rule in SERVICE_RULES:
        if service.port in rule.ports or service.name in rule.names:
            return rule
    return None


def _make(rule: ServiceRule, host: str, svc: Service, *, confidence: int = 90) -> Finding:
    banner = f" ({svc.banner})" if svc.banner else ""
    return Finding(
        source="nmap", host=host, port=svc.port, proto=svc.proto, title=rule.title,
        cvss=base_score(rule.vector), vector=rule.vector, key=rule.key,
        description=sanitize_text(f"Open {svc.proto.upper()} port {svc.port}, service '{svc.name or 'unknown'}'{banner}.", 400),
        what=rule.what, risk=rule.risk, fix=rule.fix, confidence=confidence,
    )


def service_findings(hosts: Sequence[Host]) -> List[Finding]:
    out: List[Finding] = []
    for host in hosts:
        has_tls = any(s.name in ("https", "ssl") or s.tunnel == "ssl" or s.port == 443 for s in host.services)
        for svc in host.services:
            rule = _rule_for(svc)
            if rule:
                out.append(_make(rule, host.address, svc))
            elif svc.name in ("http", "http-alt") and svc.tunnel != "ssl" and not has_tls:
                out.append(_make(_UNENCRYPTED_WEB, host.address, svc, confidence=80))
    return out


# --------------------------------------------------------------------------- old / backdoored software


def _vtuple(version: str) -> Tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


@dataclass(frozen=True)
class SoftwareRule:
    key: str
    product: re.Pattern
    title: str
    vector: str
    what: str
    risk: str
    fix: str
    test: Callable[[Tuple[int, ...]], bool]
    cves: Tuple[str, ...] = ()
    confidence: int = 70  # banner-only: distros often back-port fixes, so we say "verify"


_OLD_RISK = (
    "Software that no longer receives security updates collects publicly known flaws, and attackers "
    "run automated tools that look for exactly those."
)
_OLD_FIX = (
    "Upgrade to a version that is still supported. If your provider says it has been patched by the "
    "operating-system vendor, ask them to confirm that in writing."
)

SOFTWARE_RULES: List[SoftwareRule] = [
    SoftwareRule(
        "sw-vsftpd-234", re.compile(r"vsftpd", re.I), "File server contains a known hidden back door (vsftpd 2.3.4)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "The file-transfer program on this device is version 2.3.4 of vsftpd. That exact release was tampered with and contains a hidden back door.",
        "An attacker can connect and instantly get full control of the machine without any password.",
        "Treat the machine as compromised: take it off the network, reinstall it from a trusted source, change every password that was stored on it.",
        lambda v: v[:3] == (2, 3, 4), cves=("CVE-2011-2523",), confidence=95,
    ),
    SoftwareRule(
        "sw-apache-old", re.compile(r"apache httpd", re.I), "Website software (Apache) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The web server is running Apache 2.2 or older, which stopped receiving security fixes years ago.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (2, 4), confidence=65,
    ),
    SoftwareRule(
        "sw-openssh-old", re.compile(r"openssh", re.I), "Remote-login software (OpenSSH) is very old",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "The secure remote-login service is an old release that is missing years of security improvements.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (7, 4), confidence=65,
    ),
    SoftwareRule(
        "sw-mysql-old", re.compile(r"mysql", re.I), "Database software (MySQL) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The database is MySQL 5.6 or older, which no longer receives security updates.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (5, 7), confidence=65,
    ),
    SoftwareRule(
        "sw-iis-old", re.compile(r"microsoft iis", re.I), "Windows web server (IIS) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The web server belongs to a Windows version that Microsoft no longer supports.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (8, 5), confidence=70,
    ),
    SoftwareRule(
        "sw-openssl-old", re.compile(r"openssl", re.I), "Encryption library (OpenSSL) is out of date",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The library that provides encryption for this service is an unsupported version.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (1, 1, 1), confidence=65,
    ),
    SoftwareRule(
        "sw-nginx-old", re.compile(r"\bnginx\b", re.I), "Web server (Nginx) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "The web server is running Nginx 1.23 or older, which no longer receives upstream security fixes.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (1, 24), confidence=65,
    ),
    SoftwareRule(
        "sw-php-old", re.compile(r"\bphp\b", re.I), "Website runtime (PHP) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The device advertises PHP 8.0 or older, which has reached end of life and no longer gets security patches.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (8, 1), confidence=65,
    ),
    SoftwareRule(
        "sw-postgres-old", re.compile(r"postgresql", re.I), "Database software (PostgreSQL) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The database is PostgreSQL 12 or older, which is no longer supported with security fixes.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (13,), confidence=65,
    ),
    SoftwareRule(
        "sw-tomcat-old", re.compile(r"apache tomcat", re.I), "Application server (Apache Tomcat) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The server is running Apache Tomcat 8.x or older, which is no longer supported.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (9, 0), confidence=65,
    ),
    SoftwareRule(
        "sw-samba-old", re.compile(r"\bsamba\b", re.I), "File-sharing software (Samba) is out of date",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "The device runs an older Samba release that may miss important file-sharing security fixes.",
        _OLD_RISK, _OLD_FIX, lambda v: bool(v) and v < (4, 17), confidence=65,
    ),
]


def eol_findings(hosts: Sequence[Host]) -> List[Finding]:
    out: List[Finding] = []
    for host in hosts:
        for svc in host.services:
            text = svc.banner
            if not text:
                continue
            vt = _vtuple(svc.version)
            for rule in SOFTWARE_RULES:
                if rule.product.search(text) and rule.test(vt):
                    out.append(
                        Finding(
                            source="nmap", host=host.address, port=svc.port, proto=svc.proto, title=rule.title,
                            cvss=base_score(rule.vector), vector=rule.vector, key=rule.key,
                            description=sanitize_text(f"Detected '{text}' on port {svc.port}. Based on the version banner only.", 400),
                            what=rule.what, risk=rule.risk, fix=rule.fix, cves=list(rule.cves), confidence=rule.confidence,
                        )
                    )
                    break
    return out


# --------------------------------------------------------------------------- topics (cross-scanner merging)

_TOPICS = [
    (r"telnet", "telnet"),
    (r"vsftpd|proftpd|\bftp\b", "ftp"),
    (r"mysql|mariadb", "mysql"),
    (r"postgres", "postgres"),
    (r"redis", "redis"),
    (r"mongo", "mongodb"),
    (r"ms17-010|\bsmb|samba|microsoft-ds|eternalblue|file sharing", "smb"),
    (r"\brdp\b|remote desktop|terminal services|bluekeep", "rdp"),
    (r"\bvnc\b", "vnc"),
    (r"openssh|\bssh\b", "ssh"),
    (r"apache", "apache"),
    (r"\biis\b", "iis"),
    (r"\bnginx\b", "nginx"),
    (r"elasticsearch|kibana", "elasticsearch"),
    (r"kubernetes|kubelet", "kubernetes"),
    (r"\bsnmp\b", "snmp"),
    (r"\bldap\b", "ldap"),
    (r"\brsync\b", "rsync"),
    (r"tomcat", "tomcat"),
    (r"couchdb", "couchdb"),
]
_TOPIC_RES = [(re.compile(p, re.I), t) for p, t in _TOPICS]


def topic_of(finding: Finding) -> str:
    """Which service a finding is about, so Nmap and OpenVAS reports of the same
    service on the same host/port can be merged instead of listed twice."""
    text = f"{finding.title} {finding.key}"
    for rx, topic in _TOPIC_RES:
        if rx.search(text):
            return topic
    return ""


# --------------------------------------------------------------------------- plain-English enrichment

_JARGON = {
    "remote code execution": "an attacker running their own commands on the device",
    "arbitrary code": "any program the attacker chooses",
    "arbitrary commands": "any commands the attacker chooses",
    "denial of service": "knocking the service offline",
    "man-in-the-middle": "secretly intercepting traffic",
    "cleartext": "unencrypted (readable by anyone watching the network)",
    "privilege escalation": "gaining administrator-level control",
    "authentication bypass": "logging in without a valid password",
    "buffer overflow": "a memory flaw",
    "sql injection": "a flaw that lets attackers read or change database contents",
    "cross-site scripting": "a flaw that lets attackers run code in visitors' browsers",
    "information disclosure": "leaking information that should be private",
    "brute force": "repeated password guessing",
    "end of life": "no longer supported by its maker",
}
_JARGON_RE = re.compile("|".join(sorted((re.escape(k) for k in _JARGON), key=len, reverse=True)), re.I)


def plainify(text: str) -> str:
    """Replace the worst scanner jargon with everyday phrases."""
    return _JARGON_RE.sub(lambda m: _JARGON[m.group(0).lower()], text or "")


def _first_sentences(text: str, limit: int) -> str:
    text = sanitize_text(text, 2000).replace("\n", " ")
    text = re.sub(r"\s+", " ", text)
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind(". "), cut.rfind("! "))
    return (cut[: end + 1] if end > 80 else cut.rsplit(" ", 1)[0] + "\u2026").strip()


# (pattern on the title, what, risk, fix)
KEYWORD_RULES: List[Tuple[re.Pattern, str, str, str]] = [
    (re.compile(r"eternalblue|ms17-010|smbv1|smb.*(remote|multiple vulnerab)", re.I),
     "The Windows file-sharing service on this computer has serious known flaws.",
     "These are the flaws used by the WannaCry and NotPetya ransomware: an attacker can take over the computer without a password and spread to others.",
     "Install all pending Windows updates immediately, turn off SMBv1, and replace the computer if it runs an unsupported Windows version."),
    (re.compile(r"default (credential|password|login)|weak (credential|password)|no password|without (a )?password|unprotected|brute", re.I),
     "A service accepts a well-known, easily guessed, or empty password.",
     "Attackers try default and common passwords automatically, so this is usually the first thing they test.",
     "Set a long, unique password on it today, and remove any default accounts you do not need."),
    (re.compile(r"end of life|\beol\b|unsupported|no longer supported", re.I),
     "Software on this device is no longer supported by its maker.",
     "It will not receive security fixes any more, so every new flaw found stays open permanently.",
     "Plan an upgrade or replacement. Until then, keep it off the internet and isolate it from important systems."),
    (re.compile(r"heartbleed|poodle|beast|sweet32|weak cipher|deprecated.*(tls|ssl)|ssl/?tls.*(weak|deprecat|protocol)|sslv[23]|tlsv1\.[01]", re.I),
     "The encryption used by this service is outdated or weak.",
     "Someone able to watch the traffic may be able to decrypt what is sent, such as logins or customer data.",
     "Update the service's encryption settings to allow only TLS 1.2 or newer; ask your IT provider or the device's manual."),
    (re.compile(r"certificate.*(expired|self.signed|invalid|mismatch)|expired.*certificate", re.I),
     "The security certificate on this service is expired or not trustworthy.",
     "People get browser warnings and learn to click past them, which makes real attacks easy to miss.",
     "Replace the certificate with a valid one (free certificates are available from Let's Encrypt)."),
    (re.compile(r"telnet", re.I),
     "A remote login method that sends passwords in plain view is in use.",
     "Anyone watching the network can read the password and take control.",
     "Turn Telnet off and use SSH instead."),
    (re.compile(r"\bftp\b", re.I),
     "A file-transfer service is in use that may send passwords unencrypted or allow anonymous access.",
     "Files and passwords can be read or changed by others.",
     "Switch to SFTP and turn off anonymous access."),
    (re.compile(r"\brdp\b|remote desktop|bluekeep", re.I),
     "The Remote Desktop service has a weakness.",
     "Remote Desktop is a favourite entry point for ransomware.",
     "Install Windows updates, require two-step login, and allow access only through a VPN."),
    (re.compile(r"ssh.*(weak|algorithm|cbc|mac)|weak.*(ssh|mac|algorithm)", re.I),
     "The secure-login service permits weak encryption settings.",
     "A determined attacker may be able to weaken or decode protected sessions.",
     "Update the SSH configuration to current recommended algorithms or upgrade the device firmware."),
    (re.compile(r"snmp", re.I),
     "A device-monitoring service is using a guessable shared password.",
     "It can reveal details about your network or allow settings to be changed.",
     "Change the SNMP community name to something long and secret, or switch to SNMPv3, or disable it."),
    (re.compile(r"elasticsearch|kibana", re.I),
     "An Elasticsearch or Kibana service is exposed or misconfigured.",
     "Anyone who reaches it can read, alter, or delete stored logs and records.",
     "Require login and TLS, and block direct access with the firewall."),
    (re.compile(r"kubernetes|kubelet", re.I),
     "A container management interface (Kubernetes) is reachable.",
     "An attacker who abuses it can control applications and containers across the cluster.",
     "Restrict cluster APIs to a VPN or trusted admin IPs and disable anonymous access."),
    (re.compile(r"\bldap\b", re.I),
     "A directory service (LDAP) has a security weakness.",
     "Logins or directory data could be exposed or tampered with.",
     "Require encrypted LDAPS/StartTLS and restrict network access."),
    (re.compile(r"\brsync\b", re.I),
     "An rsync file-sync service is exposed or allows anonymous access.",
     "Sensitive backups or files could be downloaded or overwritten.",
     "Disable anonymous modules and run rsync over SSH instead."),
    (re.compile(r"sql injection|cross.site|xss|csrf|directory traversal|file inclusion", re.I),
     "A website or web application has a coding flaw.",
     "Attackers can use it to steal data or take over accounts.",
     "Ask whoever maintains the website to fix it and to keep the site software updated."),
    (re.compile(r"http(only)?.*(cookie|header)|x-frame|strict-transport|missing.*header", re.I),
     "A website is missing standard protective settings.",
     "It makes certain attacks against your visitors easier, although it is rarely dangerous by itself.",
     "Ask your web developer to add the recommended security headers."),
    (re.compile(r"tcp timestamps?|icmp timestamp", re.I),
     "The device reveals its uptime through a standard network feature.",
     "This is minor information that helps an attacker guess which updates are missing.",
     "No urgent action needed. It can be disabled in the operating system's network settings."),
    (re.compile(r"denial of service|\bdos\b", re.I),
     "A flaw lets someone crash or overload this service.",
     "An attacker could knock the service offline, interrupting your business.",
     "Apply the vendor's latest update."),
    (re.compile(r"multiple vulnerabilities|security update|missing patch|patch", re.I),
     "Software here is missing important security updates.",
     "Each missing update is a documented way in, and attackers scan for them automatically.",
     "Apply the vendor's latest security updates and run the scan again to confirm."),
]

_GENERIC = {
    Severity.CRITICAL: "A very serious weakness that attackers can use to take control.",
    Severity.HIGH: "A serious weakness that could let an attacker in or expose your data.",
    Severity.MEDIUM: "A moderate weakness that makes an attack easier or more damaging.",
    Severity.LOW: "A minor weakness that gives attackers a little extra information or leverage.",
    Severity.INFO: "For your awareness only.",
}
_GENERIC_FIX = "Ask your IT provider to apply the vendor's latest security updates and then run this scan again."


def enrich(finding: Finding) -> Finding:
    """Fill what/risk/fix in plain English (leaves existing text untouched)."""
    if finding.what and finding.risk and finding.fix:
        return finding
    title = f"{finding.title}"
    matched = next((r for r in KEYWORD_RULES if r[0].search(title)), None)
    if not finding.what:
        if matched:
            finding.what = matched[1]
        else:
            detail = _first_sentences(plainify(finding.description), 220)
            finding.what = detail or _GENERIC[finding.severity]
    if not finding.risk:
        finding.risk = matched[2] if matched else _GENERIC[finding.severity]
    if not finding.fix:
        if matched:
            finding.fix = matched[3]
        elif finding.solution:
            finding.fix = _first_sentences(plainify(finding.solution), 300)
        else:
            finding.fix = _GENERIC_FIX
    return finding
