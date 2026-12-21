"""Rule-based detection with MITRE ATT&CK mapping and IOC extraction."""
import re

SEVERITY = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
SEVERITY_LEVEL = {name: level for level, name in SEVERITY.items()}

# technique id -> (tactic, name)
TECHNIQUES = {
    "T1595": ("Reconnaissance", "Active Scanning"),
    "T1190": ("Initial Access", "Exploit Public-Facing Application"),
    "T1078": ("Initial Access", "Valid Accounts"),
    "T1059.004": ("Execution", "Unix Shell"),
    "T1059.006": ("Execution", "Python"),
    "T1053.003": ("Persistence", "Cron"),
    "T1098.004": ("Persistence", "SSH Authorized Keys"),
    "T1136.001": ("Persistence", "Local Account"),
    "T1505.003": ("Persistence", "Web Shell"),
    "T1548.003": ("Privilege Escalation", "Sudo and Sudo Caching"),
    "T1222.002": ("Defense Evasion", "Linux File Permissions Modification"),
    "T1070.002": ("Defense Evasion", "Clear Linux Logs"),
    "T1070.003": ("Defense Evasion", "Clear Command History"),
    "T1562.001": ("Defense Evasion", "Disable or Modify Tools"),
    "T1140": ("Defense Evasion", "Deobfuscate/Decode Files"),
    "T1110": ("Credential Access", "Brute Force"),
    "T1003.008": ("Credential Access", "/etc/passwd and /etc/shadow"),
    "T1552.001": ("Credential Access", "Credentials In Files"),
    "T1082": ("Discovery", "System Information Discovery"),
    "T1083": ("Discovery", "File and Directory Discovery"),
    "T1033": ("Discovery", "System Owner/User Discovery"),
    "T1057": ("Discovery", "Process Discovery"),
    "T1049": ("Discovery", "System Network Connections Discovery"),
    "T1021.004": ("Lateral Movement", "SSH"),
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1090": ("Command and Control", "Proxy"),
    "T1496": ("Impact", "Resource Hijacking"),
    "T1485": ("Impact", "Data Destruction"),
    "T1489": ("Impact", "Service Stop"),
}


def _rule(rule_id, title, severity, technique, pattern):
    return (rule_id, title, severity, technique, re.compile(pattern, re.IGNORECASE))


# Commands are anchored on word boundaries so "sync" never matches "nc".
START = r"(?:^|[;&|`(]\s*|\bsudo\s+|\bbusybox\s+|/bin/)"

COMMAND_RULES = [
    _rule("reverse-shell", "Reverse shell attempt", 4, "T1059.004",
          r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-e\s|mkfifo.*\b(nc|ncat)\b|bash\s+-i\s*>&|socket\.socket\(.*connect"),
    _rule("miner", "Cryptominer deployment", 4, "T1496", r"xmrig|minerd|stratum\+(tcp|ssl)|--donate-level|cryptonight|supportxmr|nanopool"),
    _rule("destroy", "Destructive command", 4, "T1485", START + r"(rm\s+-\S*r\S*f?\s+(--no-preserve-root\s+)?/(\s|\*|$)|mkfs(\.\w+)?\s|dd\s+.*of=/dev/(sd|nvme|vd))"),
    _rule("ssh-key", "SSH key persistence", 4, "T1098.004", r"authorized_keys"),
    _rule("download-exec", "Download and execute", 4, "T1105", r"\b(wget|curl|tftp|ftpget)\b.*(\|\s*(ba)?sh\b|&&\s*(ba)?sh\b|;\s*(ba)?sh\b|chmod)"),
    _rule("log-clear", "Log tampering", 3, "T1070.002", r"(\brm\b|>|\btruncate\b|\bshred\b).*/var/log"),
    _rule("history-clear", "Command history cleared", 3, "T1070.003", r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|rm\s+.*bash_history"),
    _rule("defense-off", "Security tooling disabled", 3, "T1562.001", r"(iptables\s+-F|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable)\s+(auditd|apparmor|firewalld|ufw|fail2ban))"),
    _rule("new-account", "Account creation or password change", 3, "T1136.001", START + r"(useradd|adduser|usermod|chpasswd|passwd)\b"),
    _rule("cron", "Scheduled task persistence", 3, "T1053.003", START + r"crontab\s+(?!-l)|/etc/cron|@reboot"),
    _rule("cred-files", "Password file access", 3, "T1003.008", r"/etc/(shadow|passwd)"),
    _rule("cred-search", "Credential hunting", 3, "T1552.001", r"(\.aws/credentials|id_rsa|\.env\b|wp-config|\.git-credentials|grep\s+.*passw)"),
    _rule("ingress", "Tool download", 3, "T1105", START + r"(wget|curl|tftp|ftpget|scp)\s"),
    _rule("decode", "Encoded payload decoded", 2, "T1140", r"base64\s+(-d|--decode)|\\x[0-9a-f]{2}.*\\x[0-9a-f]{2}|xxd\s+-r"),
    _rule("kill", "Process or service termination", 2, "T1489", START + r"(pkill|killall|kill)\s"),
    _rule("chmod", "Permission change", 2, "T1222.002", START + r"(chmod|chown|chattr)\s"),
    _rule("sudo", "Privilege escalation attempt", 2, "T1548.003", START + r"(sudo|su)\b"),
    _rule("python", "Python execution", 2, "T1059.006", START + r"python[0-9.]*\s"),
    _rule("lateral", "Lateral movement", 3, "T1021.004", START + r"(ssh|sshpass)\s"),
    _rule("exec", "Script or binary execution", 2, "T1059.004", r"(^|[;&|]\s*)(\./|(ba)?sh\s)"),
    _rule("sysinfo", "System discovery", 1, "T1082", START + r"(uname|lscpu|nproc|free|df|uptime|hostname)\b|/proc/(cpuinfo|meminfo|version)"),
    _rule("userinfo", "User discovery", 1, "T1033", START + r"(whoami|id|w|who|last)(\s|$|;)"),
    _rule("procinfo", "Process discovery", 1, "T1057", START + r"(ps|top)\b"),
    _rule("netinfo", "Network discovery", 1, "T1049", START + r"(netstat|ss|ifconfig|ip\s+a)\b"),
    _rule("files", "File discovery", 1, "T1083", START + r"(ls|find|cat|pwd)\b"),
]

HTTP_RULES = [
    _rule("log4shell", "Log4Shell exploit attempt", 4, "T1190", r"\$\{(jndi|\$\{)"),
    _rule("rce", "Remote command injection", 4, "T1190", r"(;|\||%3b|%7c)\s*(wget|curl|chmod|cat\s+/etc|/bin/(ba)?sh)|eval-stdin\.php|cgi-bin/.*(sh|%2e%2e)"),
    _rule("webshell", "Web shell probe", 3, "T1505.003", r"(shell|cmd|c99|r57|wso)\.(php|jsp|aspx?)"),
    _rule("traversal", "Path traversal attempt", 3, "T1190", r"(\.\./|%2e%2e%2f|%2e%2e/){2,}|/etc/passwd"),
    _rule("sqli", "SQL injection attempt", 3, "T1190", r"(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema)"),
    _rule("xss", "Cross-site scripting attempt", 2, "T1190", r"<script|%3cscript|javascript:"),
    _rule("secrets", "Secrets file probe", 3, "T1552.001", r"/\.(env|git/|aws/|ssh/)|wp-config|/config\.(json|yml|php)|id_rsa|\.sql(\s|$|\?)"),
    _rule("admin-probe", "Admin interface probe", 2, "T1595", r"wp-login|wp-admin|phpmyadmin|/manager/html|/actuator|/solr/|/boaform|/HNAP1"),
]

SCANNERS = re.compile(r"(nmap|masscan|zgrab|sqlmap|nikto|nuclei|gobuster|dirbuster|wpscan|censys|expanse|internetmeasurement)", re.I)

URL_RE = re.compile(r"\b(?:https?|ftp|tftp|ldap|rmi)://[^\s'\"<>|;`)}\]]+", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


def match(text, rules):
    return [
        {"rule": rid, "title": title, "severity": sev, "technique": tech}
        for rid, title, sev, tech, pattern in rules if pattern.search(text)
    ]


def analyze_command(command):
    return match(command[:4096], COMMAND_RULES)  # bounds regex backtracking


def analyze_http(method, target, headers, body):
    # Host and Referer are left out: they legitimately contain our own address.
    probe = "\n".join([target, body[:8192]] + [v for k, v in headers.items() if k not in ("host", "referer", "cookie")])
    hits = match(probe[:16384], HTTP_RULES)
    if SCANNERS.search(headers.get("user-agent", "")):
        hits.append({"rule": "scanner", "title": "Known scanning tool", "severity": 2, "technique": "T1595"})
    return hits


def extract_iocs(text):
    found = set()
    for url in URL_RE.findall(text[:16384]):
        found.add(("url", url.rstrip(".,")))
    for ip in IPV4_RE.findall(text[:16384]):
        if not ip.startswith(("0.", "127.", "255.")):
            found.add(("ip", ip))
    return found
