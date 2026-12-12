"""Règles de détection explicables, associées aux techniques MITRE ATT&CK.

Une alerte est un indice à vérifier par l'enquêteur, pas une preuve de compromission.
"""
import hashlib
import ipaddress
import re

from .ioc import decode_powershell

SEVERITY_POINTS = {"critique": 45, "élevée": 25, "moyenne": 12, "faible": 5}

# processus système -> parents attendus
EXPECTED_PARENTS = {
    "svchost.exe": {"services.exe"},
    "lsass.exe": {"wininit.exe", "winlogon.exe"},
    "services.exe": {"wininit.exe", "winlogon.exe"},
    "wininit.exe": {"smss.exe"},
    "csrss.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe", "userinit.exe"},
    "smss.exe": {"system", "smss.exe"},
    "taskhostw.exe": {"svchost.exe"},
}
SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe",
    "conhost.exe",
}
LOOKALIKE_ALLOWED = {"taskhost.exe", "taskhostex.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
          "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
SUSPECT_PORTS = {1337, 4444, 4445, 5555, 6666, 9001, 31337}
SUSPECT_DIRS = re.compile(
    r"\\(appdata\\local\\temp|windows\\temp|users\\public|\$recycle\.bin|perflogs|downloads)\\|%temp%",
    re.I)
USER_WRITABLE = re.compile(r"\\(appdata|programdata|users\\public)\\|%appdata%|%temp%|\\temp\\", re.I)

COMMAND_RULES = [
    ("CMD-ENC", "élevée", "PowerShell avec commande encodée", "T1059.001", "Exécution",
     r"(powershell|pwsh).*\s[-/](e|ec|en|enc|enco\w*)\s+[A-Za-z0-9+/=]{16,}"),
    ("CMD-HIDDEN", "moyenne", "PowerShell en fenêtre masquée", "T1564.003", "Évasion",
     r"(powershell|pwsh).*\s-(w|win|window|windowstyle)\s+(hidden|h|1)\b"),
    ("CMD-DOWNLOAD", "élevée", "Téléchargement de contenu distant", "T1105", "Commande et contrôle",
     r"downloadstring|downloadfile|downloaddata|invoke-webrequest\s|\biwr\s+http|"
     r"certutil.*-urlcache|bitsadmin.*/transfer|\bcurl(\.exe)?\s+.*http"),
    ("CMD-IEX", "moyenne", "Exécution dynamique de code (IEX)", "T1059.001", "Exécution",
     r"\biex\b|invoke-expression|frombase64string"),
    ("CMD-SHADOW", "critique", "Suppression des sauvegardes système", "T1490", "Impact",
     r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|"
     r"bcdedit.*recoveryenabled\s+no|wbadmin\s+delete"),
    ("CMD-LSASS", "critique", "Extraction possible de la mémoire de LSASS", "T1003.001", "Vol d'identifiants",
     r"comsvcs(\.dll)?[\s,]+#?\+?(minidump|24)|procdump.*lsass|sekurlsa::"),
    ("CMD-MSHTA", "élevée", "mshta exécute un contenu distant ou un script", "T1218.005", "Évasion",
     r"mshta(\.exe)?.*(https?://|javascript:|vbscript:)"),
    ("CMD-REGSVR", "élevée", "regsvr32 charge un script distant", "T1218.010", "Évasion",
     r"regsvr32.*(/i:https?://|scrobj\.dll)"),
    ("CMD-SCHTASK", "moyenne", "Création d'une tâche planifiée", "T1053.005", "Persistance",
     r"schtasks(\.exe)?.*\s/create\b"),
]


def is_external(address):
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    internal = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                "255.255.255.255/32", "fc00::/7")
    return not any(ip.version == n.version and ip in n
                   for n in map(ipaddress.ip_network, internal))


def edit_distance_is_one(a, b):
    """Une insertion, suppression, substitution ou inversion de deux caractères."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


class Findings:
    def __init__(self):
        self.items = {}

    def add(self, rule, severity, title, evidence, mitre, tactic, pid=None, process="", advice=""):
        fid = hashlib.sha1(f"{rule}|{pid}|{evidence}".encode("utf-8", "replace")).hexdigest()[:12]
        self.items[fid] = {
            "id": fid, "rule": rule, "severity": severity, "title": title,
            "evidence": evidence[:1200], "mitre": mitre, "tactic": tactic, "pid": pid,
            "process": process, "advice": advice}

    def sorted(self):
        order = list(SEVERITY_POINTS)
        return sorted(self.items.values(),
                      key=lambda f: (order.index(f["severity"]), f["pid"] or 0, f["rule"]))


def run_rules(data, processes):
    """processes : dict pid -> processus enrichi (voir engine.build_processes)."""
    f = Findings()

    for p in processes.values():
        name, pid = p["name"].lower(), p["pid"]
        parent = processes.get(p["ppid"])
        # Un PID parent réutilisé (parent plus récent que l'enfant) n'est pas le vrai parent.
        if parent and parent["create"] and p["create"] and parent["create"] > p["create"]:
            parent = None
        pname = parent["name"].lower() if parent else ""

        if p["hidden"]:
            f.add("PROC-HIDDEN", "critique", "Processus absent de la liste active",
                  f"{p['name']} (PID {pid}) est trouvé par psscan, sans date de fin, mais absent de pslist.",
                  "T1014", "Évasion", pid, p["name"],
                  "Vérifier avec windows.psxview ; un processus en cours de fermeture peut produire ce résultat.")
        if parent and name in EXPECTED_PARENTS and pname not in EXPECTED_PARENTS[name]:
            f.add("PROC-PARENT", "élevée", "Parent anormal pour un processus système",
                  f"{p['name']} lancé par {parent['name']} (PID {parent['pid']}) ; attendu : "
                  f"{', '.join(sorted(EXPECTED_PARENTS[name]))}.",
                  "T1036.005", "Évasion", pid, p["name"])
        if name not in SYSTEM_NAMES and name not in LOOKALIKE_ALLOWED:
            for legit in sorted(SYSTEM_NAMES):
                if edit_distance_is_one(name, legit):
                    f.add("PROC-LOOKALIKE", "critique", "Nom imitant un processus système",
                          f"« {p['name']} » ressemble à « {legit} ».",
                          "T1036.005", "Évasion", pid, p["name"])
                    break
        path = p["path"].lower()
        if name in SYSTEM_NAMES and re.match(r"^(\\\?\?\\)?[a-z]:\\", path):
            ok = (path.endswith("\\windows\\explorer.exe") if name == "explorer.exe"
                  else re.search(r"\\windows\\(system32|syswow64)\\", path))
            if not ok:
                f.add("PROC-PATH", "critique", "Processus système exécuté hors de son dossier",
                      p["path"], "T1036.005", "Évasion", pid, p["name"])
        elif path and SUSPECT_DIRS.search(path):
            f.add("PROC-TEMP", "moyenne", "Exécutable lancé depuis un dossier à risque",
                  p["path"], "T1204.002", "Exécution", pid, p["name"],
                  "Les installateurs légitimes utilisent aussi ces dossiers.")
        if pname in OFFICE and name in SHELLS:
            f.add("PROC-OFFICE", "critique", "Application Office lançant un interpréteur",
                  f"{parent['name']} (PID {parent['pid']}) → {p['name']} (PID {pid})",
                  "T1204.002", "Exécution", pid, p["name"],
                  "Rechercher le document ouvert (macro malveillante possible).")

        command = p["cmdline"]
        if command:
            decoded = decode_powershell(command)
            for rule, severity, title, mitre, tactic, pattern in COMMAND_RULES:
                if re.search(pattern, command, re.I):
                    extra = f"\nDécodé : {decoded}" if rule == "CMD-ENC" and decoded else ""
                    f.add(rule, severity, title, command + extra, mitre, tactic, pid, p["name"])
                elif decoded and re.search(pattern, decoded, re.I):
                    f.add(rule, severity, title + " (dans la commande décodée)", decoded,
                          mitre, tactic, pid, p["name"])

    lsass = [p for p in processes.values() if p["name"].lower() == "lsass.exe" and not p["exit"]]
    if len(lsass) > 1:
        for p in lsass:
            f.add("PROC-LSASS-MULTI", "élevée", "Plusieurs instances de lsass.exe",
                  "PID : " + ", ".join(str(x["pid"]) for x in lsass),
                  "T1036.005", "Évasion", p["pid"], p["name"])

    for c in data["netscan"]:
        if not is_external(c["faddr"]):
            continue
        p = processes.get(c["pid"])
        name = (p["name"] if p else c["owner"]) or "?"
        target = f"{c['proto']} → {c['faddr']}:{c['fport']} ({c['state'] or 'état inconnu'})"
        if c["fport"] in SUSPECT_PORTS:
            f.add("NET-PORT", "élevée", "Connexion externe vers un port inhabituel", target,
                  "T1571", "Commande et contrôle", c["pid"], name,
                  "Vérifier la réputation de l'adresse IP.")
        if name.lower() in SHELLS | OFFICE - {"outlook.exe"} | {"lsass.exe", "notepad.exe"}:
            f.add("NET-PROC", "élevée", "Connexion externe depuis un processus inattendu", target,
                  "T1071", "Commande et contrôle", c["pid"], name)

    for m in data["malfind"]:
        blob = re.sub(r"[^0-9a-z]", "", m["hexdump"].lower())
        has_mz = blob.startswith("4d5a") or "mz header" in m["notes"].lower()
        rwx = "EXECUTE_READWRITE" in m["protection"]
        if not (has_mz or rwx):
            continue
        f.add("MEM-INJECT", "critique" if has_mz else "moyenne",
              "Image PE dans une région mémoire suspecte" if has_mz
              else "Région mémoire privée exécutable et modifiable",
              f"{m['start']} – {m['end']} · {m['protection']}" + (" · en-tête MZ" if has_mz else ""),
              "T1055", "Évasion", m["pid"], m["process"],
              "" if has_mz else "Les moteurs JIT (.NET, navigateurs, antivirus) créent aussi ces régions.")

    for d in data["dlllist"]:
        if d["path"].lower().endswith(".dll") and SUSPECT_DIRS.search(d["path"]):
            f.add("DLL-TEMP", "élevée", "DLL chargée depuis un dossier à risque", d["path"],
                  "T1574", "Évasion", d["pid"], d["process"])

    for s in data["svcscan"]:
        if s["binary"] and (SUSPECT_DIRS.search(s["binary"]) or
                            re.search(r"powershell|cmd(\.exe)?\s+/c", s["binary"], re.I)):
            f.add("SVC-SUSPECT", "élevée", "Service Windows au binaire suspect",
                  f"{s['name']} : {s['binary']}", "T1543.003", "Persistance",
                  s["pid"] if s["pid"] > 0 else None, s["name"])

    for r in data["runkeys"]:
        value = r["data"]
        script = re.search(r"powershell|wscript|cscript|mshta|rundll32|regsvr32|cmd(\.exe)?\s+/c",
                           value, re.I)
        if SUSPECT_DIRS.search(value) or script:
            severity = "élevée"
        elif USER_WRITABLE.search(value):
            severity = "faible"
        else:
            continue
        f.add("REG-RUN", severity, "Démarrage automatique à vérifier",
              f"{r['key']}\\{r['name']} = {value}", "T1547.001", "Persistance")

    return f.sorted()
