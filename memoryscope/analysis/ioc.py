"""Extraction des indicateurs de compromission (IOC)."""
import base64
import re

ENCODED = re.compile(r"\s[-/](?:e|ec|en|enc|enco\w*)\s+([A-Za-z0-9+/=]{16,})", re.I)
URL = re.compile(r"https?://[^\s'\"<>)\]|;,]+", re.I)


def decode_powershell(command):
    """Décode (sans l'exécuter) l'argument -EncodedCommand de PowerShell."""
    if not re.search(r"powershell|pwsh", command, re.I):
        return ""
    match = ENCODED.search(command)
    if not match:
        return ""
    blob = match.group(1)
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        return raw.decode("utf-16-le")[:2000]
    except (ValueError, UnicodeDecodeError):
        return ""


def extract(data, processes, findings, is_external):
    found = {}

    def add(kind, value, source, pid=None):
        item = found.setdefault((kind, value), {
            "type": kind, "value": value, "sources": [], "pids": []})
        if source not in item["sources"]:
            item["sources"].append(source)
        if pid is not None and pid not in item["pids"]:
            item["pids"].append(pid)

    for c in data["netscan"]:
        if is_external(c["faddr"]):
            add("Adresse IP", c["faddr"], "netscan", c["pid"])
    for p in processes.values():
        for text, source in ((p["cmdline"], "ligne de commande"),
                             (decode_powershell(p["cmdline"]), "commande décodée")):
            for url in URL.findall(text):
                add("URL", url.rstrip("."), source, p["pid"])
    for r in data["runkeys"]:
        for url in URL.findall(r["data"]):
            add("URL", url, "registre")
    # Chemins : uniquement ceux déjà liés à une alerte.
    flagged = {f["pid"] for f in findings if f["pid"] is not None}
    for p in processes.values():
        if p["pid"] in flagged and re.search(r"\\(temp|appdata|public)\\", p["path"], re.I):
            add("Chemin de fichier", p["path"], "processus suspect", p["pid"])
    for f in findings:
        if f["rule"] == "DLL-TEMP":
            add("Chemin de fichier", f["evidence"], "DLL suspecte", f["pid"])
    return sorted(found.values(), key=lambda i: (i["type"], i["value"]))
