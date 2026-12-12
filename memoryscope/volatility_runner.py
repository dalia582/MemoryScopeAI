"""Exécution des plugins Volatility 3 et normalisation de leurs sorties JSON."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

# clé interne -> (libellé, liste d'appels ; le premier qui réussit est retenu)
PLUGINS = {
    "info": ("Informations système", [["windows.info"]]),
    "pslist": ("Liste des processus", [["windows.pslist"]]),
    "psscan": ("Scan des processus", [["windows.psscan"]]),
    "cmdline": ("Lignes de commande", [["windows.cmdline"]]),
    "netscan": ("Connexions réseau", [["windows.netscan"]]),
    "malfind": ("Injection mémoire", [["windows.malware.malfind"], ["windows.malfind"]]),
    "dlllist": ("Bibliothèques chargées", [["windows.dlllist"]]),
    "svcscan": ("Services Windows", [["windows.svcscan"]]),
}
# Les clés Run se trouvent à des chemins différents selon la ruche (SOFTWARE ou NTUSER.DAT).
RUN_KEYS = [
    r"Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
]
TIMEOUT = int(os.environ.get("MEMORYSCOPE_PLUGIN_TIMEOUT", "3600"))


def available():
    return importlib.util.find_spec("volatility3") is not None


def version():
    if not available():
        return None
    try:
        from importlib.metadata import version as pkg_version
        return pkg_version("volatility3")
    except Exception:
        return "inconnue"


def _command(dump_path, args):
    # Priorité à l'exécutable « vol » installé avec le paquet (le plus fiable sous Windows).
    scripts = Path(sys.executable).parent
    for name in ("vol.exe", "vol"):
        exe = scripts / name
        if exe.is_file():
            return [str(exe), "-q", "-r", "json", "-f", str(dump_path)] + args
    boot = "import sys; from volatility3.cli import main; sys.exit(main())"
    return [sys.executable, "-c", boot, "-q", "-r", "json", "-f", str(dump_path)] + args


def parse_json_output(text):
    """Extrait le tableau JSON, même précédé de messages sur la sortie standard."""
    start = 0
    while True:
        start = text.find("[", start)
        if start < 0:
            raise ValueError("aucun tableau JSON trouvé dans la sortie")
        try:
            data, _ = json.JSONDecoder().raw_decode(text[start:])
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
        start += 1


def flatten(rows):
    out = []
    stack = list(reversed(rows or []))
    while stack:
        row = stack.pop()
        if not isinstance(row, dict):
            continue
        children = row.get("__children") or []
        out.append({k: v for k, v in row.items() if k != "__children"})
        stack.extend(reversed(children))
    return out


def run_plugin(dump_path, args):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        _command(dump_path, args), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=TIMEOUT, env=env)
    if proc.returncode != 0:
        tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-1400:]
        raise RuntimeError(f"[{' '.join(args)}] code {proc.returncode}\n{tail}")
    return flatten(parse_json_output(proc.stdout))


def run_all(dump_path, progress=lambda pct, step: None):
    """Retourne (sorties brutes, erreurs). Un plugin en échec n'arrête pas les autres."""
    raw, errors = {}, {}
    total = len(PLUGINS) + 1
    for index, (key, (label, variants)) in enumerate(PLUGINS.items()):
        progress(int(index * 90 / total), label)
        messages = []
        for args in variants:
            try:
                raw[key] = run_plugin(dump_path, args)
                break
            except Exception as exc:  # erreur remontée à l'enquêteur
                messages.append(str(exc))
        else:
            errors[key] = messages[0]
        # Si le premier plugin échoue faute de symboles, les suivants échoueront aussi.
        if key == "info" and key in errors and "symbol" in errors[key].lower():
            for other in list(PLUGINS)[1:] + ["runkeys"]:
                errors[other] = "non exécuté : windows.info a échoué (voir son erreur)"
            return raw, errors
    progress(int((total - 1) * 90 / total), "Clés de persistance (registre)")
    rows, messages, succeeded = [], [], False
    for key_path in RUN_KEYS:
        try:
            rows += run_plugin(dump_path, ["windows.registry.printkey", "--key", key_path])
            succeeded = True
        except Exception as exc:
            messages.append(str(exc))
    if succeeded:
        raw["runkeys"] = rows
    else:
        errors["runkeys"] = messages[0]
    return raw, errors


# ---------------------------------------------------------------- normalisation
def _get(row, *names, default=None):
    for n in names:
        if row.get(n) not in (None, ""):
            return row[n]
    return default


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _text(value):
    return "" if value is None else str(value)


def _hex(value):
    return hex(value) if isinstance(value, int) else _text(value)


def _time(value):
    text = _text(value)
    if text in ("", "N/A", "-"):
        return ""
    return text.replace("T", " ").replace("+00:00", "")[:19]


def normalize(raw):
    def rows(key):
        return flatten(raw.get(key) or [])

    def process(r):
        return {
            "pid": _int(_get(r, "PID"), -1), "ppid": _int(_get(r, "PPID"), -1),
            "name": _text(_get(r, "ImageFileName", "Process")),
            "threads": _int(_get(r, "Threads")), "handles": _int(_get(r, "Handles")),
            "session": _get(r, "SessionId"), "create": _time(_get(r, "CreateTime")),
            "exit": _time(_get(r, "ExitTime")),
        }

    data = {
        "info": {_text(r.get("Variable")): _text(r.get("Value")) for r in rows("info")},
        "pslist": [process(r) for r in rows("pslist")],
        "psscan": [process(r) for r in rows("psscan")],
        "cmdline": [{"pid": _int(_get(r, "PID"), -1), "args": _text(_get(r, "Args"))}
                    for r in rows("cmdline")],
        "netscan": [{
            "proto": _text(_get(r, "Proto")), "laddr": _text(_get(r, "LocalAddr")),
            "lport": _int(_get(r, "LocalPort")), "faddr": _text(_get(r, "ForeignAddr")),
            "fport": _int(_get(r, "ForeignPort")), "state": _text(_get(r, "State")),
            "pid": _int(_get(r, "PID"), -1), "owner": _text(_get(r, "Owner")),
            "created": _time(_get(r, "Created"))} for r in rows("netscan")],
        "malfind": [{
            "pid": _int(_get(r, "PID"), -1), "process": _text(_get(r, "Process")),
            "start": _hex(_get(r, "Start VPN")), "end": _hex(_get(r, "End VPN")),
            "protection": _text(_get(r, "Protection")),
            "notes": _text(_get(r, "Notes")),
            "hexdump": _text(_get(r, "Hexdump"))[:600],
            "disasm": _text(_get(r, "Disasm"))[:800]} for r in rows("malfind")],
        "dlllist": [{
            "pid": _int(_get(r, "PID"), -1), "process": _text(_get(r, "Process")),
            "base": _hex(_get(r, "Base")), "name": _text(_get(r, "Name")),
            "path": _text(_get(r, "Path")), "load": _time(_get(r, "LoadTime"))}
            for r in rows("dlllist")],
        "svcscan": [{
            "pid": _int(_get(r, "PID"), -1), "name": _text(_get(r, "Name")),
            "display": _text(_get(r, "Display")), "state": _text(_get(r, "State")),
            "start": _text(_get(r, "Start")), "type": _text(_get(r, "Type")),
            "binary": " ".join(dict.fromkeys(
                _text(r.get(k)) for k in ("Binary", "Binary (Registry)", "Dll")
                if r.get(k) not in (None, "", "N/A", "-")))}
            for r in rows("svcscan")],
        "runkeys": [{
            "key": _text(_get(r, "Key")), "name": _text(_get(r, "Name")),
            "data": _text(_get(r, "Data")).strip('\x00'),
            "last_write": _time(_get(r, "Last Write Time"))}
            for r in rows("runkeys")
            if _text(r.get("Type")).upper() != "KEY" and r.get("Name") not in (None, "", "-")],
    }
    return data


def guess_plugin(filename, rows):
    """Reconnaît un fichier JSON importé par son nom, puis par ses colonnes."""
    name = filename.lower()
    for key in ("psscan", "pslist", "cmdline", "netscan", "netstat", "malfind",
                "dlllist", "svcscan", "printkey", "runkeys", "info"):
        if key in name:
            return {"netstat": "netscan", "printkey": "runkeys"}.get(key, key)
    columns = set()
    for r in flatten(rows)[:5]:
        columns |= set(r)
    for key, required in (
            ("netscan", {"ForeignAddr", "LocalPort"}), ("malfind", {"Protection", "Start VPN"}),
            ("dlllist", {"Base", "Path"}), ("svcscan", {"Display", "State"}),
            ("runkeys", {"Hive Offset", "Data"}), ("cmdline", {"Args"}),
            ("info", {"Variable", "Value"}), ("pslist", {"ImageFileName", "PPID"})):
        if required <= columns:
            return key
    return None
