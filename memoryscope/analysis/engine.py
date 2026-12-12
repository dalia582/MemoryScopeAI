"""Corrélation des artefacts : processus, alertes, score de risque, chronologie."""
from collections import Counter

from . import anomaly, ioc
from .rules import SEVERITY_POINTS, is_external, run_rules

LABELS = {
    "info": "Informations système", "pslist": "Processus", "psscan": "Scan des processus",
    "cmdline": "Lignes de commande", "netscan": "Réseau", "malfind": "Injection mémoire",
    "dlllist": "DLL", "svcscan": "Services", "runkeys": "Clés Run"}


def build_processes(data):
    processes = {}
    listed = {p["pid"] for p in data["pslist"]}
    for p in data["pslist"]:
        processes[p["pid"]] = dict(p, hidden=False)
    for p in data["psscan"]:
        if p["pid"] not in processes:
            hidden = bool(listed) and not p["exit"] and p["pid"] > 4 and p["threads"] > 0
            processes[p["pid"]] = dict(p, hidden=hidden)
    commands = {c["pid"]: c["args"] for c in data["cmdline"]
                if not c["args"].startswith("Required memory")}
    connections, external, dlls, injections, paths = (Counter(), Counter(), Counter(), Counter(), {})
    for c in data["netscan"]:
        connections[c["pid"]] += 1
        external[c["pid"]] += is_external(c["faddr"])
    for d in data["dlllist"]:
        dlls[d["pid"]] += 1
        p = processes.get(d["pid"])
        # Le nom de l'image est tronqué à 14 caractères dans la structure EPROCESS.
        if p and d["pid"] not in paths and d["name"].lower().startswith(p["name"].lower()[:14]) \
                and d["path"].lower().endswith(".exe"):
            paths[d["pid"]] = d["path"]
    for m in data["malfind"]:
        injections[m["pid"]] += 1
    for pid, p in processes.items():
        command = commands.get(pid, "")
        path = paths.get(pid, "")
        if not path and command:
            first = command.split('"')[1] if command.startswith('"') and command.count('"') > 1 \
                else command.split(" ")[0]
            path = first if "\\" in first else ""
        # Nom complet lorsque le chemin permet de lever la troncature.
        base = path.rsplit("\\", 1)[-1]
        if len(p["name"]) >= 14 and base.lower().startswith(p["name"].lower()):
            p["name"] = base
        depth, current, seen = 0, p, set()
        while current["ppid"] in processes and current["ppid"] not in seen:
            seen.add(current["ppid"])
            current = processes[current["ppid"]]
            depth += 1
        p.update(cmdline=command, path=path, features={
            "threads": p["threads"], "handles": p["handles"], "connections": connections[pid],
            "external": external[pid], "dlls": dlls[pid], "cmd_length": len(command),
            "cmd_entropy": anomaly.entropy(command), "injections": injections[pid],
            "depth": depth})
    return processes


def risk_level(score):
    if score >= 70:
        return "Critique"
    if score >= 40:
        return "Élevé"
    if score >= 15:
        return "Modéré"
    return "Faible"


def process_score(findings):
    # La meilleure alerte de chaque règle compte une fois, pour éviter l'inflation.
    best = {}
    for f in findings:
        best[f["rule"]] = max(best.get(f["rule"], 0), SEVERITY_POINTS[f["severity"]])
    return min(100, sum(best.values()))


def timeline(data, processes):
    events = []

    def add(time, kind, text, pid=None):
        if time:
            events.append({"time": time, "type": kind, "text": text, "pid": pid})

    for p in processes.values():
        add(p["create"], "Processus créé", f"{p['name']} (PID {p['pid']}, parent {p['ppid']})", p["pid"])
        add(p["exit"], "Processus terminé", f"{p['name']} (PID {p['pid']})", p["pid"])
    for c in data["netscan"]:
        if is_external(c["faddr"]):
            add(c["created"], "Connexion externe",
                f"{c['owner']} → {c['faddr']}:{c['fport']}", c["pid"])
    for r in data["runkeys"]:
        add(r["last_write"], "Clé Run modifiée", f"{r['name']} (dernière écriture de la clé)")
    return sorted(events, key=lambda e: e["time"])


def build_summary(processes, findings, ranked, errors, level):
    lines = []
    if not findings:
        lines.append("Aucune règle de détection ne s'est déclenchée sur les artefacts analysés. "
                     "Cela ne prouve pas que le système est sain.")
    else:
        counts = Counter(f["severity"] for f in findings)
        detail = ", ".join(f"{counts[s]} de sévérité {s}" for s in SEVERITY_POINTS if counts[s])
        lines.append(f"Niveau de risque estimé : {level}. {len(findings)} alerte(s) : {detail}.")
        for p in ranked[:3]:
            titles = list(dict.fromkeys(f["title"] for f in findings if f["pid"] == p["pid"]))
            chain = " → ".join(f"{a['name']} ({a['pid']})" for a in ancestors(processes, p["pid"]))
            lines.append(f"{p['name']} (PID {p['pid']}, score {p['score']}/100) : "
                         f"{' ; '.join(titles[:4])}. Chaîne : {chain}.")
        tactics = list(dict.fromkeys(f["tactic"] for f in findings))
        lines.append("Tactiques MITRE ATT&CK concernées : " + ", ".join(tactics) + ".")
    if errors:
        lines.append("Analyse partielle. Artefacts manquants : " +
                     ", ".join(LABELS.get(k, k) for k in errors) + ".")
    return lines


def ancestors(processes, pid):
    chain, seen = [], set()
    while pid in processes and pid not in seen:
        seen.add(pid)
        chain.append(processes[pid])
        pid = processes[pid]["ppid"]
    return chain[::-1]


def analyze(data, errors=None):
    errors = errors or {}
    processes = build_processes(data)
    findings = run_rules(data, processes)
    model_status = anomaly.score(processes)
    for p in processes.values():
        own = [f for f in findings if f["pid"] == p["pid"]]
        p["score"], p["alerts"] = process_score(own), len(own)
        p.pop("features", None)
    ranked = sorted((p for p in processes.values() if p["score"]),
                    key=lambda p: (-p["score"], p["pid"]))
    system = process_score([f for f in findings if f["pid"] is None])
    overall = max([p["score"] for p in ranked] + [system, 0])
    connections = []
    for c in data["netscan"]:
        owner = processes.get(c["pid"])
        connections.append(dict(c, owner=c["owner"] or (owner["name"] if owner else ""),
                                external=is_external(c["faddr"])))
    level = risk_level(overall) if (findings or not errors) else "Indéterminé"
    return {
        "info": data["info"],
        "processes": sorted(processes.values(), key=lambda p: p["pid"]),
        "connections": connections,
        "malfind": data["malfind"], "dlls": data["dlllist"][:20000],
        "dlls_total": len(data["dlllist"]),
        "services": data["svcscan"], "runkeys": data["runkeys"],
        "findings": findings,
        "iocs": ioc.extract(data, processes, findings, is_external),
        "timeline": timeline(data, processes),
        "risk": {"score": overall, "level": level},
        "summary": build_summary(processes, findings, ranked, errors, level),
        "model_status": model_status,
        "errors": errors,
    }
