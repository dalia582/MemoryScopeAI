"""Génération des rapports : PDF, HTML, JSON et CSV des IOC."""
import csv
import io
import json
from html import escape

from . import __version__
from .db import now

TRIAGE = {"a_examiner": "À examiner", "confirme": "Confirmé", "faux_positif": "Faux positif"}
DISCLAIMER = ("Les alertes et scores sont des indices produits automatiquement. Ils doivent être "
              "vérifiés par l'enquêteur et ne constituent pas à eux seuls une preuve.")
DEMO_BANNER = "DÉMONSTRATION — DONNÉES ENTIÈREMENT FICTIVES"


def header_rows(ctx):
    c, e, a = ctx["case"], ctx["evidence"], ctx["analysis"]
    kind = {"dump": "Image mémoire", "import": "Résultats Volatility importés",
            "demo": "Jeu de démonstration"}[e["kind"]]
    return [
        ("Affaire", f"#{c['id']} — {c['name']}"), ("Enquêteur", c["investigator"] or "—"),
        ("Preuve", e["filename"]), ("Type", kind),
        ("Taille", f"{e['size']:,} octets".replace(",", " ") if e["size"] else "—"),
        ("SHA-256", e["sha256"] or "—"), ("MD5", e["md5"] or "—"),
        ("Analyse", f"{a['started']} → {a['finished']}"),
        ("Rapport généré", now()), ("Outil", f"MemoryScope AI {__version__}")]


def _rows(ctx):
    r, triage = ctx["results"], ctx["triage"]
    findings = [[f["severity"].capitalize(), f["title"],
                 f"{f['process']} ({f['pid']})" if f["pid"] is not None else f["process"] or "Système",
                 f["mitre"], TRIAGE.get(triage.get(f["id"], {}).get("status"), "À examiner")]
                for f in r["findings"]]
    suspects = [[p["pid"], p["name"], p["ppid"], p["score"], p["path"] or "—"]
                for p in sorted(r["processes"], key=lambda p: -p["score"]) if p["score"]]
    network = [[c["owner"], c["pid"], f"{c['faddr']}:{c['fport']}", c["state"], c["created"]]
               for c in r["connections"] if c["external"]]
    iocs = [[i["type"], i["value"], ", ".join(i["sources"])] for i in r["iocs"]]
    return [
        ("Alertes", ["Sévérité", "Alerte", "Processus", "MITRE", "Décision"], findings,
         [20, 62, 40, 22, 26]),
        ("Processus suspects", ["PID", "Nom", "PPID", "Score", "Chemin"], suspects,
         [14, 32, 14, 14, 96]),
        ("Connexions externes", ["Processus", "PID", "Destination", "État", "Création"], network,
         [34, 15, 48, 34, 39]),
        ("Indicateurs de compromission", ["Type", "Valeur", "Source"], iocs, [30, 100, 40]),
        ("Chronologie (processus en alerte)", ["Date (UTC)", "Événement", "Détail"],
         [[e["time"], e["type"], e["text"]] for e in r["timeline"]
          if e["pid"] in {p[0] for p in suspects}], [40, 34, 96]),
    ]


def to_pdf(ctx):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0b1f44")
    body = ParagraphStyle("b", parent=styles["BodyText"], fontSize=9, leading=12)
    cell = ParagraphStyle("c", parent=body, fontSize=7.5, leading=9.5, wordWrap="CJK")
    head = ParagraphStyle("h", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=navy, fontSize=13)

    def p(value, style=cell):
        # Les polices standard ne couvrent que Windows-1252 : le reste est remplacé.
        text = str(value).replace("→", "->")
        text = text.encode("cp1252", "replace").decode("cp1252")
        return Paragraph(escape(text).replace("\n", "<br/>"), style)

    def table(data, widths, header=True):
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c5d0e3")),
                 ("VALIGN", (0, 0), (-1, -1), "TOP")]
        if header:
            style.append(("BACKGROUND", (0, 0), (-1, 0), navy))
        t.setStyle(TableStyle(style))
        return t

    demo = ctx["evidence"]["kind"] == "demo"

    def decorate(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#51607a"))
        canvas.drawString(20 * mm, 10 * mm, "MemoryScope AI — Rapport d'analyse mémoire")
        canvas.drawRightString(190 * mm, 10 * mm, f"Page {doc.page}")
        if demo:
            canvas.setFont("Helvetica-Bold", 10)
            canvas.setFillColor(colors.HexColor("#c0183a"))
            canvas.drawCentredString(105 * mm, 287 * mm, DEMO_BANNER)
        canvas.restoreState()

    r = ctx["results"]
    story = [p("Rapport d'analyse de la mémoire Windows", styles["Title"]),
             table([[p(k), p(v)] for k, v in header_rows(ctx)], [38, 132], False),
             Spacer(1, 8), p("Synthèse", h2),
             p(f"Risque estimé : {r['risk']['level']} ({r['risk']['score']}/100)", body)]
    story += [p(line, body) for line in r["summary"]]
    story += [Spacer(1, 6), p(DISCLAIMER, ParagraphStyle("i", parent=body, fontName="Helvetica-Oblique"))]
    for title, columns, rows, widths in _rows(ctx):
        story.append(p(f"{title} ({len(rows)})", h2))
        if rows:
            story.append(table([[p(c, head) for c in columns]] +
                               [[p(c) for c in row] for row in rows], widths))
        else:
            story.append(p("Aucun élément.", body))
    if r["findings"]:
        story.append(p("Détail des alertes", h2))
        for i, f in enumerate(r["findings"], 1):
            decision = ctx["triage"].get(f["id"], {})
            story.append(p(f"{i}. [{f['severity']}] {f['title']} — {f['mitre']} ({f['tactic']})",
                           ParagraphStyle("t", parent=body, fontName="Helvetica-Bold", spaceBefore=6)))
            story.append(p(f["evidence"]))
            if f["advice"]:
                story.append(p("À vérifier : " + f["advice"]))
            if decision:
                story.append(p(f"Décision : {TRIAGE[decision['status']]}. {decision['note'] or ''}"))
    if r["errors"]:
        story.append(p("Limites de cette analyse", h2))
        story += [p(f"{k} : {v}") for k, v in r["errors"].items()]
    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm,
                      title="Rapport MemoryScope AI").build(
        story, onFirstPage=decorate, onLaterPages=decorate)
    return buffer.getvalue()


def to_html(ctx):
    r = ctx["results"]

    def table(columns, rows):
        if not rows:
            return "<p>Aucun élément.</p>"
        head = "".join(f"<th>{escape(c)}</th>" for c in columns)
        body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>"
                       for row in rows)
        return f"<table><tr>{head}</tr>{body}</table>"

    banner = f"<div class=demo>{DEMO_BANNER}</div>" if ctx["evidence"]["kind"] == "demo" else ""
    parts = [
        "<!doctype html><html lang=fr><head><meta charset=utf-8><title>Rapport MemoryScope AI</title>",
        "<style>body{font:14px system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#14213d}"
        "h1,h2{color:#0b1f44}table{border-collapse:collapse;width:100%}td,th{border:1px solid #c5d0e3;"
        "padding:6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#0b1f44;color:#fff}"
        ".demo{background:#c0183a;color:#fff;padding:10px;text-align:center;font-weight:700}</style></head><body>",
        banner, "<h1>Rapport d'analyse de la mémoire Windows</h1>",
        table(["Champ", "Valeur"], header_rows(ctx)),
        f"<h2>Synthèse</h2><p><b>Risque estimé : {escape(r['risk']['level'])} ({r['risk']['score']}/100)</b></p>",
        "".join(f"<p>{escape(line)}</p>" for line in r["summary"]),
        f"<p><i>{escape(DISCLAIMER)}</i></p>"]
    for title, columns, rows, _ in _rows(ctx):
        parts.append(f"<h2>{escape(title)} ({len(rows)})</h2>{table(columns, rows)}")
    parts.append("<h2>Détail des alertes</h2>" + table(
        ["Alerte", "Élément observé", "Note de l'enquêteur"],
        [[f["title"], f["evidence"], ctx["triage"].get(f["id"], {}).get("note") or ""]
         for f in r["findings"]]))
    if r["errors"]:
        parts.append("<h2>Limites de cette analyse</h2>" + table(
            ["Artefact", "Erreur"], list(r["errors"].items())))
    return "".join(parts) + "</body></html>"


def to_json(ctx):
    payload = {"entete": dict(header_rows(ctx)), "demonstration": ctx["evidence"]["kind"] == "demo",
               "avertissement": DISCLAIMER, "resultats": ctx["results"], "decisions": ctx["triage"]}
    return json.dumps(payload, ensure_ascii=False, indent=2)


def to_csv(ctx):
    def safe(value):
        # Évite l'interprétation d'une cellule comme formule par un tableur.
        text = str(value)
        return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text

    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    writer.writerow(["type", "valeur", "sources", "pids", "demonstration"])
    for i in ctx["results"]["iocs"]:
        writer.writerow([safe(i["type"]), safe(i["value"]), safe(", ".join(i["sources"])),
                         " ".join(map(str, i["pids"])),
                         "oui" if ctx["evidence"]["kind"] == "demo" else "non"])
    return "\ufeff" + out.getvalue()
