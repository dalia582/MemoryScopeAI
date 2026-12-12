"""API Flask locale de MemoryScope AI."""
import hashlib
import json
import os
import string
import threading
import uuid
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from . import __version__, reports, volatility_runner as vol
from .analysis.engine import analyze
from .db import Database, now
from .demo import demo_raw

DUMP_EXTENSIONS = {".raw", ".mem", ".dmp", ".vmem", ".vmss", ".vmsn", ".bin", ".img", ".lime", ".elf", ".core"}
STATIC = Path(__file__).parent / "static"


def hash_file(path):
    sha, md5, size = hashlib.sha256(), hashlib.md5(), 0
    with open(path, "rb") as handle:
        while chunk := handle.read(4 * 1024 * 1024):
            sha.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return sha.hexdigest(), md5.hexdigest(), size


def create_app(data_dir=None):
    data_dir = Path(data_dir or os.environ.get("MEMORYSCOPE_DATA") or
                    Path(__file__).parent.parent / "data").resolve()
    evidence_dir = data_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    db = Database(data_dir / "memoryscope.db")
    # Une analyse interrompue par l'arrêt de l'application ne reprend pas.
    db.execute("UPDATE analyses SET status='failed', error='Analyse interrompue (application arrêtée).' "
               "WHERE status='running'")
    run_lock = threading.Lock()

    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 ** 3
    app.config["DB"] = db

    # --- protections : l'application manipule des preuves et reste locale ---
    @app.before_request
    def guard():
        host = request.host.rsplit(":", 1)[0].strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1"):
            abort(403, "Accès local uniquement.")
        # Un site tiers ne peut pas ajouter cet en-tête sans autorisation CORS.
        if request.method not in ("GET", "HEAD") and request.headers.get("X-MemoryScope") != "1":
            abort(403, "Requête refusée.")

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    def get_or_404(table, row_id):
        row = db.one(f"SELECT * FROM {table} WHERE id=?", (row_id,))
        if not row:
            abort(404, "Élément introuvable.")
        return row

    def add_evidence(case_id, filename, path, kind, size=None, sha=None, md5=None):
        evidence_id = db.execute(
            "INSERT INTO evidence(case_id,filename,path,kind,size,sha256,md5,added) VALUES(?,?,?,?,?,?,?,?)",
            (case_id, filename, path, kind, size, sha, md5, now()))
        db.log("Preuve ajoutée", f"{filename} · SHA-256 {sha or '—'}", case_id)
        return evidence_id

    def save_results(analysis_id, results, case_id):
        db.execute("UPDATE analyses SET status='done', progress=100, step='Terminé', finished=?, results=? "
                   "WHERE id=?", (now(), json.dumps(results, ensure_ascii=False), analysis_id))
        db.log("Analyse terminée", f"Analyse #{analysis_id} · {len(results['findings'])} alerte(s)", case_id)

    def new_analysis(evidence_id):
        return db.execute("INSERT INTO analyses(evidence_id,status,step,started) VALUES(?,?,?,?)",
                          (evidence_id, "running", "En file d'attente", now()))

    def instant_analysis(case_id, evidence_id, raw, errors):
        analysis_id = new_analysis(evidence_id)
        try:
            save_results(analysis_id, analyze(vol.normalize(raw), errors), case_id)
        except Exception as exc:
            db.execute("UPDATE analyses SET status='failed', error=? WHERE id=?", (str(exc), analysis_id))
            raise
        return analysis_id

    def worker(analysis_id, evidence):
        case_id = evidence["case_id"]

        def progress(pct, step):
            db.execute("UPDATE analyses SET progress=?, step=? WHERE id=?", (pct, step, analysis_id))

        try:
            with run_lock:
                progress(1, "Vérification de l'intégrité")
                sha, _, _ = hash_file(evidence["path"])
                if sha != evidence["sha256"]:
                    raise RuntimeError("Le SHA-256 de la preuve a changé depuis son ajout : analyse refusée.")
                raw, errors = vol.run_all(evidence["path"], progress)
                if not raw.get("pslist") and not raw.get("psscan"):
                    reason = errors.get("info") or errors.get("pslist") or "aucun processus trouvé"
                    raise RuntimeError("Volatility n'a retourné aucun processus. " + reason)
                progress(92, "Corrélation et détection")
                save_results(analysis_id, analyze(vol.normalize(raw), errors), case_id)
        except Exception as exc:
            db.execute("UPDATE analyses SET status='failed', finished=?, error=? WHERE id=?",
                       (now(), str(exc)[-1500:], analysis_id))
            db.log("Analyse échouée", f"Analyse #{analysis_id}", case_id)

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/static/<path:name>")
    def static_files(name):
        return send_from_directory(STATIC, name)

    @app.get("/api/status")
    def status():
        return jsonify(version=__version__, volatility=vol.version())

    @app.get("/api/cases")
    def cases():
        return jsonify(db.query(
            "SELECT c.*, (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.id) AS evidence_count "
            "FROM cases c ORDER BY c.id DESC"))

    @app.post("/api/cases")
    def create_case():
        body = request.get_json(silent=True) or {}
        name = str(body.get("name", "")).strip()[:120]
        if not name:
            abort(400, "Le nom de l'affaire est obligatoire.")
        case_id = db.execute(
            "INSERT INTO cases(name,investigator,description,created) VALUES(?,?,?,?)",
            (name, str(body.get("investigator", ""))[:120], str(body.get("description", ""))[:2000], now()))
        db.log("Affaire créée", name, case_id)
        return jsonify(id=case_id), 201

    @app.get("/api/cases/<int:case_id>")
    def case_detail(case_id):
        case = get_or_404("cases", case_id)
        case["evidence"] = db.query("SELECT * FROM evidence WHERE case_id=? ORDER BY id DESC", (case_id,))
        for item in case["evidence"]:
            item["analyses"] = db.query(
                "SELECT id,status,progress,step,started,finished,error FROM analyses "
                "WHERE evidence_id=? ORDER BY id DESC", (item["id"],))
        return jsonify(case)

    @app.post("/api/demo")
    def demo():
        case_id = db.execute(
            "INSERT INTO cases(name,investigator,description,is_demo,created) VALUES(?,?,?,1,?)",
            ("DÉMO — Document piégé (fictif)", "Démonstration",
             "Scénario fictif : macro Office, PowerShell encodé, porte dérobée et persistance.", now()))
        db.log("Affaire de démonstration créée", "Données fictives", case_id)
        evidence_id = add_evidence(case_id, "demo_scenario (fictif)", None, "demo")
        analysis_id = instant_analysis(case_id, evidence_id, demo_raw(), {})
        return jsonify(case_id=case_id, analysis_id=analysis_id), 201

    def refuse_demo(case):
        if case["is_demo"]:
            abort(400, "Créez une vraie affaire : l'affaire de démonstration ne reçoit pas de preuves.")

    @app.post("/api/cases/<int:case_id>/evidence")
    def upload_evidence(case_id):
        refuse_demo(get_or_404("cases", case_id))
        upload = request.files.get("file")
        if upload and upload.filename:
            name = secure_filename(upload.filename) or "memoire.raw"
            if Path(name).suffix.lower() not in DUMP_EXTENSIONS:
                abort(400, "Extensions acceptées : " + ", ".join(sorted(DUMP_EXTENSIONS)))
            path = evidence_dir / f"{uuid.uuid4().hex}_{name}"
            upload.save(path)
        else:
            body = request.get_json(silent=True) or {}
            text = str(body.get("path", "")).strip().strip('"')
            path = Path(text)
            if not text or not path.is_file():
                abort(400, "Fichier introuvable. Indiquez le chemin complet de l'image mémoire.")
            if path.suffix.lower() not in DUMP_EXTENSIONS and not body.get("any_extension"):
                abort(400, "Extensions acceptées : " + ", ".join(sorted(DUMP_EXTENSIONS)))
            path = path.resolve()
            name = path.name
        sha, md5, size = hash_file(path)
        if not size:
            abort(400, "Le fichier est vide.")
        return jsonify(id=add_evidence(case_id, name, str(path), "dump", size, sha, md5)), 201

    @app.post("/api/cases/<int:case_id>/import")
    def import_json(case_id):
        refuse_demo(get_or_404("cases", case_id))
        raw, names, digest, md5, size = {}, [], hashlib.sha256(), hashlib.md5(), 0
        for upload in sorted(request.files.getlist("files"), key=lambda u: u.filename or ""):
            content = upload.read()
            try:
                text = content.decode("utf-16" if content[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
                rows = vol.parse_json_output(text)
            except (UnicodeDecodeError, ValueError):
                abort(400, f"{upload.filename} : JSON Volatility illisible (utilisez l'option -r json).")
            key = vol.guess_plugin(upload.filename or "", rows)
            if not key:
                abort(400, f"{upload.filename} : plugin non reconnu. Nommez le fichier pslist.json, netscan.json…")
            raw.setdefault(key, []).extend(rows)
            names.append(upload.filename)
            digest.update(content)
            md5.update(content)
            size += len(content)
        if not raw.get("pslist") and not raw.get("psscan"):
            abort(400, "Il faut au minimum pslist.json ou psscan.json.")
        evidence_id = add_evidence(case_id, ", ".join(names)[:400], None, "import", size,
                                   digest.hexdigest(), md5.hexdigest())
        errors = {k: "fichier non importé" for k in list(vol.PLUGINS) + ["runkeys"] if k not in raw}
        try:
            analysis_id = instant_analysis(case_id, evidence_id, raw, errors)
        except Exception:
            abort(400, "Le contenu importé n'a pas pu être analysé.")
        return jsonify(analysis_id=analysis_id), 201

    @app.post("/api/evidence/<int:evidence_id>/analyze")
    def start_analysis(evidence_id):
        evidence = get_or_404("evidence", evidence_id)
        if evidence["kind"] != "dump":
            abort(400, "Seule une image mémoire peut être analysée avec Volatility.")
        if not vol.available():
            abort(400, "Volatility 3 n'est pas installé : exécutez « pip install volatility3 ».")
        if not Path(evidence["path"]).is_file():
            abort(400, "Le fichier de preuve est introuvable.")
        if db.one("SELECT 1 FROM analyses WHERE evidence_id=? AND status='running'", (evidence_id,)):
            abort(409, "Une analyse est déjà en cours pour cette preuve.")
        analysis_id = new_analysis(evidence_id)
        db.log("Analyse lancée", f"Analyse #{analysis_id} · {evidence['filename']}", evidence["case_id"])
        threading.Thread(target=worker, args=(analysis_id, evidence), daemon=True).start()
        return jsonify(analysis_id=analysis_id), 202

    @app.post("/api/evidence/<int:evidence_id>/verify")
    def verify(evidence_id):
        evidence = get_or_404("evidence", evidence_id)
        if evidence["kind"] != "dump" or not Path(evidence["path"] or "").is_file():
            abort(400, "Aucun fichier à vérifier.")
        sha, _, _ = hash_file(evidence["path"])
        intact = sha == evidence["sha256"]
        db.log("Intégrité vérifiée", f"{evidence['filename']} : {'conforme' if intact else 'MODIFIÉE'}",
               evidence["case_id"])
        return jsonify(intact=intact, sha256=sha)

    def context(analysis_id):
        analysis = get_or_404("analyses", analysis_id)
        evidence = get_or_404("evidence", analysis["evidence_id"])
        case = get_or_404("cases", evidence["case_id"])
        results = json.loads(analysis.pop("results") or "null")
        triage = {t["finding_id"]: t for t in
                  db.query("SELECT * FROM triage WHERE analysis_id=?", (analysis_id,))}
        return {"analysis": analysis, "evidence": evidence, "case": case,
                "results": results, "triage": triage}

    @app.get("/api/analyses")
    def analyses():
        return jsonify(db.query(
            "SELECT a.id,a.status,a.progress,a.step,a.started,a.error,e.filename,e.kind,"
            "c.id AS case_id,c.name AS case_name FROM analyses a JOIN evidence e ON e.id=a.evidence_id "
            "JOIN cases c ON c.id=e.case_id ORDER BY a.id DESC"))

    @app.get("/api/analyses/<int:analysis_id>")
    def analysis_detail(analysis_id):
        return jsonify(context(analysis_id))

    @app.post("/api/analyses/<int:analysis_id>/triage")
    def triage(analysis_id):
        ctx = context(analysis_id)
        body = request.get_json(silent=True) or {}
        fid, state = str(body.get("finding_id", "")), str(body.get("status", ""))
        finding = next((f for f in (ctx["results"] or {}).get("findings", []) if f["id"] == fid), None)
        if not finding or state not in reports.TRIAGE:
            abort(400, "Décision invalide.")
        note = str(body.get("note", ""))[:2000]
        db.execute("INSERT OR REPLACE INTO triage VALUES(?,?,?,?,?)", (analysis_id, fid, state, note, now()))
        db.log("Décision sur alerte",
               f"{finding['title']} (PID {finding['pid']}) : {reports.TRIAGE[state]} {note}".strip(),
               ctx["case"]["id"])
        return jsonify(ok=True)

    @app.get("/api/analyses/<int:analysis_id>/report.<fmt>")
    def report(analysis_id, fmt):
        builders = {"pdf": (reports.to_pdf, "application/pdf"), "html": (reports.to_html, "text/html"),
                    "json": (reports.to_json, "application/json"), "csv": (reports.to_csv, "text/csv")}
        if fmt not in builders:
            abort(404, "Format inconnu.")
        ctx = context(analysis_id)
        if ctx["analysis"]["status"] != "done":
            abort(400, "L'analyse n'est pas terminée.")
        build, mime = builders[fmt]
        content = build(ctx)
        db.log("Rapport exporté", f"Analyse #{analysis_id} · {fmt.upper()}", ctx["case"]["id"])
        return Response(content, mimetype=mime, headers={
            "Content-Disposition": f'attachment; filename="MemoryScope_analyse_{analysis_id}.{fmt}"'})

    @app.get("/api/fs")
    def browse():
        """Explorateur de fichiers local (l'application n'écoute que sur 127.0.0.1)."""
        if request.headers.get("X-MemoryScope") != "1":
            abort(403, "Requête refusée.")
        show_all = request.args.get("all") == "1"
        home = Path.home()
        shortcuts = [{"name": "Accueil", "path": str(home)}] + [
            {"name": n, "path": str(home / n)} for n in ("Downloads", "Desktop", "Documents")
            if (home / n).is_dir()]
        raw = request.args.get("path", "").strip()
        if not raw and os.name == "nt":
            drives = [{"name": f"{c}:\\", "path": f"{c}:\\", "dir": True, "size": 0, "recognized": False}
                      for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]
            return jsonify(path="", parent=None, entries=drives, shortcuts=shortcuts, truncated=False)
        path = Path(raw or "/")
        if not path.is_dir():
            abort(400, "Dossier introuvable.")
        path = path.resolve()
        try:
            with os.scandir(path) as scan:
                items = list(scan)
        except OSError:
            abort(400, "Accès refusé à ce dossier.")
        entries = []
        for item in items:
            if item.name.startswith((".", "$")):
                continue
            try:
                is_dir = item.is_dir()
                recognized = (not is_dir) and Path(item.name).suffix.lower() in DUMP_EXTENSIONS
                if not is_dir and not recognized and not show_all:
                    continue
                size = 0 if is_dir else item.stat().st_size
            except OSError:
                continue
            entries.append({"name": item.name, "path": str(path / item.name), "dir": is_dir,
                            "size": size, "recognized": recognized})
        entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
        parent = str(path.parent) if path.parent != path else ("" if os.name == "nt" else None)
        return jsonify(path=str(path), parent=parent, entries=entries[:1500], shortcuts=shortcuts,
                       truncated=len(entries) > 1500)

    @app.get("/api/audit")
    def audit():
        return jsonify(entries=db.query("SELECT * FROM audit ORDER BY id DESC LIMIT 1000"),
                       integrity=db.verify_audit())

    return app
