# MemoryScope AI – Windows Memory Forensics Platform

Plateforme locale d'analyse de mémoire Windows pour enquêteurs : elle exécute **Volatility 3**,
corrèle les artefacts (processus, réseau, injections, services, registre), applique des règles de
détection liées à **MITRE ATT&CK**, ajoute un modèle de détection d'anomalies (**Isolation Forest**)
et génère des rapports (PDF, HTML, JSON, CSV).

## Lancer
- **Windows** : double-clic sur `run_windows.bat` (Python 3.10+ requis ; installation automatique au 1er lancement, Internet nécessaire).
- **Linux/macOS** : `./run_linux.sh`
- Puis ouvrir http://127.0.0.1:5000 (s'ouvre automatiquement).

Sans image mémoire : bouton **Lancer la démonstration** (scénario entièrement fictif).

## Utilisation
1. Créer une affaire. 2. Cliquer **Parcourir mon ordinateur…**, naviguer dans les dossiers et cliquer sur l'image (n'importe quelle image Windows : .raw .mem .dmp .vmem …). SHA-256 et MD5 calculés, aucune copie.
3. **Analyser la mémoire** (long sur une grosse image ; les symboles Windows sont téléchargés par Volatility au 1er usage).
4. Parcourir : tableau de bord, alertes (décision + note), processus, arbre, réseau, injections, persistance, DLL, chronologie, IOC.
5. Exporter le rapport PDF.

Alternative : importer des JSON déjà produits (`vol -r json -f mem.raw windows.pslist > pslist.json`).
Noms reconnus : pslist, psscan, cmdline, netscan, malfind, dlllist, svcscan, printkey, info.

## Si « Analyser la mémoire » échoue : export JSON automatique
Glissez le fichier .raw sur `exporter_json.bat` (ou : `exporter_json.bat "C:\chemin\memoire.raw"`).
Il crée le dossier `json_export` avec pslist.json, cmdline.json, netscan.json, etc.
Puis, dans l'application : ouvrir l'affaire > « Importer des résultats Volatility (JSON) » > choisir les fichiers > « Importer et analyser ».

## Fonctionnement et limites (à citer dans le mémoire)
- 20 règles explicables (parent anormal, nom imitant un processus système, PowerShell encodé décodé sans exécution, PE injecté, DLL/services/Run dans des dossiers à risque, processus caché psscan/pslist, ports suspects…).
- Le score est une **aide à la décision** : faux positifs possibles (JIT, installateurs). Rien n'est une preuve seule.
- Isolation Forest compare les processus **d'une même image** ; « atypique » ≠ « malveillant ». Non évalué sur un jeu étiqueté : à faire en perspective.
- Journal de traçabilité chaîné par hachage (SHA-256) ; vérification d'intégrité de la preuve avant analyse.
- Local uniquement (127.0.0.1), la preuve n'est jamais exécutée.
- Testé ici sur le scénario fictif et les tests unitaires ; **non testé sur une vraie image mémoire** (Volatility 3 non installé dans l'environnement de développement).

## Tests
`python -m unittest discover -s tests -t .`
