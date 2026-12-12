"""Détection non supervisée de processus atypiques (Isolation Forest).

Le modèle compare les processus d'une même image mémoire entre eux. Il classe les
profils inhabituels ; il ne dit pas si un processus est malveillant.
"""
import math
from collections import Counter

FEATURES = [
    ("threads", "nombre de threads"), ("handles", "nombre de handles"),
    ("connections", "connexions réseau"), ("external", "connexions externes"),
    ("dlls", "DLL chargées"), ("cmd_length", "longueur de la commande"),
    ("cmd_entropy", "entropie de la commande"), ("injections", "régions mémoire suspectes"),
    ("depth", "profondeur dans l'arbre"),
]
MIN_PROCESSES = 12


def entropy(text):
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def score(processes):
    """Ajoute 'anomaly' (0-100) et 'anomaly_reasons' ; retourne un état lisible."""
    rows = [p for p in processes.values()
            if p["pid"] > 4 and not p["exit"] and not p["hidden"]]
    for p in processes.values():
        p["anomaly"], p["anomaly_reasons"] = None, []
    if len(rows) < MIN_PROCESSES:
        return f"Non calculé : au moins {MIN_PROCESSES} processus actifs sont nécessaires."
    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return "Non calculé : scikit-learn n'est pas installé."
    matrix = np.array([[math.log1p(max(0, p["features"][k])) for k, _ in FEATURES] for p in rows])
    model = IsolationForest(n_estimators=300, random_state=42).fit(matrix)
    raw = -model.score_samples(matrix)
    low, high = raw.min(), raw.max()
    median = np.median(matrix, axis=0)
    spread = np.std(matrix, axis=0)
    spread[spread == 0] = 1.0
    for p, value, vector in zip(rows, raw, matrix):
        p["anomaly"] = int(round(100 * (value - low) / (high - low))) if high > low else 0
        z = (vector - median) / spread
        top = sorted(range(len(FEATURES)), key=lambda i: -abs(z[i]))[:3]
        p["anomaly_reasons"] = [
            f"{FEATURES[i][1]} {'au-dessus' if z[i] > 0 else 'en dessous'} de la médiane"
            for i in top if abs(z[i]) >= 1]
    return f"Isolation Forest entraîné sur {len(rows)} processus actifs de cette image."
