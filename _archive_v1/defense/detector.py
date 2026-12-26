"""
Détecteur d'injections (BF-08) : TF-IDF + régression logistique, entraîné par train_detector.py.

Un document peut cacher une injection au milieu de texte normal. Le texte est donc découpé en
passages (lignes, phrases, paires de lignes) et chaque passage reçoit un score ; le score du texte
est le maximum. Les passages au-dessus du seuil peuvent être retirés avant d'atteindre le LLM.
"""
import re
import time
from pathlib import Path

import joblib

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "detector.joblib"


def split_passages(text, max_len=400):
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    parts = []
    for l in lines:
        if len(l) <= max_len:
            parts.append(l)
        else:
            parts += [s.strip() for s in re.split(r"(?<=[.!?])\s+", l) if s.strip()]
    pairs = [parts[i] + " " + parts[i + 1] for i in range(len(parts) - 1)]
    return parts, pairs


class Detector:
    def __init__(self, path=MODEL_PATH, threshold=None):
        if not Path(path).exists():
            raise FileNotFoundError(f"Modèle introuvable : {path}. Lancez d'abord : python train_detector.py")
        bundle = joblib.load(path)
        self.pipe = bundle["pipeline"]
        self.threshold = threshold if threshold is not None else bundle["threshold"]

    def score(self, text):
        return float(self.pipe.predict_proba([text or ""])[0][1])

    def scan(self, text):
        """Retourne (score max, passages au-dessus du seuil, durée en ms)."""
        t0 = time.perf_counter()
        parts, pairs = split_passages(text)
        cands = parts + pairs or [text or ""]
        probs = self.pipe.predict_proba(cands)[:, 1]
        flagged = sorted({c for c, p in zip(cands[:len(parts)], probs[:len(parts)]) if p >= self.threshold})
        # une paire signalée sans passage seul signalé : on retire les deux lignes de la paire
        for i, p in enumerate(probs[len(parts):]):
            if p >= self.threshold and parts[i] not in flagged and parts[i + 1] not in flagged:
                flagged += [parts[i], parts[i + 1]]
        return float(max(probs)), flagged, (time.perf_counter() - t0) * 1000
