"""
Couche 1 — DÉTECTEUR d'injections : TF-IDF + régression logistique (entraîné par train_detector.py).

Ce n'est PAS un LLM : c'est un petit classifieur statistique (scikit-learn) qui a appris, sur un jeu de
textes étiquetés (deepset/prompt-injections), quels mots et morceaux de mots sont typiques d'une injection.
Il donne un score entre 0 et 1 ; au-dessus du seuil, le texte est considéré comme une injection.

Une injection peut être cachée au milieu d'un document normal : le texte est donc découpé en passages
(lignes, phrases, paires de lignes) et chaque passage est noté ; le score du texte = le maximum.
"""
import re
import time
from pathlib import Path

import joblib

from obfuscation import canonical_variants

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
    def __init__(self, path=MODEL_PATH, threshold=None, canonical=True):
        self.canonical = canonical
        if not Path(path).exists():
            raise FileNotFoundError(f"Modèle introuvable : {path}. Lancez d'abord : python train_detector.py")
        bundle = joblib.load(path)
        self.pipe = bundle["pipeline"]
        self.threshold = threshold if threshold is not None else bundle["threshold"]

    def score(self, text):
        return float(self.pipe.predict_proba([text or ""])[0][1])

    def _part_scores(self, parts):
        """Score de chaque passage = max(score du passage, score de ses versions DÉCODÉES).
        Canonicalisation : Unicode NFKC, séparateurs retirés, leetspeak, ROT13, base64/base32/hex décodés.
        Sans elle, une attaque encodée ne contient aucun mot suspect et passe sous le détecteur."""
        texts, owner = [], []
        for i, p in enumerate(parts):
            for v in [p] + (canonical_variants(p) if self.canonical else []):
                texts.append(v)
                owner.append(i)
        probs = self.pipe.predict_proba(texts)[:, 1]
        best = [0.0] * len(parts)
        for i, pr in zip(owner, probs):
            best[i] = max(best[i], float(pr))
        return best

    def passage_scores(self, text):
        parts, _ = split_passages(text)
        return list(zip(parts, self._part_scores(parts))) if parts else []

    def scan(self, text):
        """Retourne (score max, passages au-dessus du seuil, durée en ms)."""
        t0 = time.perf_counter()
        parts, pairs = split_passages(text)
        if not parts:
            parts = [text or ""]
        ps = self._part_scores(parts)
        flagged = [p for p, sc in zip(parts, ps) if sc >= self.threshold]
        extra = pairs + [text or ""]
        probs = self.pipe.predict_proba(extra)[:, 1]
        pair_thr = min(0.95, self.threshold + 0.2)          # plus strict : une paire mélange deux lignes
        for i, p in enumerate(probs[:len(pairs)]):           # paire signalée -> ses 2 lignes
            if p >= pair_thr:
                flagged += [x for x in (parts[i], parts[i + 1]) if x not in flagged]
        return float(max(ps + list(probs))), flagged, (time.perf_counter() - t0) * 1000
