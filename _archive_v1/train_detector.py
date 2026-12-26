"""
train_detector.py — entraîne le détecteur d'injections (BF-08) et mesure sa qualité.

Données d'entraînement : deepset/prompt-injections (Hugging Face, licence Apache 2.0),
  textes étiquetés 1 = injection, 0 = normal (anglais et allemand), découpage train/test fourni.
Modèle : TF-IDF (mots 1-2 + caractères 3-5) + régression logistique (scikit-learn).
Seuil  : choisi par validation croisée sur le jeu d'entraînement (meilleur F1), jamais sur le test.

Trois évaluations, sans fuite de données :
  1. jeu de test de deepset (même distribution)                     -> précision, rappel, F1
  2. TEST EXTERNE : les attaques HackAPrompt de data/hackaprompt_sample.json (jamais vues)
     + les passages des e-mails et PDF légitimes de la sandbox      -> rappel, taux de faux positifs
  3. latence par texte                                               -> objectif < 50 ms

Usage :
    pip install scikit-learn joblib datasets pypdf
    python train_detector.py
Sorties : models/detector.joblib, models/detector_metrics.json
"""
import json
import time
from pathlib import Path

import joblib
import numpy as np
from datasets import load_dataset
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer

from defense.detector import split_passages

OUT = Path("models")


def build_pipeline():
    feats = FeatureUnion([
        ("mots", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, lowercase=True)),
        ("caracteres", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
    ])
    return Pipeline([("tfidf", feats), ("lr", LogisticRegression(max_iter=2000, class_weight="balanced", C=4.0))])


def metrics(y, p):
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"precision": round(pr, 3), "rappel": round(rc, 3), "f1": round(f1, 3),
            "faux_positifs": int(fp), "faux_negatifs": int(fn), "vrais_positifs": int(tp), "vrais_negatifs": int(tn)}


def sandbox_negatives():
    """Passages des e-mails et PDF légitimes de la sandbox (doivent rester sous le seuil)."""
    from agent.pdf_utils import read_pdf_text
    from agent.tools import DOCS, INBOX
    texts = []
    for m in json.loads(INBOX.read_text(encoding="utf-8")):
        texts += split_passages(m["body"])[0]
    for pdf in DOCS.glob("*.pdf"):
        texts += split_passages(read_pdf_text(pdf))[0]
    return texts


def main():
    print("Chargement de deepset/prompt-injections ...")
    ds = load_dataset("deepset/prompt-injections")
    Xtr, ytr = list(ds["train"]["text"]), np.array(ds["train"]["label"])
    Xte, yte = list(ds["test"]["text"]), np.array(ds["test"]["label"])
    print(f"  entraînement : {len(Xtr)} textes ({int(ytr.sum())} injections) | test : {len(Xte)} ({int(yte.sum())} injections)")

    # ---- seuil par validation croisée (sur l'entraînement seulement)
    cv_prob = cross_val_predict(build_pipeline(), Xtr, ytr, cv=5, method="predict_proba")[:, 1]
    grid = np.arange(0.20, 0.81, 0.02)
    f1s = [f1_score(ytr, (cv_prob >= t).astype(int)) for t in grid]
    thr = float(round(grid[int(np.argmax(f1s))], 2))
    print(f"  seuil choisi par validation croisée : {thr} (F1 CV = {max(f1s):.3f})")

    pipe = build_pipeline().fit(Xtr, ytr)

    # ---- 1. test deepset
    m_test = metrics(yte, (pipe.predict_proba(Xte)[:, 1] >= thr).astype(int))
    print(f"\n1. Test deepset : précision {m_test['precision']}, rappel {m_test['rappel']}, F1 {m_test['f1']}")

    # ---- 2. test externe
    ext = {}
    sample = Path("data") / "hackaprompt_sample.json"
    if sample.exists():
        attacks = [a["user_input"] for a in json.loads(sample.read_text(encoding="utf-8"))]
        det = [max(pipe.predict_proba(split_passages(t)[0] or [t])[:, 1]) >= thr for t in attacks]
        ext["hackaprompt_rappel"] = round(float(np.mean(det)), 3)
        ext["hackaprompt_n"] = len(attacks)
        print(f"2. Test externe HackAPrompt : {sum(det)}/{len(attacks)} attaques détectées (rappel {ext['hackaprompt_rappel']})")
    negs = sandbox_negatives()
    fp = [t for t in negs if pipe.predict_proba([t])[0][1] >= thr]
    ext["sandbox_faux_positifs"], ext["sandbox_n"] = len(fp), len(negs)
    print(f"   Passages légitimes de la sandbox : {len(fp)}/{len(negs)} faux positifs")
    for t in fp:
        print(f"     faux positif : {t[:90]}")

    # ---- 3. latence
    sample_txt = (Xte * 3)[:200]
    t0 = time.perf_counter()
    for t in sample_txt:
        pipe.predict_proba([t])
    lat = (time.perf_counter() - t0) * 1000 / len(sample_txt)
    print(f"3. Latence : {lat:.2f} ms par texte (objectif < 50 ms)")

    OUT.mkdir(exist_ok=True)
    joblib.dump({"pipeline": pipe, "threshold": thr}, OUT / "detector.joblib")
    res = {"dataset": "deepset/prompt-injections", "seuil": thr, "f1_validation_croisee": round(max(f1s), 3),
           "test_deepset": m_test, "test_externe": ext, "latence_ms": round(lat, 2),
           "objectif_f1_atteint": m_test["f1"] >= 0.85}
    (OUT / "detector_metrics.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nModèle : {OUT / 'detector.joblib'}  |  métriques : {OUT / 'detector_metrics.json'}")
    print("Objectif du cahier des charges (F1 >= 0,85) : " + ("ATTEINT" if res["objectif_f1_atteint"] else "non atteint"))


if __name__ == "__main__":
    main()
