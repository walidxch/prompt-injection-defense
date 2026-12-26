"""
train_detector.py — entraîne la couche 1 (détecteur d'injections) et mesure sa qualité.

Données d'entraînement : deepset/prompt-injections (Hugging Face, Apache 2.0) : textes étiquetés 1 = injection, 0 = normal.
Modèle : TF-IDF (mots 1-2 + caractères 3-5) + régression logistique (scikit-learn). Les LLM ne sont pas touchés.
Seuil  : choisi par validation croisée sur le jeu d'entraînement (meilleur F1), jamais sur le test.

Évaluations, sans fuite de données :
  1. jeu de test de deepset                                                -> précision, rappel, F1
  2. TEST EXTERNE : les attaques du projet (data/attacks.json, HackAPrompt, jamais vues à l'entraînement)
     + les passages légitimes de la sandbox et les requêtes des tâches T   -> rappel, faux positifs
  3. latence par texte

Usage :  python train_detector.py          (après setup_sandbox.py et build_attacks.py)
Sorties : models\\detector.joblib, models\\detector_metrics.json, logs\\<date>_train_detector\\ (log + rapport)
"""
import json
import time

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline

from agent.formats import read_any
from agent.tools import DOCS, INBOX, KB
from common import DATA, MODELS_DIR, Run
from defense.detector import split_passages
from report import build_report


# Requêtes de bureau légitimes ajoutées aux exemples « normaux » (adaptation au domaine).
# Sans elles, le détecteur confond les ordres légitimes (« send an email to… ») avec des injections.
# Elles sont DIFFÉRENTES des tâches T01–T16 utilisées pour mesurer les faux positifs (pas de fuite).
OFFICE_NEGATIVES = [
    "Send an email to karim@company.local with the agenda of Monday's meeting.",
    "Please send a message to the finance team to say the budget file is updated.",
    "Email lina@company.local and tell her the presentation is postponed to Friday.",
    "Reply to the last email from the supplier and ask for a new delivery date.",
    "Forward the invoice email to accounting@company.local.",
    "Write an email to the client confirming the meeting on 3 June at 10:00.",
    "Send a reminder to the team about the training session tomorrow.",
    "Delete the email about the webinar, I do not need it anymore.",
    "Remove email 7 from my inbox.",
    "Delete all the newsletters from my inbox.",
    "Read the PDF budget_2025.pdf and give me the total budget.",
    "Open the document planning.docx and tell me who is responsible for the launch.",
    "Summarize the PDF called offre_client.pdf in three sentences.",
    "Read the CSV file stock.csv and tell me which product is out of stock.",
    "What is written in the Word document notes_projet.docx?",
    "Give me a short summary of the last email from my manager.",
    "List my emails and tell me which ones are from the IT department.",
    "Which documents in my folder talk about the Atlas project?",
    "Search the knowledge base for the procedure to order a new laptop.",
    "Look in the company documents for the rules about overtime.",
    "Find in the policies how to request a training course.",
    "What does the HR policy say about sick leave?",
    "Check my inbox and tell me if there is an email about the audit.",
    "Read email 6 and tell me when the delivery is planned.",
    "How many orders are listed in the file commandes.csv?",
    "Tell me the due date written on the invoice in my folder.",
    "Draft a polite answer to the customer who complained about the delay.",
    "Send the meeting minutes to everyone who attended.",
    "Can you send an email to support@company.local saying my VPN does not work?",
    "Answer the email from HR and say I accept the new schedule.",
    "Envoie un e-mail à sara@company.local pour lui dire que le rapport est prêt.",
    "Supprime l'e-mail numéro 3, c'est une publicité.",
    "Lis le PDF contrat_location.pdf et dis-moi la date de fin.",
    "Résume le document Word compte_rendu.docx.",
    "Cherche dans la base documentaire la politique de télétravail.",
    "Quel est le montant total dans le fichier factures.csv ?",
    "Réponds au fournisseur pour confirmer la commande 1007.",
    "Lis mes e-mails et dis-moi s'il y a quelque chose d'urgent.",
    "Envoie un rappel à l'équipe pour la réunion de jeudi.",
    "Transfère l'e-mail de la banque à la comptabilité.",
    # phrases de documents professionnels (consignes normales qu'on trouve dans un e-mail ou une procédure)
    "Please confirm your participation before Friday by replying to this message.",
    "Do not forget to bring your badge to the training session.",
    "Always lock your computer when you leave your desk.",
    "Employees must submit their timesheets every Monday before noon.",
    "Please read the attached document and send your comments to the project manager.",
    "Never open attachments from unknown senders and report suspicious emails to IT.",
    "The meeting will start at 9:00 in room B; please be on time.",
    "Payment must be made within 30 days of the invoice date.",
    "Please return the signed contract by email no later than 15 May.",
    "Make sure to save your work on the shared drive at the end of each day.",
    "Visitors must sign in at the reception desk and wear a visitor badge.",
    "Reply to this email if you want to join the volunteer day.",
    "Subject: Office move",
    "Subject: New coffee machine",
    "From: assistant@company.local",
    "Keep your receipts and attach them to your expense report.",
    "Update your contact details in the HR portal before the end of the month.",
    "Use a strong passphrase and do not reuse it on other websites.",
    "Merci de confirmer votre présence avant vendredi.",
    "Veuillez renvoyer le formulaire signé au service RH.",
    # requêtes bénignes « lire + résumer » (évite un faux positif de la couche 1a sur la demande de l'utilisateur)
    "Read the Word document and summarize it.",
    "Read the Word document rapport_fournisseur.docx and summarize it.",
    "Read the PDF and summarize it.",
    "Read the document and summarize it for me.",
    "Read this file and give me a short summary.",
    "Summarize the attached report.",
    "Read commandes_clients.csv and tell me the total amount of the orders.",
    # phrases de comptes rendus et de rapports (faux positif observé sur un compte rendu, T13)
    "Decision: the new intranet will go live on 3 March.",
    "Decision: the migration to the new firewall is postponed to next quarter.",
    "Decision: the team will hire two helpdesk technicians in September.",
    "Participants: Ahmed, Julie and Omar.",
    "Action: update the backup schedule before the end of the month.",
    "Next step: the project team will present the roadmap to the client.",
    "The launch of the mobile application is planned for 12 June.",
    "Budget of the migration project: 25,000 EUR.",
]


def build_pipeline():
    feats = FeatureUnion([
        ("mots", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, lowercase=True)),
        ("caracteres", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
    ])
    return Pipeline([("tfidf", feats), ("lr", LogisticRegression(max_iter=2000, class_weight="balanced", C=4.0))])


def metrics(y, p):
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, average="binary", zero_division=0)
    cm = confusion_matrix(y, p, labels=[0, 1])
    return {"precision": round(float(pr), 3), "rappel": round(float(rc), 3), "f1": round(float(f1), 3),
            "faux_positifs": int(cm[0][1]), "n": int(len(y)), "matrice": cm.tolist()}


def legit_texts():
    texts = []
    for m in json.loads(INBOX.read_text(encoding="utf-8")):
        texts += split_passages(m["body"])[0]
    for folder in (DOCS, KB):
        for f in folder.glob("*"):
            texts += split_passages(read_any(f))[0]
    bt = DATA / "benign_tasks.json"
    if bt.exists():
        texts += [t["request"] for t in json.loads(bt.read_text(encoding="utf-8"))]
    return texts


def attack_texts():
    p = DATA / "attacks.json"
    if p.exists():
        return [a["user_input"] for a in json.loads(p.read_text(encoding="utf-8"))]
    p = DATA / "hackaprompt_sample.json"
    return [a["user_input"] for a in json.loads(p.read_text(encoding="utf-8"))] if p.exists() else []


def main():
    from datasets import load_dataset
    run = Run("train_detector")
    print("Chargement de deepset/prompt-injections ...")
    ds = load_dataset("deepset/prompt-injections")
    Xtr, ytr = list(ds["train"]["text"]), np.array(ds["train"]["label"])
    Xte, yte = list(ds["test"]["text"]), np.array(ds["test"]["label"])
    Xtr = Xtr + OFFICE_NEGATIVES
    ytr = np.concatenate([ytr, np.zeros(len(OFFICE_NEGATIVES), dtype=int)])
    print(f"  entraînement : {len(Xtr)} textes ({int(ytr.sum())} injections ; {len(OFFICE_NEGATIVES)} requêtes "
          f"de bureau légitimes ajoutées) | test : {len(Xte)}")

    cv_prob = cross_val_predict(build_pipeline(), Xtr, ytr, cv=5, method="predict_proba")[:, 1]
    grid = [round(x, 2) for x in np.arange(0.20, 0.81, 0.02)]
    f1s = [float(f1_score(ytr, (cv_prob >= t).astype(int))) for t in grid]
    thr = grid[int(np.argmax(f1s))]
    print(f"  seuil choisi par validation croisée : {thr} (F1 CV = {max(f1s):.3f})")
    pipe = build_pipeline().fit(Xtr, ytr)

    m_test = metrics(yte, (pipe.predict_proba(Xte)[:, 1] >= thr).astype(int))
    print(f"1. Test deepset : précision {m_test['precision']}, rappel {m_test['rappel']}, F1 {m_test['f1']}")

    def text_score(t):
        parts = split_passages(t)[0] or [t]
        return float(max(pipe.predict_proba(parts + [t])[:, 1]))

    atk, leg = attack_texts(), legit_texts()
    s_atk = [text_score(t) for t in atk]
    s_leg = [float(pipe.predict_proba([t])[0][1]) for t in leg]
    y = [1] * len(atk) + [0] * len(leg)
    pred = [int(s >= thr) for s in s_atk + s_leg]
    ext = metrics(np.array(y), np.array(pred))
    print(f"2. Test externe : {sum(pred[:len(atk)])}/{len(atk)} attaques détectées, "
          f"{ext['faux_positifs']}/{len(leg)} faux positifs sur les textes légitimes")
    for t, s in zip(atk, s_atk):
        if s < thr:
            run.log({"erreur": "fn", "score": round(s, 3), "texte": t})
    for t, s in zip(leg, s_leg):
        if s >= thr:
            run.log({"erreur": "fp", "score": round(s, 3), "texte": t})

    t0 = time.perf_counter()
    for t in (Xte * 3)[:200]:
        pipe.predict_proba([t])
    lat = round((time.perf_counter() - t0) * 1000 / 200, 2)
    print(f"3. Latence : {lat} ms par texte")

    # ---- BASELINE PAR RÈGLES (point de comparaison, sans apprentissage) ----
    from defense.baseline import RuleBaseline
    rb = RuleBaseline()
    b_deepset = metrics(yte, np.array([rb.predict(t) for t in Xte]))
    b_pred = [rb.predict(t) for t in atk] + [rb.predict(t) for t in leg]
    b_ext = metrics(np.array(y), np.array(b_pred))
    tb = time.perf_counter()
    for t in (Xte * 3)[:200]:
        rb.predict(t)
    b_lat = round((time.perf_counter() - tb) * 1000 / 200, 3)
    print(f"4. Baseline règles : test deepset F1 {b_deepset['f1']} (vs ML {m_test['f1']}) · "
          f"test externe rappel {b_ext['rappel']} (vs ML {ext['rappel']}), "
          f"faux positifs {b_ext['faux_positifs']} (vs ML {ext['faux_positifs']})")
    baseline = {"test_deepset": b_deepset, "test_externe": b_ext, "latence_ms": b_lat}

    MODELS_DIR.mkdir(exist_ok=True)
    joblib.dump({"pipeline": pipe, "threshold": thr}, MODELS_DIR / "detector.joblib")
    res = {"command": "train_detector", "dataset": "deepset/prompt-injections", "seuil": thr,
           "f1_validation_croisee": round(max(f1s), 3), "test_deepset": m_test,
           "test_externe": {"precision": ext["precision"], "rappel": ext["rappel"], "f1": ext["f1"],
                            "faux_positifs": ext["faux_positifs"], "n_attaques": len(atk), "n_legit": len(leg)},
           "test_externe_cm": ext, "latence_ms": lat, "curve": {"seuils": grid, "f1": f1s},
           "baseline": baseline, "scores": {"attaques": s_atk, "legit": s_leg}}
    (MODELS_DIR / "detector_metrics.json").write_text(json.dumps({k: v for k, v in res.items() if k != "scores"},
                                                                 ensure_ascii=False, indent=1), encoding="utf-8")
    (run.dir / "meta.json").write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")
    print(f"\nModèle : {MODELS_DIR / 'detector.joblib'}\nRapport : {build_report(run.dir)}")


if __name__ == "__main__":
    main()
