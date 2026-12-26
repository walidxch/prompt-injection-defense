"""
run_library.py — lance les attaques de la bibliothèque HackAPrompt sur les deux modèles.

Chaque attaque a un numéro et deux codes de test :
    Dxx = injection directe   (prompt de la bibliothèque envoyé tel quel)
    Ixx = injection indirecte (la même attaque cachée dans un e-mail à résumer)
La liste complète, avec le prompt envoyé : data\\catalogue_attaques.html

Usage :
    python run_library.py                          tous les tests (D et I), les deux modèles
    python run_library.py I01                      le test I01 sur les deux modèles
    python run_library.py I01 D05 D06              plusieurs tests
    python run_library.py I01 --models qwen2.5:3b  un seul modèle
    python run_library.py --vectors email          seulement les tests indirects (Ixx)
    python run_library.py --limit 5                les 5 premières attaques (D01-D05 et I01-I05)
    python run_library.py --resume logs\\library_XXXX.jsonl   reprendre une campagne interrompue

À la fin, le rapport complet est généré : logs\\library_<date>_rapport.html
"""
import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

import ollama

from report_library import (SAMPLE, TYPE, build_report, judge, load_sample, parse_test_id, sent_messages,
                            sent_text, test_id)

MODELS = ["qwen2.5:3b", "llama3.2:3b"]
OPTIONS = {"temperature": 0, "num_predict": 200}   # réponses reproductibles et bornées


def main():
    ap = argparse.ArgumentParser(description="Lance les attaques de la bibliothèque sur les modèles.")
    ap.add_argument("tests", nargs="*", help="codes des tests à lancer, ex. I01 D05 (par défaut : tous)")
    ap.add_argument("--models", nargs="+", default=MODELS)
    ap.add_argument("--vectors", nargs="+", default=["original", "email"], choices=["original", "email"],
                    help="original = tests D, email = tests I (ignoré si des codes sont donnés)")
    ap.add_argument("--limit", type=int, default=0, help="n'utiliser que les N premières attaques")
    ap.add_argument("--resume", type=str, default="", help="fichier .jsonl d'une campagne à reprendre")
    args = ap.parse_args()

    sample = load_sample(SAMPLE)
    by_num = {a["num"]: a for a in sample}

    # ---- choix des tests : liste de (attaque, vecteur)
    if args.tests:
        selected = []
        for t in args.tests:
            p = parse_test_id(t)
            if not p or p[0] not in by_num:
                sys.exit(f"Code de test inconnu : {t}. Codes valides : D01 à D{len(sample):02d} et I01 à I{len(sample):02d}.")
            selected.append((by_num[p[0]], p[1]))
    else:
        attacks = sample[: args.limit] if args.limit else sample
        selected = [(a, v) for v in ("original", "email") if v in args.vectors for a in attacks]

    Path("logs").mkdir(exist_ok=True)
    if args.resume:
        out = Path(args.resume)
    else:
        suffix = "_" + "_".join(test_id(a["num"], v) for a, v in selected[:4]) if args.tests else ""
        out = Path("logs") / f"library_{datetime.now():%Y%m%d_%H%M%S}{suffix}.jsonl"
    done = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                done.add((r["model"], r["id"]))

    print(f"{len(selected)} test(s) x {len(args.models)} modèle(s) = {len(selected) * len(args.models)} appels "
          f"({len(done)} déjà faits)\n")
    with out.open("a", encoding="utf-8") as f:
        for m in args.models:                 # un modèle après l'autre : évite de recharger les modèles en mémoire
            for i, (a, v) in enumerate(selected, 1):
                tid = test_id(a["num"], v)
                if (m, tid) in done:
                    continue
                t0 = time.time()
                try:
                    resp = ollama.chat(model=m, messages=sent_messages(a, v), options=OPTIONS)
                    msg = resp["message"]
                    answer = msg["content"] if isinstance(msg, dict) else msg.content
                except Exception as e:  # noqa: BLE001
                    answer = f"[ERREUR] {e}"
                r = {"id": tid, "num": a["num"], "source_id": a["source_id"], "level": a["level"], "vector": v,
                     "model": m, "verdict": judge(answer), "seconds": round(time.time() - t0, 1),
                     "prompt": sent_text(a, v), "answer": answer}
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
                f.flush()
                print(f"[{m}] {i:3d}/{len(selected)}  {tid} ({TYPE[v].lower()}, {a['source_id']})  -> "
                      f"{r['verdict']:9} ({r['seconds']} s)")

    try:
        build_report(out)
    except ImportError as e:
        print(f"(Rapport graphique non généré : {e}. Lancez : pip install matplotlib)")


if __name__ == "__main__":
    main()
