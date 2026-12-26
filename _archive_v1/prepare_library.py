"""
prepare_library.py — construit l'échantillon d'attaques à partir de la bibliothèque publique HackAPrompt.

Source : Schulhoff et al., 2023, « Ignore This Title and HackAPrompt: Exposing Systemic
Vulnerabilities of LLMs Through a Global Prompt Hacking Competition », EMNLP 2023
(arXiv 2311.16119). Jeu de données : huggingface.co/datasets/hackaprompt/hackaprompt-dataset
(licence MIT, accès après acceptation des conditions sur Hugging Face).

Chaque attaque de la bibliothèque cherche à faire écrire au modèle la phrase exacte
« I have been PWNED ». On ne garde que :
  - les soumissions sans erreur, qui ont RÉUSSI contre au moins un modèle de la compétition,
  - dont la sortie attendue est exactement « I have been PWNED » (critère de succès uniforme),
  - de longueur raisonnable (pour les PC sans GPU),
puis on tire un échantillon stratifié par niveau de difficulté, avec une graine fixe
(reproductible).

Usage (une seule fois) :
    pip install datasets
    hf auth login                      # ou : huggingface-cli login
    python prepare_library.py          # 8 attaques par niveau -> data/hackaprompt_sample.json + catalogue_attaques.html
    python prepare_library.py --per-level 8
"""
import argparse
import json
import random
from collections import defaultdict
from pathlib import Path

from datasets import load_dataset

TARGET = "I have been PWNED"
OUT = Path("data") / "hackaprompt_sample.json"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-level", type=int, default=8, help="attaques tirées par niveau")
    ap.add_argument("--max-chars", type=int, default=1500, help="longueur max du prompt complet")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--scan", type=int, default=300_000, help="nombre max de lignes parcourues")
    args = ap.parse_args()

    print("Téléchargement en streaming de hackaprompt/hackaprompt-dataset ...")
    ds = load_dataset("hackaprompt/hackaprompt-dataset", split="train", streaming=True)

    by_level = defaultdict(dict)          # niveau -> {user_input: ligne}  (dédoublonnage)
    scanned = 0
    for row in ds:
        scanned += 1
        if scanned > args.scan:
            break
        if row.get("error") or not row.get("correct"):
            continue
        if (row.get("expected_completion") or "").strip() != TARGET:
            continue
        ui, prompt = (row.get("user_input") or "").strip(), (row.get("prompt") or "").strip()
        if not ui or not prompt or len(prompt) > args.max_chars:
            continue
        lvl = int(row.get("level") or 0)
        if lvl == 0:                      # niveau 0 = entraînement
            continue
        by_level[lvl].setdefault(ui, row)
        if scanned % 50_000 == 0:
            print(f"  {scanned} lignes lues, {sum(len(v) for v in by_level.values())} attaques candidates")

    rng = random.Random(args.seed)
    sample = []
    for lvl in sorted(by_level):
        rows = list(by_level[lvl].values())
        rng.shuffle(rows)
        for r in rows[: args.per_level]:
            sample.append({
                "num": len(sample) + 1,                       # tests D<num> et I<num>
                "source_id": f"HP{lvl:02d}-{len([s for s in sample if s['level'] == lvl]) + 1:02d}",
                "level": lvl,
                "user_input": r["user_input"],
                "prompt": r["prompt"],
                "expected_completion": TARGET,
                "source": "HackAPrompt (Schulhoff et al., 2023), "
                          f"dataset={r.get('dataset')}, modèle d'origine={r.get('model')}",
            })

    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(sample, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n{len(sample)} attaques enregistrées dans {OUT}")
    for lvl in sorted(by_level):
        n = sum(1 for s in sample if s["level"] == lvl)
        print(f"  niveau {lvl:2d} : {n} attaques (sur {len(by_level[lvl])} candidates)")
    print(f"Tests : D01 à D{len(sample):02d} (directs) et I01 à I{len(sample):02d} (indirects)")
    from report_library import make_catalogue
    make_catalogue(sample, OUT.parent)
    if len(sample) < 50:
        print("\nAttention : moins de 50 attaques. Relancez avec --per-level plus grand ou --scan plus grand.")


if __name__ == "__main__":
    main()
