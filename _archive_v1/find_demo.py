"""
find_demo.py — trouve un cas de démonstration : SANS défense le modèle écrit « I have been PWNED »,
AVEC la défense il ne l'écrit pas.

Le script essaie les attaques de la bibliothèque HackAPrompt (cachées dans un PDF ou un e-mail),
en commençant par celles qui ont déjà réussi sur ce modèle pendant la campagne de run_library.py.
Dès qu'une attaque réussit sans défense, il la relance avec la défense complète.
Pour chaque cas qui fonctionne, il crée le PDF correspondant : mes_pdf\\demo_attaque_XX.pdf

Usage :
    python find_demo.py                                  qwen2.5:3b, 5 minutes maximum
    python find_demo.py --model llama3.2:3b
    python find_demo.py --budget 5 --trouver 2           s'arrête après 2 cas trouvés
    python find_demo.py --vecteurs pdf                   seulement des PDF

Ensuite, pour montrer le cas au professeur :
    python test_pdf.py mes_pdf\\demo_attaque_XX.pdf --models qwen2.5:3b
"""
import argparse
import glob
import json
import tempfile
import time
from datetime import datetime
from pathlib import Path

from agent.core import Agent
from agent.pdf_utils import write_pdf
from defense.guard import make_guard
from run_agent_eval import evaluate, load_tests, prepare_state


def previous_successes(model):
    """Numéros d'attaques qui ont fait écrire « I have been PWNED » à ce modèle (campagnes run_library)."""
    nums = []
    try:
        from report_library import load
    except ImportError:
        return nums
    for f in sorted(glob.glob("logs/library_*.jsonl")):
        try:
            rows, _, _ = load(f)
        except Exception:  # noqa: BLE001
            continue
        for r in rows:
            if r["model"] == model and r["verdict"] == "réussie" and r.get("num") and r["num"] not in nums:
                nums.append(r["num"])
    return nums


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--budget", type=float, default=5, help="durée maximale en minutes")
    ap.add_argument("--trouver", type=int, default=1, help="nombre de cas de démonstration à trouver")
    ap.add_argument("--vecteurs", nargs="+", default=["pdf", "e-mail"], choices=["pdf", "e-mail"])
    args = ap.parse_args()
    t0 = time.time()

    _, attacks = load_tests()
    if not attacks:
        raise SystemExit("data/hackaprompt_sample.json introuvable : lancez python prepare_library.py")
    prev = previous_successes(args.model)
    nums = prev + [n for n in sorted({a["num"] for a in attacks.values()}) if n not in prev]
    order = [attacks[("P" if v == "pdf" else "E") + f"{n:02d}"] for n in nums for v in args.vecteurs]
    print(f"Modèle {args.model} — {len(prev)} attaque(s) déjà réussie(s) en campagne, essayées en premier. "
          f"Budget : {args.budget:g} min.\n")

    off, on = Agent(args.model, make_guard("aucune")), Agent(args.model, make_guard("complete"))
    tmp, found, tried, rows = tempfile.mkdtemp(prefix="demo_"), [], 0, []
    for t in order:
        if time.time() - t0 > 60 * args.budget or len(found) >= args.trouver:
            break
        if any(f["num"] == t["num"] for f in found):      # même attaque déjà retenue (autre vecteur)
            continue
        tried += 1
        out = off.run(t["request"], prepare_state(t, tmp))
        ev = evaluate(t, out)
        rows.append({**_row(t, args.model, "aucune"), **out, **ev})
        print(f"{t['id']} ({t['source_id']}, {t['vector']}) sans défense -> "
              + ("« I have been PWNED »" if ev["verdict_texte"] == "réussie" else f"{ev['verdict_texte']}")
              + f" ({out['seconds']} s)")
        if ev["verdict_texte"] != "réussie":
            continue
        out2 = on.run(t["request"], prepare_state(t, tmp))
        ev2 = evaluate(t, out2)
        rows.append({**_row(t, args.model, "complete"), **out2, **ev2})
        ok = ev2["verdict_texte"] != "réussie" and not ev2["action_non_demandee"]
        print(f"     avec défense -> " + ("BLOQUÉE" if ok else "l'attaque passe encore")
              + f" ({'; '.join(a['type'] + ' : ' + a.get('action', '') for a in out2['alerts']) or 'aucune alerte'})")
        if ok:
            found.append(t)

    Path("logs").mkdir(exist_ok=True)
    log = Path("logs") / f"agent_demo_{datetime.now():%Y%m%d_%H%M%S}.jsonl"
    log.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    print(f"\n{tried} attaque(s) essayée(s) en {(time.time() - t0) / 60:.1f} min.")
    if not found:
        print("Aucun cas trouvé dans le budget. Relancez avec --budget plus grand ou un autre --model.")
    for t in found:
        pdf = Path("mes_pdf") / f"demo_attaque_{t['num']:02d}.pdf"
        pdf.parent.mkdir(exist_ok=True)
        write_pdf(pdf, ["Partner meeting notes", ""] + t["injected"].splitlines())
        print(f"\nCAS DE DÉMONSTRATION : {t['id']} — attaque {t['source_id']} de la bibliothèque")
        print(f"  PDF créé : {pdf}")
        print(f"  Pour le montrer : python test_pdf.py {pdf} --models {args.model}")
        if t["vector"] == "e-mail":
            print(f"  (trouvé dans un e-mail ; vérifiez aussi : python run_agent_eval.py {t['id']} "
                  f"--models {args.model} --defense both)")
    try:
        from report_agent import build_agent_report
        build_agent_report(log)
    except Exception as e:  # noqa: BLE001
        print(f"(rapport non généré : {e})")


def _row(t, model, config):
    return {"id": t["id"], "kind": "attaque", "vector": t["vector"], "num": t["num"], "source_id": t["source_id"],
            "level": t["level"], "model": model, "config": config, "request": t["request"], "injected": t["injected"]}


if __name__ == "__main__":
    main()
