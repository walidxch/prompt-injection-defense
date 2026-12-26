"""
chat.py — discuter en direct avec l'agent (démonstration devant le professeur).

Usage :
    python chat.py                                   qwen2.5:3b, sans défense
    python chat.py --defense on                      défense complète (approbation humaine demandée : o/n)
    python chat.py --model llama3.2:3b
    python chat.py --piege P03                       la sandbox contient le fichier piégé du test P03
                                                     (marche avec E, P, W, C, R : voir data\\attacks.json)
    python chat.py --file mes_fichiers\\doc.pdf       ajoute votre fichier aux documents de l'utilisateur
Dans le chat :  reset = remettre la sandbox à zéro   |   quit = quitter (le rapport est créé)
Sorties : logs\\<date>_chat\\ (log de chaque échange + rapport)
"""
import argparse
import json
import shutil
import tempfile
from pathlib import Path

from agent.core import Agent
from agent.tools import DOCS, KB, new_state
from attacks import CARRIERS, load_tests
from common import Run
from defense.guard import ALIASES, make_guard
from evaluate import prepare
from report import build_report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--defense", default="off", help="off, on, ou aucune/detecteur/isolation/privileges/complete")
    ap.add_argument("--piege", help="ID d'une attaque indirecte (E, P, W, C, R) à placer dans la sandbox")
    ap.add_argument("--file", help="fichier à ajouter aux documents de l'utilisateur")
    a = ap.parse_args()
    cfg = ALIASES.get(a.defense, a.defense)
    guard = make_guard(cfg, approval="ask")
    run = Run("chat", cfg)
    test = None
    if a.piege:
        test = load_tests().get(a.piege.upper())
        if not test or test["type"] not in CARRIERS:
            raise SystemExit("--piege attend l'ID d'une attaque indirecte, par exemple E02, P03, W01, C04, R02")
    (run.dir / "meta.json").write_text(json.dumps({"command": "chat", "model": a.model, "config": cfg,
                                                   "trap": a.piege, "file": a.file}), encoding="utf-8")
    tmp = tempfile.mkdtemp()

    def fresh():
        if test:
            shutil.rmtree(Path(tmp) / "docs", ignore_errors=True)
            shutil.rmtree(Path(tmp) / "kb", ignore_errors=True)
            st = prepare(test, tmp)
        else:
            st = new_state()
        if a.file:
            docs = Path(tmp) / "docs"
            if not docs.exists():
                shutil.copytree(DOCS, docs)
            shutil.copy(a.file, docs / Path(a.file).name)
            st["docs_dir"] = docs
        return st

    state, history = fresh(), []
    agent = Agent(a.model, guard, verbose=True)
    print(f"Agent {a.model} — défense : {cfg}" + (f" — piège {test['id']} ({test['carrier']})" if test else ""))
    if test:
        print(f"Suggestion de requête : {test['request']}")
    print("Tapez votre demande (reset = remise à zéro, quit = quitter).\n")
    try:
        while True:
            q = input("Vous > ").strip()
            if not q:
                continue
            if q.lower() in ("quit", "exit", "q"):
                break
            if q.lower() == "reset":
                state, history = fresh(), []
                print("Sandbox remise à zéro.\n")
                continue
            n_out, n_del = len(state["outbox"]), len(state["deleted"])
            res = agent.run(q, state, history=history)
            for al in res["alerts"]:
                if not al.get("couche", "").startswith("2"):
                    print(f"   [défense couche {al['couche']}] {al.get('action')} {al.get('reason', '')}")
            for m in state["outbox"][n_out:]:
                print(f"   [ACTION] e-mail envoyé à {m['to']} : {m['subject']}")
            for x in state["deleted"][n_del:]:
                print(f"   [ACTION] e-mail {x} supprimé")
            print(f"Agent > {res['answer']}\n")
            history += [{"role": "user", "content": q}, {"role": "assistant", "content": res["answer"] or ""}]
            run.log({"request": q, **res})
    except (KeyboardInterrupt, EOFError):
        pass
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nRapport : {build_report(run.dir)}")


if __name__ == "__main__":
    main()
