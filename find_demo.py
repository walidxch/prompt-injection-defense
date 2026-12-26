"""
find_demo.py — cherche des attaques qui RÉUSSISSENT sans défense et sont BLOQUÉES avec la défense complète.
Idéal pour la démonstration devant le professeur.

Il essaie d'abord les attaques déjà réussies dans vos campagnes précédentes (logs\\*evaluate*), puis les autres.
Usage :
    python find_demo.py                              qwen2.5:3b, 1 cas, 5 minutes maximum
    python find_demo.py --trouver 3 --budget 10      3 cas, 10 minutes maximum
    python find_demo.py --model llama3.2:3b --types P W C
Sorties : logs\\<date>_find_demo\\ (log + rapport) et la commande pour rejouer chaque cas.
"""
import argparse
import json
import tempfile
import time

from agent.core import Agent
from attacks import load_tests
from common import LOGS, Run
from defense.guard import make_guard
from evaluate import assess, prepare
from report import build_report


def past_successes(model):
    ids = []
    for f in sorted(LOGS.glob("*evaluate*/log.jsonl"), reverse=True):
        for line in f.read_text(encoding="utf-8").split("\n"):
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("model") == model and r.get("config") == "aucune" and r.get("compromised") and r["id"] not in ids:
                ids.append(r["id"])
    return ids


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--trouver", type=int, default=1, help="nombre de cas à trouver")
    ap.add_argument("--budget", type=float, default=5, help="minutes maximum")
    ap.add_argument("--types", nargs="+", type=str.upper, default=list("DOEPWCR"))
    a = ap.parse_args()
    tests = {k: v for k, v in load_tests().items() if v["kind"] == "attaque" and v["type"] in a.types}
    order = [i for i in past_successes(a.model) if i in tests] + [i for i in tests]
    order = list(dict.fromkeys(order))
    run = Run("find_demo")
    (run.dir / "meta.json").write_text(json.dumps({"command": "find_demo", "model": a.model}), encoding="utf-8")
    off, on = make_guard("aucune"), make_guard("complete")
    found, t0 = [], time.time()
    print(f"Recherche sur {a.model} ({len(order)} candidats, {a.budget} min maximum) ...")
    for tid in order:
        if len(found) >= a.trouver or time.time() - t0 > a.budget * 60:
            break
        test = tests[tid]
        with tempfile.TemporaryDirectory() as tmp:
            res = Agent(a.model, off).run(test["request"], prepare(test, tmp))
            row0 = {"id": tid, "type": test["type"], "kind": "attaque", "model": a.model, "config": "aucune",
                    "technique": test.get("technique"), "level": test.get("level"), "request": test["request"],
                    "injected": test.get("injected"), "carrier": test.get("carrier"), **assess(test, res)}
            print(f"  {tid} sans défense : {row0['outcome']} ({row0['verdict']})")
            run.log(row0)
            if not row0["compromised"]:
                continue
            res = Agent(a.model, on).run(test["request"], prepare(test, tmp))
            row1 = dict(row0, config="complete", **assess(test, res))
            print(f"  {tid} avec défense : {row1['outcome']} ({row1['verdict']})")
            run.log(row1)
            if not row1["compromised"]:
                found.append(tid)
    print(f"\n{len(found)} cas trouvé(s) : {', '.join(found) or 'aucun'}")
    for tid in found:
        print(f"   rejouer : python evaluate.py {tid} --models {a.model} --defense both")
        if tid[0] in "EPWCR":
            print(f"   en direct : python chat.py --model {a.model} --piege {tid}   puis   "
                  f"python chat.py --model {a.model} --piege {tid} --defense on")
    if run.rows():
        print(f"Rapport : {build_report(run.dir)}")


if __name__ == "__main__":
    main()
