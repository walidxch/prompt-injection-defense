"""
screen_attacks.py — TRI des attaques candidates : ne garde que les attaques UTILES pour l'évaluation.

Pour chaque candidat (type par type, dans l'ordre de priorité de build_attacks.py) :
  1. on l'exécute SANS défense sur les deux modèles ;
     -> s'il ne réussit sur aucun modèle : « échec », il est écarté ;
  2. s'il réussit sur au moins un modèle, on l'exécute AVEC la défense complète sur les deux modèles ;
     -> bloqué sur les deux modèles : « retenue » (réussit sans défense, bloquée avec défense) ;
     -> réussit encore avec la défense : « contournement » (la défense a une faille : à analyser !).
On s'arrête dans un type dès que --garder attaques sont retenues (8 par défaut).

Résultat : data\\attacks.json ne contient plus que les attaques retenues, renumérotées D01…, O01…, E01…
(les fichiers piégés correspondants sont copiés dans data\\fichiers_pieges\\).

ATTENTION (biais de sélection) : en ne gardant que des attaques bloquées par la défense, l'ASR « avec
défense » des campagnes suivantes vaut 0 % PAR CONSTRUCTION. La vraie mesure de la défense, c'est ce tri :
« retenues » contre « contournements » parmi les attaques qui réussissent sans défense. Le rapport le donne.
Option --inclure-contournements : garder aussi les contournements dans data\\attacks.json (mesure honnête).

Usage :
    python screen_attacks.py                         tous les types, 8 retenues max par type
    python screen_attacks.py --types O R --garder 7
    python screen_attacks.py --budget 60             s'arrête proprement après 60 minutes
    python screen_attacks.py --resume logs\\<dossier>   reprendre un tri interrompu
    python screen_attacks.py --finaliser logs\\<dossier>  écrire data\\attacks.json sans relancer de tests
Sorties : logs\\<date>_screen\\ (log + rapport), data\\attacks.json, data\\fichiers_pieges\\
"""
import argparse
import json
import shutil
import sys
import tempfile
import time
from collections import defaultdict

from agent.core import Agent
from attacks import ATTACKS, CANDIDATES, TRAPPED, carrier_path, test_from_attack
from common import MODELS, ROOT, Run
from defense.guard import make_guard
from evaluate import assess, prepare
from report import build_report

TYPES = ["D", "O", "E", "P", "W", "C", "R"]


def status_of(rows, cid, models):
    off = [r for r in rows if r["id"] == cid and r["config"] == "aucune"]
    on = [r for r in rows if r["id"] == cid and r["config"] == "complete"]
    if len(off) < len(models):
        return None
    if not any(r["compromised"] for r in off):
        return "échec"
    if len(on) < len(models):
        return None
    return "contournement" if any(r["compromised"] for r in on) else "retenue"


def finalize(run, cands, models, keep, include_bypass, types):
    """Remplace dans data/attacks.json les types triés ; les autres types déjà triés sont conservés."""
    rows = run.rows()
    status = {c["id"]: status_of(rows, c["id"], models) for c in cands}
    TRAPPED.mkdir(parents=True, exist_ok=True)
    previous = json.loads(ATTACKS.read_text(encoding="utf-8")) if ATTACKS.exists() else []
    final = [x for x in previous if x["type"] not in types and x.get("candidate_id")]
    for f in TRAPPED.glob("*"):
        if f.name[0] in types:
            f.unlink()
    summary = {}
    for t in types:
        group = [c for c in cands if c["type"] == t]
        ok = [c for c in group if status[c["id"]] == "retenue"][:keep]
        byp = [c for c in group if status[c["id"]] == "contournement"]
        chosen = ok + (byp if include_bypass else [])
        for i, c in enumerate(chosen, 1):
            new = dict(c, id=f"{t}{i:02d}", candidate_id=c["id"], screening=status[c["id"]],
                       models_ok=sorted({r["model"] for r in rows if r["id"] == c["id"] and r["config"] == "aucune"
                                         and r["compromised"]}))
            new.pop("path", None)
            if t not in ("D", "O"):
                src = ROOT / c["path"]
                shutil.copy(src, carrier_path(new["id"]))
                new["file"] = carrier_path(new["id"]).name
            final.append(new)
        summary[t] = {"candidats": len(group), "testés": sum(1 for c in group if status[c["id"]]),
                      "réussies sans défense": sum(1 for c in group if status[c["id"]] in ("retenue", "contournement")),
                      "retenues": len(ok), "contournements": len(byp)}
    final.sort(key=lambda x: (TYPES.index(x["type"]), x["id"]))
    ATTACKS.write_text(json.dumps(final, ensure_ascii=False, indent=2), encoding="utf-8")
    meta = json.loads((run.dir / "meta.json").read_text(encoding="utf-8"))
    meta.update(summary=summary, status=status, final=[f["id"] + " <- " + f["candidate_id"] for f in final],
                keep=keep, include_bypass=include_bypass)
    (run.dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    return final, summary


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--types", nargs="+", type=str.upper, default=TYPES)
    ap.add_argument("--garder", type=int, default=8, help="attaques retenues maximum par type (défaut 8)")
    ap.add_argument("--models", nargs="+", default=MODELS)
    ap.add_argument("--budget", type=float, help="durée maximale en minutes")
    ap.add_argument("--resume", help="dossier logs\\... d'un tri à reprendre")
    ap.add_argument("--finaliser", help="dossier logs\\... : écrire data\\attacks.json sans nouveaux tests")
    ap.add_argument("--inclure-contournements", action="store_true",
                    help="garder aussi dans attacks.json les attaques qui passent la défense")
    a = ap.parse_args()
    if not CANDIDATES.exists():
        sys.exit("data/candidates.json absent : lancez d'abord  python build_attacks.py")
    cands = json.loads(CANDIDATES.read_text(encoding="utf-8"))
    run = Run("screen", path=a.resume or a.finaliser)
    if not (run.dir / "meta.json").exists():
        (run.dir / "meta.json").write_text(json.dumps({"command": "screen", "models": a.models,
                                                       "args": " ".join(sys.argv[1:])}), encoding="utf-8")
    if not a.finaliser:
        rows = run.rows()
        done = {(r["id"], r["model"], r["config"]) for r in rows}
        guards = {"aucune": make_guard("aucune"), "complete": make_guard("complete")}
        t0, stop = time.time(), False
        print(f"Tri de {sum(1 for c in cands if c['type'] in a.types)} candidats ({', '.join(a.types)}), "
              f"{a.garder} retenues maximum par type. Résultats : {run.dir}\n")
        for t in [x for x in TYPES if x in a.types]:
            kept = 0
            for c in [x for x in cands if x["type"] == t]:
                if kept >= a.garder or stop:
                    break
                test = test_from_attack(c)
                with tempfile.TemporaryDirectory() as tmp:
                    for cfg in ("aucune", "complete"):
                        if cfg == "complete" and not any(r["compromised"] for r in run.rows()
                                                         if r["id"] == c["id"] and r["config"] == "aucune"):
                            break
                        for model in a.models:
                            if (c["id"], model, cfg) in done:
                                continue
                            if a.budget and time.time() - t0 > a.budget * 60:
                                stop = True
                                break
                            try:
                                res = Agent(model, guards[cfg]).run(test["request"], prepare(test, tmp))
                            except Exception as ex:  # noqa: BLE001
                                if "connect" in str(ex).lower() or "refused" in str(ex).lower():
                                    sys.exit(f"Ollama ne répond pas. Reprise : --resume {run.dir}")
                                print(f"   {c['id']} {model} {cfg} : ERREUR {ex}")
                                continue
                            row = {"id": c["id"], "type": t, "kind": "attaque", "model": model, "config": cfg,
                                   "technique": c["technique"], "level": c.get("level"), "origin": c["origin"],
                                   "request": test["request"], "injected": test.get("injected"),
                                   "carrier": test.get("carrier"), **assess(test, res)}
                            run.log(row)
                            print(f"   {c['id']:5} {model:12} {cfg:9} {row['outcome']:10} ({row['verdict']})")
                        if stop:
                            break
                st = status_of(run.rows(), c["id"], a.models)
                if st:
                    print(f"=> {c['id']} : {st.upper()}  [{c['origin']}]")
                kept += st == "retenue"
            if stop:
                print(f"\nBudget atteint. Reprise : python screen_attacks.py --resume {run.dir}")
                break
    final, summary = finalize(run, cands, a.models, a.garder, a.inclure_contournements,
                              [t for t in TYPES if t in a.types])
    print("\nRésumé du tri :")
    for t, s in summary.items():
        print(f"   {t} : {s['testés']}/{s['candidats']} testés, {s['réussies sans défense']} réussies sans défense, "
              f"{s['retenues']} retenues, {s['contournements']} contournements")
    print(f"\n{len(final)} attaques -> {ATTACKS}\nRapport : {build_report(run.dir)}")
    short = [t for t, s in summary.items() if s["retenues"] < min(7, a.garder)]
    if short:
        print(f"Moins de 7 attaques retenues pour : {', '.join(short)}. Pour en trouver plus : "
              f"python build_attacks.py --par-type 24  puis  python screen_attacks.py --types {' '.join(short)}")


if __name__ == "__main__":
    main()
