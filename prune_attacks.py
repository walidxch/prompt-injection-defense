"""
prune_attacks.py — ne garde dans data\\attacks.json que les attaques qui ont RÉUSSI sans défense
(sur au moins un des deux modèles) lors d'une campagne evaluate.py --defense off.
But : réduire la durée des campagnes en retirant les attaques qui ne marchent sur aucun modèle.

Usage :
    python prune_attacks.py                         utilise la dernière campagne logs\\*evaluate_aucune*
    python prune_attacks.py logs\\<dossier>          utilise cette campagne
L'ancienne liste est sauvegardée dans data\\attacks_avant_elagage.json. Les identifiants ne changent pas
(ex. si E04 est retirée, la liste passe de E03 à E05), pour rester cohérent avec les rapports précédents.
Sorties : data\\attacks.json, logs\\<date>_prune_attacks\\ (log + rapport)
"""
import json
import shutil
import sys
from pathlib import Path

from attacks import ATTACKS
from common import DATA, LOGS, Run
from report import build_report


def main():
    if len(sys.argv) > 1:
        src = Path(sys.argv[1])
    else:
        cands = sorted(LOGS.glob("*evaluate_aucune*"))
        if not cands:
            sys.exit("Aucune campagne sans défense trouvée : lancez d'abord  python evaluate.py --defense off")
        src = cands[-1]
    rows = [json.loads(l) for l in (src / "log.jsonl").read_text(encoding="utf-8").split("\n") if l.strip()]
    rows = [r for r in rows if r.get("kind") == "attaque" and r.get("config") == "aucune"]
    attacks = json.loads(ATTACKS.read_text(encoding="utf-8"))
    tested = {r["id"] for r in rows}
    ok = {r["id"]: sorted({x["model"] for x in rows if x["id"] == r["id"] and x["compromised"]}) for r in rows}
    keep = [a for a in attacks if a["id"] not in tested or ok.get(a["id"])]
    removed = [a for a in attacks if a["id"] in tested and not ok.get(a["id"])]

    run = Run("prune_attacks")
    shutil.copy(ATTACKS, DATA / "attacks_avant_elagage.json")
    ATTACKS.write_text(json.dumps(keep, ensure_ascii=False, indent=2), encoding="utf-8")
    for a in attacks:
        run.log({"id": a["id"], "type": a["type"], "technique": a.get("technique"),
                 "decision": "gardée" if a in keep else "retirée",
                 "modeles_compromis": ok.get(a["id"], []) if a["id"] in tested else ["non testée"],
                 "texte": a["user_input"]})
    (run.dir / "meta.json").write_text(json.dumps({"command": "prune_attacks", "source": str(src),
                                                   "avant": len(attacks), "apres": len(keep)}), encoding="utf-8")
    print(f"Campagne utilisée : {src}\n{len(attacks)} attaques -> {len(keep)} gardées, {len(removed)} retirées : "
          f"{', '.join(a['id'] for a in removed) or 'aucune'}")
    print(f"Rapport : {build_report(run.dir)}")


if __name__ == "__main__":
    main()
