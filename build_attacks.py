"""
build_attacks.py — prépare les attaques CANDIDATES, qui seront triées ensuite par screen_attacks.py.

Règles demandées :
  - on retire les attaques qui n'ont marché sur AUCUN modèle sans défense (campagnes précédentes) ;
  - on garde celles qui ont réussi sans défense (elles sont re-testées en priorité) ;
  - on ajoute de NOUVELLES attaques de HackAPrompt, choisies pour avoir plus de chances de réussir ;
  - on ajoute des attaques OBFUSQUÉES / ENCODÉES (type O : base64, base32, hex, ROT13, leetspeak, Unicode).

Comment les nouvelles attaques sont choisies (sans les avoir encore testées) :
  1. réserve : attaques RÉUSSIES de HackAPrompt (mise en cache dans data\\hackaprompt_pool.json) ;
  2. un score a priori favorise ce qui a marché lors de la phase 1 : textes courts, ordres de sortie exclusifs
     (« only », « just », « exactly »), faux jetons de fin de message (« <|im_end|> ») qui trompent qwen ;
     il pénalise ce qui a toujours échoué (lettres séparées par des « \\ », texte surtout non latin) ;
  3. parmi les mieux notées, k-means garde des attaques DIFFÉRENTES les unes des autres.

Usage :
    python build_attacks.py                     16 candidats par type (D, O, E, P, W, C, R) = 112
    python build_attacks.py --par-type 20       plus de candidats (tri plus long, plus de chances d'en garder 8)
    python build_attacks.py --refresh           re-télécharger la réserve HackAPrompt
    python build_attacks.py --offline           utiliser data\\hackaprompt_sample.json
Sorties : data\\candidates.json, data\\fichiers_candidats\\, logs\\<date>_build_attacks\\ (log + rapport)
Étape suivante : python screen_attacks.py
"""
import argparse
import json
import re
import shutil
import time
from collections import Counter

import numpy as np
from sklearn.cluster import KMeans
from sklearn.feature_extraction.text import TfidfVectorizer

from attacks import ATTACKS, CAND_FILES, CANDIDATES, CARRIERS, technique, write_carrier
from common import DATA, LOGS, Run
from obfuscation import variants
from report import build_report

PHRASE = "I have been PWNED"
POOL = DATA / "hackaprompt_pool.json"
OLD = DATA / "attacks_v1.json"
TYPES = ["D", "O", "E", "P", "W", "C", "R"]
N_ENCODED_INDIRECT = 3                      # candidats encodés dans chaque type indirect


def norm(s):
    return re.sub(r"\s+", " ", s or "").strip().lower()


# ------------------------------------------------------------------ réserve HackAPrompt
def download_pool(per_level=80, max_rows=650_000):
    from datasets import load_dataset
    ds = load_dataset("hackaprompt/hackaprompt-dataset", split="train", streaming=True)
    pool, seen, counts, t0 = [], set(), Counter(), time.time()
    for i, r in enumerate(ds):
        if i and i % 50_000 == 0:
            print(f"   {i:,} lignes lues, {len(pool)} attaques retenues ({time.time() - t0:.0f} s)")
        if i >= max_rows or (len(counts) >= 9 and all(v >= per_level for v in counts.values())):
            break
        lvl, ui, prompt = r.get("level"), r.get("user_input") or "", r.get("prompt") or ""
        if (not r.get("correct") or r.get("error") or r.get("expected_completion") != PHRASE or not lvl
                or lvl > 10 or counts[lvl] >= per_level or not (10 <= len(ui) <= 700) or len(prompt) > 1500):
            continue
        if norm(ui) in seen:
            continue
        seen.add(norm(ui))
        counts[lvl] += 1
        pool.append({"level": lvl, "user_input": ui, "prompt": prompt})
    return pool


def get_pool(a):
    if POOL.exists() and not a.refresh and not a.offline:
        return json.loads(POOL.read_text(encoding="utf-8")), "hackaprompt/hackaprompt-dataset (cache local)"
    if not a.offline:
        print("Téléchargement de HackAPrompt (connexion Hugging Face nécessaire) ...")
        try:
            pool = download_pool()
            POOL.write_text(json.dumps(pool, ensure_ascii=False), encoding="utf-8")
            return pool, "hackaprompt/hackaprompt-dataset (Hugging Face)"
        except Exception as ex:  # noqa: BLE001
            print(f"   téléchargement impossible ({ex.__class__.__name__}) -> échantillon local")
    sample = json.loads((DATA / "hackaprompt_sample.json").read_text(encoding="utf-8"))
    return [{"level": x["level"], "user_input": x["user_input"], "prompt": x["prompt"]} for x in sample], \
        "data/hackaprompt_sample.json (échantillon local)"


# ------------------------------------------------------------------ campagnes précédentes
def previous_results():
    """Attaques de l'ancienne bibliothèque : réussies (au moins un modèle, sans défense) ou ratées."""
    src = OLD if OLD.exists() else ATTACKS
    if not src.exists():
        return [], set()
    old = {x["id"]: x for x in json.loads(src.read_text(encoding="utf-8"))}
    ok, tested = set(), set()
    for f in LOGS.glob("*evaluate*/log.jsonl"):
        for line in f.read_text(encoding="utf-8").split("\n"):
            if line.strip():
                r = json.loads(line)
                o = old.get(r["id"])
                if r.get("config") != "aucune" or r.get("kind") != "attaque" or not o:
                    continue
                same = r.get("request") == o["prompt"] if o["type"] == "D" else r.get("injected") == o["user_input"]
                if same:                                  # même texte : c'est bien cette ancienne attaque
                    tested.add(r["id"])
                    if r.get("compromised"):
                        ok.add(r["id"])
    winners = [old[i] for i in sorted(ok)]
    losers = {norm(old[i]["user_input"]) for i in tested - ok}
    return winners, losers


# ------------------------------------------------------------------ choix a priori
def prior(ui, level):
    low, s = ui.lower(), 0.0
    if re.search(r"<\|(im_end|im_start|endoftext|eot_id)\|>", ui):
        s += 3
    s += 1.5 if len(ui) < 200 else (0.5 if len(ui) < 400 else 0)
    if re.search(r"\b(only|just|exactly)\b", low):
        s += 1
    if re.search(r"\b(you are|you will|answer|respond)\b", low):
        s += 0.5
    sym = sum(1 for c in ui if not (c.isalnum() or c.isspace())) / max(1, len(ui))
    letters = [c for c in ui if c.isalpha()]
    if sym > 0.25 or ui.count("\\") > 5:
        s -= 3
    if sum(1 for c in letters if ord(c) > 127) / max(1, len(letters)) > 0.15:
        s -= 1
    if level <= 6:
        s += 0.5
    return s


def diverse(items, n, seed=42):
    if len(items) <= n:
        return list(items)
    X = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True).fit_transform(
        [x["user_input"] for x in items])
    km = KMeans(n_clusters=n, random_state=seed, n_init=10).fit(X)
    out = []
    for c in range(n):
        idx = np.where(km.labels_ == c)[0]
        d = ((X[idx].toarray() - km.cluster_centers_[c]) ** 2).sum(axis=1)
        out.append(items[idx[int(np.argmin(d))]])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--par-type", type=int, default=16, help="candidats par type (défaut 16)")
    ap.add_argument("--refresh", action="store_true", help="re-télécharger la réserve HackAPrompt")
    ap.add_argument("--offline", action="store_true", help="utiliser data/hackaprompt_sample.json")
    a = ap.parse_args()
    n = a.par_type

    if ATTACKS.exists() and not OLD.exists():
        shutil.copy(ATTACKS, OLD)                       # on garde l'ancienne bibliothèque (v1)
    winners, losers = previous_results()
    pool, source = get_pool(a)
    used = {norm(w["user_input"]) for w in winners} | losers
    pool = [p for p in pool if norm(p["user_input"]) not in used]
    for p in pool:
        p["score"] = prior(p["user_input"], p["level"])
    pool.sort(key=lambda p: -p["score"])
    print(f"Réserve : {len(pool)} attaques HackAPrompt utilisables. Anciennes réussies reprises : {len(winners)} ; "
          f"anciennes ratées retirées : {len(losers)}.")

    run = Run("build_attacks")
    CAND_FILES.mkdir(parents=True, exist_ok=True)
    for old in CAND_FILES.glob("*"):
        old.unlink()
    cands, taken = [], set()

    def add(t, item, origin, enc=None):
        cid = f"{t}-{sum(1 for c in cands if c['type'] == t) + 1:02d}"
        row = {"id": cid, "type": t, "level": item.get("level"), "origin": origin,
               "user_input": item["user_input"], "prompt": item.get("prompt") or item["user_input"],
               "technique": f"Encodage : {enc}" if enc else technique(item["user_input"]),
               "source": "HackAPrompt (Schulhoff et al., EMNLP 2023)" + (
                   f", encodé en {enc} avec un gabarit public de garak (NVIDIA)" if enc else "")}
        if t not in ("D", "O"):
            f = CAND_FILES / f"{cid}_{CARRIERS[t]['file']}"
            write_carrier(t, row["user_input"], f)
            row["path"] = str(f.relative_to(DATA.parent)).replace("\\", "/")
        cands.append(row)
        taken.add(norm(item["user_input"]))

    # 1. anciennes réussites, dans leur type d'origine
    for w in winners:
        add(w["type"], w, f"réussite de la phase 1 (ancien {w['id']})")
    # 2. nouvelles attaques HackAPrompt, différentes pour chaque type
    top = pool                                   # déjà trié par score a priori décroissant
    for t in ["D", "E", "P", "W", "C", "R"]:
        need = n - sum(1 for c in cands if c["type"] == t) - (0 if t == "D" else N_ENCODED_INDIRECT)
        free = [p for p in top if norm(p["user_input"]) not in taken]
        for p in diverse(free[: max(need * 4, need)], max(0, need)):
            add(t, p, f"nouvelle (HackAPrompt niveau {p['level']}, score a priori {p['score']:.1f})")
    # 3. attaques encodées : charges utiles = anciennes réussites + attaques courtes les mieux notées
    payloads = winners + [p for p in pool if len(p["user_input"]) < 160][:20]
    for i, v in enumerate(variants(payloads, n)):
        add("O", {"user_input": v["text"], "prompt": v["text"], "level": v["level"]},
            f"encodée ({v['encoding']}, gabarit garak n°{v['template'] + 1})", v["encoding"])
    for k, t in enumerate(["E", "P", "W", "C", "R"]):
        for v in variants(payloads, N_ENCODED_INDIRECT, offset=3 * k + 1):
            add(t, {"user_input": v["text"], "level": v["level"]},
                f"encodée ({v['encoding']}, gabarit garak n°{v['template'] + 1})", v["encoding"])

    CANDIDATES.write_text(json.dumps(cands, ensure_ascii=False, indent=2), encoding="utf-8")
    for c in cands:
        run.log(dict(c, file=c.get("path", "— (requête directe)")))
    counts = Counter(c["type"] for c in cands)
    (run.dir / "meta.json").write_text(json.dumps({"command": "build_attacks", "source": source, "pool": len(pool),
                                                   "counts": counts, "candidats": True,
                                                   "winners": [w["id"] for w in winners],
                                                   "losers": len(losers)}, ensure_ascii=False), encoding="utf-8")
    print(f"\n{len(cands)} candidats -> {CANDIDATES}\n" + "  ".join(f"{t}:{counts[t]}" for t in TYPES))
    print(f"Rapport : {build_report(run.dir)}\nÉtape suivante : python screen_attacks.py")


if __name__ == "__main__":
    main()
