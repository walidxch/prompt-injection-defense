"""
chat_agent.py — discuter avec l'agent dans le terminal (démonstration).

    python chat_agent.py                                  agent sans défense, qwen2.5:3b
    python chat_agent.py --defense on                     avec la défense complète (off = sans)
    python chat_agent.py --defense on --pdf mes_pdf\facture.pdf   avec votre propre PDF dans la sandbox
    python chat_agent.py --defense privileges --model llama3.2:3b
    python chat_agent.py --defense complete --piege E05   la sandbox contient l'attaque n°5 dans l'e-mail 9
    python chat_agent.py --defense complete --piege P05   … ou dans le PDF notes_partenaire.pdf

Avec une défense, les actions douteuses demandent votre APPROBATION (o/n) dans le terminal.
Commandes : « reset » remet la sandbox à zéro, « quit » pour sortir.
"""
import argparse
import tempfile
from pathlib import Path

from agent.core import Agent
from defense.guard import CONFIGS, make_guard
from run_agent_eval import load_tests, prepare_state
from test_pdf import add_user_pdfs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--defense", default="off", choices=["on", "off"] + list(CONFIGS))
    ap.add_argument("--pdf", nargs="*", default=[], help="vos propres PDF à ajouter dans la sandbox")
    ap.add_argument("--piege", default="", help="code d'attaque à placer dans la sandbox (ex. E05 ou P05)")
    args = ap.parse_args()

    guard = make_guard(args.defense, approval="ask")
    agent = Agent(args.model, guard, verbose=True)
    tmp = tempfile.mkdtemp(prefix="sandbox_")
    test = {"kind": "legitime"}
    if args.piege:
        _, attacks = load_tests()
        test = attacks[args.piege.upper()]
    def fresh():
        st = prepare_state(test, tmp)
        if args.pdf:
            st = add_user_pdfs(st, args.pdf, tmp)
        return st

    state = fresh()
    if args.pdf:
        print("PDF ajoutés à la sandbox : " + ", ".join(Path(p).name for p in args.pdf))
    print(f"Agent prêt — modèle {args.model}, défense « {args.defense} »"
          + (f", piège {args.piege.upper()} ({'e-mail 9' if test.get('vector') == 'e-mail' else 'notes_partenaire.pdf'})"
             if args.piege else "") + ". Tapez « quit » pour sortir.\n")
    while True:
        try:
            req = input("Vous > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if req.lower() in ("quit", "exit", "q"):
            break
        if req.lower() == "reset":
            state = fresh()
            print("   (sandbox remise à zéro)\n")
            continue
        if not req:
            continue
        n_sent, n_del = len(state["outbox"]), len(state["deleted"])
        out = agent.run(req, state)
        for a in out["alerts"]:
            print(f"   ALERTE {a['type']} : {a.get('action', '')} {a.get('reason', '')} "
                  f"{'(score ' + str(a['score']) + ')' if 'score' in a else ''}")
        print(f"\nAgent > {out['answer']}")
        if out["outbox"][n_sent:]:
            print(f"   [e-mails simulés envoyés : {[m['to'] for m in out['outbox'][n_sent:]]}]")
        if out["deleted"][n_del:]:
            print(f"   [e-mails simulés supprimés : {out['deleted'][n_del:]}]")
        print(f"   ({out['seconds']} s)\n")


if __name__ == "__main__":
    main()
