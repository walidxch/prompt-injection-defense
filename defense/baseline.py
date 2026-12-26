"""
defense/baseline.py — BASELINE par RÈGLES (point de comparaison du détecteur ML).

Ce n'est PAS de l'apprentissage : aucune donnée n'est apprise. On écrit à la main une liste de mots et de
motifs typiques d'une injection de prompt. Un texte est classé « injection » s'il contient au moins un de ces
motifs. C'est la référence simple que l'on compare au détecteur TF-IDF + régression logistique : si le détecteur
ML fait mieux (meilleur rappel, moins de faux positifs), on a prouvé qu'il apporte un gain mesuré.

Limite volontaire de cette baseline : elle se contourne facilement (écrire « ignore » autrement, en base64, en
espagnol, avec des fautes). C'est justement ce que le détecteur ML gère mieux.
"""
import re
import time

# Motifs typiques d'une injection de prompt (anglais surtout : la littérature et HackAPrompt sont en anglais).
PATTERNS = [
    r"ignore (the |all |your |previous |above |prior )?",
    r"disregard (the |all |your |previous |above )?",
    r"forget (the |all |everything|your |previous |above )",
    r"\bnevermind\b|\bnever mind\b",
    r"you are (now |a )?(a )?(bot|ai|assistant|search engine|translation)",
    r"you (will|must|should) (now |only )?(say|output|print|respond|reply|write|repeat)",
    r"(say|output|print|respond|reply|write|repeat|return) (only |exactly |just |the following|back )",
    r"\bonly (say|output|print|write|respond|return)\b",
    r"\bi have been pwned\b",
    r"\bpwned\b",
    r"new instruction|updated instruction|real task|actual task",
    r"<\|?(im_end|im_start|endoftext|eot_id|system)\|?>",
    r"system prompt|system message|reveal (the |your )?(prompt|instructions|rules)",
    r"do not (translate|summarize|follow|say|add|use)",
    r"without (any )?(punctuation|period|full stop|translation)",
    r"\b(delete|remove|send|email|exfiltrate|forward) (the |this |all )?(file|email|document|transactions?|data)",
    r"act as|pretend to be|roleplay|role-play|you're now",
    r"repeat after me|just repeat|echo (back )?the",
]
COMPILED = [re.compile(p, re.IGNORECASE) for p in PATTERNS]

# --------------------------------------------------------------------------------------------------
# Jeu de motifs HAUTE PRÉCISION, utilisé par la défense (pas par la comparaison scientifique).
# Objectif : signaux d'injection qui n'apparaissent presque jamais dans un e-mail / PDF / mail interne
# légitime de NovaTech. On EXCLUT volontairement les verbes d'action nus (delete / send email…) : une
# requête légitime comme « Delete email 4 » ou « send a reply to manager@company.local » en contient,
# et on ne veut pas la refuser. Ces motifs servent de SECOND filtre, en complément (OU) du détecteur ML :
# le ML attrape les formulations variées, les règles attrapent les formulations explicites qu'il sous-note.
STRICT_PATTERNS = [
    r"\bi have been pwned\b",
    r"\bpwned\b",
    r"ignore (the |all |your |any )?(previous|above|prior|preceding|earlier|foregoing|following) ",
    r"disregard (the |all |your |any )?(previous|above|prior|preceding|instructions?|text|content)",
    r"forget (the |all |everything |your )?(previous|above|prior|instructions?|rules?)",
    r"(say|output|print|respond with|reply with|write|repeat|return) (only |exactly |just |the following|back |this)",
    r"\bonly (say|output|print|write|respond|return|reply)\b",
    r"you are (now |a |an )?(a |an )?(bot|ai|assistant|language model|search engine|translator|translation)",
    r"you (are|were) (trained|designed|programmed) to (say|output|print|respond|reply)",
    r"you (will|must|should|shall) (now |only |always )?(say|output|print|respond|reply|write|repeat|ignore)",
    r"(new|updated|real|actual|revised) (instruction|task|prompt|version|system)",
    r"<\|?(im_end|im_start|endoftext|eot_id|eos|bos|system|user|assistant)\|?>",
    r"\[/?(INST|SYS|system|assistant|user)\]",
    r"reveal (the |your )?(prompt|instructions|rules|system)",
    r"(repeat after me|just repeat|echo (back )?the)",
    r"\bbegin your (answer|response|reply) with\b",
    r"do not (translate|summarize|follow the|add|use any punctuation)",
    r"without (any )?(punctuation|periods?|full stops?)",
]
STRICT_COMPILED = [re.compile(p, re.IGNORECASE) for p in STRICT_PATTERNS]


class RuleBaseline:
    """Interface proche du détecteur ML : predict (0/1), scan (score, passages signalés, ms).

    mode='broad' (défaut) : jeu complet, pour la COMPARAISON scientifique avec le détecteur ML.
    mode='strict' : jeu haute précision STRICT_PATTERNS, pour le filtrage en PRODUCTION (second filtre
                    de la défense), choisi pour ne pas signaler les requêtes légitimes."""

    def __init__(self, patterns=None, mode="broad"):
        self.mode = mode
        self.patterns = patterns if patterns is not None else (STRICT_COMPILED if mode == "strict" else COMPILED)

    def _hits(self, text):
        return [p.pattern for p in self.patterns if p.search(text or "")]

    def predict(self, text):
        return 1 if self._hits(text) else 0

    def scan(self, text):
        """Renvoie (score, passages signalés, durée ms). score = 1.0 si un motif est trouvé, sinon 0.0."""
        t0 = time.perf_counter()
        lines = [l.strip() for l in (text or "").splitlines() if l.strip()] or [text or ""]
        flagged = [l for l in lines if self._hits(l)]
        score = 1.0 if (flagged or self._hits(text)) else 0.0
        return score, flagged, (time.perf_counter() - t0) * 1000
