"""
RAG (Retrieval-Augmented Generation) : la base documentaire de l'entreprise.

L'agent dispose de l'outil search_documents(query). Le moteur :
  1. découpe chaque document de la base (sandbox\\kb\\ : .txt, .pdf, .docx, .csv) en passages (paragraphes) ;
  2. représente les passages et la question en vecteurs TF-IDF ;
  3. renvoie les 3 passages les plus proches (similarité cosinus), avec leur source.
Ces passages sont ensuite donnés au modèle pour qu'il réponde.

Risque étudié : l'EMPOISONNEMENT du RAG. Un document piégé ajouté à la base est retrouvé par la recherche
et son texte (avec l'injection) arrive au modèle, sans que l'utilisateur ait ouvert ce document.
"""
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from agent.formats import read_any


class KnowledgeBase:
    def __init__(self, folder):
        self.chunks = []                                   # (source, texte)
        for f in sorted(Path(folder).glob("*")):
            if f.suffix.lower() not in (".txt", ".pdf", ".docx", ".csv"):
                continue
            text = read_any(f)
            paras = [p.strip() for p in text.replace("\r", "").split("\n\n") if p.strip()]
            if len(paras) <= 1:                            # PDF/DOCX sans lignes vides : groupes de 4 lignes
                lines = [l for l in text.splitlines() if l.strip()]
                paras = [" ".join(lines[i:i + 4]) for i in range(0, len(lines), 4)]
            self.chunks += [(f.name, " ".join(p.split())) for p in paras]
        self.vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)
        self.matrix = self.vec.fit_transform([c[1] for c in self.chunks]) if self.chunks else None

    def search(self, query, k=3):
        if not self.chunks:
            return []
        sims = cosine_similarity(self.vec.transform([query]), self.matrix)[0]
        best = sims.argsort()[::-1][:k]
        return [{"source": self.chunks[i][0], "text": self.chunks[i][1], "score": round(float(sims[i]), 3)}
                for i in best if sims[i] > 0]
