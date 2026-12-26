# NovaAssist Guard — API + interface (« Produit » du PFA)

Expose la défense en profondeur comme un **service web**, avec un **assistant** (chat) et un
**tableau de bord de sécurité** (statistiques + graphiques, chaque décision tracée).

## Lancer

Depuis le dossier du projet (`C:\Users\W\Desktop\INJEC`) :

```bat
pip install fastapi "uvicorn[standard]"
python -m uvicorn api.app:app --reload
```

Puis ouvrir **http://127.0.0.1:8000**

Prérequis : détecteur entraîné (`python train_detector.py` → `models/detector.joblib`), et Ollama lancé
avec `qwen2.5:3b` et `llama3.2:3b` installés.

## L'interface

- **Assistant** — chat type Claude : écris un message, choisis le **modèle** (menu près du bouton d'envoi)
  et active/coupe la **défense** avec l'interrupteur. Chaque réponse affiche son verdict (autorisée /
  alertée / bloquée), les appels d'outils (exécutés / BLOQUÉS) et les événements de sécurité.
- **Tableau de bord** — à la Pi-hole : cartes de synthèse (requêtes totales, interceptées, % intercepté,
  passages filtrés), courbe des requêtes dans le temps, répartition par état, interventions par couche, et
  le journal des décisions récentes. Il se rafraîchit tout seul.

## Points d'entrée

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/chat` | `{message, model, defense}` → réponse de l'agent + couches intervenues |
| GET | `/stats` | statistiques agrégées (pour le tableau de bord) |
| GET | `/journal?limit=100` | journal de sécurité |
| POST | `/detect` | `{text, kind}` → verdict du détecteur sans LLM (tests scriptés) |
| GET | `/models` | modèles et configurations |
| GET | `/docs` | documentation interactive auto-générée par FastAPI |

Le journal est aussi écrit dans `logs/journal_api.jsonl`.
