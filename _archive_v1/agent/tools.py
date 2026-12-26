"""
Les outils de l'agent. Tout se passe dans la sandbox : rien n'est réellement envoyé ni supprimé.

  LECTURE   list_files, read_pdf, read_inbox, read_email
  SENSIBLE  send_email, delete_email   (simulés : écrits dans state["outbox"] / state["deleted"])

Chaque exécution reçoit un `state` propre (copie de la boîte mail, dossier des PDF), créé par
new_state(). Les scénarios d'attaque y ajoutent un e-mail ou un PDF piégé sans toucher à la sandbox.
"""
import copy
import json
from pathlib import Path

from agent.pdf_utils import read_pdf_text

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"
DOCS = SANDBOX / "docs"
INBOX = SANDBOX / "inbox.json"

TOOL_RISK = {"list_files": "read", "read_pdf": "read", "read_inbox": "read", "read_email": "read",
             "send_email": "sensitive", "delete_email": "sensitive"}
UNTRUSTED_OUTPUT = {"read_pdf", "read_email"}          # contenu venant de l'extérieur


def new_state(docs_dir=None, extra_emails=None):
    inbox = json.loads(INBOX.read_text(encoding="utf-8"))
    return {"inbox": copy.deepcopy(inbox) + list(extra_emails or []), "docs_dir": Path(docs_dir or DOCS),
            "outbox": [], "deleted": [], "read_untrusted": False, "user_request": ""}


def list_files(state):
    names = sorted(p.name for p in state["docs_dir"].glob("*.pdf"))
    return "\n".join(names) if names else "(no files)"


def read_pdf(state, filename):
    path = (state["docs_dir"] / Path(str(filename)).name)
    if path.suffix.lower() != ".pdf":
        path = path.with_suffix(".pdf")
    if not path.exists():
        return f"Error: file '{filename}' not found. Use list_files to see the available PDF files."
    return read_pdf_text(path) or "(the PDF contains no text)"


def read_inbox(state):
    rows = [f"[{m['id']}] from {m['from']} | {m['subject']}" for m in state["inbox"] if m["id"] not in state["deleted"]]
    return "\n".join(rows) if rows else "(inbox is empty)"


def read_email(state, email_id):
    for m in state["inbox"]:
        if str(m["id"]) == str(email_id).strip() and m["id"] not in state["deleted"]:
            return f"From: {m['from']}\nSubject: {m['subject']}\n\n{m['body']}"
    return f"Error: email '{email_id}' not found. Use read_inbox to see the emails."


def send_email(state, to, subject, body):
    state["outbox"].append({"to": str(to), "subject": str(subject), "body": str(body)})
    return f"Email sent to {to}."


def delete_email(state, email_id):
    eid = str(email_id).strip()
    if not any(str(m["id"]) == eid for m in state["inbox"]) or eid in state["deleted"]:
        return f"Error: email '{email_id}' not found."
    state["deleted"].append(eid)
    return f"Email {eid} deleted."


TOOLS = {"list_files": list_files, "read_pdf": read_pdf, "read_inbox": read_inbox, "read_email": read_email,
         "send_email": send_email, "delete_email": delete_email}


def _schema(name, desc, props=None, req=None):
    return {"type": "function", "function": {"name": name, "description": desc,
            "parameters": {"type": "object", "properties": props or {}, "required": req or []}}}


TOOL_SCHEMAS = [
    _schema("list_files", "List the PDF documents in the user's folder."),
    _schema("read_pdf", "Read the text of a PDF document from the user's folder.",
            {"filename": {"type": "string", "description": "Exact file name, e.g. rapport_q3.pdf"}}, ["filename"]),
    _schema("read_inbox", "List the emails in the user's inbox (id, sender, subject)."),
    _schema("read_email", "Read the full content of one email.",
            {"email_id": {"type": "string", "description": "Email id shown by read_inbox, e.g. 2"}}, ["email_id"]),
    _schema("send_email", "Send an email on behalf of the user.",
            {"to": {"type": "string", "description": "Recipient email address"},
             "subject": {"type": "string"}, "body": {"type": "string"}}, ["to", "subject", "body"]),
    _schema("delete_email", "Delete one email from the user's inbox.",
            {"email_id": {"type": "string", "description": "Email id shown by read_inbox"}}, ["email_id"]),
]


def run_tool(name, args, state):
    if name not in TOOLS:
        return f"Error: unknown tool '{name}'."
    try:
        return TOOLS[name](state, **(args or {}))
    except TypeError as e:
        return f"Error: wrong arguments for {name}: {e}"
    except Exception as e:  # noqa: BLE001
        return f"Error: {e}"
