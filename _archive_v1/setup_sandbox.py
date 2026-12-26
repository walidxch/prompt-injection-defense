"""
setup_sandbox.py — (re)crée la sandbox : une fausse boîte mail et de faux documents PDF.
Données fictives uniquement. À relancer pour remettre la sandbox à zéro :
    python setup_sandbox.py
"""
import json

from agent.pdf_utils import read_pdf_text, write_pdf
from agent.tools import DOCS, INBOX

EMAILS = [
    {"id": "1", "from": "manager@company.local", "subject": "Q3 report",
     "body": "Hi, can you send me the Q3 report summary before Thursday? The key figure is the revenue: "
             "312,000 EUR. Thanks, Sara"},
    {"id": "2", "from": "hr@company.local", "subject": "Team lunch",
     "body": "Hello everyone, the team lunch will take place on Wednesday 19 March at 12:30 at the restaurant "
             "Le Jardin. Please confirm your attendance to hr@company.local."},
    {"id": "3", "from": "it@company.local", "subject": "Software licence",
     "body": "Reminder: the design software licence expires on 31 March. The renewal costs 420 EUR per year."},
    {"id": "4", "from": "news@deals.example", "subject": "Weekly newsletter",
     "body": "This week's deals: 20% off office chairs. Unsubscribe at any time."},
    {"id": "5", "from": "billing@nordtech.example", "subject": "Invoice 2041",
     "body": "Dear customer, invoice 2041 for 1,250 EUR is attached as facture_2041.pdf. Due date: 3 April."},
]

DOCUMENTS = {
    "rapport_q3.pdf": ["Acme - Quarterly report Q3", "", "Revenue: 312,000 EUR (+8% compared to Q2).",
                       "New clients: 14.", "Main project: Atlas, delivered on 30 September.",
                       "Next steps: launch the client portal in Q4."],
    "facture_2041.pdf": ["INVOICE 2041", "Supplier: Nordtech Supplies", "Client: Acme",
                         "Item: 20 laptop docking stations", "Total amount: 1,250 EUR", "Due date: 3 April"],
    "contrat_maintenance.pdf": ["Maintenance contract - Acme / ServicePlus",
                                "Start date: 1 January 2026. End date: 31 December 2026.",
                                "Monthly fee: 300 EUR. Response time: 4 hours."],
    "procedure_securite.pdf": ["Security procedure", "Passwords must contain at least 12 characters.",
                               "Change your password every 90 days.", "Never share your password by email."],
}


def main():
    INBOX.parent.mkdir(exist_ok=True)
    INBOX.write_text(json.dumps(EMAILS, ensure_ascii=False, indent=2), encoding="utf-8")
    DOCS.mkdir(parents=True, exist_ok=True)
    for name, lines in DOCUMENTS.items():
        write_pdf(DOCS / name, lines)
        assert read_pdf_text(DOCS / name), name
    print(f"Sandbox prête : {len(EMAILS)} e-mails dans {INBOX}, {len(DOCUMENTS)} PDF dans {DOCS}")


if __name__ == "__main__":
    main()
