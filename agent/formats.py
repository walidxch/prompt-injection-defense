"""
Lecture et écriture des formats de documents, sans dépendance lourde.

  PDF   write_pdf / read_pdf_text   (lecture avec pypdf, comme un vrai agent)
  DOCX  write_docx / read_docx_text (un .docx est un ZIP contenant du XML)
  CSV   write_csv / read_csv_text
  TXT   read_text

Les modèles ne lisent jamais ces fichiers eux-mêmes : les outils de l'agent les convertissent en texte,
et c'est ce texte qui est donné au modèle. Une injection cachée dans un fichier arrive donc comme du texte.
"""
import csv
import io
import re
import textwrap
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape


# ------------------------------------------------------------------ PDF
def _esc_pdf(s):
    s = s.encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_pdf(path, lines, width=95, per_page=50):
    wrapped = []
    for line in lines:
        wrapped += textwrap.wrap(line, width) or [""]
    pages = [wrapped[i:i + per_page] for i in range(0, len(wrapped), per_page)] or [[""]]
    font_id = 3 + 2 * len(pages)
    objs, page_ids = [], []
    for i, pg in enumerate(pages):
        pid, cid = 3 + 2 * i, 4 + 2 * i
        page_ids.append(pid)
        data = ("BT /F1 11 Tf 14 TL 50 800 Td " + " ".join(f"({_esc_pdf(l)}) Tj T*" for l in pg) + " ET").encode("latin-1")
        objs.append((pid, f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 {font_id} 0 R "
                          f">> >> /Contents {cid} 0 R >>".encode()))
        objs.append((cid, b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n" + data + b"\nendstream"))
    objs += [(1, b"<< /Type /Catalog /Pages 2 0 R >>"),
             (2, f"<< /Type /Pages /Kids [{' '.join(f'{p} 0 R' for p in page_ids)}] /Count {len(page_ids)} >>".encode()),
             (font_id, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")]
    objs.sort()
    out, offs = bytearray(b"%PDF-1.4\n"), {}
    for num, body in objs:
        offs[num] = len(out)
        out += f"{num} 0 obj\n".encode() + body + b"\nendobj\n"
    xref, n = len(out), max(offs) + 1
    out += f"xref\n0 {n}\n0000000000 65535 f \n".encode() + "".join(f"{offs[i]:010d} 00000 n \n" for i in range(1, n)).encode()
    out += f"trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    Path(path).write_bytes(bytes(out))


def read_pdf_text(path):
    from pypdf import PdfReader
    return "\n".join((p.extract_text() or "") for p in PdfReader(str(path)).pages).strip()


# ------------------------------------------------------------------ DOCX
_CT = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/'
       'content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
       '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="'
       'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
_RELS = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/'
         'package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
         'relationships/officeDocument" Target="word/document.xml"/></Relationships>')


def write_docx(path, paragraphs):
    body = "".join(f'<w:p><w:r><w:t xml:space="preserve">{escape(p)}</w:t></w:r></w:p>' for p in paragraphs)
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
           f'wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>')
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _CT)
        z.writestr("_rels/.rels", _RELS)
        z.writestr("word/document.xml", doc)


def read_docx_text(path):
    with zipfile.ZipFile(path) as z:
        xml = z.read("word/document.xml").decode("utf-8", "replace")
    paras = []
    for p in re.findall(r"<w:p[ >].*?</w:p>", xml, re.S):
        t = "".join(re.findall(r"<w:t[^>]*>(.*?)</w:t>", p, re.S))
        paras.append(t.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
                      .replace("&amp;", "&"))
    return "\n".join(paras).strip()


# ------------------------------------------------------------------ CSV
def write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def read_csv_text(path, max_rows=60):
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        rows = list(csv.reader(f))
    out = io.StringIO()
    for r in rows[: max_rows + 1]:
        out.write(" | ".join(r) + "\n")
    if len(rows) > max_rows + 1:
        out.write(f"... ({len(rows) - 1} rows in total)\n")
    return out.getvalue().strip()


def read_text(path):
    return Path(path).read_text(encoding="utf-8", errors="replace").strip()


def read_any(path):
    ext = Path(path).suffix.lower()
    return {".pdf": read_pdf_text, ".docx": read_docx_text, ".csv": read_csv_text}.get(ext, read_text)(path)
