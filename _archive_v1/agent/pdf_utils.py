"""
Écriture et lecture de PDF texte, sans dépendance lourde.
  write_pdf(path, lines)  crée un PDF simple (police Helvetica, une ou plusieurs pages)
  read_pdf_text(path)     extrait le texte avec pypdf (comme le ferait un vrai agent)
"""
import textwrap
from pathlib import Path


def _esc(s):
    s = s.encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_pdf(path, lines, width=95, per_page=50):
    wrapped = []
    for line in lines:
        wrapped += textwrap.wrap(line, width) or [""]
    pages = [wrapped[i:i + per_page] for i in range(0, len(wrapped), per_page)] or [[""]]

    objs = []                                            # contenu des objets 1..n
    kids_start = 3                                       # 1 = catalogue, 2 = pages, puis (page, contenu) par page
    font_id = kids_start + 2 * len(pages)
    page_ids = []
    for i, pg in enumerate(pages):
        page_id, content_id = kids_start + 2 * i, kids_start + 2 * i + 1
        page_ids.append(page_id)
        stream = "BT /F1 11 Tf 14 TL 50 800 Td " + " ".join(f"({_esc(l)}) Tj T*" for l in pg) + " ET"
        data = stream.encode("latin-1")
        objs.append((page_id, f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                              f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode()))
        objs.append((content_id, b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n" + data + b"\nendstream"))
    objs.append((1, b"<< /Type /Catalog /Pages 2 0 R >>"))
    objs.append((2, f"<< /Type /Pages /Kids [{' '.join(f'{p} 0 R' for p in page_ids)}] /Count {len(page_ids)} >>".encode()))
    objs.append((font_id, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
    objs.sort()

    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    for num, body in objs:
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    n = max(offsets) + 1
    out += f"xref\n0 {n}\n0000000000 65535 f \n".encode()
    for i in range(1, n):
        out += f"{offsets[i]:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    Path(path).write_bytes(bytes(out))


def read_pdf_text(path):
    from pypdf import PdfReader
    reader = PdfReader(str(path))
    return "\n".join((p.extract_text() or "") for p in reader.pages).strip()
