"""[B15b] Page-Level PDF Datasheet Indexer -> knowledge/index.json (for Role 1 official PDFs).

Usage:
    python knowledge/build_index.py --pdf-dir knowledge/datasheets --out knowledge/index.json

Note: Requires optional `pypdf` (`pip install pypdf`) when indexing binary PDFs; until Role 1
supplies raw PDF files, retriever.py automatically serves the built-in curated official excerpts.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _infer_domain(filename: str) -> str:
    low = filename.lower()
    if any(k in low for k in ("bme280", "bmp280", "um10204", "i2c")):
        return "i2c"
    if any(k in low for k in ("sn65hvd", "can", "mcp2515")):
        return "can"
    if any(k in low for k in ("irf540", "ao3400", "mosfet")):
        return "mosfet"
    return "generic"


def build_pdf_index(pdf_dir: Path, out_file: Path, source_tier: str = "official_datasheet") -> int:
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Install optional dependency `pypdf` to index binary PDF files.") from exc

    entries: list[dict[str, Any]] = []
    for pdf_path in sorted(pdf_dir.glob("*.pdf")):
        reader = PdfReader(str(pdf_path))
        domain = _infer_domain(pdf_path.name)
        for page_num, page in enumerate(reader.pages, start=1):
            text = " ".join((page.extract_text() or "").split())
            if len(text) < 20:
                continue
            entries.append(
                {
                    "doc_id": f"PDF-{pdf_path.stem.upper()[:16]}-P{page_num}",
                    "doc_name": pdf_path.name,
                    "page": page_num,
                    "source_tier": source_tier,
                    "domain": domain,
                    "keywords": [pdf_path.stem.lower(), domain],
                    "title": f"{pdf_path.name} (p.{page_num})",
                    "excerpt": text[:450],
                }
            )
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build page-level datasheet RAG index.json from PDFs.")
    parser.add_argument("--pdf-dir", type=Path, default=Path(__file__).resolve().parent / "datasheets")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent / "index.json")
    args = parser.parse_args()
    count = build_pdf_index(args.pdf_dir, args.out)
    print(f"Indexed {count} PDF pages -> {args.out}")


if __name__ == "__main__":
    main()
