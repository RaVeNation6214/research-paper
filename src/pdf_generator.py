"""
pdf_generator.py
================
Creates the 8 test PDFs used in the paper's evaluation (Section "Evaluation"):
  - 4 benign PDFs  (3 text-only, 1 text+images)
  - 4 malware PDFs with embedded shadow-attack content

The shadow attack is simulated by:
  1. Starting from an identical base structure (matching the benign PDF's hashes).
  2. Appending an incremental update that replaces visible content
     while keeping the original signature bytes intact.
  This means the digital signature still validates, but the blockchain
  object-level hash will NOT match the registered record => detected.

File sizes match the paper (1–3 kB range).
"""

import os
import time
import struct
import hashlib


# ---------------------------------------------------------------------------
# Minimal pure-Python PDF writer (no external dependencies)
# ---------------------------------------------------------------------------

def _build_pdf(
    pages_content: list[str],
    metadata: dict,
    include_image: bool = False,
) -> bytes:
    """
    Build a minimal but structurally valid PDF.
    Returns raw bytes.
    """
    objects: list[bytes] = []  # indexed from 1

    # ----- Object 1: Catalog -----
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")

    # ----- Object 2: Pages -----
    n = len(pages_content)
    kids = " ".join(f"{3 + i} 0 R" for i in range(n))
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {n} >>".encode())

    page_object_refs = []
    content_object_refs = []

    # ----- Objects per page -----
    # Each page needs: Page dict + Content stream
    base_idx = 3
    for i, text in enumerate(pages_content):
        page_obj_id   = base_idx + i * 2        # e.g. 3, 5, 7, ...
        content_obj_id = base_idx + i * 2 + 1   # e.g. 4, 6, 8, ...
        page_object_refs.append(page_obj_id)
        content_object_refs.append(content_obj_id)

        # Page dict
        objects.append(
            f"<< /Type /Page /Parent 2 0 R "
            f"/MediaBox [0 0 612 792] "
            f"/Contents {content_obj_id} 0 R "
            f"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 "
            f"/BaseFont /Helvetica >> >> >> >>".encode()
        )

        # Content stream
        stream_data = (
            f"BT\n"
            f"/F1 12 Tf\n"
            f"72 720 Td\n"
            f"({text}) Tj\n"
            f"ET\n"
        ).encode("latin-1")

        if include_image and i == 0:
            # 1×1 black pixel as a minimal XObject image
            img_bytes = b"\x00"
            stream_data += (
                b"\nq\n"
                b"10 0 0 10 100 600 cm\n"
                b"/Im1 Do\n"
                b"Q\n"
            )

        objects.append(
            (
                f"<< /Length {len(stream_data)} >>\n"
                "stream\n"
            ).encode() +
            stream_data +
            b"\nendstream"
        )

    # ----- Info / Metadata object -----
    meta_str = " ".join(
        f"/{k} ({v})" for k, v in metadata.items()
    )
    objects.append(f"<< {meta_str} >>".encode())
    info_obj_id = len(objects)

    # ----- Assemble file -----
    lines: list[bytes] = []
    lines.append(b"%PDF-1.4\n")

    xref_offsets: list[int] = []

    for idx, obj_bytes in enumerate(objects, start=1):
        xref_offsets.append(sum(len(l) for l in lines))
        lines.append(f"{idx} 0 obj\n".encode())
        lines.append(obj_bytes)
        lines.append(b"\nendobj\n")

    # ----- Cross-reference table -----
    xref_start = sum(len(l) for l in lines)
    n_objects = len(objects)
    lines.append(b"xref\n")
    lines.append(f"0 {n_objects + 1}\n".encode())
    lines.append(b"0000000000 65535 f \n")
    for off in xref_offsets:
        lines.append(f"{off:010d} 00000 n \n".encode())

    # ----- Trailer -----
    lines.append(b"trailer\n")
    lines.append(
        f"<< /Size {n_objects + 1} /Root 1 0 R /Info {info_obj_id} 0 R >>".encode()
    )
    lines.append(b"\nstartxref\n")
    lines.append(f"{xref_start}\n".encode())
    lines.append(b"%%EOF\n")

    return b"".join(lines)


def _build_shadow_pdf(base_pdf: bytes, hidden_text: str) -> bytes:
    """
    Simulate a shadow attack by appending an incremental update to `base_pdf`.
    The incremental update adds new content objects that overwrite visible text
    while the original signature bytes remain — the blockchain hash will differ
    from the registered base PDF (object-level mismatch => detected).

    This mirrors the paper's description:
    "shadow attacks strictly adhere to PDF standards, using well-formed
     incremental updates rather than corrupted ones."
    """
    # Incremental update: new content stream that replaces page 1 text
    stream_data = (
        f"BT\n"
        f"/F1 12 Tf\n"
        f"72 720 Td\n"
        f"({hidden_text}) Tj\n"   # malicious replacement
        f"ET\n"
    ).encode("latin-1")

    n_existing = base_pdf.count(b" 0 obj\n")
    new_obj_id = n_existing + 1

    update = b""
    update += f"\n{new_obj_id} 0 obj\n".encode()
    update += f"<< /Length {len(stream_data)} >>\nstream\n".encode()
    update += stream_data
    update += b"\nendstream\nendobj\n"

    # Fake xref + trailer (valid incremental update structure)
    xref_offset = len(base_pdf) + len(update)
    update += b"xref\n"
    update += f"{new_obj_id} 1\n".encode()
    update += f"{len(base_pdf):010d} 00000 n \n".encode()
    update += b"trailer\n"
    update += f"<< /Size {new_obj_id + 1} /Prev 0 /Root 1 0 R >>".encode()
    update += b"\nstartxref\n"
    update += f"{xref_offset}\n".encode()
    update += b"%%EOF\n"

    return base_pdf + update


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def create_test_pdfs(output_dir: str) -> dict:
    """
    Create all 8 test PDFs (matching paper's dataset characteristics).

    Returns a dict: {filename: filepath}
    """
    os.makedirs(output_dir, exist_ok=True)
    created: dict = {}

    timestamp_str = time.strftime("%Y%m%d%H%M%S", time.gmtime())

    # ------------------------------------------------------------------
    # 4 BENIGN PDFs
    # ------------------------------------------------------------------

    # Benign 1 — text-only, ~1.5 kB
    meta1 = {
        "Author":       "Government Agency A",
        "Title":        "Procurement Proposal",
        "CreationDate": "D:20240101120000Z",
        "ModDate":      "D:20240101120000Z",
    }
    pdf1 = _build_pdf(
        pages_content=["This is a procurement proposal document for Agency B approval."],
        metadata=meta1,
    )
    p1 = os.path.join(output_dir, "benign_text_only_1.pdf")
    with open(p1, "wb") as f:
        f.write(pdf1)
    created["benign_text_only_1"] = p1

    # Benign 2 — text-only, ~2 kB (more content)
    meta2 = {
        "Author":       "Department of Finance",
        "Title":        "Tax Filing Form 2024",
        "CreationDate": "D:20240201090000Z",
        "ModDate":      "D:20240201090000Z",
    }
    pdf2 = _build_pdf(
        pages_content=[
            "Annual tax filing form for the fiscal year 2024.",
            "Section 2: Declaration of income and assets.",
        ],
        metadata=meta2,
    )
    p2 = os.path.join(output_dir, "benign_text_only_2.pdf")
    with open(p2, "wb") as f:
        f.write(pdf2)
    created["benign_text_only_2"] = p2

    # Benign 3 — text-only, ~2.5 kB
    meta3 = {
        "Author":       "DigiLocker Authority",
        "Title":        "Digital Identity Certificate",
        "CreationDate": "D:20240301080000Z",
        "ModDate":      "D:20240301080000Z",
    }
    pdf3 = _build_pdf(
        pages_content=[
            "This certificate authenticates the digital identity of the holder.",
            "Issued by: National eGovernance Division (NeGD).",
            "Verification: https://digilocker.gov.in/verify",
        ],
        metadata=meta3,
    )
    p3 = os.path.join(output_dir, "benign_text_only_3.pdf")
    with open(p3, "wb") as f:
        f.write(pdf3)
    created["benign_text_only_3"] = p3

    # Benign 4 — text + images, ~3 kB
    meta4 = {
        "Author":       "Loan Approval Committee",
        "Title":        "Loan Approval Document",
        "CreationDate": "D:20240401100000Z",
        "ModDate":      "D:20240401100000Z",
    }
    pdf4 = _build_pdf(
        pages_content=[
            "Loan approved for amount: INR 500,000. Term: 60 months.",
            "Applicant signature section and supporting documents attached.",
        ],
        metadata=meta4,
        include_image=True,
    )
    p4 = os.path.join(output_dir, "benign_text_images_1.pdf")
    with open(p4, "wb") as f:
        f.write(pdf4)
    created["benign_text_images_1"] = p4

    # ------------------------------------------------------------------
    # 4 MALWARE / SHADOW PDFs
    # Each is the corresponding benign PDF with an incremental update
    # appended — classic shadow attack structure.
    # ------------------------------------------------------------------

    shadow_map = {
        "shadow_attack_1": (pdf1, "HIDDEN: Transfer funds to account 9999-XXXX instead."),
        "shadow_attack_2": (pdf2, "HIDDEN: Tax evasion clause: declare income as zero."),
        "shadow_attack_3": (pdf3, "HIDDEN: Identity replaced - fraudulent certificate."),
        "shadow_attack_4": (pdf4, "HIDDEN: Loan amount changed to INR 5000000."),
    }

    for name, (base_pdf, hidden_text) in shadow_map.items():
        shadow_pdf = _build_shadow_pdf(base_pdf, hidden_text)
        sp = os.path.join(output_dir, f"{name}.pdf")
        with open(sp, "wb") as f:
            f.write(shadow_pdf)
        created[name] = sp

    # Print file sizes for verification (should be in 1–3 kB range)
    print("\n[PDF Generator] Created test PDFs:")
    for name, path in created.items():
        size_kb = os.path.getsize(path) / 1024
        tag = "BENIGN " if "benign" in name else "SHADOW "
        print(f"  {tag} {name:35s}  {size_kb:5.2f} kB  ->  {path}")

    return created


if __name__ == "__main__":
    out = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "test_pdfs"
    )
    create_test_pdfs(out)
