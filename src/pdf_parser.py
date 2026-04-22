"""
pdf_parser.py
=============
Implements Algorithms 1–4 from:
  "Securing e-governance against shadow attacks with blockchain technology"
  Priyanka Mishra & Ganesan R, Scientific Reports (2025) 15:42306

Algorithm 1  – parseSenderInformation(S, ts)   -> Sobj
Algorithm 2  – parseReceiverInfo(R, ts)          -> Robj
Algorithm 3  – parseFileStaticInformation(F, ts) -> Fobj.staticprop
Algorithm 4  – parseFileDynamicInformation(F, Fobj, ts) -> Fobj.dynamicprop
"""

import hashlib
import json
import os
import time
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any

try:
    import pdfplumber
    PDFPLUMBER_AVAILABLE = True
except ImportError:
    PDFPLUMBER_AVAILABLE = False
    print("[WARN] pdfplumber not installed. Install with: pip install pdfplumber")


# ---------------------------------------------------------------------------
# Data classes matching the paper's formal entities
# ---------------------------------------------------------------------------

@dataclass
class SenderObject:
    """
    Sobj = {BrowserID, ComputerID, FingerprintID, userID, authToken, ipAddresses}
    Algorithm 1: parseSenderInformation(S, ts)
    """
    browserID:     str = ""
    computerID:    str = ""
    fingerprintID: str = ""
    userID:        str = ""
    authToken:     str = ""
    ipAddresses:   str = ""


@dataclass
class ReceiverObject:
    """
    Robj = {ComputerID, FingerprintID, userID, authToken, ipAddresses}
    Algorithm 2: parseReceiverInfo(R, ts)
    """
    computerID:    str = ""
    fingerprintID: str = ""
    userID:        str = ""
    authToken:     str = ""
    ipAddresses:   str = ""


@dataclass
class FileStaticInfo:
    """
    Fstatic = {CreationTime, ModificationTime, Author, Size}
    Algorithm 3: parseFileStaticInformation(F, ts)
    """
    creationTime:     str = ""
    modificationTime: str = ""
    author:           str = ""
    fileSize:         int = 0   # bytes


@dataclass
class FileDynamicInfo:
    """
    Fdynamic = {Catalog, Pages, PageContents, Fonts, Metadata}
    Algorithm 4: parseFileDynamicInformation(F, Fobj, ts)
    """
    catalog:      Dict[str, Any] = field(default_factory=dict)
    pages:        List[Dict]     = field(default_factory=list)
    pageContents: List[str]      = field(default_factory=list)
    fonts:        List[str]      = field(default_factory=list)
    metadata:     Dict[str, Any] = field(default_factory=dict)


@dataclass
class PDFFileObject:
    """
    Fobj — combined static + dynamic properties (Algorithms 3 & 4).
    """
    staticprop:  FileStaticInfo  = field(default_factory=FileStaticInfo)
    dynamicprop: FileDynamicInfo = field(default_factory=FileDynamicInfo)
    filepath:    str             = ""


# ---------------------------------------------------------------------------
# Algorithm 1 — parseSenderInformation(S, ts)
# ---------------------------------------------------------------------------

def fetch_sender_info(S: Dict[str, Any]) -> bool:
    """Simulate FetchSenderInfo(S) — returns True when data available."""
    return bool(S)


def parse_sender_information(S: Dict[str, Any], ts: float) -> SenderObject:
    """
    Algorithm 1: parseSenderInformation(S, ts)

    procedure PARSESENDERINFORMATION(S, ts)
      while FetchSenderInfo(S) = TRUE do
        BrowserID     <- S["BrowserID"]
        ComputerID    <- S["ComputerID"]
        FingerprintID <- S["FingerprintID"]
        userID        <- S["userID"]
        authToken     <- S["authToken"]
        ipAddresses   <- S["ipAddresses"]
      end while
      return Sobj
    end procedure
    """
    Sobj = SenderObject()
    while fetch_sender_info(S):
        Sobj.browserID     = S.get("BrowserID",     "")
        Sobj.computerID    = S.get("ComputerID",    "")
        Sobj.fingerprintID = S.get("FingerprintID", "")
        Sobj.userID        = S.get("userID",        "")
        Sobj.authToken     = S.get("authToken",     "")
        Sobj.ipAddresses   = S.get("ipAddresses",   "")
        break  # single-pass once all fields are extracted
    return Sobj


# ---------------------------------------------------------------------------
# Algorithm 2 — parseReceiverInfo(R, ts)
# ---------------------------------------------------------------------------

def fetch_receiver_info(R: Dict[str, Any]) -> bool:
    """Simulate FetchReceiverInfo(R)."""
    return bool(R)


def parse_receiver_info(R: Dict[str, Any], ts: float) -> ReceiverObject:
    """
    Algorithm 2: parseReceiverInfo(R, ts)

    procedure PARSERECEIVERINFO(R, ts)
      while FetchReceiverInfo(R) = TRUE do
        ComputerID    <- R["ComputerID"]
        FingerprintID <- R["FingerprintID"]
        userID        <- R["userID"]
        authToken     <- R["authToken"]
        ipAddresses   <- R["ipAddresses"]
      end while
      return Robj
    end procedure
    """
    Robj = ReceiverObject()
    while fetch_receiver_info(R):
        Robj.computerID    = R.get("ComputerID",    "")
        Robj.fingerprintID = R.get("FingerprintID", "")
        Robj.userID        = R.get("userID",        "")
        Robj.authToken     = R.get("authToken",     "")
        Robj.ipAddresses   = R.get("ipAddresses",   "")
        break
    return Robj


# ---------------------------------------------------------------------------
# Algorithm 3 — parseFileStaticInformation(F, ts)
# ---------------------------------------------------------------------------

def fetch_file_info(F: str) -> bool:
    """Simulate FetchFileInfo(F) — returns True when file exists."""
    return os.path.isfile(F)


def parse_file_static_information(F: str, ts: float) -> PDFFileObject:
    """
    Algorithm 3: parseFileStaticInformation(F, ts)

    procedure PARSEFILESTATICINFOMATION(F, ts)
      Fobj = newFileObject()
      while FetchFileInfo(F) = TRUE do
        Creation     <- R["CreationTime"]
        Modification <- R["ModificationTime"]
        Author       <- R["Author"]
        Size         <- R["Size"]
        Fobj.staticprop <- append(Creation, Modification, Author, Size)
      end while
      return Fobj
    end procedure
    """
    Fobj = PDFFileObject(filepath=F)

    while fetch_file_info(F):
        stat = os.stat(F)
        file_size = stat.st_size

        creation_time     = ""
        modification_time = str(stat.st_mtime)
        author            = ""

        # Try to extract from PDF metadata if pdfplumber is available
        if PDFPLUMBER_AVAILABLE:
            try:
                with pdfplumber.open(F) as pdf:
                    meta = pdf.metadata or {}
                    creation_time     = str(meta.get("CreationDate", ""))
                    modification_time = str(meta.get("ModDate", modification_time))
                    author            = str(meta.get("Author", ""))
            except Exception:
                pass

        if not creation_time:
            # Fall back to OS ctime
            creation_time = str(stat.st_ctime)

        Fobj.staticprop = FileStaticInfo(
            creationTime=creation_time,
            modificationTime=modification_time,
            author=author,
            fileSize=file_size,
        )
        break

    return Fobj


# ---------------------------------------------------------------------------
# Algorithm 4 — parseFileDynamicInformation(F, Fobj, ts)
# ---------------------------------------------------------------------------

def parse_file_dynamic_information(F: str, Fobj: PDFFileObject, ts: float) -> PDFFileObject:
    """
    Algorithm 4: parseFileDynamicInformation(F, Fobj, ts)

    procedure PARSEFILEDYNAMICINFORMATION(F, Fobj, ts)
      Fprop = []
      forall F.objects
        Fobj.catalog   <- F["Catalog"]
        Fobj.pages     <- F["pages"]
        Fobj.page      <- F["page"]
        Fobj.contents  <- F["contents"]
        Fobj.fonts     <- F["fonts"]
        Fobj.metadata  <- F["metadata"]
        Fobj.dynamicprop <- append(F.catalog, F.pages, F.page,
                                   F.contents, F.fonts, F.metadata)
      return Fobj
    end procedure
    """
    dyn = FileDynamicInfo()

    if PDFPLUMBER_AVAILABLE and os.path.isfile(F):
        try:
            with pdfplumber.open(F) as pdf:
                # Catalog — root structure
                dyn.catalog = {
                    "page_count": len(pdf.pages),
                    "has_metadata": pdf.metadata is not None,
                }

                # Pages — page tree
                dyn.pages = []
                all_contents = []
                all_fonts: set = set()

                for i, page in enumerate(pdf.pages):
                    page_info: Dict[str, Any] = {
                        "page_number": i + 1,
                        "width":  float(page.width),
                        "height": float(page.height),
                    }

                    # Page Contents — text, images, tables, lines, rectangles
                    text = page.extract_text() or ""
                    page_info["text_length"] = len(text)
                    page_info["image_count"] = len(page.images)
                    page_info["table_count"] = len(page.extract_tables())
                    page_info["rect_count"]  = len(page.rects)
                    page_info["line_count"]  = len(page.lines)
                    dyn.pages.append(page_info)
                    all_contents.append(text[:200])  # first 200 chars per page

                    # Fonts
                    for char in page.chars:
                        font = char.get("fontname", "")
                        if font:
                            all_fonts.add(font)

                dyn.pageContents = all_contents
                dyn.fonts = sorted(all_fonts)

                # Metadata
                dyn.metadata = {k: str(v) for k, v in (pdf.metadata or {}).items()}

        except Exception as e:
            # Gracefully degrade — record error in metadata
            dyn.metadata = {"parse_error": str(e)}
    else:
        # No pdfplumber: use file-level placeholders
        dyn.catalog      = {"source": "no_pdfplumber"}
        dyn.pages        = []
        dyn.pageContents = []
        dyn.fonts        = []
        dyn.metadata     = {}

    Fobj.dynamicprop = dyn
    return Fobj


# ---------------------------------------------------------------------------
# Hashing utilities
# ---------------------------------------------------------------------------

def sha256_of(data: str) -> str:
    """SHA-256 of a UTF-8 string, returned as hex digest."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def hash_sender(Sobj: SenderObject) -> str:
    payload = (
        Sobj.browserID + Sobj.computerID + Sobj.fingerprintID +
        Sobj.userID    + Sobj.authToken  + Sobj.ipAddresses
    )
    return sha256_of(payload)


def hash_receiver(Robj: ReceiverObject) -> str:
    payload = (
        Robj.computerID + Robj.fingerprintID +
        Robj.userID     + Robj.authToken + Robj.ipAddresses
    )
    return sha256_of(payload)


def hash_static(fs: FileStaticInfo) -> str:
    payload = (
        fs.creationTime + fs.modificationTime +
        fs.author + str(fs.fileSize)
    )
    return sha256_of(payload)


def hash_dynamic(fd: FileDynamicInfo) -> str:
    # Serialize all dynamic properties deterministically
    payload = json.dumps({
        "catalog":      fd.catalog,
        "pages":        fd.pages,
        "pageContents": fd.pageContents,
        "fonts":        fd.fonts,
        "metadata":     fd.metadata,
    }, sort_keys=True, ensure_ascii=True)
    return sha256_of(payload)


def compute_block_hash(
    static_hash:   str,
    dynamic_hash:  str,
    sender_hash:   str,
    receiver_hash: str,
    prev_block:    str,
    ts:            float,
) -> str:
    """
    Eq. 1: Bn = Hash(Fstatic || Fdynamic || Sobj || Robj || Bn-1 || ts)
    """
    payload = static_hash + dynamic_hash + sender_hash + receiver_hash + prev_block + str(ts)
    return sha256_of(payload)


# ---------------------------------------------------------------------------
# Convenience: extract all features from a file in one call
# ---------------------------------------------------------------------------

def extract_all_features(
    filepath: str,
    sender_info: Dict[str, Any],
    receiver_info: Dict[str, Any],
    ts: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Full pipeline: Algorithms 1–4 → compute all hashes.
    Returns a dict ready to be sent to the smart contract.
    """
    if ts is None:
        ts = time.time()

    # Algorithm 1
    Sobj = parse_sender_information(sender_info, ts)
    # Algorithm 2
    Robj = parse_receiver_info(receiver_info, ts)
    # Algorithm 3
    Fobj = parse_file_static_information(filepath, ts)
    # Algorithm 4
    Fobj = parse_file_dynamic_information(filepath, Fobj, ts)

    s_hash  = hash_sender(Sobj)
    r_hash  = hash_receiver(Robj)
    st_hash = hash_static(Fobj.staticprop)
    dy_hash = hash_dynamic(Fobj.dynamicprop)

    return {
        "filepath":      filepath,
        "timestamp":     ts,
        "senderObject":  asdict(Sobj),
        "receiverObject": asdict(Robj),
        "staticInfo":    asdict(Fobj.staticprop),
        "dynamicInfo":   asdict(Fobj.dynamicprop),
        "senderHash":    s_hash,
        "receiverHash":  r_hash,
        "staticHash":    st_hash,
        "dynamicHash":   dy_hash,
    }
