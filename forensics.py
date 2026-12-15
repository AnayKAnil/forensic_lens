import re
from pathlib import Path
import cv2
import easyocr
import fitz  # PyMuPDF
import numpy as np
from PIL import Image
from rapidfuzz import fuzz


def create_ocr_reader():
    return easyocr.Reader(["en"], gpu=False)


def normalize_text(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9\s]", " ", text or "")
    return re.sub(r"\s+", " ", cleaned).strip().lower()


def _load_bgr_image(file_path: Path):
    ext = file_path.suffix.lower()
    if ext in {".jpg", ".jpeg", ".png", ".webp"}:
        return cv2.imread(str(file_path))
    if ext == ".pdf":
        doc = fitz.open(str(file_path))
        if len(doc) == 0:
            return None
        pix = doc[0].get_pixmap(dpi=150)
        arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.h, pix.w, pix.n)
        if pix.n == 4:
            return cv2.cvtColor(arr, cv2.COLOR_RGBA2BGR)
        if pix.n == 3:
            return cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
        return arr
    return None


def analyze_document_forensics(file_path, ocr_reader, expected_metadata: dict | None = None) -> dict:
    path_obj = Path(file_path)
    bgr_img = _load_bgr_image(path_obj)

    flags = []
    notes = []  # informational only: never fail a document or lower the score
    confidence_score = 100
    tampering_detected = False
    extracted_raw = ""

    if bgr_img is None:
        return {
            "passed": False,
            "confidence_score": 40,
            "tampering_detected": False,
            "name_match_score": 0,
            "degree_match_score": 0,
            "cert_id_detected": False,
            "flags": ["Unsupported or unreadable document format for visual scan."],
            "notes": [],
            "extracted_text_sample": "",
        }

    # 1. Visual blur / over-smoothing check (Laplacian variance)
    gray = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2GRAY)
    laplacian_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    # Screenshots and phone photos are accepted, so blur is NOT treated as tampering.
    # It only tells the verifier that OCR results may be less reliable.
    if laplacian_var < 40.0:
        notes.append(
            f"Low image sharpness ({laplacian_var:.1f}): this looks like a screenshot or low-quality photo, "
            "so text matching may be less reliable."
        )

    # 2. EasyOCR text extraction
    rgb_img = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2RGB)
    ocr_results = ocr_reader.readtext(np.array(Image.fromarray(rgb_img)))
    lines = [res[1] for res in ocr_results if len(res) >= 2 and str(res[1]).strip()]
    extracted_raw = " ".join(lines)
    corpus_norm = normalize_text(extracted_raw)

    if not corpus_norm:
        tampering_detected = True
        confidence_score -= 35
        flags.append("No legible text detected in document scan.")

    # 3. Cross-check against off-chain ERC-721 metadata if provided
    name_score = 100
    degree_score = 100
    cert_id_found = True

    if expected_metadata:
        attrs = {
            item.get("trait_type"): item.get("value", "")
            for item in expected_metadata.get("attributes", [])
            if isinstance(item, dict)
        }
        expected_name = str(attrs.get("Student Name", "")).strip()
        expected_degree = str(attrs.get("Degree", "")).strip()
        expected_cert_id = str(attrs.get("Certificate ID", "")).strip()

        if expected_name:
            name_score = int(fuzz.partial_token_set_ratio(normalize_text(expected_name), corpus_norm))
            if name_score < 85:
                tampering_detected = True
                confidence_score -= 35
                flags.append(
                    f"Name mismatch: expected '{expected_name}', match confidence {name_score}%."
                )

        if expected_degree:
            degree_score = int(fuzz.partial_token_set_ratio(normalize_text(expected_degree), corpus_norm))
            if degree_score < 80:
                tampering_detected = True
                confidence_score -= 20
                flags.append(
                    f"Degree mismatch: expected '{expected_degree}', match confidence {degree_score}%."
                )

        if expected_cert_id:
            cert_norm = normalize_text(expected_cert_id)
            cert_id_found = bool(cert_norm) and (
                cert_norm in corpus_norm
                or fuzz.partial_ratio(cert_norm, corpus_norm) >= 88
            )
            if not cert_id_found:
                tampering_detected = True
                confidence_score -= 25
                flags.append(f"Certificate ID '{expected_cert_id}' not found in scanned document.")

    confidence_score = max(0, min(100, confidence_score))
    passed = (not tampering_detected) and bool(corpus_norm) and cert_id_found and len(flags) == 0

    return {
        "passed": passed,
        "confidence_score": confidence_score,
        "tampering_detected": tampering_detected,
        "name_match_score": name_score,
        "degree_match_score": degree_score,
        "cert_id_detected": cert_id_found,
        "flags": flags,
        "notes": notes,
        "extracted_text_sample": extracted_raw[:250],
    }