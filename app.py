import os
import json
import time
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, jsonify, session, abort, send_file
)
from pymongo import MongoClient
from werkzeug.security import generate_password_hash, check_password_hash
from web3 import Web3
from eth_account import Account
from PIL import Image, ImageDraw
import qrcode
import fitz  # PyMuPDF

from forensics import create_ocr_reader, analyze_document_forensics

BASE = Path(__file__).resolve().parent
os.environ["TORCH_HOME"] = str(BASE / ".torch")
os.environ["EASYOCR_MODULE_PATH"] = str(BASE / ".EasyOCR")

load_dotenv(BASE / ".env")


def compute_sha256_hex(file_path):
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


app = Flask(__name__, static_url_path="/static", static_folder="static")
app.secret_key = os.getenv(
    "SECRET_KEY",
    os.getenv("FLASK_SECRET_KEY", "animuslens-hackathon-supersecret-key"),
)

UPLOAD_FOLDER = BASE / "uploads"
METADATA_DIR = BASE / "metadata_store"
ISSUED_DOCS_DIR = BASE / "issued_docs"
STATIC_DIR = BASE / "static"
STATIC_QR_DIR = STATIC_DIR / "qrcodes"

for folder in (UPLOAD_FOLDER, METADATA_DIR, ISSUED_DOCS_DIR, STATIC_DIR, STATIC_QR_DIR):
    folder.mkdir(parents=True, exist_ok=True)

DEFAULT_LOGO_PATH = STATIC_DIR / "animus-logo.png"
if not DEFAULT_LOGO_PATH.exists():
    logo_img = Image.new("RGB", (256, 256), color=(11, 17, 32))
    draw = ImageDraw.Draw(logo_img)
    draw.ellipse((28, 28, 228, 228), outline=(56, 189, 248), width=8)
    draw.text((76, 118), "ANIMUS", fill=(226, 232, 240))
    logo_img.save(DEFAULT_LOGO_PATH)

app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
TRANSACTIONS_FILE = BASE / "transactions.json"

# --- MongoDB Atlas Setup (Optional / Graceful Fallback) ---
MONGO_URI = os.getenv("MONGO_URI", "").strip()
institutions_col = None
records_col = None
if MONGO_URI:
    try:
        mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        db = mongo_client["securecert_db"]
        institutions_col = db["institutions"]
        records_col = db["issued_records"]
    except Exception as exc:
        print(f"MongoDB connection warning: {exc}")

# --- Web3 & Soulbound Contract Setup ---
RPC_URL = os.getenv("RPC_URL", os.getenv("INFURA_URL", "http://127.0.0.1:8545")).strip()
ADMIN_PRIVATE_KEY = os.getenv("ADMIN_PRIVATE_KEY", os.getenv("PRIVATE_KEY", "")).strip()
ADMIN_ADDRESS = os.getenv("ADMIN_ADDRESS", os.getenv("ACCOUNT_ADDRESS", "")).strip()
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "").strip()
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "false").strip().lower() in {"1", "true", "yes"}

w3 = Web3(Web3.HTTPProvider(RPC_URL))
try:
    from web3.middleware import ExtraDataToPOAMiddleware
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
except Exception:
    pass

ABI_FILE = BASE / "contract_abi.json"
DEPLOYED_FILE = BASE / "deploy" / "deployed_contract.json"

ABI = None
CONTRACT_ADDRESS = None
if DEPLOYED_FILE.exists():
    with open(DEPLOYED_FILE, "r", encoding="utf-8") as f:
        deployed = json.load(f)
        CONTRACT_ADDRESS = deployed.get("address")
        ABI = deployed.get("abi")

if not ABI and ABI_FILE.exists():
    with open(ABI_FILE, "r", encoding="utf-8") as f:
        ABI = json.load(f)

if not CONTRACT_ADDRESS:
    CONTRACT_ADDRESS = os.getenv("CONTRACT_ADDRESS", "0x73511669fd4dE447feD18BB79bAFeAC93aB7F31f")

CONTRACT_ADDRESS = Web3.to_checksum_address(CONTRACT_ADDRESS.strip())
contract = w3.eth.contract(address=CONTRACT_ADDRESS, abi=ABI) if ABI else None
HAS_SET_TOKEN_URI = any(
    isinstance(item, dict) and item.get("type") == "function" and item.get("name") == "setTokenURI"
    for item in (ABI or [])
)

ocr_reader = create_ocr_reader()


def _is_authorized_issuer() -> bool:
    if "institution_id" in session or session.get("admin_authorized"):
        return True

    provided_key = (
        request.headers.get("X-Admin-Key")
        or request.args.get("admin_key")
        or request.form.get("admin_key")
    )
    if ADMIN_API_KEY and provided_key and provided_key == ADMIN_API_KEY:
        session["admin_authorized"] = True
        return True

    # Allow local dev testing when FLASK_DEBUG is enabled and no ADMIN_API_KEY is configured
    if FLASK_DEBUG and not ADMIN_API_KEY:
        return True

    return False


@app.template_filter("timestamp_format")
def timestamp_format(ts):
    if not ts:
        return "N/A"
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%B %d, %Y, %I:%M:%S %p")


def load_transactions():
    if TRANSACTIONS_FILE.exists():
        try:
            with open(TRANSACTIONS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_transaction(key, payload):
    txs = load_transactions()
    txs[str(key)] = payload
    with open(TRANSACTIONS_FILE, "w", encoding="utf-8") as f:
        json.dump(txs, f, indent=2)


def save_token_metadata(token_id, student_name, degree, cert_id, student_wallet, doc_hash):
    payload = {
        "name": f"Animus Soulbound Degree #{token_id}",
        "description": f"Non-transferable academic credential issued to {student_name}.",
        "image": f"{PUBLIC_BASE_URL}/static/animus-logo.png",
        "attributes": [
            {"trait_type": "Student Name", "value": student_name},
            {"trait_type": "Degree", "value": degree},
            {"trait_type": "Certificate ID", "value": cert_id},
            {"trait_type": "Custodial Wallet", "value": student_wallet},
            {"trait_type": "Digital Twin Hash", "value": doc_hash},
        ],
    }
    path = METADATA_DIR / f"{token_id}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return path


def load_token_metadata(token_id):
    path = METADATA_DIR / f"{token_id}.json"
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _iter_metadata_newest_first():
    items = []
    for path in METADATA_DIR.glob("*.json"):
        try:
            tid = int(path.stem)
            with open(path, "r", encoding="utf-8") as f:
                items.append((tid, json.load(f)))
        except (ValueError, OSError, json.JSONDecodeError):
            continue
    return sorted(items, key=lambda x: x[0], reverse=True)


def find_tokens_by_cert_id(cert_id: str):
    """Token ids whose stored Certificate ID matches (case-insensitive), newest first."""
    wanted = (cert_id or "").strip().lower()
    if not wanted:
        return []
    found = []
    for tid, data in _iter_metadata_newest_first():
        for attr in data.get("attributes", []):
            if attr.get("trait_type") == "Certificate ID" and str(attr.get("value", "")).strip().lower() == wanted:
                found.append(tid)
                break
    return found


def get_onchain_owner(token_id: int):
    """Return the SBT holder address, or None if the token is not on the connected chain."""
    if contract is None:
        return None
    try:
        return contract.functions.ownerOf(token_id).call()
    except Exception:
        return None


def find_existing_issue(cert_id: str, doc_hash: str):
    """Token id already live on the chain with this Certificate ID or this exact file, else None."""
    wanted = (cert_id or "").strip().lower()
    for tid, data in _iter_metadata_newest_first():
        attrs = {
            a.get("trait_type"): str(a.get("value", "")).strip().lower()
            for a in data.get("attributes", []) if isinstance(a, dict)
        }
        if attrs.get("Certificate ID") == wanted or attrs.get("Digital Twin Hash") == (doc_hash or "").lower():
            if get_onchain_owner(tid) is not None:
                return tid
    return None


def extract_minted_token_id(tx_receipt) -> int:
    if contract is not None:
        try:
            events = contract.events.CredentialMinted().process_receipt(tx_receipt)
            if events:
                return int(events[0]["args"]["tokenId"])
        except Exception:
            pass
        try:
            transfer_events = contract.events.Transfer().process_receipt(tx_receipt)
            if transfer_events:
                return int(transfer_events[0]["args"]["tokenId"])
        except Exception:
            pass
    transfer_topic = Web3.keccak(text="Transfer(address,address,uint256)").hex()
    for log in tx_receipt.get("logs", []):
        topics = [t.hex() if hasattr(t, "hex") else str(t) for t in log.get("topics", [])]
        if (
            topics
            and topics[0].lower().removeprefix("0x") == transfer_topic.removeprefix("0x")
            and len(topics) >= 4
        ):
            return int(topics[3], 16)
    raise RuntimeError("Could not parse minted tokenId from transaction receipt.")


def generate_qr_and_stamp_pdf(input_path: Path, token_id: int, output_pdf_path: Path):
    verify_url = f"{PUBLIC_BASE_URL}/verify?token_id={token_id}"
    qr_path = STATIC_QR_DIR / f"qr_token_{token_id}.png"
    qr_img = qrcode.make(verify_url)
    with open(qr_path, "wb") as qr_file:
        qr_img.save(qr_file)

    if input_path.suffix.lower() == ".pdf":
        doc = fitz.open(str(input_path))
        page = doc[0]
        rect = fitz.Rect(
            page.rect.width - 120,
            page.rect.height - 120,
            page.rect.width - 20,
            page.rect.height - 20,
        )
        page.insert_image(rect, filename=str(qr_path))
        doc.save(str(output_pdf_path))
        doc.close()
        return output_pdf_path, qr_path, verify_url

    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    page.insert_image(fitz.Rect(36, 36, 559, 680), filename=str(input_path))
    page.insert_image(fitz.Rect(455, 700, 555, 800), filename=str(qr_path))
    doc.save(str(output_pdf_path))
    doc.close()
    return output_pdf_path, qr_path, verify_url


# --- GDPR / DPDP Off-Chain Metadata Endpoint ---
@app.route("/api/metadata/<int:token_id>", methods=["GET", "DELETE"])
def api_metadata(token_id: int):
    path = METADATA_DIR / f"{token_id}.json"
    if request.method == "DELETE":
        if not _is_authorized_issuer():
            abort(401, description="Unauthorized deletion attempt.")
        if path.exists():
            path.unlink()
            return jsonify({"deleted": True, "token_id": token_id})
        abort(404, description="Metadata record not found.")

    if not path.exists():
        abort(404, description="Credential metadata deleted under GDPR/DPDP request or non-existent.")

    with open(path, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))


# --- Basic Routes ---
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/contract_info")
def contract_info():
    return render_template("contract_info.html", CONTRACT_ADDRESS=CONTRACT_ADDRESS)


@app.route("/help")
def help():
    return render_template("help.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or not email or not password:
            flash("All fields are required.", "danger")
            return redirect(url_for("register"))
        if institutions_col is not None:
            if institutions_col.find_one({"email": email}):
                flash("Institution already registered.", "warning")
                return redirect(url_for("login"))
            institutions_col.insert_one({
                "name": name,
                "email": email,
                "password_hash": generate_password_hash(password),
                "created_at": datetime.now(timezone.utc),
            })
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for("login"))
        flash("Database unavailable.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if institutions_col is not None:
            user = institutions_col.find_one({"email": email})
            if user and check_password_hash(user["password_hash"], password):
                session["institution_id"] = str(user["_id"])
                session["institution_name"] = user["name"]
                flash(f"Welcome back, {user['name']}!", "success")
                return redirect(url_for("issue"))
        flash("Invalid credentials.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("login"))


# --- Custodial Soulbound Issuance ---
@app.route("/issue", methods=["GET", "POST"])
def issue():
    if not _is_authorized_issuer():
        flash("Authentication required to issue credentials.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        cert_id = request.form.get("cert_id", "").strip()
        student_name = request.form.get("student_name", "").strip()
        degree = request.form.get("degree", "").strip()
        file = request.files.get("file")

        if not cert_id or not student_name or not degree or not file:
            flash("Certificate ID, student name, degree, and certificate file are required.", "danger")
            return redirect(url_for("issue"))

        if not ADMIN_PRIVATE_KEY or not ADMIN_ADDRESS or contract is None:
            flash("Server wallet (ADMIN_PRIVATE_KEY / ADMIN_ADDRESS) or contract ABI is not configured.", "danger")
            return redirect(url_for("issue"))

        raw_upload = UPLOAD_FOLDER / f"{int(time.time())}_{file.filename}"
        file.save(raw_upload)

        try:
            doc_hash = compute_sha256_hex(raw_upload)

            existing = find_existing_issue(cert_id, doc_hash)
            if existing is not None:
                flash(f"Already issued: this Certificate ID or file is token #{existing}. Nothing new was minted.", "warning")
                return redirect(url_for("issue", issued=existing))

            student_account = Account.create()
            student_wallet = student_account.address

            admin_addr = Web3.to_checksum_address(ADMIN_ADDRESS)
            nonce = w3.eth.get_transaction_count(admin_addr)

            provisional_uri = f"{PUBLIC_BASE_URL}/api/metadata/pending"
            tx = contract.functions.mintCert(student_wallet, provisional_uri).build_transaction({
                "from": admin_addr,
                "nonce": nonce,
                "gas": 500000,
                "gasPrice": w3.eth.gas_price,
            })
            signed_tx = w3.eth.account.sign_transaction(tx, private_key=ADMIN_PRIVATE_KEY)
            tx_hash_bytes = w3.eth.send_raw_transaction(signed_tx.raw_transaction)
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash_bytes)
            tx_hash_hex = Web3.to_hex(receipt["transactionHash"])

            token_id = extract_minted_token_id(receipt)
            final_uri = f"{PUBLIC_BASE_URL}/api/metadata/{token_id}"

            if HAS_SET_TOKEN_URI:
                try:
                    uri_tx = contract.functions.setTokenURI(token_id, final_uri).build_transaction({
                        "from": admin_addr,
                        "nonce": w3.eth.get_transaction_count(admin_addr),
                        "gas": 200000,
                        "gasPrice": w3.eth.gas_price,
                    })
                    signed_uri = w3.eth.account.sign_transaction(uri_tx, private_key=ADMIN_PRIVATE_KEY)
                    w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(signed_uri.raw_transaction))
                except Exception as uri_exc:
                    print(f"setTokenURI skipped/failed: {uri_exc}")

            save_token_metadata(token_id, student_name, degree, cert_id, student_wallet, doc_hash)

            verify_url = f"{PUBLIC_BASE_URL}/verify?token_id={token_id}"

            record_summary = {
                "token_id": token_id,
                "cert_id": cert_id,
                "student_name": student_name,
                "degree": degree,
                "student_wallet": student_wallet,
                "doc_hash": doc_hash,
                "tx_hash": tx_hash_hex,
                "verify_url": verify_url,
            }
            save_transaction(token_id, record_summary)

            if records_col is not None:
                try:
                    records_col.insert_one({
                        **record_summary,
                        "issued_by": session.get("institution_name", "Animus-Lens Authority"),
                        "issued_at": datetime.now(timezone.utc),
                    })
                except Exception as exc:
                    print(f"MongoDB insert warning: {exc}")

            flash(f"Minted Soulbound Token #{token_id} for {student_name}.", "success")
            return redirect(url_for("issue", issued=token_id))

        except Exception as exc:
            flash(f"Minting failed: {exc}", "danger")
            return redirect(url_for("issue"))
        finally:
            if raw_upload.exists():
                raw_upload.unlink(missing_ok=True)

    issued = None
    issued_id = request.args.get("issued", "").strip()
    if issued_id.isdigit():
        issued = load_transactions().get(issued_id)
    return render_template("issue.html", issued=issued, CONTRACT_ADDRESS=CONTRACT_ADDRESS)


@app.route("/issued_doc/<int:token_id>")
def download_stamped_cert(token_id: int):
    pdf_path = ISSUED_DOCS_DIR / f"stamped_token_{token_id}.pdf"
    if not pdf_path.exists():
        abort(404)
    return send_file(pdf_path, as_attachment=True, download_name=f"Animus_Credential_{token_id}.pdf")


# --- Two-Step Detective Verification (/verify?token_id=<id>) ---
@app.route("/verify", methods=["GET", "POST"])
def verify():
    token_id_param = request.args.get("token_id") or request.form.get("token_id")
    cert_id_param = (request.args.get("cert_id") or request.form.get("cert_id") or "").strip()

    # Public lookup: a verifier can type the Certificate ID printed on the document instead of using a QR code.
    if not token_id_param and cert_id_param:
        candidates = find_tokens_by_cert_id(cert_id_param)
        found = next((t for t in candidates if contract is None or get_onchain_owner(t) is not None), None)
        if found is None:
            flash(f"No issued certificate found with ID '{cert_id_param}'.", "warning")
            return render_template("verify.html", step="upload", result=None)
        token_id_param = str(found)

    if request.method == "GET" and token_id_param:
        try:
            tid = int(token_id_param)
        except ValueError:
            flash("Invalid token ID.", "danger")
            return render_template("verify.html", step="upload", result=None)

        metadata = load_token_metadata(tid)
        if not metadata:
            flash(f"Token #{tid} metadata not found or deleted under GDPR/DPDP.", "warning")
            return render_template("verify.html", step="upload", result=None)

        owner_addr = get_onchain_owner(tid)
        if contract is not None and owner_addr is None:
            flash(f"Record #{tid} exists locally but was not found on the blockchain.", "warning")
            return render_template("verify.html", step="upload", result=None)

        return render_template(
            "verify.html",
            step="challenge",
            token_id=tid,
            metadata=metadata,
            owner_addr=owner_addr,
            result=None,
        )

    if request.method == "POST":
        photo = request.files.get("document_photo") or request.files.get("file")
        if not photo:
            flash("Please upload or capture a photo of the physical certificate.", "danger")
            return redirect(url_for("verify", token_id=token_id_param) if token_id_param else url_for("verify"))

        tid = None
        if token_id_param:
            try:
                tid = int(token_id_param)
            except ValueError:
                tid = None

        metadata = load_token_metadata(tid) if tid is not None else None
        if metadata is None:
            flash("No issued record found. Enter the Certificate ID printed on the certificate (or a token ID).", "warning")
            return render_template("verify.html", step="upload", result=None)
        owner_addr = get_onchain_owner(tid)
        if contract is not None and owner_addr is None:
            flash(f"Record #{tid} was not found on the blockchain.", "warning")
            return render_template("verify.html", step="upload", result=None)

        temp_path = UPLOAD_FOLDER / f"{int(time.time())}_{photo.filename}"
        photo.save(temp_path)

        try:
            report = analyze_document_forensics(temp_path, ocr_reader, expected_metadata=metadata)
            uploaded_hash = compute_sha256_hex(temp_path)
        finally:
            if temp_path.exists():
                temp_path.unlink(missing_ok=True)

        expected_hash = ""
        if metadata:
            for attr in metadata.get("attributes", []):
                if attr.get("trait_type") == "Digital Twin Hash":
                    expected_hash = str(attr.get("value", ""))

        result_payload = {
            "token_id": tid,
            "metadata": metadata,
            "report": report,
            "uploaded_hash": uploaded_hash,
            "expected_hash": expected_hash,
            "owner_addr": owner_addr,
            "hash_matches": bool(expected_hash) and (uploaded_hash.lower() == expected_hash.lower()),
        }

        return render_template(
            "verify.html",
            step="result",
            token_id=tid,
            metadata=metadata,
            result=result_payload,
        )

    return render_template("verify.html", step="upload", result=None)


if __name__ == "__main__":
    if not TRANSACTIONS_FILE.exists():
        with open(TRANSACTIONS_FILE, "w", encoding="utf-8") as f:
            json.dump({}, f)
    app.run(host="0.0.0.0", port=5000, debug=FLASK_DEBUG, use_reloader=False)