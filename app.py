from pathlib import Path
import logging
import pickle
import uuid

import pandas as pd
import pefile
from cloud_hybrid_pipeline import load_saved_bundle, predict as predict_behavior_records, run_pipeline
from docx import Document
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
MODEL_PATH = BASE_DIR / "ransomware_model.pkl"
FEATURES_PATH = BASE_DIR / "features.pkl"
HYBRID_ARTIFACTS_DIR = BASE_DIR / "hybrid_artifacts"
ALLOWED_EXTENSIONS = {".exe", ".docx", ".txt"}
TEXT_KEYWORDS = [
    "encrypt",
    "decrypt",
    "bitcoin",
    "ransom",
    "wallet",
    "payment",
    "private key",
    "pay now",
]
BEHAVIOR_INPUT_FIELDS = [
    {"name": "cpu_usage", "label": "CPU Usage", "placeholder": "82", "step": "0.01"},
    {"name": "memory_usage", "label": "Memory Usage", "placeholder": "76", "step": "0.01"},
    {"name": "file_modifications", "label": "File Modifications", "placeholder": "240", "step": "1"},
    {"name": "file_extensions_changed", "label": "Extension Changes", "placeholder": "35", "step": "1"},
    {"name": "packets", "label": "Packets", "placeholder": "1800", "step": "1"},
    {"name": "flow_duration", "label": "Flow Duration", "placeholder": "22", "step": "0.01"},
    {"name": "bytes_sent", "label": "Bytes Sent", "placeholder": "950000", "step": "1"},
    {"name": "bytes_received", "label": "Bytes Received", "placeholder": "410000", "step": "1"},
    {"name": "process_count", "label": "Process Count", "placeholder": "120", "step": "1"},
    {"name": "thread_count", "label": "Thread Count", "placeholder": "310", "step": "1"},
    {"name": "api_calls", "label": "API Calls", "placeholder": "450", "step": "1"},
    # NEW: Cloud-specific ransomware detection fields
    {"name": "suspicious_process_score", "label": "Suspicious Process Score", "placeholder": "0", "step": "1"},
    {"name": "encryption_burst_score", "label": "Encryption Burst Score", "placeholder": "0", "step": "1"},
    {"name": "process_spawn_rate", "label": "Process Spawn Rate", "placeholder": "0", "step": "1"},
    {"name": "security_tool_kill_attempts", "label": "Security Kill Attempts", "placeholder": "0", "step": "1"},
    {"name": "outbound_connection_burst", "label": "Outbound Connections", "placeholder": "0", "step": "1"},
    {"name": "extension_spread_ratio", "label": "Extension Spread Ratio", "placeholder": "0.0", "step": "0.01"},
]
behavior_bundle_cache = None

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
app.logger.setLevel(logging.INFO)

with MODEL_PATH.open("rb") as model_file:
    model = pickle.load(model_file)

with FEATURES_PATH.open("rb") as features_file:
    features = pickle.load(features_file)

UPLOAD_FOLDER.mkdir(exist_ok=True)


def build_response(status, message, **extra):
    payload = {"status": status, "result": message}
    payload.update(extra)
    return payload


def get_behavior_bundle():
    global behavior_bundle_cache

    if behavior_bundle_cache is not None:
        return behavior_bundle_cache

    try:
        behavior_bundle_cache = load_saved_bundle(HYBRID_ARTIFACTS_DIR)
        return behavior_bundle_cache
    except FileNotFoundError:
        app.logger.info("Hybrid artifacts were not found. Training a lightweight behavior model.")

    run_pipeline(
        output_dir=HYBRID_ARTIFACTS_DIR,
        tune_hyperparameters=False,
        max_samples_per_class=5000,
    )
    behavior_bundle_cache = load_saved_bundle(HYBRID_ARTIFACTS_DIR)
    return behavior_bundle_cache


def save_upload(file_storage):
    original_name = secure_filename(file_storage.filename or "")
    if not original_name:
        raise ValueError("No file selected")

    extension = Path(original_name).suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Unsupported file type")

    unique_name = f"{uuid.uuid4().hex}{extension}"
    target_path = UPLOAD_FOLDER / unique_name
    file_storage.save(target_path)
    return target_path, original_name, extension


def extract_exe_features(file_path):
    try:
        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories()
    except (FileNotFoundError, pefile.PEFormatError, OSError, ValueError):
        return None

    return [
        pe.FILE_HEADER.Machine,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].Size,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].VirtualAddress,
        pe.OPTIONAL_HEADER.MajorImageVersion,
        pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].VirtualAddress,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].Size,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[12].VirtualAddress,
        pe.OPTIONAL_HEADER.MajorLinkerVersion,
        pe.OPTIONAL_HEADER.MinorLinkerVersion,
        len(pe.sections),
        pe.OPTIONAL_HEADER.SizeOfStackReserve,
        pe.OPTIONAL_HEADER.DllCharacteristics,
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[2].Size,
        0,
    ]


def extract_docx_text(file_path):
    try:
        doc = Document(file_path)
    except (KeyError, OSError, ValueError):
        return ""
    return " ".join(p.text.lower() for p in doc.paragraphs)


def extract_txt_text(file_path):
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file_handle:
            return file_handle.read().lower()
    except OSError:
        return ""


def detect_text_ransomware(text):
    matched_keywords = [keyword for keyword in TEXT_KEYWORDS if keyword in text]
    score = len(matched_keywords)
    verdict = "Ransomware Detected" if score >= 2 else "Safe File"
    return {
        "verdict": verdict,
        "matched_keywords": matched_keywords,
        "keyword_score": score,
    }


def parse_behavior_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError("Behavior input must be a JSON object.")

    parsed = {}
    missing_fields = []

    for field in BEHAVIOR_INPUT_FIELDS:
        raw_value = payload.get(field["name"])
        if raw_value in (None, ""):
            missing_fields.append(field["label"])
            continue
        try:
            parsed[field["name"]] = float(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid value for {field['label']}") from exc

    if missing_fields:
        raise ValueError(f"Missing values for: {', '.join(missing_fields)}")

    parsed["protocol"] = str(payload.get("protocol", "tcp") or "tcp").strip() or "unknown"
    parsed["source_dataset"] = str(payload.get("source_dataset", "manual_input") or "manual_input").strip()
    return parsed


def scan_executable(file_path):
    feature_values = extract_exe_features(file_path)
    if feature_values is None:
        return build_response("error", "Invalid EXE file")

    sample = pd.DataFrame([feature_values], columns=features)
    prediction = int(model.predict(sample)[0])
    probability = None
    if hasattr(model, "predict_proba"):
        probability = float(model.predict_proba(sample)[0][1])

    result = "Safe File" if prediction == 1 else "Ransomware Detected"
    response = build_response(
        "ok",
        result,
        detector="ml_pe_header",
        feature_count=len(features),
    )
    if probability is not None:
        response["confidence"] = round(probability if prediction == 1 else 1 - probability, 4)
    return response


def scan_text_file(file_path, extension):
    text = extract_docx_text(file_path) if extension == ".docx" else extract_txt_text(file_path)
    details = detect_text_ransomware(text)
    return build_response(
        "ok",
        details["verdict"],
        detector="keyword_text_scan",
        keyword_score=details["keyword_score"],
        matched_keywords=details["matched_keywords"],
    )


def scan_behavior_input(payload):
    bundle = get_behavior_bundle()
    record = parse_behavior_payload(payload)
    prediction_frame = predict_behavior_records(bundle["model"], [record], bundle["selected_features"])
    prediction_row = prediction_frame.iloc[0]

    ransomware_probability = float(prediction_row["probability"]) if "probability" in prediction_row else None
    prediction = int(prediction_row["prediction"])
    result = "Ransomware Detected" if prediction == 1 else "Normal Activity"

    response = build_response(
        "ok",
        result,
        detector=f"hybrid_{bundle['best_model']}",
        input_mode="behavior",
        prediction=prediction,
        prediction_label="Ransomware" if prediction == 1 else "Normal",
        protocol=record["protocol"],
    )
    if ransomware_probability is not None:
        response["probability_of_ransomware"] = round(ransomware_probability, 4)
        response["confidence"] = round(
            ransomware_probability if prediction == 1 else 1 - ransomware_probability,
            4,
        )
    return response


@app.errorhandler(413)
def file_too_large(_error):
    return jsonify(build_response("error", "File is too large. Max size is 16 MB.")), 413


@app.route("/")
def home():
    return render_template("index.html", behavior_fields=BEHAVIOR_INPUT_FIELDS)


@app.route("/upload", methods=["POST"])
def upload():
    file = request.files.get("file")
    if not file:
        return jsonify(build_response("error", "No file selected")), 400

    try:
        file_path, original_name, extension = save_upload(file)
    except ValueError as exc:
        return jsonify(build_response("error", str(exc))), 400
    except OSError:
        app.logger.exception("Failed to save upload")
        return jsonify(build_response("error", "Could not save uploaded file")), 500

    try:
        if extension == ".exe":
            response = scan_executable(file_path)
        else:
            response = scan_text_file(file_path, extension)

        response["filename"] = original_name
        response["file_type"] = extension.lstrip(".")

        status_code = 200 if response["status"] == "ok" else 400
        return jsonify(response), status_code
    except Exception:
        app.logger.exception("Unexpected scan failure")
        return jsonify(build_response("error", "Server Error")), 500


@app.route("/get-system-telemetry", methods=["GET"])
def get_system_telemetry():
    """Endpoint to fetch real-time system telemetry for auto-fill."""
    try:
        import psutil
        import socket
        
        # Collect real-time system data
        cpu_usage = psutil.cpu_percent(interval=1)
        memory_usage = psutil.virtual_memory().percent
        network = psutil.net_io_counters()
        
        # Get process and thread counts
        process_count = len(psutil.pids())
        thread_count = sum(p.info.get('num_threads', 0) for p in psutil.process_iter(['num_threads']))
        
        # Get network connections
        try:
            connections = [c for c in psutil.net_connections(kind='inet') if c.status == 'ESTABLISHED']
            outbound_connections = len(connections)
        except (psutil.AccessDenied, AttributeError):
            outbound_connections = 0
        
        # Detect protocol
        protocol = "tcp"  # Default
        
        telemetry = {
            "cpu_usage": round(float(cpu_usage), 2),
            "memory_usage": round(float(memory_usage), 2),
            "file_modifications": 0,  # Placeholder - requires file monitoring
            "file_extensions_changed": 0,  # Placeholder
            "packets": int(network.packets_sent + network.packets_recv),
            "flow_duration": 1.0,
            "bytes_sent": int(network.bytes_sent),
            "bytes_received": int(network.bytes_recv),
            "process_count": int(process_count),
            "thread_count": int(thread_count),
            "api_calls": 0,  # Placeholder
            "suspicious_process_score": 0,  # Placeholder
            "encryption_burst_score": 0,  # Placeholder
            "process_spawn_rate": 0,  # Placeholder
            "security_tool_kill_attempts": 0,  # Placeholder
            "outbound_connection_burst": int(outbound_connections),
            "extension_spread_ratio": 0.0,  # Placeholder
            "protocol": protocol,
            "source_dataset": f"web_autofill:{socket.gethostname()}"
        }
        
        return jsonify({"status": "ok", "telemetry": telemetry}), 200
        
    except ImportError:
        return jsonify({"status": "error", "message": "psutil not installed"}), 500
    except Exception as exc:
        app.logger.exception("Failed to collect system telemetry")
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/predict-behavior", methods=["POST"])
def predict_behavior():
    payload = request.get_json(silent=True)
    if not payload:
        return jsonify(build_response("error", "No behavior data provided")), 400

    try:
        response = scan_behavior_input(payload)
        return jsonify(response), 200
    except ValueError as exc:
        return jsonify(build_response("error", str(exc))), 400
    except (FileNotFoundError, ImportError, OSError, RuntimeError) as exc:
        app.logger.exception("Behavior model is unavailable")
        return jsonify(build_response("error", f"Behavior model unavailable: {exc}")), 500
    except Exception:
        app.logger.exception("Unexpected behavior scan failure")
        return jsonify(build_response("error", "Server Error")), 500


if __name__ == "__main__":
    app.run(debug=True)
