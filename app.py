import os
import json
import base64
import hashlib
import secrets
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory, jsonify
from cryptography.fernet import Fernet
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
ENCRYPTED_FOLDER = BASE_DIR / "encrypted_files"
LOG_FOLDER = BASE_DIR / "logs"
HISTORY_FILE = LOG_FOLDER / "history.json"
APP_LOG_FILE = LOG_FOLDER / "app.log"

for folder in [UPLOAD_FOLDER, ENCRYPTED_FOLDER, LOG_FOLDER]:
    folder.mkdir(parents = True, exist_ok = True)

if not HISTORY_FILE.exists():
    HISTORY_FILE.write_text("[]", encoding = "utf-8")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(16))
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


def derive_fernet_key(password):
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def get_cipher(password):
    return Fernet(derive_fernet_key(password))


def write_log(action, details):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with APP_LOG_FILE.open("a", encoding = "utf-8") as log_file:
        log_file.write(timestamp + " | " + action + " | " + details + "\n")


def read_history():
    try:
        with HISTORY_FILE.open("r", encoding = "utf-8") as history_file:
            return json.load(history_file)
    except Exception:
        return []


def save_history(action_type, title, status, details):
    records = read_history()
    records.insert(0, {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": action_type,
        "title": title,
        "status": status,
        "details": details
    })
    records = records[:20]
    with HISTORY_FILE.open("w", encoding = "utf-8") as history_file:
        json.dump(records, history_file, indent = 2)


def file_size_text(num_bytes):
    size_val = float(num_bytes)
    for unit_name in ["B", "KB", "MB", "GB"]:
        if size_val < 1024 or unit_name == "GB":
            return str(round(size_val, 2)) + " " + unit_name
        size_val = size_val / 1024


@app.route("/")
def home():
    history_vals = read_history()
    return render_template("index.html", history = history_vals)


@app.route("/file", methods = ["POST"])
def file_crypto():
    mode_val = request.form.get("mode", "encrypt")
    password_val = request.form.get("password", "").strip()
    upload_val = request.files.get("file")

    if not upload_val or upload_val.filename == "":
        flash("Please choose a file.", "danger")
        return redirect(url_for("home"))

    if not password_val:
        flash("Please enter a password.", "danger")
        return redirect(url_for("home"))

    safe_name = secure_filename(upload_val.filename)
    if safe_name == "":
        flash("Invalid file name.", "danger")
        return redirect(url_for("home"))

    source_path = UPLOAD_FOLDER / safe_name
    upload_val.save(source_path)
    source_bytes = source_path.read_bytes()
    cipher_val = get_cipher(password_val)

    try:
        if mode_val == "encrypt":
            result_bytes = cipher_val.encrypt(source_bytes)
            output_name = safe_name + ".enc"
            status_msg = "File encrypted successfully."
        else:
            result_bytes = cipher_val.decrypt(source_bytes)
            output_name = safe_name.replace(".enc", "")
            if output_name == safe_name:
                output_name = "decrypted_" + safe_name
            status_msg = "File decrypted successfully."

        output_path = ENCRYPTED_FOLDER / output_name
        output_path.write_bytes(result_bytes)
        details_val = "Input: " + safe_name + " | Output: " + output_name
        write_log("FILE_" + mode_val.upper(), details_val)
        save_history("File", safe_name, "Success", details_val)
        return render_template("index.html", history = read_history(), file_result = {
            "mode": mode_val.title(),
            "input_name": safe_name,
            "output_name": output_name,
            "input_size": file_size_text(len(source_bytes)),
            "output_size": file_size_text(len(result_bytes)),
            "status": status_msg
        })
    except Exception as error_obj:
        err_msg = "Operation failed. Check that the password and file type match the selected mode."
        write_log("FILE_ERROR", safe_name + " | " + str(error_obj))
        save_history("File", safe_name, "Failed", str(error_obj))
        flash(err_msg, "danger")
        return redirect(url_for("home"))


@app.route("/chat", methods = ["POST"])
def chat_crypto():
    sender_val = request.form.get("sender", "User A")
    receiver_val = request.form.get("receiver", "User B")
    message_val = request.form.get("message", "").strip()
    chat_password = request.form.get("chat_password", "").strip()

    if not message_val or not chat_password:
        flash("Please enter both a message and a chat password.", "danger")
        return redirect(url_for("home"))

    try:
        cipher_val = get_cipher(chat_password)
        encrypted_text = cipher_val.encrypt(message_val.encode("utf-8")).decode("utf-8")
        decrypted_text = cipher_val.decrypt(encrypted_text.encode("utf-8")).decode("utf-8")
        details_val = sender_val + " to " + receiver_val
        write_log("CHAT_ENCRYPT", details_val)
        save_history("Chat", details_val, "Success", "Encrypted secure message")
        return render_template("index.html", history = read_history(), chat_result = {
            "sender": sender_val,
            "receiver": receiver_val,
            "original": message_val,
            "encrypted": encrypted_text,
            "decrypted": decrypted_text,
            "status": "Message encrypted and decrypted successfully."
        })
    except Exception as error_obj:
        write_log("CHAT_ERROR", str(error_obj))
        save_history("Chat", sender_val + " to " + receiver_val, "Failed", str(error_obj))
        flash("Chat encryption failed.", "danger")
        return redirect(url_for("home"))


@app.route("/download/<path:filename>")
def download_file(filename):
    return send_from_directory(str(ENCRYPTED_FOLDER), filename, as_attachment = True)


@app.route("/api/history")
def api_history():
    return jsonify(read_history())


def open_browser():
    webbrowser.open_new("http://127.0.0.1:5000")


if __name__ == "__main__":
    threading.Timer(1.25, open_browser).start()
    app.run(debug = False)
