import os
import re
import sqlite3
import uuid
import time
import threading
from flask import (
    Flask, render_template, request,
    redirect, session, flash, send_file
)
from cryptography.fernet import Fernet

# --------------------------------------------------
# APP CONFIG
# --------------------------------------------------
app = Flask(__name__)
app.secret_key = "securevault_secret_key"

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
OUTPUT_FOLDER = os.path.join(BASE_DIR, "output")
DB_PATH = os.path.join(BASE_DIR, "securevault.db")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(OUTPUT_FOLDER, exist_ok=True)

# --------------------------------------------------
# DATABASE INIT
# --------------------------------------------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT,
            filename TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

init_db()

# --------------------------------------------------
# HELPERS
# --------------------------------------------------
def safe_filename(name):
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", name)

def log_action(user, action, filename):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO logs (username, action, filename) VALUES (?,?,?)",
        (user, action, filename)
    )
    conn.commit()
    conn.close()

def cleanup_old_files(delay=300):
    def cleaner():
        time.sleep(delay)
        for folder in (UPLOAD_FOLDER, OUTPUT_FOLDER):
            for f in os.listdir(folder):
                path = os.path.join(folder, f)
                if os.path.isfile(path):
                    try:
                        os.remove(path)
                    except:
                        pass
    threading.Thread(target=cleaner, daemon=True).start()

def login_required(func):
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect("/")
        return func(*args, **kwargs)
    wrapper.__name__ = func.__name__
    return wrapper

# --------------------------------------------------
# AUTH
# --------------------------------------------------
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username")
        p = request.form.get("password")

        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username=?", (u,))
        row = c.fetchone()
        conn.close()

        if row and row[0] == p:
            session["user"] = u
            return redirect("/dashboard")

        flash("Invalid username or password")

    return render_template("login.html")

@app.route("/register", methods=["POST"])
def register():
    u = request.form.get("username")
    p = request.form.get("password")
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO users VALUES (?,?)", (u, p))
        conn.commit()
        conn.close()
        flash("Registration successful")
    except:
        flash("User already exists")
    return redirect("/")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

# --------------------------------------------------
# ENCRYPT
# --------------------------------------------------
@app.route("/encrypt", methods=["GET", "POST"])
@login_required
def encrypt():
    recommended_key = None

    if request.method == "POST":
        file = request.files.get("file")
        if not file:
            flash("No file selected")
            return redirect("/encrypt")

        clean = safe_filename(file.filename)
        upload_name = f"{uuid.uuid4()}_{clean}"
        upload_path = os.path.join(UPLOAD_FOLDER, upload_name)
        file.save(upload_path)

        # key recommendation
        size_kb = os.path.getsize(upload_path) / 1024
        recommended_key = "AES-128" if size_kb < 1024 else "AES-256"

        key = Fernet.generate_key()
        fernet = Fernet(key)

        with open(upload_path, "rb") as f:
            encrypted = fernet.encrypt(f.read())

        output_name = f"enc_{clean}"
        output_path = os.path.join(OUTPUT_FOLDER, output_name)
        with open(output_path, "wb") as f:
            f.write(encrypted)

        log_action(session["user"], "ENCRYPT", clean)
        cleanup_old_files()

        flash(f"Encryption key (SAVE THIS): {key.decode()}")
        return send_file(output_path, as_attachment=True)

    return render_template("encrypt.html", recommended_key=recommended_key)

# --------------------------------------------------
# DECRYPT
# --------------------------------------------------
@app.route("/decrypt", methods=["GET", "POST"])
@login_required
def decrypt():
    if request.method == "POST":
        file = request.files.get("file")
        key = request.form.get("key")

        if not file or not key:
            flash("File and key required")
            return redirect("/decrypt")

        clean = safe_filename(file.filename)
        upload_name = f"{uuid.uuid4()}_{clean}"
        upload_path = os.path.join(UPLOAD_FOLDER, upload_name)
        file.save(upload_path)

        try:
            fernet = Fernet(key.encode())
            with open(upload_path, "rb") as f:
                decrypted = fernet.decrypt(f.read())

            output_name = f"dec_{clean.replace('enc_', '')}"
            output_path = os.path.join(OUTPUT_FOLDER, output_name)
            with open(output_path, "wb") as f:
                f.write(decrypted)

            log_action(session["user"], "DECRYPT", clean)
            cleanup_old_files()

            return send_file(output_path, as_attachment=True)

        except:
            flash("Decryption failed. Wrong key or file.")
            return redirect("/decrypt")

    return render_template("decrypt.html")

# --------------------------------------------------
# ACTIVITY LOGS
# --------------------------------------------------
@app.route("/activity")
@login_required
def activity():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # ADMIN sees ALL logs
    if session["user"] == "admin":
        c.execute("""
            SELECT username, action, filename, timestamp
            FROM logs
            ORDER BY timestamp DESC
        """)
    # Normal user sees ONLY their logs
    else:
        c.execute("""
            SELECT username, action, filename, timestamp
            FROM logs
            WHERE username=?
            ORDER BY timestamp DESC
        """, (session["user"],))

    logs = c.fetchall()
    conn.close()
    return render_template("logs.html", logs=logs)


# --------------------------------------------------
# RUN
# --------------------------------------------------
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

