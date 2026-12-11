import os
import platform
import re
import sqlite3
import subprocess
from contextlib import closing

from flask import Flask, request
from werkzeug.security import check_password_hash

app = Flask(__name__)

# Remediation 1: secret key comes from an environment variable, not from source code
secret = os.environ.get("FLASK_SECRET_KEY")
if not secret:
    raise RuntimeError("Set the FLASK_SECRET_KEY environment variable")
app.config["SECRET_KEY"] = secret

# Strict hostname/IP pattern: must start and end with a letter or digit (blocks "-f" style options)
HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253}[A-Za-z0-9])?")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # Remediation 2: parameterized query + hashed password check
    with closing(sqlite3.connect("users.db")) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        )
        row = cursor.fetchone()

    if row and check_password_hash(row[0], password):
        return "Login successful!"
    return "Invalid credentials", 401


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")

    # Remediation 3: validate input, no shell, timeout, OS-aware flag
    if not HOST_RE.fullmatch(host):
        return "Invalid host format", 400

    count_flag = "-n" if platform.system() == "Windows" else "-c"
    try:
        result = subprocess.run(
            ["ping", count_flag, "1", host],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "Ping timed out", 504

    return result.stdout, 200, {"Content-Type": "text/plain"}


if __name__ == "__main__":
    # Remediation 4: debug off, bind to localhost only
    app.run(debug=False, host="127.0.0.1")