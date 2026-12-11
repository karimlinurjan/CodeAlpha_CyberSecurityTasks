import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)

# Vulnerability 1: Hardcoded Secret Key
app.config['SECRET_KEY'] = 'super_secret_password_123'


@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    # Vulnerability 2: SQL Injection (unsafe string formatting)
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()

    if user:
        return "Login successful!"
    return "Invalid credentials"


@app.route('/ping')
def ping():
    host = request.args.get('host', '127.0.0.1')
    # Vulnerability 3: OS Command Injection (shell=True with user input)
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return output


if __name__ == '__main__':
    # Vulnerability 4: Flask app running with Debug Mode enabled
    app.run(debug=True, host='0.0.0.0')