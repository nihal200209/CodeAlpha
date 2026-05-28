import os
from flask import Flask, request, escape
from werkzeug.security import check_password_hash
import sqlite3

app = Flask(__name__)

# REMEDIATION 1: Use Environment Variables for Secrets
# Never hardcode secrets. Load them from the host environment.
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))

@app.route('/login', methods=['POST'])
def login():
    # Safely get form data, defaulting to empty strings if missing
    username = request.form.get('username', '')
    password = request.form.get('password', '')

    # Use a context manager to ensure the database connection closes safely
    with sqlite3.connect('users.db') as conn:
        cursor = conn.cursor()
        
        # REMEDIATION 2: Use Parameterized Queries (Prevents SQLi)
        # The '?' placeholders tell the SQL engine to treat inputs strictly as data, not commands.
        query = "SELECT password_hash FROM users WHERE username = ?"
        cursor.execute(query, (username,))
        record = cursor.fetchone()

        # REMEDIATION 4: Verify Hashed Passwords
        # We assume passwords are now stored as secure hashes (e.g., bcrypt).
        if record and check_password_hash(record[0], password):
            
            # REMEDIATION 3: Output Encoding (Prevents XSS)
            # escape() sanitizes the input, turning <script> into safe HTML entities like &lt;script&gt;
            safe_username = escape(username)
            return f"<h1>Welcome back, {safe_username}!</h1>"
        else:
            # Use generic error messages so attackers can't enumerate valid usernames
            return "Invalid credentials."