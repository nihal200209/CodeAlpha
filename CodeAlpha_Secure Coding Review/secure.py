from flask import Flask, request
import sqlite3

app = Flask(__name__)
# Application Configuration
app.secret_key = "SUPER_SECRET_KEY_123" 

@app.route('/login', methods=['POST'])
def login():
    # Retrieve user input from the form
    username = request.form['username']
    password = request.form['password']

    # Connect to the database
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Check credentials in the database
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)
    record = cursor.fetchone()

    if record:
        # Greet the user
        return f"<h1>Welcome back, {username}!</h1>"
    else:
        return "Invalid credentials."