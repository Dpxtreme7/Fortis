import hashlib
import sqlite3
from flask import Flask, request, jsonify
import jwt

app = Flask(__name__)
JWT_SECRET = "supersecret123"

@app.route("/login", methods=["POST"])
def login():
    username = request.json.get("username", "")
    password = request.json.get("password", "")
    pw_hash = hashlib.md5(password.encode()).hexdigest()

    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    query = f"SELECT id, role FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    row = cur.execute(query).fetchone()
    if row:
        token = jwt.encode({"sub": row[0], "role": row[1]}, JWT_SECRET, algorithm="HS256")
        return jsonify({"token": token})
    return jsonify({"error": "Invalid credentials"}), 401

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
