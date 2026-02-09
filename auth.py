from database import get_db
import hashlib

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def authenticate(username, password):
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "SELECT * FROM users WHERE username=? AND password=?",
        (username, hash_pw(password))
    )
    result = c.fetchone()
    conn.close()
    return result is not None

def register_user(username, password):
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "INSERT INTO users(username, password) VALUES (?,?)",
        (username, hash_pw(password))
    )
    conn.commit()
    conn.close()
