
from database import get_db

def log_action(username, action, filename):
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "INSERT INTO logs(username, action, filename) VALUES (?,?,?)",
        (username, action, filename)
    )
    conn.commit()
    conn.close()


