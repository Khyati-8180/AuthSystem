from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import bcrypt
from datetime import datetime, timedelta

app = Flask(__name__)

MAX_ATTEMPTS = 5        # block after 5 wrong passwords
LOCKOUT_MINUTES = 10   # locked for 10 minutes

def init_db():
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()

    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password BLOB
        )
    ''')

    # ✅ NEW: track failed login attempts
    cur.execute('''
        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT PRIMARY KEY,
            attempts INTEGER DEFAULT 0,
            locked_until TEXT DEFAULT NULL
        )
    ''')

    conn.commit()
    conn.close()

init_db()

# ── helpers ──────────────────────────────────────────────

def get_attempt_info(cur, username):
    cur.execute("SELECT attempts, locked_until FROM login_attempts WHERE username=?", (username,))
    return cur.fetchone()

def is_locked(locked_until_str):
    if not locked_until_str:
        return False, None
    locked_until = datetime.fromisoformat(locked_until_str)
    if datetime.now() < locked_until:
        remaining = int((locked_until - datetime.now()).total_seconds() / 60) + 1
        return True, remaining
    return False, None

def record_failed(cur, conn, username):
    row = get_attempt_info(cur, username)
    if row is None:
        cur.execute("INSERT INTO login_attempts (username, attempts) VALUES (?, 1)", (username,))
        attempts = 1
    else:
        attempts = row[0] + 1
        locked_until = None
        if attempts >= MAX_ATTEMPTS:
            locked_until = (datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
        cur.execute(
            "UPDATE login_attempts SET attempts=?, locked_until=? WHERE username=?",
            (attempts, locked_until, username)
        )
    conn.commit()
    return attempts

def reset_attempts(cur, conn, username):
    cur.execute("DELETE FROM login_attempts WHERE username=?", (username,))
    conn.commit()

# ── routes ───────────────────────────────────────────────

@app.route('/')
def home():
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        if len(username) < 3:
            return render_template('signup.html', error="Username must be at least 3 characters ❌")
        if len(password) < 6:
            return render_template('signup.html', error="Password must be at least 6 characters ❌")

        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        conn = sqlite3.connect('users.db')
        cur = conn.cursor()
        try:
            cur.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hashed_pw))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return render_template('signup.html',
                                   error="Username already exists ❌ — please login instead.",
                                   user_exists=True)
        except Exception as e:
            conn.close()
            return render_template('signup.html', error=f"Database error: {str(e)}")

        conn.close()
        return redirect(url_for('home'))

    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return redirect(url_for('home'))

    username = request.form['username'].strip()
    password = request.form['password'].strip()

    conn = sqlite3.connect('users.db')
    cur = conn.cursor()

    # ✅ 1. Check if account is locked
    row = get_attempt_info(cur, username)
    if row:
        locked, remaining = is_locked(row[1])
        if locked:
            conn.close()
            return render_template('login.html',
                error=f"🔒 Account locked. Too many failed attempts. Try again in {remaining} minute(s).")

    # ✅ 2. Check user exists
    cur.execute("SELECT password FROM users WHERE username=?", (username,))
    user = cur.fetchone()

    if not user:
        conn.close()
        return render_template('login.html', error="User not found ❌")

    # ✅ 3. Check password
    if bcrypt.checkpw(password.encode('utf-8'), user[0]):
        reset_attempts(cur, conn, username)   # clear attempts on success
        conn.close()
        return render_template('dashboard.html', username=username)
    else:
        attempts = record_failed(cur, conn, username)
        conn.close()
        remaining_attempts = MAX_ATTEMPTS - attempts
        if remaining_attempts <= 0:
            return render_template('login.html',
                error=f"🔒 Account locked for {LOCKOUT_MINUTES} minutes after too many failed attempts.")
        return render_template('login.html',
            error=f"Wrong password ❌ — {remaining_attempts} attempt(s) left before lockout.")

if __name__ == '__main__':
    app.run(debug=True)