"""In-memory SQLite with fake lab data. The card numbers are public test numbers."""
import sqlite3

import bcrypt


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash BLOB, role TEXT);
        CREATE TABLE cards (id INTEGER PRIMARY KEY, owner_id INTEGER, pan TEXT, cvv TEXT,
                            daily_limit INTEGER, status TEXT, nickname TEXT);
        CREATE TABLE transactions (id INTEGER PRIMARY KEY, owner_id INTEGER, merchant TEXT, amount_cents INTEGER);
    """)
    for uid, name, role in [(1, "alice", "USER"), (2, "bob", "USER"), (3, "admin", "ADMIN")]:
        hashed = bcrypt.hashpw(f"{name}-lab-pass".encode(), bcrypt.gensalt())
        db.execute("INSERT INTO users VALUES (?,?,?,?)", (uid, name, hashed, role))
    db.executemany("INSERT INTO cards VALUES (?,?,?,?,?,?,?)", [
        (101, 1, "4111111111111111", "123", 500, "ACTIVE", "Alice everyday"),
        (102, 2, "4000000000000002", "456", 900, "ACTIVE", "Bob travel"),
    ])
    db.executemany("INSERT INTO transactions VALUES (?,?,?,?)", [
        (1, 1, "Coffee Cart", 450),
        (2, 1, "Book Shop", 2199),
        (3, 2, "Bob Private Clinic", 18000),
    ])
    db.commit()
    return db
