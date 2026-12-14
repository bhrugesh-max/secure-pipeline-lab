"""Small inventory API used as the target for the security pipeline.

Kept deliberately simple: one SQLite table and three routes. The point of the
repo is the pipeline around it, not the app.
"""

import os
import sqlite3

from flask import Flask, abort, g, jsonify, request

DB_PATH = os.environ.get("INVENTORY_DB", "inventory.db")

app = Flask(__name__)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = get_db()
    db.execute(
        "CREATE TABLE IF NOT EXISTS items ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "name TEXT NOT NULL, "
        "qty INTEGER NOT NULL DEFAULT 0)"
    )
    db.commit()


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/items")
def list_items():
    name = request.args.get("name")
    db = get_db()
    if name:
        # Parameterized query: user input never becomes part of the SQL text.
        rows = db.execute("SELECT id, name, qty FROM items WHERE name = ?", (name,)).fetchall()
    else:
        rows = db.execute("SELECT id, name, qty FROM items").fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/items")
def add_item():
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    qty = body.get("qty", 0)
    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        abort(400, "name must be a non-empty string up to 100 characters")
    if not isinstance(qty, int) or qty < 0:
        abort(400, "qty must be a non-negative integer")
    db = get_db()
    cur = db.execute("INSERT INTO items (name, qty) VALUES (?, ?)", (name.strip(), qty))
    db.commit()
    return jsonify(id=cur.lastrowid, name=name.strip(), qty=qty), 201


with app.app_context():
    init_db()


if __name__ == "__main__":
    # Debug stays off; bind address comes from the environment so the
    # container can listen on 0.0.0.0 while local runs stay on loopback.
    app.run(host=os.environ.get("BIND_ADDR", "127.0.0.1"), port=8080, debug=False)
