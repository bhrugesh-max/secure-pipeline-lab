"""DEMO ONLY - intentionally insecure code.

Copy this file into app/ on a branch and open a pull request to watch the
security gate fail. It is excluded from scanning while it sits in examples/.
"""

import sqlite3
import subprocess

from flask import Blueprint, request

bad = Blueprint("bad", __name__)

# Fake credential in AWS key format, for the secrets scanner to catch.
AWS_ACCESS_KEY_ID = "AKIAQ3EGRMZ7XK2VN4PT"


@bad.get("/search")
def search():
    term = request.args.get("q", "")
    db = sqlite3.connect("inventory.db")
    # SQL injection: user input concatenated into the query.
    return str(db.execute("SELECT * FROM items WHERE name = '" + term + "'").fetchall())


@bad.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Command injection: user input passed to a shell.
    return subprocess.check_output("ping -c 1 " + host, shell=True)
