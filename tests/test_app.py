import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("INVENTORY_DB", str(tmp_path / "test.db"))
    import importlib

    import app as app_module

    importlib.reload(app_module)
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_add_and_list(client):
    r = client.post("/items", json={"name": "valve", "qty": 3})
    assert r.status_code == 201
    items = client.get("/items?name=valve").get_json()
    assert items == [{"id": 1, "name": "valve", "qty": 3}]


def test_sql_injection_attempt_returns_nothing(client):
    client.post("/items", json={"name": "pump", "qty": 1})
    r = client.get("/items", query_string={"name": "x' OR '1'='1"})
    assert r.get_json() == []


@pytest.mark.parametrize("body", [{}, {"name": ""}, {"name": "a" * 101}, {"name": "ok", "qty": -1}])
def test_rejects_bad_input(client, body):
    assert client.post("/items", json=body).status_code == 400
