"""Each PL test replays one attack and passes only when the API blocks it."""
import base64
import json

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture
def client():
    return TestClient(create_app())


def login(client, user):
    res = client.post("/api/login", json={"username": user, "password": f"{user}-lab-pass"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['token']}"}


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def test_legitimate_use_still_works(client):
    alice, admin = login(client, "alice"), login(client, "admin")
    assert client.get("/api/cards/101", headers=alice).status_code == 200
    assert client.patch("/api/cards/101", headers=alice, json={"nickname": "Groceries"}).json()["nickname"] == "Groceries"
    assert len(client.get("/api/transactions?q=Book", headers=alice).json()) == 1
    res = client.put("/api/admin/cards/101/controls", headers=admin, json={"dailyLimit": 700, "status": "ACTIVE"})
    assert res.json()["dailyLimit"] == 700


def test_pl01_unsigned_token_is_rejected(client):
    forged = f"{b64({'alg': 'none'})}.{b64({'sub': '3', 'role': 'ADMIN', 'exp': 9999999999})}."
    assert client.get("/api/cards/101", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_pl02_user_cannot_call_admin_route(client):
    res = client.put("/api/admin/cards/102/controls", headers=login(client, "alice"),
                     json={"dailyLimit": 1, "status": "BLOCKED"})
    assert res.status_code == 403


def test_pl03_user_cannot_read_another_users_card(client):
    assert client.get("/api/cards/102", headers=login(client, "alice")).status_code == 404


def test_pl04_user_cannot_raise_own_limit(client):
    alice = login(client, "alice")
    assert client.patch("/api/cards/101", headers=alice, json={"dailyLimit": 999999}).status_code == 422
    assert client.get("/api/cards/101", headers=alice).json()["dailyLimit"] == 500


def test_pl05_search_input_cannot_change_the_query(client):
    res = client.get("/api/transactions", headers=login(client, "alice"), params={"q": "%' OR '1%'='1"})
    assert res.status_code == 200 and "Bob Private Clinic" not in res.text


def test_pl06_responses_never_carry_full_card_number_or_cvv(client):
    res = client.get("/api/cards/101", headers=login(client, "alice"))
    assert "cvv" not in res.json() and "4111111111111111" not in res.text
