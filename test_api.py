"""Integration checks using synthetic accounts in an isolated PostgreSQL database."""

import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import make_conninfo

import app


@pytest.fixture(scope="session")
def test_schema():
    original = os.environ["DATABASE_URL"]
    schema = "test_" + uuid4().hex
    with app.connect() as db:
        assert db.info.dbname.endswith("_test"), "Use a disposable *_test database"
        db.execute(f"CREATE SCHEMA {schema}")
    os.environ["DATABASE_URL"] = make_conninfo(
        original, options=f"-csearch_path={schema}"
    )
    try:
        yield
    finally:
        os.environ["DATABASE_URL"] = original
        with app.connect() as db:
            db.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture(scope="session")
def accounts(test_schema):
    password = secrets.token_urlsafe()
    hashed = app.hasher.hash(password)
    names = {}
    app.initialize()
    with app.connect() as db:
        for name in ("alice", "bob", "reviewer"):
            username = uuid4().hex
            db.execute(
                "INSERT INTO users VALUES (%s,%s,%s,%s)",
                (
                    uuid4(),
                    username,
                    hashed,
                    "reviewer" if name == "reviewer" else "customer",
                ),
            )
            names[name] = username
    with TestClient(app.app) as client:
        return {
            name: {
                "Authorization": "Bearer "
                + client.post(
                    "/token", data={"username": username, "password": password}
                ).json()["access_token"]
            }
            for name, username in names.items()
        }


@pytest.fixture
def client(accounts):
    with app.connect() as db:
        db.execute("TRUNCATE audit, payments")
    with TestClient(app.app) as c:
        yield c


def submit(client, headers, key="order-001", amount=500, **extras):
    return client.post(
        "/payments",
        headers={**headers, "Idempotency-Key": key},
        json={"merchant": "bookshop", "amount_cents": amount, **extras},
    )


def test_authentication(client, accounts):
    assert submit(client, {}).status_code == 401
    assert (
        client.post(
            "/token", data={"username": "absent", "password": "wrong"}
        ).status_code
        == 401
    )
    for token in (
        "invalid",
        jwt.encode(
            {
                "sub": str(uuid4()),
                "exp": 1,
                "iat": 0,
                "aud": "securepay",
                "iss": "securepay",
            },
            app.secret(),
            algorithm="HS256",
        ),
    ):
        assert submit(client, {"Authorization": "Bearer " + token}).status_code == 401


def test_object_and_role_access(client, accounts):
    payment = submit(client, accounts["alice"]).json()
    path = "/payments/" + payment["id"]
    assert payment["status"] == "approved"
    assert client.get(path, headers=accounts["alice"]).status_code == 200
    assert client.get(path, headers=accounts["bob"]).status_code == 404
    assert submit(client, accounts["reviewer"]).status_code == 403
    for url in ("/audit", "/reviews"):
        assert client.get(url, headers=accounts["alice"]).status_code == 403
    assert (
        client.post(
            "/reviews/" + payment["id"] + "?decision=approved",
            headers=accounts["alice"],
        ).status_code
        == 403
    )


@pytest.mark.parametrize("amount", [0, -1, True, "100", 1.5, 10000001])
def test_reject_invalid_amounts(client, accounts, amount):
    assert submit(client, accounts["alice"], amount=amount).status_code == 422


def test_reject_extra_fields_and_missing_key(client, accounts):
    assert submit(client, accounts["alice"], status="approved").status_code == 422
    assert (
        client.post(
            "/payments",
            headers=accounts["alice"],
            json={"merchant": "shop", "amount_cents": 500},
        ).status_code
        == 422
    )


def test_concurrent_retries(client, accounts):
    with ThreadPoolExecutor(6) as pool:
        results = list(
            pool.map(lambda _: submit(client, accounts["alice"]).json(), range(6))
        )
    assert len({r["id"] for r in results}) == 1
    assert submit(client, accounts["alice"], amount=501).status_code == 409
    assert submit(client, accounts["bob"]).json()["id"] != results[0]["id"]


def test_velocity_and_replay(client, accounts):
    def send(i):
        return submit(client, accounts["alice"], key=f"payment-{i}")

    with ThreadPoolExecutor(7) as pool:
        responses = list(pool.map(send, range(7)))
    assert sorted(r.status_code for r in responses) == [200] * 5 + [429] * 2
    assert sum(r.json().get("reasons") == ["high_velocity"] for r in responses) == 3
    index = next(i for i, r in enumerate(responses) if r.status_code == 200)
    assert send(index).json() == responses[index].json()
    with app.connect() as db:
        db.execute("UPDATE payments SET created_at=now()-interval '61 seconds'")
    assert send(9).json()["status"] == "approved"


def test_review_and_audit(client, accounts):
    row = submit(client, accounts["alice"], amount=100000).json()
    assert row["reasons"] == ["large_amount"]
    reviewer = accounts["reviewer"]
    assert client.get("/reviews", headers=reviewer).json() == [row]
    url = "/reviews/" + row["id"]
    assert client.post(url + "?decision=declined", headers=reviewer).status_code == 200
    assert client.post(url + "?decision=approved", headers=reviewer).status_code == 409
    assert (
        submit(client, accounts["alice"], amount=100000).json()["status"] == "declined"
    )
    events = client.get("/audit", headers=reviewer).json()
    assert [entry["event"] for entry in events] == [
        "payment_replayed",
        "review_declined",
        "payment_review",
    ]
    assert "order-001" not in str(events)
