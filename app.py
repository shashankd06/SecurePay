"""Offline settlement simulation. All amounts are integer US cents."""

import argparse
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from getpass import getpass
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import jwt
import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

hasher = PasswordHasher()
dummy_hash = hasher.hash(os.urandom(32))
oauth = OAuth2PasswordBearer(tokenUrl="token")


def connect():
    return psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row)


def secret():
    key = os.environ["JWT_SECRET"]
    if len(key.encode()) < 32:
        raise RuntimeError("JWT_SECRET requires at least 32 bytes")
    return key


def initialize():
    secret()
    with connect() as db:
        db.execute(Path(__file__).with_name("schema.sql").read_text())


@asynccontextmanager
async def lifespan(app):
    initialize()
    yield


app = FastAPI(
    title="SecurePay",
    version="1.0.0",
    lifespan=lifespan,
    description="Simulated USD payment decisions for security testing.",
)


class PaymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    merchant: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,39}$")
    amount_cents: int = Field(ge=1, le=10_000_000)


class Payment(PaymentRequest):
    id: UUID
    status: Literal["approved", "review", "declined"]
    reasons: list[str]
    created_at: datetime
    model_config = ConfigDict(extra="ignore")


def log(db, actor, event, payment=None):
    db.execute(
        "INSERT INTO audit(actor,event,payment_id) VALUES (%s,%s,%s)",
        (actor, event, payment),
    )


@app.post("/token")
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()]):
    with connect() as db:
        user = db.execute(
            "SELECT * FROM users WHERE username=%s", (form.username,)
        ).fetchone()
        try:
            hasher.verify(user["password_hash"] if user else dummy_hash, form.password)
        except VerifyMismatchError:
            log(db, user["id"] if user else None, "login_failed")
            db.commit()
            raise HTTPException(401, "Invalid credentials") from None
        if not user:
            raise HTTPException(401, "Invalid credentials")
        log(db, user["id"], "login_success")
        now = datetime.now(UTC)
        token = jwt.encode(
            {
                "sub": str(user["id"]),
                "iat": now,
                "exp": now + timedelta(minutes=15),
                "aud": "securepay",
                "iss": "securepay",
            },
            secret(),
            algorithm="HS256",
        )
        return {"access_token": token, "token_type": "bearer", "expires_in": 900}


def current_user(token: Annotated[str, Depends(oauth)]):
    invalid = HTTPException(
        401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"}
    )
    try:
        claims = jwt.decode(
            token,
            secret(),
            algorithms=["HS256"],
            audience="securepay",
            issuer="securepay",
            options={"require": ["exp", "iat", "sub"]},
        )
        uid = UUID(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        raise invalid from None
    with connect() as db:
        user = db.execute("SELECT id, role FROM users WHERE id=%s", (uid,)).fetchone()
        if not user:
            raise invalid
        return user


User = Annotated[dict, Depends(current_user)]
Key = Annotated[str, Header(alias="Idempotency-Key", pattern=r"^[A-Za-z0-9_-]{8,100}$")]


def require_role(user, role):
    if user["role"] != role:
        with connect() as db:
            log(db, user["id"], "access_denied")
        raise HTTPException(403, "Insufficient permissions")


@app.post("/payments", response_model=Payment)
def pay(body: PaymentRequest, user: User, key: Key):
    require_role(user, "customer")
    owner = user["id"]
    with connect() as db:
        # Serialize each customer's replay check, velocity window and insert.
        db.execute("SELECT id FROM users WHERE id=%s FOR UPDATE", (owner,))
        prior = db.execute(
            "SELECT * FROM payments WHERE owner_id=%s AND request_key=%s", (owner, key)
        ).fetchone()
        if prior:
            if (prior["merchant"], prior["amount_cents"]) != (
                body.merchant,
                body.amount_cents,
            ):
                log(db, owner, "key_conflict", prior["id"])
                db.commit()
                raise HTTPException(409, "Key already used for a different payment")
            log(db, owner, "payment_replayed", prior["id"])
            return prior

        recent = db.execute(
            """SELECT count(*) AS n FROM payments
            WHERE owner_id=%s AND created_at > statement_timestamp() - interval '60 seconds'""",
            (owner,),
        ).fetchone()["n"]
        if recent >= 5:
            log(db, owner, "rate_limited")
            db.commit()
            raise HTTPException(
                429, "Five payments per minute", headers={"Retry-After": "60"}
            )

        reasons = []
        if body.amount_cents >= 100_000:
            reasons.append("large_amount")
        if recent >= 2:
            reasons.append("high_velocity")
        status = "review" if reasons else "approved"
        row = db.execute(
            """INSERT INTO payments
            (id,owner_id,request_key,merchant,amount_cents,status,reasons)
            VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
            (uuid4(), owner, key, body.merchant, body.amount_cents, status, reasons),
        ).fetchone()
        log(db, owner, "payment_" + status, row["id"])
        return row


@app.get("/payments/{payment_id}", response_model=Payment)
def get_payment(payment_id: UUID, user: User):
    with connect() as db:
        row = db.execute(
            """SELECT * FROM payments WHERE id=%s
            AND (owner_id=%s OR %s='reviewer')""",
            (payment_id, user["id"], user["role"]),
        ).fetchone()
        if not row:
            log(db, user["id"], "payment_unavailable")
            db.commit()
            raise HTTPException(404, "Payment unavailable")
        return row


@app.get("/reviews", response_model=list[Payment])
def queue(user: User, limit: int = Query(50, ge=1, le=100)):
    require_role(user, "reviewer")
    with connect() as db:
        return db.execute(
            """SELECT * FROM payments WHERE status='review'
            ORDER BY created_at LIMIT %s""",
            (limit,),
        ).fetchall()


@app.post("/reviews/{payment_id}", response_model=Payment)
def decide(payment_id: UUID, decision: Literal["approved", "declined"], user: User):
    require_role(user, "reviewer")
    with connect() as db:
        row = db.execute(
            """UPDATE payments SET status=%s WHERE id=%s AND status='review'
            RETURNING *""",
            (decision, payment_id),
        ).fetchone()
        if not row:
            raise HTTPException(409, "Payment is not pending review")
        log(db, user["id"], "review_" + decision, payment_id)
        return row


@app.get("/audit")
def audit(user: User, limit: int = Query(50, ge=1, le=100)):
    require_role(user, "reviewer")
    with connect() as db:
        return db.execute(
            "SELECT * FROM audit ORDER BY id DESC LIMIT %s", (limit,)
        ).fetchall()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Provision a local SecurePay user")
    parser.add_argument("username")
    parser.add_argument("role", choices=["customer", "reviewer"])
    args = parser.parse_args()
    password = getpass("Password (12+ characters): ")
    if len(password) < 12 or password != getpass("Repeat password: "):
        parser.error("Passwords must match and contain at least 12 characters")
    initialize()
    with connect() as db:
        db.execute(
            "INSERT INTO users VALUES (%s,%s,%s,%s)",
            (uuid4(), args.username, hasher.hash(password), args.role),
        )
