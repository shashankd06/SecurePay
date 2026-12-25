# SecurePay

SecurePay simulates USD payment decisions with FastAPI and PostgreSQL. A customer can retry an order after a timeout, see its current status, and submit unusual payments for manual review. A reviewer can inspect a queue, approve or decline a pending payment, and read the audit trail. All data is synthetic. The service has no bank or card network integration.

## Try a payment in five minutes

Install Docker Compose and Python 3.13. Run these commands from the repository root.

```bash
python3 setup_env.py
docker compose up -d --build
docker compose exec api python app.py alice customer
docker compose exec api python app.py sam reviewer
```

Each account command prompts for a password twice. Run setup once per checkout and keep the generated .env file with the local database volume. On subsequent runs, use `docker compose up -d`.

1. Open [Swagger UI](http://127.0.0.1:8000/docs). Select **Authorize**, sign in as alice and leave the client fields empty.
2. Open **POST /payments**, select **Try it out**, enter `order-001` as the Idempotency-Key and submit this JSON.

```json
{
  "merchant": "bookshop",
  "amount_cents": 125000
}
```

3. The result includes a payment UUID, status `review` and reason `large_amount`. Repeat the same request and compare IDs. Change the amount with the same key to see HTTP 409.
4. Sign out and authorize as sam. Find the payment with **GET /reviews**. Use **POST /reviews/{payment_id}** with decision `declined`. Check **GET /audit** for the sequence of events.
5. Sign back in as alice. Retry the original request to see the same ID and the updated decision.

Stop the demo with `docker compose down`. The named database volume persists.

## How decisions work

| Condition | Outcome |
| --- | --- |
| Same customer, key and body | Return current payment without counting a new attempt |
| Same customer and key, different body | 409 conflict |
| Amount at least $1,000 | Queue for review |
| Third through fifth new payment in a rolling minute | Queue for review |
| Sixth new payment within that minute | 429 with Retry-After |
| Other valid new payment | Simulate approval |

The API accepts 1 to 10,000,000 cents. A transaction locks the customer's database row before checking the key and counting recent payments. A unique constraint on owner and key provides a second check. Review decisions use a conditional update so only one decision can succeed. Payment changes and their audit entries commit together.

## Threat model and tests

The client controls the request body, payment UUID and retry key. The server derives identity from a signed, 15-minute JWT and reads permissions from PostgreSQL. Local operators provision accounts with Argon2id password hashing.

| API risk | Control | Integration test |
| --- | --- | --- |
| OWASP API1, broken object authorization | Scope lookups to the customer, return 404 across accounts | test_object_and_role_access |
| API2, broken authentication | Check token expiration, issuer, audience and signature | test_authentication |
| API3, writable protected properties | Reject extra fields and non-integer amounts | test_reject_extra_fields_and_missing_key |
| API4, resource consumption | Limit new payment creation per account | test_velocity_and_replay |
| API5, broken function authorization | Restrict audit and decisions to reviewers | test_review_and_audit |
| Duplicate concurrent submissions | Account lock and unique constraint | test_concurrent_retries |

These checks cover selected risks. The demo assumes trusted database administrators and a local HTTP connection. The audit table is editable by database administrators. The payment limit excludes login attempts and replays. The risk rules are illustrative thresholds with no measured fraud detection accuracy.

## Run the suite

Use a disposable PostgreSQL 17 database whose name ends in `_test`. Set DATABASE_URL to its connection string. The suite creates and removes a unique schema per run. The GitHub Actions workflow provisions its own database.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m pytest -q
ruff check .
ruff format --check .
```
