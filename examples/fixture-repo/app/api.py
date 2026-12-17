"""A dependency-free HTTP-ish boundary that maps domain errors to status codes."""

from __future__ import annotations

from app.models import Card, ChargeError, DuplicateCharge, ExpiredCard
from app.payments import charge


def charge_endpoint(card: Card, amount_cents: int, order_id: str) -> tuple[int, dict]:
    try:
        result = charge(card, amount_cents, order_id)
    except ExpiredCard:
        return 500, {"error": "internal server error"}  # BUG: should be 402
    except DuplicateCharge as exc:
        return 409, {"error": f"duplicate charge for {exc}"}
    except ChargeError as exc:
        return 400, {"error": str(exc)}
    return 200, {"reference": result.reference, "amount_cents": result.amount_cents}
