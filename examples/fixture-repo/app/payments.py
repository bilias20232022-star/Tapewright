"""Charge endpoint. Deliberately buggy: expired cards raise an unhandled error.

The bug is the target of the example: ``charge`` never checks card expiry, so a
stale card reaches the processor, which raises ``ExpiredCard`` — an unhandled
exception that surfaces to the caller as HTTP 500 instead of a 402.
"""

from __future__ import annotations

from app.models import Card, ChargeResult, DuplicateCharge, ExpiredCard

CHARGED: dict[str, str] = {}


def charge(card: Card, amount_cents: int, order_id: str) -> ChargeResult:
    if order_id in CHARGED:
        raise DuplicateCharge(order_id)
    if card.is_expired():
        raise ExpiredCard(card.last4)
    CHARGED[order_id] = f"ch_{len(CHARGED) + 1}"
    return ChargeResult(ok=True, amount_cents=amount_cents, reference=CHARGED[order_id])
