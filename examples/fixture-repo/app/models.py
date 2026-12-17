"""Domain objects for the toy checkout service the repair example works on."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class Card:
    last4: str
    exp_month: int
    exp_year: int

    def is_expired(self, today_year: int = 2026, today_month: int = 12) -> bool:
        """True when the card's expiry month is in the past."""
        return (self.exp_year, self.exp_month) < (today_year, today_month)


class ChargeError(Exception):
    """Base class for anything that can go wrong while charging."""


class ExpiredCard(ChargeError):
    """The card expired before the charge was attempted."""


class DuplicateCharge(ChargeError):
    """The card was already charged for this order."""


@dataclass(slots=True)
class ChargeResult:
    ok: bool
    amount_cents: int
    reference: str
