"""The failing test that motivates the repair example."""

from app.api import charge_endpoint
from app.models import Card


def test_expired_card_is_a_client_error_not_a_crash():
    card = Card(last4="4242", exp_month=1, exp_year=2024)
    status, body = charge_endpoint(card, 2500, order_id="ord_1")
    assert status == 402, f"expired cards should be rejected with 402, got {status}: {body}"
    assert "expired" in body["error"].lower()


def test_valid_card_charges_once():
    card = Card(last4="4242", exp_month=12, exp_year=2030)
    status, body = charge_endpoint(card, 2500, order_id="ord_2")
    assert status == 200
    assert body["reference"].startswith("ch_")
