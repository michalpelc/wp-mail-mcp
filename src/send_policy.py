"""Explicit send policy; unrecognized or incomplete configuration fails closed."""
import os

READ_ONLY = "READ_ONLY"
REVIEW_AND_SEND = "REVIEW_AND_SEND"
ONE_CLICK_SEND = "ONE_CLICK_SEND"


def mode():
    if os.getenv("WP_OWNER_APPROVED_SEND_ENABLED") != "true" or len(os.getenv("WP_SEND_SIGNING_KEY", "")) < 32:
        return READ_ONLY
    # Preserve the existing opt-in deployment when no new setting exists.
    value = os.getenv("WP_SEND_MODE", ONE_CLICK_SEND)
    return value if value in (READ_ONLY, REVIEW_AND_SEND, ONE_CLICK_SEND) else READ_ONLY


def enabled():
    return mode() != READ_ONLY


def one_click():
    return mode() == ONE_CLICK_SEND


def manual_review():
    return mode() == REVIEW_AND_SEND
