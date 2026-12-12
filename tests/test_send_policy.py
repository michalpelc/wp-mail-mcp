"""Offline policy and manual review boundary. Never calls a real provider."""
import asyncio
import html
import re
from urllib.parse import urlsplit

import httpx
import pytest

import app
import mail_oauth_v05 as auth
import mail_v052 as browser
import large_attachment_send as large
import owner_send_once as once
import send_policy as policy
import attachment_review as review
from test_rc7_approval_e2e import world, COOKIE, prepare, proof, redeem, rpc, WP, CHAT


@pytest.mark.parametrize("configured,enabled,key,expected", [
    (None, "true", True, "ONE_CLICK_SEND"),
    (None, "false", True, "READ_ONLY"),
    ("READ_ONLY", "true", True, "READ_ONLY"),
    ("REVIEW_AND_SEND", "true", True, "REVIEW_AND_SEND"),
    ("ONE_CLICK_SEND", "true", True, "ONE_CLICK_SEND"),
    ("REVIEW_AND_SEND", "false", True, "READ_ONLY"),
    ("ONE_CLICK_SEND", "true", False, "READ_ONLY"),
    ("unknown", "true", True, "READ_ONLY"),
    ("", "true", True, "READ_ONLY"),
])
def test_mode_fail_closed(monkeypatch, configured, enabled, key, expected):
    monkeypatch.setenv("WP_OWNER_APPROVED_SEND_ENABLED", enabled)
    monkeypatch.setenv("WP_SEND_SIGNING_KEY", "fixture-only-" + "x" * 40 if key else "short")
    if configured is None:
        monkeypatch.delenv("WP_SEND_MODE", raising=False)
    else:
        monkeypatch.setenv("WP_SEND_MODE", configured)
    assert policy.mode() == expected


def test_read_only_blocks_old_drafts_and_new_preparation(world, monkeypatch):
    _, smtp, copies, _ = world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                base_url=auth.BASE, cookies={browser.COOKIE: COOKIE}) as c:
            draft = await prepare(c, "mixed")
            token = urlsplit(draft["direct_send_url"]).fragment
            p = await proof(c)
            monkeypatch.setenv("WP_SEND_MODE", "READ_ONLY")
            assert (await redeem(c, token, p)).status_code == 403
            for name,args in [("prepare_send", {"to":["receiver@example.invalid"],"subject":"Fixture","body":"Synthetic"}),
                              ("prepare_send_with_files", {"to":["receiver@example.invalid"],"subject":"Fixture","body":"Synthetic","attachments":[WP],"files":[CHAT]})]:
                result = await rpc(c, name, args)
                assert result["status"] == "rejected"
            assert not smtp and not copies
    asyncio.run(run())


@pytest.mark.parametrize("variant", ["wp", "chat", "mixed"])
def test_manual_attachment_review_then_confirm(world, monkeypatch, variant):
    _, smtp, copies, _ = world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                base_url=auth.BASE, cookies={browser.COOKIE: COOKIE}) as c:
            # A pre-existing direct capability must not bypass the new policy.
            old = await prepare(c, variant)
            old_token = urlsplit(old["direct_send_url"]).fragment
            old_proof = await proof(c)
            monkeypatch.setenv("WP_SEND_MODE", "REVIEW_AND_SEND")
            assert (await redeem(c, old_token, old_proof)).status_code == 403
            args = {"to":["receiver@example.invalid"],"subject":"<fixture>","body":"<script>fixture</script>",
                    "files":[CHAT] if variant != "wp" else []}
            if variant != "chat": args["attachments"] = [WP]
            draft = await rpc(c, "prepare_send_with_files", args)
            assert "direct_send_url" not in draft and draft["message_sent"] is False
            assert urlsplit(draft["approval_url"]).path == review.PATH
            token = urlsplit(draft["approval_url"]).fragment
            landing = await c.get(review.PATH)
            assert landing.status_code == 200 and not smtp
            headers = {"origin": auth.BASE, "sec-fetch-site":"same-origin"}
            page = await c.post(review.PATH, data={"sealed":token}, headers=headers)
            assert page.status_code == 200, page.text
            assert "receiver@example.invalid" in page.text and "SHA-256" in page.text
            assert "&lt;script&gt;fixture&lt;/script&gt;" in page.text
            assert not smtp and not copies
            p = re.search(r'name="proof" value="([A-Za-z0-9_-]{43})"', page.text).group(1)
            assert (await redeem(c, old_token, p)).status_code == 403
            r = await redeem(c, token, p)
            assert r.status_code == 200, r.text
            assert len(smtp) == len(copies) == 1
            assert (await redeem(c, token, p)).status_code in (403,410)
            assert len(smtp) == 1
    asyncio.run(run())


def test_manual_review_plain_offer_and_direct_route_blocked(world, monkeypatch):
    _, smtp, copies, _ = world
    monkeypatch.setenv("WP_SEND_MODE", "REVIEW_AND_SEND")
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                base_url=auth.BASE, cookies={browser.COOKIE: COOKIE}) as c:
            result = await rpc(c, "prepare_send", {"to":["receiver@example.invalid"],"subject":"Fixture","body":"Synthetic"})
            assert urlsplit(result["approval_url"]).path == "/send-approval"
            assert "direct_send_url" not in result
            r = await c.post(once.DIRECT_PATH, data={"sealed":"invalid","proof":"invalid"},
                headers={"origin":auth.BASE,"sec-fetch-site":"same-origin"})
            assert r.status_code == 403
            assert not smtp and not copies
    asyncio.run(run())


@pytest.mark.parametrize("configured,enabled,key,valid", [
    (None, "false", False, True),
    (None, "true", False, False),
    ("READ_ONLY", "true", False, True),
    ("REVIEW_AND_SEND", "true", True, True),
    ("REVIEW_AND_SEND", "false", True, False),
    ("ONE_CLICK_SEND", "true", False, False),
    ("unknown", "true", True, False),
])
def test_invalid_configuration_reported(monkeypatch, configured, enabled, key, valid):
    monkeypatch.setenv("WP_OWNER_APPROVED_SEND_ENABLED", enabled)
    monkeypatch.setenv("WP_SEND_SIGNING_KEY", "fixture-only-" + "x"*40 if key else "short")
    if configured is None:
        monkeypatch.delenv("WP_SEND_MODE", raising=False)
    else:
        monkeypatch.setenv("WP_SEND_MODE", configured)
    assert policy.configuration_valid() is valid
