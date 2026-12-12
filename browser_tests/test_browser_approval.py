"""Browser engines over a real loopback TLS connection to synthetic ASGI.
No interception of browser requests or forged Fetch Metadata. Provider calls
are fixtures. This is not a real ChatGPT client or deployed TLS acceptance.
"""
import asyncio
import html
import os
import socket
import subprocess

import httpx
import pytest
import uvicorn
from playwright.async_api import async_playwright
from starlette.responses import HTMLResponse

import app
import mail_oauth_v05 as auth
import mail_v052 as browser
import large_attachment_send as large
from test_rc7_approval_e2e import world, COOKIE, prepare, rpc, WP, CHAT
import attachment_review


@pytest.fixture
def tls_files(tmp_path):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=15)
    return cert, key


@pytest.mark.parametrize("scenario", ["click", "iframe", "tampered", "manual_confirm", "manual_cancel"])
def test_real_browser_approval_boundary(world, scenario, tls_files, monkeypatch):
    _, smtp, copies, _ = world
    engine = os.environ.get("BROWSER_ENGINE", "chromium")
    manual = scenario.startswith("manual_")
    if manual:
        monkeypatch.setenv("WP_SEND_MODE", "REVIEW_AND_SEND")
        monkeypatch.setattr(app, "credentials", lambda: ("sender@example.invalid", "synthetic-only"))

    async def run():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            listener.setblocking(False)
            port = listener.getsockname()[1]
            # Test-only override after startup; production public-origin validation is unchanged.
            origin = f"https://127.0.0.1:{port}"
            monkeypatch.setattr(auth, "BASE", origin)
            monkeypatch.setattr(auth, "HOST", "127.0.0.1")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                    base_url=origin) as client:
                if manual:
                    draft = await rpc(client, "prepare_send_with_files", {"to":["receiver@example.invalid"],"subject":"Manual browser fixture","body":"Synthetic only","attachments":[WP],"files":[CHAT]})
                else:
                    draft = await prepare(client, "mixed")
            url = draft["approval_url" if manual else "direct_send_url"]
            assert url.startswith(origin + (attachment_review.PATH if manual else large.PATH) + "#")
            if scenario == "tampered":
                url = url[:-1] + ("0" if url[-1] != "0" else "1")
            link = html.escape(url, quote=True)
            observed = []

            async def fixture_server(scope, receive, send):
                if scope["type"] == "http" and scope["path"] == "/fixture":
                    body = ('<iframe src="' + link + '"></iframe>' if scenario == "iframe"
                            else '<a id="send" href="' + link + '">Send</a>')
                    await HTMLResponse(body, headers={"Cache-Control": "no-store"})(scope, receive, send)
                    return
                if scope["type"] != "http" or scope["path"] not in (large.PATH, attachment_review.PATH):
                    await HTMLResponse("synthetic fixture only", status_code=404)(scope, receive, send)
                    return
                headers = {k.decode("ascii"): v.decode("latin1") for k, v in scope["headers"]}
                metadata = {k: headers.get(k) for k in
                            ("sec-fetch-user", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest")}
                async def observe(message):
                    if message["type"] == "http.response.start":
                        observed.append((scope["method"], metadata, message["status"]))
                        print("metadata", engine, scenario, scope["method"], metadata,
                              "cookie_present", bool(headers.get("cookie")), "status", message["status"])
                    await send(message)
                await app.app(scope, receive, observe)

            cert, key = tls_files
            config = uvicorn.Config(fixture_server, host="127.0.0.1", port=port, lifespan="off",
                    ssl_certfile=str(cert), ssl_keyfile=str(key), access_log=False, log_level="warning")
            server = uvicorn.Server(config)
            server_task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                for _ in range(100):
                    if server.started:
                        break
                    if server_task.done():
                        await server_task
                    await asyncio.sleep(.05)
                assert server.started, "Loopback TLS fixture failed to start"
                async with async_playwright() as pw:
                    instance = await getattr(pw, engine).launch()
                    try:
                        context = await instance.new_context(ignore_https_errors=True, service_workers="block")
                        await context.add_cookies([{"name": browser.COOKIE, "value": COOKIE,
                            "url": origin, "secure": True, "httpOnly": True}])
                        page = await context.new_page()
                        await page.goto(origin + "/fixture")
                        if manual:
                            await page.locator("#send").click()
                            await page.get_by_role("button", name="Send message").wait_for(timeout=10000)
                            assert "Manual browser fixture" in await page.locator("body").inner_text()
                            assert not smtp and not copies
                            if scenario == "manual_confirm":
                                await page.get_by_role("button", name="Send message").click()
                                await page.wait_for_url("**/send-files-v2")
                                assert "accepted_by_smtp" in await page.locator("body").inner_text()
                                assert len(smtp) == len(copies) == 1
                            else:
                                await page.close()
                                assert not smtp and not copies
                            print(engine, scenario, "PASS")
                            return
                        if scenario != "iframe":
                            await page.locator("#send").click()
                            await page.locator("#status").wait_for()
                            for _ in range(100):
                                if any(method == "POST" for method, _, _ in observed):
                                    break
                                if "No message sent" in await page.locator("#status").inner_text():
                                    break
                                await asyncio.sleep(.05)
                        else:
                            await asyncio.sleep(.3)
                        posts = [(metadata, status) for method, metadata, status in observed if method == "POST"]
                        assert any(method == "GET" for method, _, _ in observed)
                        if scenario == "click":
                            assert len(posts) <= 1
                            if posts and posts[0][1] == 200:
                                assert posts[0][0]["sec-fetch-site"] == "same-origin"
                                assert len(smtp) == len(copies) == 1
                            else:
                                assert not smtp and not copies
                                if engine in ("chromium", "firefox"):
                                    pytest.fail("Explicit approval not completed: " + await page.locator("#status").inner_text())
                                print("Browser safely refused approval; compatibility not established:", engine)
                        else:
                            assert not smtp and not copies
                            if scenario == "iframe":
                                assert not posts
                            elif posts:
                                assert posts[0][1] != 200
                        print(engine, scenario, [(m, s) for m, _, s in observed])
                    finally:
                        await instance.close()
            finally:
                server.should_exit = True
                await asyncio.wait_for(server_task, timeout=10)
    asyncio.run(run())
