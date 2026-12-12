"""Real browser engines, synthetic HTTPS origin routed into ASGI (no real SMTP).
Browser requests supply their own Fetch Metadata; the harness does not forge it.
This is not a real ChatGPT client or live TLS/provider acceptance test.
"""
import asyncio
import html
import os
from urllib.parse import urlsplit

import httpx
import pytest
from playwright.async_api import async_playwright

import app
import mail_oauth_v05 as auth
import mail_v052 as browser
import large_attachment_send as large
from test_rc7_approval_e2e import world, COOKIE, prepare


@pytest.mark.parametrize("scenario", ["click", "iframe", "tampered"])
def test_real_browser_approval_boundary(world, scenario):
    _, smtp, copies, _ = world
    engine = os.environ.get("BROWSER_ENGINE", "chromium")

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                base_url=auth.BASE) as client:
            draft = await prepare(client, "mixed")
            url = draft["direct_send_url"]
            if scenario == "tampered":
                url = url[:-1] + ("0" if url[-1] != "0" else "1")
            observed = []
            async with async_playwright() as pw:
                instance = await getattr(pw, engine).launch()
                try:
                    context = await instance.new_context(service_workers="block")
                    await context.add_cookies([{"name": browser.COOKIE, "value": COOKIE,
                        "url": auth.BASE, "secure": True, "httpOnly": True}])
                    async def bridge(route):
                        request = route.request
                        if urlsplit(request.url).netloc != urlsplit(auth.BASE).netloc:
                            await route.abort()
                            return
                        if urlsplit(request.url).path == "/fixture":
                            link = html.escape(url, quote=True)
                            body = '<iframe src="' + link + '"></iframe>' if scenario == "iframe" else '<a id="send" href="' + link + '">Send</a>'
                            await route.fulfill(status=200, content_type="text/html", body=body)
                            return
                        if urlsplit(request.url).path != large.PATH:
                            await route.fulfill(status=404, body="synthetic fixture only")
                            return
                        headers = await request.all_headers()
                        response = await client.request(request.method, request.url,
                            headers=headers, content=request.post_data_buffer)
                        observed.append((request.method, headers, response.status_code))
                        print("metadata", engine, scenario, request.method,
                              {k: headers.get(k) for k in ("sec-fetch-user", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest")},
                              "cookie_present", bool(headers.get("cookie")), "status", response.status_code)
                        clean = {k: v for k, v in response.headers.items()
                                 if k.lower() not in ("content-length", "content-encoding", "transfer-encoding")}
                        await route.fulfill(status=response.status_code, headers=clean, body=response.content)
                    await context.route("**/*", bridge)
                    page = await context.new_page()
                    await page.goto(auth.BASE + "/fixture")
                    if scenario != "iframe":
                        await page.locator("#send").click()
                        await page.locator("#status").wait_for()
                    # Wait for the browser to process the same-origin fetch or the safe denial.
                    for _ in range(100):
                        if any(method == "POST" for method, _, _ in observed):
                            break
                        if (scenario == "iframe" and any(m == "GET" for m, _, _ in observed)) or (scenario != "iframe" and
                                "No message sent" in await page.locator("#status").inner_text()):
                            break
                        await asyncio.sleep(.05)
                    posts = [(headers, status) for method, headers, status in observed if method == "POST"]
                    if scenario == "click":
                        assert len(posts) <= 1
                        if posts and posts[0][1] == 200:
                            assert posts[0][0].get("sec-fetch-site") == "same-origin"
                            assert len(smtp) == len(copies) == 1
                        else:
                            # Engines lacking the required browser metadata must fail closed.
                            assert not smtp and not copies
                            if engine == "chromium":
                                pytest.fail("Chromium did not complete explicit owner click: " + await page.locator("#status").inner_text())
                            print("Browser safely refused approval; compatibility not established:", engine)
                    else:
                        assert not smtp and not copies
                        if scenario == "iframe":
                            assert not posts
                            assert any(m == "GET" for m, _, _ in observed)
                        elif posts:
                            assert posts[0][1] != 200
                    print(engine, scenario, [(m, s) for m, _, s in observed])
                finally:
                    await instance.close()
    asyncio.run(run())
