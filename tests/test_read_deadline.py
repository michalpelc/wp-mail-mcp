"""Synthetic RC21 deadline and redacted diagnostic regression; no live I/O."""
import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from unittest.mock import Mock
import httpx
import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse
import app
import release_candidate as rc
import read_guard as guard
import search_resilience as search
import mail_oauth_v05 as auth
import mcp_oauth
import large_attachment_send as large

SCOPE={'type':'http','method':'POST','path':'/mcp-mail','headers':[]}


def test_first_read_can_use_full_read_budget():
    now=[0]
    async def endpoint(req):
        now[0]=rc.RETRY_BUDGET+1
        return JSONResponse({'ok':True})
    r=asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True,clock=lambda:now[0]))
    assert r.status_code==200 and not guard.active()


def test_late_first_read_fails_without_retry():
    now=[0];calls=[]
    async def endpoint(req):
        calls.append(1);now[0]=rc.READ_BUDGET+1
        return JSONResponse({'ok':True})
    with pytest.raises(guard.DeadlineExceeded):
        asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True,clock=lambda:now[0]))
    assert len(calls)==1 and not guard.active()


def test_slow_async_read_is_cancelled_no_retry(monkeypatch):
    monkeypatch.setattr(rc,'READ_BUDGET',0.03)
    calls=[];finished=[]
    async def endpoint(req):
        calls.append(1)
        try:await asyncio.sleep(2)
        finally:finished.append(1)
    with pytest.raises(guard.DeadlineExceeded):
        asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True))
    assert calls==finished==[1] and not guard.active()


def test_second_attempt_uses_remaining_retry_budget(monkeypatch):
    monkeypatch.setattr(rc,'RETRY_BUDGET',0.10)
    monkeypatch.setattr(rc,'RETRY_DELAY',0.01)
    calls=[]
    async def endpoint(req):
        calls.append(guard.remaining())
        if len(calls)==1:return rc.rpc_fixture(502)
        await asyncio.sleep(1)
        return JSONResponse({'ok':True})
    with pytest.raises(guard.DeadlineExceeded):
        asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True))
    assert len(calls)==2 and calls[0]>1 and 0<calls[1]<=0.10


def test_backoff_overshoot_does_not_start_second_call():
    now=[0];calls=[]
    async def endpoint(req):
        calls.append(1);return rc.rpc_fixture(502)
    async def sleep(value):now[0]=rc.RETRY_BUDGET+1
    r=asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True,clock=lambda:now[0],sleep=sleep))
    assert calls==[1] and rc.transient_response(r)


def test_read_deadline_exception_not_retried():
    calls=[]
    async def endpoint(req):
        calls.append(1);raise guard.DeadlineExceeded()
    with pytest.raises(guard.DeadlineExceeded):
        asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True))
    assert calls==[1]


def test_cancelled_read_does_not_translate_unrelated_timeout():
    async def endpoint(req):raise TimeoutError('synthetic unrelated timeout')
    with pytest.raises(TimeoutError):
        asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True))


def test_nonallowlisted_write_keeps_original_behavior(monkeypatch):
    monkeypatch.setattr(rc,'READ_BUDGET',0.001)
    async def endpoint(req):
        assert not guard.active();await asyncio.sleep(0.01)
        return JSONResponse({'ok':True})
    assert asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',False)).status_code==200


def test_nested_scan_stops_after_shared_deadline():
    now=[0];calls=[]
    def scanner(*args):
        calls.append(1);now[0]=5;raise HTTPException(503,'synthetic')
    with guard.scope(4,lambda:now[0]):
        with pytest.raises(HTTPException):
            search.retry_scan({'scan_limit':50},'INBOX','INBOX',scanner=scanner)
    assert calls==[1]


def test_budget_is_copied_to_worker_and_resets():
    now=[0]
    with guard.scope(4,lambda:now[0]):
        context=copy_context()
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(context.run,guard.remaining,15).result()==4
            now[0]=5
            with pytest.raises(guard.DeadlineExceeded):pool.submit(context.run,guard.checkpoint).result()
    assert guard.remaining(15)==15 and not guard.active()


class FakeIMAP:
    def __init__(self):
        self.sock=Mock();self.read=Mock(return_value=b'fixture');self.readline=Mock(return_value=b'fixture');self.send=Mock();self.logout=Mock(return_value=('BYE',[]));self.shutdown=Mock();self.state='SELECTED'


def test_imap_socket_clamped_and_no_new_io_after_deadline():
    now=[0];conn=FakeIMAP();original_read=conn.read;original_logout=conn.logout
    with guard.scope(4,lambda:now[0]):
        assert guard.bound_imap(conn,15) is conn
        assert conn.read(7)==b'fixture'
        conn.sock.settimeout.assert_called_once_with(4)
        now[0]=5
        with pytest.raises(guard.DeadlineExceeded):conn.read(7)
        assert original_read.call_count==1
        assert conn.logout()==('BYE',[])
        original_logout.assert_not_called();conn.shutdown.assert_called_once()
    assert conn.state=='LOGOUT'


def test_imap_late_buffered_read_is_rejected():
    now=[0];conn=FakeIMAP()
    def slow(*args):now[0]=5;return b'fixture'
    conn.read=slow
    with guard.scope(4,lambda:now[0]):
        guard.bound_imap(conn,15)
        with pytest.raises(guard.DeadlineExceeded):conn.read(7)


def test_imap_unscoped_send_connection_not_patched():
    conn=FakeIMAP();old=conn.read
    assert guard.bound_imap(conn,15) is conn and conn.read is old


def test_redis_stops_before_new_network_operation(monkeypatch):
    now=[5]
    monkeypatch.setenv('WP_MAIL_REDIS_KV_REST_API_URL','https://fixture.upstash.io')
    monkeypatch.setenv('WP_MAIL_REDIS_KV_REST_API_TOKEN','synthetic-only')
    opener=Mock();monkeypatch.setattr(mcp_oauth,'build_opener',opener)
    with guard.scope(4,lambda:now[0]):
        with pytest.raises(guard.DeadlineExceeded):mcp_oauth.redis('GET','synthetic')
    opener.return_value.open.assert_not_called()


def test_diagnostic_events_no_untrusted_fields(caplog):
    guard.event('approval','invalid_signature','unseal',status=403)
    guard.event('read','retry','read_message',status=502,attempts=1,elapsed=0.25)
    guard.event('approval','fixture-secret-raw','unseal',status=403)
    guard.event('read','retry','fixture-private-uid',status=502)
    assert 'invalid_signature' in caplog.text and 'elapsed_ms=250' in caplog.text
    assert 'fixture-secret-raw' not in caplog.text and 'fixture-private-uid' not in caplog.text


def test_approval_invalid_format_logged_without_value(caplog):
    with pytest.raises(HTTPException) as exc:large.unseal('fixture-private-fragment')
    assert exc.value.status_code==400 and 'invalid_format' in caplog.text
    assert 'fixture-private-fragment' not in caplog.text


def test_rpc_deadline_error_preserves_id_and_no_store(monkeypatch):
    # Force only the synthetic invocation; actual outer ASGI wrapper still runs.
    monkeypatch.setattr(auth,'check_token',lambda req:{'scope':auth.SCOPE})
    async def fake(*args,**kwargs):raise guard.DeadlineExceeded()
    monkeypatch.setattr(rc,'invoke_read',fake)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as client:
            return await client.post('/mcp-mail',json={'jsonrpc':'2.0','id':42,'method':'tools/call','params':{'name':'mail_status','arguments':{}}})
    r=asyncio.run(run());d=r.json()
    assert r.status_code==200 and d['id']==42 and d['result']['isError'] is True
    result=json.loads(d['result']['content'][0]['text'])
    assert result['http_status']==504 and result['status']=='unavailable' and 'no-store' in r.headers['cache-control']


def test_read_guard_propagates_through_real_threadpool(monkeypatch):
    from starlette.concurrency import run_in_threadpool
    import threading
    import time
    monkeypatch.setattr(rc,'READ_BUDGET',0.04)
    observed=[];done=threading.Event()
    def blocking_fixture():
        observed.append(guard.active())
        try:
            time.sleep(0.08)
            guard.checkpoint()
            observed.append('unexpected new operation')
        except guard.DeadlineExceeded:
            observed.append('stopped')
        finally:done.set()
    async def endpoint(req):
        await run_in_threadpool(blocking_fixture)
        return JSONResponse({'ok':True})
    with pytest.raises(guard.DeadlineExceeded):
        asyncio.run(rc.invoke_read(endpoint,SCOPE,b'{}',True))
    assert done.wait(timeout=2) and observed==[True,'stopped']


def test_redis_wrapped_timeout_is_redacted(monkeypatch,caplog):
    from urllib.error import URLError
    monkeypatch.setenv('WP_MAIL_REDIS_KV_REST_API_URL','https://fixture.upstash.io')
    monkeypatch.setenv('WP_MAIL_REDIS_KV_REST_API_TOKEN','synthetic-only')
    opener=Mock();opener.return_value.open.side_effect=URLError(TimeoutError('private fixture error'))
    monkeypatch.setattr(mcp_oauth,'build_opener',opener)
    with pytest.raises(HTTPException) as exc:mcp_oauth.redis('GET','private fixture key')
    assert exc.value.status_code==503 and 'component=redis reason=transport_timeout' in caplog.text
    assert 'private fixture' not in caplog.text and 'synthetic-only' not in caplog.text


def test_correlation_scope_reuses_nested_dispatch_and_resets():
    import re
    assert guard.correlation_id() is None
    with guard.correlation_scope() as first:
        assert re.fullmatch(r"[a-f0-9]{32}", first)
        with guard.correlation_scope() as nested:
            assert nested == first
        assert guard.correlation_id() == first
        context = copy_context()
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(context.run, guard.correlation_id).result() == first
    assert guard.correlation_id() is None
    with guard.correlation_scope() as second:
        assert first != second


def test_correlation_resets_after_exception():
    with pytest.raises(RuntimeError):
        with guard.correlation_scope():
            raise RuntimeError("synthetic")
    assert guard.correlation_id() is None


def test_http_correlation_ids_are_generated_not_client_supplied():
    import re
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                base_url=auth.BASE) as client:
            results = await asyncio.gather(*[
                client.get("/", headers={"X-WP-Request-ID": "caller-controlled-value"})
                for _ in range(8)])
        ids = [r.headers["X-WP-Request-ID"] for r in results]
        assert all(r.status_code == 200 for r in results)
        assert len(set(ids)) == 8
        assert all(re.fullmatch(r"[a-f0-9]{32}", i) for i in ids)
        assert guard.correlation_id() is None
    asyncio.run(run())


def test_retry_events_share_generated_correlation(caplog):
    with guard.correlation_scope() as identifier:
        guard.event("read", "retry", "read_message", status=502, attempts=1)
        guard.event("redis", "transport_timeout", "storage")
    assert caplog.text.count("request_id=" + identifier) == 2


def test_mcp_deadline_response_and_log_share_correlation(monkeypatch, caplog):
    monkeypatch.setattr(auth, "check_token", lambda req: {"scope": auth.SCOPE})
    async def fail(*args, **kwargs):
        guard.event("read", "deadline", "read_message", status=504)
        raise guard.DeadlineExceeded()
    monkeypatch.setattr(rc, "invoke_read", fail)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),
                base_url=auth.BASE) as client:
            return await client.post("/mcp-mail", json={"jsonrpc": "2.0", "id": 42,
                "method": "tools/call", "params": {"name": "read_message", "arguments": {}}},
                headers={"X-WP-Request-ID": "untrusted"})
    r = asyncio.run(run())
    assert r.status_code == 200
    assert r.json()["result"]["isError"] is True
    assert "request_id=" + r.headers["X-WP-Request-ID"] in caplog.text
    assert "request_id=untrusted" not in caplog.text
