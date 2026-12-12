"""Request-local budgets and redacted reliability events for idempotent reads.

A response deadline is not a guarantee of terminating synchronous I/O. Clamp
IMAP/Redis timeouts and stop new operations in worker threads when the budget
expires. This scope is never applied to a send or approval operation.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import logging
import time
from uuid import uuid4
from fastapi import HTTPException

_BUDGET = ContextVar('wp_read_budget', default=None)
_CORRELATION = ContextVar('wp_request_correlation', default=None)
_LOG = logging.getLogger('wp_mail.reliability')


@contextmanager
def correlation_scope():
    """Generate an opaque server-side ID; nested ASGI dispatch reuses it.

    No caller-controlled headers, credentials, or message identifiers are read.
    The ID is diagnostic only and never grants authorization.
    """
    existing = _CORRELATION.get()
    if existing is not None:
        yield existing
        return
    value = uuid4().hex
    token = _CORRELATION.set(value)
    try:
        yield value
    finally:
        _CORRELATION.reset(token)


def correlation_id():
    return _CORRELATION.get()


class DeadlineExceeded(HTTPException):
    def __init__(self):
        super().__init__(504, 'Read deadline exceeded; retry the same cursor or narrow the request')


@contextmanager
def scope(deadline, clock=time.monotonic):
    token = _BUDGET.set((deadline, clock))
    try:
        yield
    finally:
        _BUDGET.reset(token)


def active():
    return _BUDGET.get() is not None


def expired():
    state = _BUDGET.get()
    return state is not None and state[1]() >= state[0]


def remaining(maximum=None):
    state = _BUDGET.get()
    if state is None:
        return maximum
    left = state[0] - state[1]()
    if left <= 0:
        raise DeadlineExceeded()
    return left if maximum is None else min(left, maximum)


def checkpoint():
    remaining()


# Only fixed categories are accepted. Never pass mail, exception text, URLs,
# tokens, recipient addresses, request headers, message IDs or stack traces.
_COMPONENTS = frozenset({'read', 'imap', 'redis', 'approval'})
_REASONS = frozenset({'retry', 'deadline', 'upstream_error', 'transport_timeout',
                      'transport_error', 'protocol_or_auth', 'storage_unavailable',
                      'invalid_signature', 'invalid_or_expired_cipher',
                      'invalid_record', 'invalid_format', 'pending_mismatch'})
_OPERATIONS = frozenset({'read_message', 'read_messages', 'attachment_info',
                         'list_folders', 'list_recent_messages', 'mail_status',
                         'search_messages', 'smart_search_messages', 'read_thread',
                         'connect', 'login', 'select', 'command', 'storage', 'unseal', 'pending'})


def event(component, reason, operation, *, status=None, attempts=None, elapsed=None):
    if component not in _COMPONENTS or reason not in _REASONS or operation not in _OPERATIONS:
        return
    _LOG.warning('wp_mail_event component=%s reason=%s operation=%s status=%s attempts=%s elapsed_ms=%s request_id=%s',
                 component, reason, operation,
                 status if type(status) is int and 100 <= status <= 599 else '-',
                 attempts if type(attempts) is int and 0 <= attempts <= 3 else '-',
                 max(0, min(3600000, int(elapsed * 1000))) if isinstance(elapsed, (int, float)) else '-',
                 correlation_id() or '-')


def bound_imap(conn, maximum):
    """Clamp each new low-level IMAP I/O and avoid a post-deadline LOGOUT.

    This is instance-local and only active within a read budget. A socket
    inactivity timeout cannot interrupt DNS, CPU work or every buffered read.
    """
    if not active():
        return conn
    for name in ('read', 'readline', 'send'):
        original = getattr(conn, name)
        def guarded(*args, _original=original, **kwargs):
            conn.sock.settimeout(remaining(maximum))
            result = _original(*args, **kwargs)
            checkpoint()
            return result
        setattr(conn, name, guarded)
    original_logout = conn.logout

    def close_quietly():
        try:
            conn.shutdown()
        except Exception:
            pass
        conn.state = 'LOGOUT'

    def logout():
        if expired():
            close_quietly()
            return 'BYE', []
        try:
            return original_logout()
        except Exception:
            close_quietly()
            raise
    conn.logout = logout
    return conn
