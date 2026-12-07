"""Async DNS queries to authoritative servers, with rate limiting, retries and TCP fallback.

Every query goes to one server IP with RD=0, EDNS0 (1232-byte payload) and the DO bit.
All network I/O goes through a `Transport`, so tests can swap in fake servers.

Politeness and robustness:
- Each server IP has a token bucket (default 20 queries/s), so shared providers
  aren't hammered no matter how many domains they host.
- A global semaphore caps queries in flight.
- Timeouts are retried with exponential backoff and jitter; SERVFAIL is retried once;
  REFUSED, NXDOMAIN and malformed replies are final. Network errors from this
  machine (LOCAL_ERRNOS) and reset connections are retried like timeouts; a
  refused connection is final.
- A truncated (TC) UDP reply is retried over TCP.
- Servers that reply FORMERR/NOTIMP to EDNS are retried once without EDNS.
- After `dead_after` timeouts in a row, an IP is skipped for `dead_cooldown`
  seconds: queries fail fast with "timeout" instead of waiting on a dead server
  that thousands of domains may share.
"""

from __future__ import annotations

import asyncio
import errno
import random
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from .constants import ServerError

EDNS_PAYLOAD = 1232

# OSErrors that say nothing about the server: this machine's network blinked
# (macOS reports "Network is down" for a moment), or it ran out of buffers, local
# ports or file handles. They are retried like timeouts. A refused connection is
# the server's answer and stays final.
LOCAL_ERRNOS = frozenset({errno.ENETDOWN, errno.ENOBUFS, errno.EADDRNOTAVAIL, errno.EMFILE, errno.ENFILE})
_RETRY = "retry"  # internal: an error worth another try that doesn't mean the server is down


class Transport(Protocol):
    """Sends one DNS message to one server and returns the reply.

    Raises dns.exception.Timeout on timeout, OSError on network errors and
    dns.exception.DNSException on malformed replies.
    """

    async def udp(self, msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message: ...

    async def tcp(self, msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message: ...


class RealTransport:
    """Transport over the real network (dnspython's asyncio backend)."""

    def __init__(self, port: int = 53) -> None:
        self.port = port

    async def udp(self, msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
        return await dns.asyncquery.udp(msg, ip, timeout=timeout, port=self.port, ignore_unexpected=True)

    async def tcp(self, msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
        return await dns.asyncquery.tcp(msg, ip, timeout=timeout, port=self.port)


@dataclass
class QueryResult:
    qname: dns.name.Name
    rdtype: int
    ip: str
    response: dns.message.Message | None = None
    error: str | None = None  # a constants.ServerError value
    used_tcp: bool = False
    edns: bool = True  # False when the server only answered without EDNS
    attempts: int = 0  # tries made (each may be a UDP+TCP pair)
    sent: int = 0  # messages actually sent on the wire
    rtt: float | None = None  # seconds, of the last reply
    skipped: bool = False  # the IP was in its dead-server cooldown

    @property
    def rcode(self) -> int | None:
        return None if self.response is None else self.response.rcode()

    @property
    def ok(self) -> bool:
        """A usable reply: anything except timeouts, network errors, REFUSED, SERVFAIL, junk."""
        return self.response is not None and self.error is None


class TokenBucket:
    """Classic token bucket. reserve() takes a token and returns how long to wait for it.

    Taking the token before waiting (the balance may go negative) keeps callers in
    FIFO order without locks, which is safe because asyncio is single-threaded.
    """

    def __init__(self, rate: float, burst: float, clock: Callable[[], float]) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = rate
        self.burst = max(1.0, burst)
        self.clock = clock
        self.tokens = self.burst
        self.last = clock()

    def reserve(self) -> float:
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        self.tokens -= 1.0
        return 0.0 if self.tokens >= 0 else -self.tokens / self.rate

    def idle_since(self, now: float) -> bool:
        """True when the bucket would be full again, i.e. it can be forgotten."""
        return self.tokens + (now - self.last) * self.rate >= self.burst


class RateLimiter:
    """One token bucket per server IP. Idle buckets are pruned to bound memory."""

    def __init__(
        self,
        rate: float,
        burst: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_buckets: int = 200_000,
    ) -> None:
        self.rate = rate
        self.burst = burst if burst is not None else max(1.0, rate / 4)
        self.clock = clock
        self.max_buckets = max_buckets
        self.buckets: dict[str, TokenBucket] = {}

    def reserve(self, key: str) -> float:
        bucket = self.buckets.get(key)
        if bucket is None:
            if len(self.buckets) >= self.max_buckets:
                self._prune()
            bucket = self.buckets[key] = TokenBucket(self.rate, self.burst, self.clock)
        return bucket.reserve()

    def _prune(self) -> None:
        now = self.clock()
        for key in [k for k, b in self.buckets.items() if b.idle_since(now)]:
            del self.buckets[key]


class QueryEngine:
    def __init__(
        self,
        transport: Transport | None = None,
        *,
        qps_per_ip: float = 20.0,
        burst: float | None = None,
        max_in_flight: int = 512,
        timeout: float = 3.0,
        retries: int = 2,
        backoff: float = 0.5,
        payload: int = EDNS_PAYLOAD,
        dead_after: int = 6,
        dead_cooldown: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: Callable[[], float] = random.random,
    ) -> None:
        self.transport = transport if transport is not None else RealTransport()
        self.limiter = RateLimiter(qps_per_ip, burst, clock)
        self.max_in_flight = max_in_flight
        self._sem = asyncio.Semaphore(max_in_flight)
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.payload = payload
        self.dead_after = dead_after
        self.dead_cooldown = dead_cooldown
        self.clock = clock
        self.sleep = sleep
        self.rng = rng
        self.stats: Counter[str] = Counter()
        self._timeouts_in_a_row: dict[str, int] = {}
        self._dead_until: dict[str, float] = {}
        self.in_flight = 0
        self.max_seen_in_flight = 0

    # ---- public --------------------------------------------------------------

    async def query(
        self,
        qname: dns.name.Name | str,
        rdtype: int | str,
        ip: str,
        *,
        tcp: bool = False,
        dnssec: bool = True,
    ) -> QueryResult:
        if isinstance(qname, str):
            qname = dns.name.from_text(qname)
        rdtype = dns.rdatatype.RdataType.make(rdtype)
        res = QueryResult(qname=qname, rdtype=rdtype, ip=ip)

        if self.is_dead(ip):
            self.stats["dead_skips"] += 1
            res.error, res.skipped = ServerError.TIMEOUT, True
            return res

        use_edns = True
        servfail_retried = False
        attempt = 0
        while True:
            attempt += 1
            res.attempts = attempt
            msg = self.make_query(qname, rdtype, dnssec=dnssec, use_edns=use_edns)
            resp, err, used_tcp = await self._attempt(msg, ip, tcp, res)
            res.used_tcp = used_tcp

            if err == ServerError.TIMEOUT:
                # Only UDP silence counts toward marking an IP dead: many servers
                # answer UDP but drop TCP, and a truncated UDP reply is a reply.
                if used_tcp and not tcp:
                    self._note_reply(ip)
                elif not tcp:
                    self._note_timeout(ip)
                if attempt <= self.retries and not self.is_dead(ip):
                    await self._backoff(attempt)
                    continue
                res.error = err
                return res
            if err == _RETRY:  # a local network error or a reset connection
                if attempt <= self.retries:
                    await self._backoff(attempt)
                    continue
                res.error = ServerError.NETWORK
                return res
            if err is not None:  # refused, unreachable or malformed reply: retrying won't help
                self._note_reply(ip)
                res.error = err
                return res

            assert resp is not None
            self._note_reply(ip)
            rcode = resp.rcode()
            if use_edns and rcode in (dns.rcode.FORMERR, dns.rcode.NOTIMP):
                self.stats["edns_fallback"] += 1
                use_edns = False
                res.edns = False
                continue
            if rcode == dns.rcode.SERVFAIL and not servfail_retried and attempt <= self.retries:
                servfail_retried = True
                await self._backoff(attempt)
                continue

            res.response = resp
            res.error = _rcode_error(rcode)
            return res

    def make_query(
        self, qname: dns.name.Name, rdtype: int, *, dnssec: bool = True, use_edns: bool = True
    ) -> dns.message.Message:
        if use_edns:
            msg = dns.message.make_query(
                qname, rdtype, use_edns=0, payload=self.payload, want_dnssec=dnssec
            )
        else:
            msg = dns.message.make_query(qname, rdtype, use_edns=False)
        msg.flags &= ~dns.flags.RD
        return msg

    def is_dead(self, ip: str) -> bool:
        until = self._dead_until.get(ip)
        if until is None:
            return False
        if self.clock() >= until:
            del self._dead_until[ip]  # cooldown over: let one try through
            return False
        return True

    # ---- internals -------------------------------------------------------------

    async def _attempt(
        self, msg: dns.message.Message, ip: str, tcp: bool, res: QueryResult
    ) -> tuple[dns.message.Message | None, str | None, bool]:
        """One try: UDP (or TCP if asked), plus TCP when the UDP reply is truncated."""
        used_tcp = tcp
        try:
            if tcp:
                resp = await self._send(self.transport.tcp, msg, ip, res, "tcp")
            else:
                resp = await self._send(self.transport.udp, msg, ip, res, "udp")
                if resp.flags & dns.flags.TC:
                    self.stats["tc_fallback"] += 1
                    used_tcp = True
                    resp = await self._send(self.transport.tcp, msg, ip, res, "tcp")
            return resp, None, used_tcp
        except (dns.exception.Timeout, asyncio.TimeoutError, TimeoutError):
            self.stats["timeouts"] += 1
            return None, ServerError.TIMEOUT, used_tcp
        except OSError as exc:
            self.stats["network_errors"] += 1
            if isinstance(exc, ConnectionResetError) or exc.errno in LOCAL_ERRNOS:
                self.stats["network_retried"] += 1
                return None, _RETRY, used_tcp
            return None, ServerError.NETWORK, used_tcp
        except (dns.exception.DNSException, ValueError, EOFError):
            self.stats["bad_responses"] += 1
            return None, ServerError.BADRESPONSE, used_tcp

    async def _send(self, send, msg, ip: str, res: QueryResult, proto: str) -> dns.message.Message:
        wait = self.limiter.reserve(ip)
        if wait > 0:
            await self.sleep(wait)
        async with self._sem:
            self.in_flight += 1
            self.max_seen_in_flight = max(self.max_seen_in_flight, self.in_flight)
            self.stats["sent"] += 1
            self.stats[f"sent_{proto}"] += 1
            res.sent += 1
            start = self.clock()
            try:
                resp = await send(msg, ip, self.timeout)
            finally:
                self.in_flight -= 1
            res.rtt = self.clock() - start
            return resp

    async def _backoff(self, attempt: int) -> None:
        delay = self.backoff * (2 ** (attempt - 1)) * (0.5 + self.rng())
        self.stats["retries"] += 1
        await self.sleep(delay)

    def _note_timeout(self, ip: str) -> None:
        n = self._timeouts_in_a_row.get(ip, 0) + 1
        self._timeouts_in_a_row[ip] = n
        if n >= self.dead_after:
            if ip not in self._dead_until:
                self.stats["dead_marked"] += 1
            self._dead_until[ip] = self.clock() + self.dead_cooldown

    def _note_reply(self, ip: str) -> None:
        self._timeouts_in_a_row.pop(ip, None)
        self._dead_until.pop(ip, None)


def _rcode_error(rcode: int) -> str | None:
    if rcode == dns.rcode.REFUSED:
        return ServerError.REFUSED
    if rcode == dns.rcode.SERVFAIL:
        return ServerError.SERVFAIL
    if rcode in (dns.rcode.FORMERR, dns.rcode.NOTIMP):
        return ServerError.BADRESPONSE
    return None  # NOERROR, NXDOMAIN, YXDOMAIN... are real answers
