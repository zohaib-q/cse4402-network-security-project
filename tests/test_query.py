"""Tests for query.py: query shape, retries, TCP fallback, rate limiting, concurrency, dead IPs."""

from __future__ import annotations

import asyncio
import errno

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from dnssec_scan.query import QueryEngine, RateLimiter, RealTransport, TokenBucket


# ---- helpers -----------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class SleepRecorder:
    """An injectable sleep that records delays (and optionally advances a clock)."""

    def __init__(self, clock: FakeClock | None = None) -> None:
        self.delays: list[float] = []
        self.clock = clock

    async def __call__(self, d: float) -> None:
        self.delays.append(d)
        if self.clock is not None:
            self.clock.now += d
        await asyncio.sleep(0)


def answer(msg: dns.message.Message, rcode: int = dns.rcode.NOERROR, tc: bool = False, data: str = "192.0.2.1"):
    resp = dns.message.make_response(msg)
    resp.set_rcode(rcode)
    if tc:
        resp.flags |= dns.flags.TC
    elif rcode == dns.rcode.NOERROR and msg.question[0].rdtype == dns.rdatatype.A:
        resp.answer.append(dns.rrset.from_text(msg.question[0].name, 300, "IN", "A", data))
    return resp


class ScriptedTransport:
    """Replays a script of outcomes per protocol: a callable(msg) -> reply, or an exception."""

    def __init__(self, udp=None, tcp=None) -> None:
        self.udp_script = list(udp or [])
        self.tcp_script = list(tcp or [])
        self.udp_msgs: list[dns.message.Message] = []
        self.tcp_msgs: list[dns.message.Message] = []

    async def _run(self, script, msg):
        step = script.pop(0) if len(script) > 1 else script[0]
        await asyncio.sleep(0)
        if isinstance(step, BaseException) or (isinstance(step, type) and issubclass(step, BaseException)):
            raise step
        return step(msg)

    async def udp(self, msg, ip, timeout):
        self.udp_msgs.append(msg)
        return await self._run(self.udp_script, msg)

    async def tcp(self, msg, ip, timeout):
        self.tcp_msgs.append(msg)
        return await self._run(self.tcp_script, msg)


OK = answer
TIMEOUT = dns.exception.Timeout()


def make_engine(transport, **kw) -> tuple[QueryEngine, FakeClock, SleepRecorder]:
    clock = FakeClock()
    sleep = SleepRecorder()
    kw.setdefault("rng", lambda: 0.5)  # jitter factor 0.5 + 0.5 = 1.0
    eng = QueryEngine(transport, clock=clock, sleep=sleep, **kw)
    return eng, clock, sleep


def run(coro):
    return asyncio.run(coro)


# ---- query shape ---------------------------------------------------------------


def test_query_has_do_bit_edns_1232_and_no_rd():
    t = ScriptedTransport(udp=[OK])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "DNSKEY", "192.0.2.53"))
    msg = t.udp_msgs[0]
    assert msg.question[0].name == dns.name.from_text("example.com.")
    assert msg.question[0].rdtype == dns.rdatatype.DNSKEY
    assert not msg.flags & dns.flags.RD
    assert msg.edns == 0 and msg.payload == 1232
    assert msg.ednsflags & dns.flags.DO
    assert res.ok and res.error is None and res.attempts == 1 and res.sent == 1
    assert res.rdtype == dns.rdatatype.DNSKEY and res.ip == "192.0.2.53"


def test_dnssec_false_clears_do_bit():
    t = ScriptedTransport(udp=[OK])
    eng, _, _ = make_engine(t)
    run(eng.query("example.com", "SOA", "192.0.2.53", dnssec=False))
    assert not t.udp_msgs[0].ednsflags & dns.flags.DO


def test_nxdomain_is_an_answer_not_an_error():
    t = ScriptedTransport(udp=[lambda m: answer(m, dns.rcode.NXDOMAIN)])
    eng, _, _ = make_engine(t)
    res = run(eng.query("nope.example.com", "A", "192.0.2.53"))
    assert res.ok and res.rcode == dns.rcode.NXDOMAIN and res.attempts == 1


# ---- TCP -----------------------------------------------------------------------


def test_truncated_udp_falls_back_to_tcp():
    t = ScriptedTransport(udp=[lambda m: answer(m, tc=True)], tcp=[OK])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.ok and res.used_tcp and res.sent == 2
    assert len(t.udp_msgs) == 1 and len(t.tcp_msgs) == 1
    assert res.response.answer  # the full TCP answer, not the truncated one
    assert eng.stats["tc_fallback"] == 1


def test_tcp_only_query_never_uses_udp():
    t = ScriptedTransport(udp=[OK], tcp=[OK])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "SOA", "192.0.2.53", tcp=True))
    assert res.ok and res.used_tcp and not t.udp_msgs and len(t.tcp_msgs) == 1


def test_tcp_failure_after_truncation_is_a_timeout():
    t = ScriptedTransport(udp=[lambda m: answer(m, tc=True)], tcp=[TIMEOUT])
    eng, _, _ = make_engine(t, retries=0)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "timeout" and res.used_tcp and res.response is None


# ---- retries -------------------------------------------------------------------


def test_timeouts_are_retried_with_exponential_backoff():
    t = ScriptedTransport(udp=[TIMEOUT, TIMEOUT, OK])
    eng, _, sleep = make_engine(t, retries=2, backoff=0.5)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.ok and res.attempts == 3 and res.sent == 3
    assert sleep.delays == [0.5, 1.0]  # 0.5 * 2^(n-1) * jitter(1.0)


def test_jitter_scales_backoff_between_half_and_one_and_a_half():
    for rng_value, expected in ((0.0, 0.25), (0.999, 0.7495)):
        t = ScriptedTransport(udp=[TIMEOUT, OK])
        eng, _, sleep = make_engine(t, retries=1, backoff=0.5, rng=lambda v=rng_value: v)
        run(eng.query("example.com", "A", "192.0.2.53"))
        assert sleep.delays == [pytest.approx(expected)]


def test_gives_up_after_retries():
    t = ScriptedTransport(udp=[TIMEOUT])
    eng, _, _ = make_engine(t, retries=2)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "timeout" and not res.ok and res.attempts == 3 and res.response is None
    assert eng.stats["timeouts"] == 3


@pytest.mark.parametrize("exc", [asyncio.TimeoutError(), TimeoutError()])
def test_asyncio_timeouts_count_as_timeouts(exc):
    t = ScriptedTransport(udp=[exc])
    eng, _, _ = make_engine(t, retries=0)
    assert run(eng.query("example.com", "A", "192.0.2.53")).error == "timeout"


def test_refused_is_final_and_keeps_the_reply():
    t = ScriptedTransport(udp=[lambda m: answer(m, dns.rcode.REFUSED)])
    eng, _, sleep = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "refused" and res.attempts == 1 and res.response is not None
    assert not res.ok and sleep.delays == []


def test_servfail_is_retried_once():
    t = ScriptedTransport(udp=[lambda m: answer(m, dns.rcode.SERVFAIL)])
    eng, _, _ = make_engine(t, retries=3)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "servfail" and res.attempts == 2


def test_servfail_then_answer_succeeds():
    t = ScriptedTransport(udp=[lambda m: answer(m, dns.rcode.SERVFAIL), OK])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.ok and res.attempts == 2


def test_servfail_not_retried_when_retries_is_zero():
    t = ScriptedTransport(udp=[lambda m: answer(m, dns.rcode.SERVFAIL), OK])
    eng, _, _ = make_engine(t, retries=0)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "servfail" and res.attempts == 1


@pytest.mark.parametrize("exc", [ConnectionRefusedError(), OSError(101, "Network is unreachable")])
def test_network_errors_are_final(exc):
    t = ScriptedTransport(udp=[exc])
    eng, _, sleep = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "network" and res.attempts == 1 and sleep.delays == []


def test_unreachable_network_is_final():
    t = ScriptedTransport(udp=[OSError(errno.ENETUNREACH, "Network is unreachable")])
    eng, _, sleep = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "network" and res.attempts == 1 and sleep.delays == []


LOCAL_ERRORS = [OSError(errno.ENETDOWN, "Network is down"), OSError(errno.ENOBUFS, "No buffer space"),
                OSError(errno.EADDRNOTAVAIL, "Can't assign requested address"),
                OSError(errno.EMFILE, "Too many open files"), OSError(errno.ENFILE, "File table overflow"),
                ConnectionResetError("Connection lost")]


@pytest.mark.parametrize("exc", LOCAL_ERRORS)
def test_local_and_reset_errors_are_retried(exc):
    t = ScriptedTransport(udp=[exc, OK])
    eng, _, sleep = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.ok and res.attempts == 2 and sleep.delays == [0.5]
    assert eng.stats["network_retried"] == 1


@pytest.mark.parametrize("exc", LOCAL_ERRORS)
def test_local_errors_over_tcp_are_retried(exc):
    """The case behind false tcp_unsupported: macOS reports "Network is down" for a moment."""
    t = ScriptedTransport(tcp=[exc, OK])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "SOA", "192.0.2.53", tcp=True))
    assert res.ok and res.used_tcp and res.attempts == 2


def test_local_errors_give_up_after_the_retries_without_marking_the_ip_dead():
    t = ScriptedTransport(udp=[OSError(errno.ENETDOWN, "Network is down")])
    eng, _, sleep = make_engine(t, retries=2, dead_after=1)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "network" and res.attempts == 3 and len(sleep.delays) == 2
    assert not eng.is_dead("192.0.2.53") and eng.stats["dead_marked"] == 0


def test_truncated_then_tcp_reset_retries_the_whole_try():
    t = ScriptedTransport(udp=[lambda m: answer(m, tc=True)], tcp=[ConnectionResetError(), OK])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.ok and res.used_tcp and res.attempts == 2 and len(t.tcp_msgs) == 2


@pytest.mark.parametrize(
    "exc", [dns.message.ShortHeader(), dns.exception.FormError(), dns.message.TrailingJunk(), EOFError()]
)
def test_malformed_replies_are_badresponse(exc):
    t = ScriptedTransport(udp=[exc])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "badresponse" and res.attempts == 1


def test_formerr_to_edns_retries_without_edns():
    def formerr_if_edns(m):
        return answer(m, dns.rcode.FORMERR if m.edns >= 0 else dns.rcode.NOERROR)

    t = ScriptedTransport(udp=[formerr_if_edns])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.ok and not res.edns and res.attempts == 2
    assert t.udp_msgs[0].edns == 0 and t.udp_msgs[1].edns == -1


def test_formerr_even_without_edns_is_badresponse():
    t = ScriptedTransport(udp=[lambda m: answer(m, dns.rcode.FORMERR)])
    eng, _, _ = make_engine(t)
    res = run(eng.query("example.com", "A", "192.0.2.53"))
    assert res.error == "badresponse" and not res.edns


# ---- dead-server shortcut ----------------------------------------------------------


def test_ip_marked_dead_after_consecutive_timeouts_then_skipped():
    t = ScriptedTransport(udp=[TIMEOUT])
    eng, clock, _ = make_engine(t, retries=2, dead_after=3, dead_cooldown=60)
    first = run(eng.query("a.example", "A", "192.0.2.53"))
    assert first.error == "timeout" and first.attempts == 3
    sent_before = len(t.udp_msgs)

    second = run(eng.query("b.example", "A", "192.0.2.53"))
    assert second.skipped and second.error == "timeout" and second.sent == 0
    assert len(t.udp_msgs) == sent_before  # nothing went on the wire
    assert eng.stats["dead_skips"] == 1 and eng.stats["dead_marked"] == 1


def test_dead_ip_does_not_affect_other_ips():
    t = ScriptedTransport(udp=[TIMEOUT])
    eng, _, _ = make_engine(t, retries=2, dead_after=3)
    run(eng.query("a.example", "A", "192.0.2.53"))
    t.udp_script = [OK]
    assert run(eng.query("a.example", "A", "198.51.100.1")).ok


def test_dead_ip_is_retried_after_cooldown_and_success_revives_it():
    t = ScriptedTransport(udp=[TIMEOUT])
    eng, clock, _ = make_engine(t, retries=2, dead_after=3, dead_cooldown=60)
    run(eng.query("a.example", "A", "192.0.2.53"))
    assert eng.is_dead("192.0.2.53")
    clock.now += 61
    t.udp_script = [OK]
    assert run(eng.query("a.example", "A", "192.0.2.53")).ok
    assert not eng.is_dead("192.0.2.53")


def test_still_dead_after_cooldown_goes_straight_back_to_dead():
    t = ScriptedTransport(udp=[TIMEOUT])
    eng, clock, _ = make_engine(t, retries=2, dead_after=3, dead_cooldown=60)
    run(eng.query("a.example", "A", "192.0.2.53"))
    clock.now += 61
    res = run(eng.query("a.example", "A", "192.0.2.53"))
    assert res.attempts == 1 and res.error == "timeout"  # one probe, no full retry cycle
    assert eng.is_dead("192.0.2.53")


def test_a_reply_resets_the_timeout_count():
    t = ScriptedTransport(udp=[TIMEOUT, TIMEOUT, OK, TIMEOUT, TIMEOUT, OK])
    eng, _, _ = make_engine(t, retries=2, dead_after=3)
    assert run(eng.query("a.example", "A", "192.0.2.53")).ok
    assert run(eng.query("a.example", "A", "192.0.2.53")).ok
    assert not eng.is_dead("192.0.2.53")


def test_refused_counts_as_a_reply_for_dead_tracking():
    t = ScriptedTransport(udp=[TIMEOUT, TIMEOUT, lambda m: answer(m, dns.rcode.REFUSED)])
    eng, _, _ = make_engine(t, retries=2, dead_after=3)
    run(eng.query("a.example", "A", "192.0.2.53"))
    assert not eng.is_dead("192.0.2.53")


def test_tcp_timeouts_never_mark_an_ip_dead():
    # A server that answers UDP but drops TCP must stay reachable over UDP.
    t = ScriptedTransport(udp=[OK], tcp=[TIMEOUT])
    eng, _, _ = make_engine(t, retries=2, dead_after=3)
    for _ in range(5):
        assert run(eng.query("a.example", "SOA", "192.0.2.53", tcp=True)).error == "timeout"
    assert not eng.is_dead("192.0.2.53")
    assert run(eng.query("a.example", "A", "192.0.2.53")).ok


def test_truncated_reply_then_tcp_timeout_counts_as_a_reply():
    t = ScriptedTransport(udp=[TIMEOUT, TIMEOUT, lambda m: answer(m, tc=True)], tcp=[TIMEOUT])
    eng, _, _ = make_engine(t, retries=2, dead_after=3)
    res = run(eng.query("a.example", "DNSKEY", "192.0.2.53"))
    assert res.error == "timeout"
    assert not eng.is_dead("192.0.2.53")  # 2 UDP timeouts, then a UDP reply: the count restarts
    assert eng._timeouts_in_a_row.get("192.0.2.53") is None


# ---- rate limiting -----------------------------------------------------------------


def test_token_bucket_burst_then_steady_rate():
    clock = FakeClock()
    b = TokenBucket(rate=10, burst=2, clock=clock)
    assert [b.reserve() for _ in range(4)] == pytest.approx([0, 0, 0.1, 0.2])
    clock.now += 10
    assert b.reserve() == 0  # refilled, capped at burst
    assert b.reserve() == 0
    assert b.reserve() == pytest.approx(0.1)


def test_token_bucket_rejects_nonpositive_rate():
    with pytest.raises(ValueError):
        TokenBucket(rate=0, burst=1, clock=FakeClock())


def test_per_ip_rate_limit_spaces_queries_at_the_configured_rate():
    """100 simultaneous queries to one IP at 20 qps must wait 0, 0.05, ..., 4.95 s."""
    t = ScriptedTransport(udp=[OK])
    eng, _, sleep = make_engine(t, qps_per_ip=20, burst=1)

    async def go():
        await asyncio.gather(*(eng.query(f"d{i}.example", "A", "192.0.2.53") for i in range(100)))

    run(go())
    waits = sorted([0.0] + sleep.delays)
    assert len(waits) == 100
    assert waits == pytest.approx([i / 20 for i in range(100)])


def test_rate_limits_are_independent_per_ip():
    t = ScriptedTransport(udp=[OK])
    eng, _, sleep = make_engine(t, qps_per_ip=10, burst=1)

    async def go():
        await asyncio.gather(
            *(eng.query("x.example", "A", ip) for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3") for _ in range(3))
        )

    run(go())
    # Each IP: waits 0, 0.1, 0.2 -> two nonzero waits per IP.
    assert sorted(sleep.delays) == pytest.approx([0.1, 0.1, 0.1, 0.2, 0.2, 0.2])


def test_rate_limiter_prunes_idle_buckets():
    clock = FakeClock()
    lim = RateLimiter(rate=10, burst=1, clock=clock, max_buckets=2)
    lim.reserve("a")
    lim.reserve("b")
    clock.now += 5  # both refilled -> idle
    lim.reserve("c")
    assert set(lim.buckets) == {"c"}


def test_rate_limiter_keeps_busy_buckets_when_pruning():
    clock = FakeClock()
    lim = RateLimiter(rate=1, burst=1, clock=clock, max_buckets=2)
    lim.reserve("a")
    lim.reserve("b")
    lim.reserve("c")  # nothing idle yet: nothing pruned
    assert set(lim.buckets) == {"a", "b", "c"}


def test_default_burst_is_a_quarter_of_the_rate():
    assert RateLimiter(rate=20).burst == 5
    assert RateLimiter(rate=2).burst == 1


# ---- concurrency -------------------------------------------------------------------


def test_global_in_flight_cap_is_never_exceeded():
    class SlowTransport:
        def __init__(self):
            self.current = 0
            self.peak = 0

        async def udp(self, msg, ip, timeout):
            self.current += 1
            self.peak = max(self.peak, self.current)
            for _ in range(3):
                await asyncio.sleep(0)
            self.current -= 1
            return answer(msg)

        tcp = udp

    async def go():
        t = SlowTransport()
        eng = QueryEngine(t, max_in_flight=5, qps_per_ip=1e9, burst=1e9)
        results = await asyncio.gather(*(eng.query("x.example", "A", f"192.0.2.{i}") for i in range(50)))
        return t, eng, results

    t, eng, results = run(go())
    assert all(r.ok for r in results)
    assert t.peak == 5 and eng.max_seen_in_flight == 5 and eng.in_flight == 0


def test_stats_count_messages_on_the_wire():
    t = ScriptedTransport(udp=[TIMEOUT, lambda m: answer(m, tc=True)], tcp=[OK])
    eng, _, _ = make_engine(t)
    run(eng.query("x.example", "A", "192.0.2.53"))
    assert eng.stats["sent"] == 3 and eng.stats["sent_udp"] == 2 and eng.stats["sent_tcp"] == 1
    assert eng.stats["retries"] == 1


# ---- real transport against a local server (127.0.0.1 only) -------------------------


class LocalDns:
    """A tiny DNS server on 127.0.0.1 that truncates every UDP reply."""

    def __init__(self) -> None:
        self.udp_queries = 0
        self.tcp_queries = 0

    def reply(self, wire: bytes, truncate: bool) -> bytes:
        q = dns.message.from_wire(wire)
        resp = dns.message.make_response(q)
        if truncate:
            resp.flags |= dns.flags.TC
        else:
            resp.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "192.0.2.99"))
        return resp.to_wire()

    async def start(self):
        loop = asyncio.get_running_loop()
        server = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.t = transport

            def datagram_received(self, data, addr):
                server.udp_queries += 1
                self.t.sendto(server.reply(data, truncate=True), addr)

        async def handle_tcp(reader, writer):
            n = int.from_bytes(await reader.readexactly(2), "big")
            wire = await reader.readexactly(n)
            server.tcp_queries += 1
            out = server.reply(wire, truncate=False)
            writer.write(len(out).to_bytes(2, "big") + out)
            await writer.drain()
            writer.close()

        self.tcp_server = await asyncio.start_server(handle_tcp, "127.0.0.1", 0)
        port = self.tcp_server.sockets[0].getsockname()[1]
        self.udp_transport, _ = await loop.create_datagram_endpoint(Udp, local_addr=("127.0.0.1", port))
        return port

    def close(self):
        self.udp_transport.close()
        self.tcp_server.close()


def test_real_transport_follows_truncation_to_tcp_on_localhost():
    async def go():
        srv = LocalDns()
        port = await srv.start()
        try:
            eng = QueryEngine(RealTransport(port=port), timeout=2.0)
            return srv, await eng.query("trunc.test", "A", "127.0.0.1")
        finally:
            srv.close()

    srv, res = run(go())
    assert res.ok and res.used_tcp
    assert res.response.answer[0][0].to_text() == "192.0.2.99"
    assert srv.udp_queries == 1 and srv.tcp_queries == 1


def test_real_transport_times_out_on_a_silent_port():
    async def go():
        loop = asyncio.get_running_loop()
        silent, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
        port = silent.get_extra_info("sockname")[1]
        try:
            eng = QueryEngine(RealTransport(port=port), timeout=0.2, retries=1, backoff=0.01)
            return await eng.query("x.test", "A", "127.0.0.1")
        finally:
            silent.close()

    res = run(go())
    assert res.error == "timeout" and res.attempts == 2
