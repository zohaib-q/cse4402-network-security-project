"""check_network against a fake transport: no network needed."""


import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from dnssec_scan import check_network as cn


# --- fake DNS world --------------------------------------------------------------

def referral(q, zone, ns="a.ns.example."):
    r = dns.message.make_response(q)
    r.flags &= ~dns.flags.AA
    r.authority.append(dns.rrset.from_text(zone, 172800, "IN", "NS", ns))
    return r


def nxdomain(q):
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA
    r.set_rcode(dns.rcode.NXDOMAIN)
    return r


@pytest.fixture(scope="module")
def root_keys():
    """A self-signed root DNSKEY RRset with an ECDSA KSK, plus its anchor."""
    key = ec.generate_private_key(ec.SECP256R1())
    dnskey = dns.dnssec.make_dnskey(key.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=257)
    keys = dns.rrset.from_rdata(dns.name.root, 172800, dnskey)
    sig = dns.dnssec.sign(keys, key, dns.name.root, dnskey, lifetime=86400)
    sigs = dns.rrset.from_rdata(dns.name.root, 172800, sig)
    tag = dns.dnssec.key_id(dnskey)
    anchor = {tag: dns.dnssec.make_ds(dns.name.root, dnskey, "SHA256").digest.hex().upper()}
    return keys, sigs, anchor


class World:
    """Answers per (proto, ip). Values: 'ok' (normal), 'timeout', 'nx', 'oserror'."""

    def __init__(self, root_keys, default="ok"):
        self.keys, self.sigs, _ = root_keys
        self.default = default
        self.overrides: dict[tuple[str, str], str] = {
            ("udp", cn.BLACKHOLE_IP): "timeout", ("tcp", cn.BLACKHOLE_IP): "timeout"}
        self.sign_ok = True

    def set(self, proto, ips, mode):
        for ip in ips:
            self.overrides[(proto, ip)] = mode

    def answer(self, proto, q, ip):
        mode = self.overrides.get((proto, ip), self.default)
        if mode == "timeout":
            raise dns.exception.Timeout
        if mode == "oserror":
            raise OSError("Network is unreachable")
        if mode == "nx":
            return nxdomain(q)
        qname, rdtype = q.question[0].name, q.question[0].rdtype
        if rdtype == dns.rdatatype.DNSKEY:
            r = dns.message.make_response(q)
            r.flags |= dns.flags.AA
            r.answer.append(self.keys)
            if self.sign_ok:
                r.answer.append(self.sigs)
            return r
        return referral(q, qname.to_text())

    def _wire(self, proto, q, ip):
        # Through the wire format, like a real answer (also builds the message's rrset index).
        return dns.message.from_wire(self.answer(proto, q, ip).to_wire())

    def install(self, monkeypatch):
        monkeypatch.setattr(cn, "_udp", lambda q, ip, t: self._wire("udp", q, ip))
        monkeypatch.setattr(cn, "_tcp", lambda q, ip, t: self._wire("tcp", q, ip))
        monkeypatch.setattr(cn, "_resolve_a", lambda name, t: [cn.ROOT_V4_EXPECTED])


@pytest.fixture
def world(root_keys, monkeypatch, tmp_path):
    w = World(root_keys)
    w.install(monkeypatch)
    _, _, anchor = root_keys
    monkeypatch.setattr(cn, "EMBEDDED_ANCHORS", anchor)
    # Don't depend on the real shell's `ulimit -n` (EC2 defaults to 1024).
    monkeypatch.setattr(cn.resource, "getrlimit", lambda r: (65535, 65535))
    return w


def results(checks):
    return {c.name: c.result for c in checks}


def run(**kw):
    return cn.run_checks(timeout=0.1, anchors_path=None, **kw)


# --- tests -------------------------------------------------------------------------

def test_all_pass(world):
    r = results(run())
    assert set(r.values()) == {cn.PASS}, r
    assert cn.main(["--timeout", "0.1", "--anchors", "/nonexistent"]) == 0


def test_blackhole_answer_is_interception(world):
    world.set("udp", [cn.BLACKHOLE_IP], "ok")
    r = results(run())
    assert r["blackhole_udp"] == cn.FAIL and r["blackhole_tcp"] == cn.PASS


def test_root_nxdomain_is_interception(world):
    world.set("udp", cn.ROOTS_V4.values(), "nx")
    checks = run()
    r = results(checks)
    assert r["root_udp"] == cn.FAIL and r["root_tcp"] == cn.PASS
    assert "interception" in next(c.detail for c in checks if c.name == "root_udp")


def test_one_root_down_still_passes(world):
    world.set("tcp", [cn.ROOTS_V4["k.root-servers.net"]], "timeout")
    checks = run()
    detail = next(c for c in checks if c.name == "root_tcp")
    assert detail.result == cn.PASS and "unanswered" in detail.detail


def test_tcp_blocked(world):
    world.set("tcp", list(cn.ROOTS_V4.values()) + list(cn.GTLD_V4.values()), "timeout")
    r = results(run())
    assert r["root_tcp"] == cn.FAIL and r["tld_tcp"] == cn.FAIL and r["root_dnskey"] == cn.FAIL


def test_no_ipv6_warns_or_fails(world):
    world.set("udp", cn.ROOTS_V6.values(), "oserror")
    world.set("tcp", cn.ROOTS_V6.values(), "oserror")
    assert results(run())["ipv6_udp"] == cn.WARN
    assert results(run(require_ipv6=True))["ipv6_tcp"] == cn.FAIL
    assert not cn.ipv6_available(0.1)


def test_ipv6_available(world):
    assert cn.ipv6_available(0.1)


def test_dnskey_anchor_mismatch(world, monkeypatch):
    monkeypatch.setattr(cn, "EMBEDDED_ANCHORS", {12345: "00" * 32})
    checks = run()
    c = next(c for c in checks if c.name == "root_dnskey")
    assert c.result == cn.FAIL and "anchor" in c.detail


def test_dnskey_without_rrsig(world):
    world.sign_ok = False
    assert results(run())["root_dnskey"] == cn.FAIL


def test_large_udp_lost_is_warning(world):
    orig = world.answer

    def drop_dnskey_udp(proto, q, ip):
        if proto == "udp" and q.question[0].rdtype == dns.rdatatype.DNSKEY:
            raise dns.exception.Timeout
        return orig(proto, q, ip)

    world.answer = drop_dnskey_udp
    r = results(run())
    assert r["udp_large"] == cn.WARN and r["root_dnskey"] == cn.PASS


def test_resolver_rewrites(world, monkeypatch):
    monkeypatch.setattr(cn, "_resolve_a", lambda name, t: ["10.0.0.1"])
    assert results(run())["resolver"] == cn.FAIL
    monkeypatch.setattr(cn, "_resolve_a", lambda name, t: (_ for _ in ()).throw(OSError("x")))
    assert results(run())["resolver"] == cn.FAIL


def test_nofile_low(monkeypatch):
    monkeypatch.setattr(cn.resource, "getrlimit", lambda r: (1024, 4096))
    assert cn.check_nofile().result == cn.WARN


def test_load_anchors_from_xml(tmp_path):
    xml = tmp_path / "root-anchors.xml"
    xml.write_text(
        '<TrustAnchor><Zone>.</Zone>'
        '<KeyDigest id="a" validFrom="2017-02-02T00:00:00+00:00"><KeyTag>20326</KeyTag>'
        '<Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>e06d44</Digest></KeyDigest>'
        '<KeyDigest id="b" validFrom="2017-02-02T00:00:00+00:00"><KeyTag>1</KeyTag>'
        '<Algorithm>8</Algorithm><DigestType>1</DigestType><Digest>AA</Digest></KeyDigest>'
        '</TrustAnchor>')
    assert cn.load_anchors(xml) == {20326: "E06D44"}  # SHA-256 only, upper-cased
    assert cn.load_anchors(tmp_path / "missing.xml") == cn.EMBEDDED_ANCHORS
    (tmp_path / "bad.xml").write_text("<html>")
    assert cn.load_anchors(tmp_path / "bad.xml") == cn.EMBEDDED_ANCHORS


def test_embedded_anchors_are_the_real_root_ksks():
    assert set(cn.EMBEDDED_ANCHORS) == {20326, 38696}


def test_main_json_and_failure_exit(world, capsys):
    world.set("udp", [cn.BLACKHOLE_IP], "ok")
    assert cn.main(["--timeout", "0.1", "--json", "--anchors", "/nonexistent"]) == 1
    assert '"ok": false' in capsys.readouterr().out
