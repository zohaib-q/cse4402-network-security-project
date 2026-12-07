"""Collect one server's replies from the fake world, the way the scanner does."""

from __future__ import annotations

import asyncio

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdatatype

from dnssec_scan.dnssec import ServerResponses

T = dns.rdatatype


def ask(world, ip: str, qname, qtype, *, do: bool = True, proto: str = "udp") -> dns.message.Message | None:
    q = dns.message.make_query(qname, qtype, want_dnssec=do, use_edns=0, payload=1232)
    q.flags &= ~dns.flags.RD
    try:
        reply = asyncio.run(world.network.udp(q, ip, 1.0))
        if reply.flags & dns.flags.TC:
            reply = asyncio.run(world.network.tcp(q, ip, 1.0))
        return reply
    except (dns.exception.Timeout, ConnectionRefusedError):
        return None


def probe(world, domain: str, ip_index: int = 0, nx_label: str = "nx-probe0123") -> ServerResponses:
    zone = dns.name.from_text(domain)
    ip = world.ns_ips(domain)[ip_index]
    nx = dns.name.from_text(nx_label, origin=zone)
    return ServerResponses(
        dnskey=ask(world, ip, zone, T.DNSKEY),
        soa=ask(world, ip, zone, T.SOA),
        ns=ask(world, ip, zone, T.NS),
        a=ask(world, ip, zone, T.A),
        nx=ask(world, ip, nx, T.A),
        nx_qname=nx,
    )


def parent_ds(world, domain: str) -> list:
    spec = world.specs[domain if domain.endswith(".") else domain + "."]
    rr = world.zone(spec.parent).get(dns.name.from_text(domain), T.DS)
    return list(rr) if rr is not None else []
