# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""VLAN placement of devices and agents.

plain values in, no django. A VLAN is {vid, name, subnets, allowed_kinds}
with subnets in network form.
"""

from contextlib import suppress
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from .probe import clean

MAX_VLANS = 256
MAX_SUBNETS = 16
# agent addresses: at most this many parts are parsed, at most MAX_IPS of
# them inside the site's VLANs count
MAX_PARTS = 256
MAX_IPS = 16
# addresses read per Windows adapter
MAX_ADAPTER_IPS = 16


@lru_cache(maxsize=4096)
def _network(subnet: str) -> IPv4Network | None:
    with suppress(ValueError):
        return IPv4Network(subnet)
    return None


def _address(ip) -> IPv4Address | None:
    with suppress(ValueError):
        return IPv4Address(ip)
    return None


def parse_subnet(text) -> IPv4Network:
    """ValueError unless an IPv4 network with a prefix from /8 to /32."""
    net = IPv4Network(str(text).strip(), strict=False)
    if net.prefixlen < 8:
        raise ValueError("prefix")
    return net


def ipv4s(text) -> list[str]:
    """IPv4 addresses of an "a, b/24, ..." list in their order, read from
    its first MAX_PARTS parts; anything else is dropped."""
    found: dict[str, None] = {}
    for part in str(text or "").split(",", MAX_PARTS)[:MAX_PARTS]:
        with suppress(ValueError):
            found.setdefault(str(IPv4Interface(part.strip()).ip))
    return list(found)


class SiteVlans:
    """The VLANs of one site, their subnets indexed once as {prefix length:
    {network address: VLAN}}, longest prefix first."""

    def __init__(self, vlans=()):
        self.vlans = list(vlans)
        nets: dict[int, dict[int, dict]] = {}
        for vlan in self.vlans:
            for subnet in vlan["subnets"]:
                if (net := _network(subnet)) is not None:
                    nets.setdefault(net.prefixlen, {})[int(net.network_address)] = vlan
        self.nets = sorted(nets.items(), reverse=True)

    def vlan_of(self, ip) -> dict | None:
        """The VLAN whose subnet holds ip, the longest prefix wins."""
        if (addr := _address(ip)) is None:
            return None
        for size, by_network in self.nets:
            host_bits = 32 - size
            if vlan := by_network.get(int(addr) >> host_bits << host_bits):
                return vlan
        return None

    def allowing(self, kind) -> list[dict]:
        return [v for v in self.vlans if kind in v["allowed_kinds"]]


def overlap(subnets, others) -> tuple[str, dict] | None:
    """(subnet, other VLAN) for the first subnet that overlaps one of the
    other VLANs."""
    for subnet in subnets:
        net = _network(subnet)
        for other in others:
            for theirs in other["subnets"]:
                if net and (their := _network(theirs)) and net.overlaps(their):
                    return subnet, other
    return None


def label(vlan) -> str:
    return f"{vlan['vid']} {vlan['name']}"


def _result(vlan, status: str, message: str = "") -> dict:
    return {
        "vlan": {"vid": vlan["vid"], "name": vlan["name"]} if vlan else None,
        "status": status,
        "message": clean(message, 300),
    }


def _wrong(kind, vlan, allowed) -> dict:
    where = f"in VLAN {label(vlan)}" if vlan else "is in no known VLAN"
    names = ", ".join(label(v) for v in allowed)
    return _result(vlan, "warning", f"{kind} {where}, allowed: {names}")


def device_check(kind, host, site: SiteVlans) -> dict:
    """{vlan, status, message}. A kind no VLAN of the site allows is not
    checked ("none"), the VLAN is still found."""
    vlan = site.vlan_of(host)
    allowed = site.allowing(kind)
    if not allowed:
        return _result(vlan, "none")
    if vlan in allowed:
        return _result(vlan, "ok")
    return _wrong(kind, vlan, allowed)


def agent_check(kind, ips, site: SiteVlans) -> dict:
    """Like device_check over the agent's IPv4 addresses. Only addresses in a
    VLAN of the site count, so home networks, VPNs and container bridges
    never warn."""
    found = [v for v in map(site.vlan_of, ips) if v][:MAX_IPS]
    if not found:
        return _result(None, "none")
    allowed = site.allowing(kind)
    if not allowed:
        return _result(found[0], "none")
    for vlan in found:
        if vlan not in allowed:
            return _wrong(kind, vlan, allowed)
    return _result(found[0], "ok")


def import_plan(entries, existing, limit: int = MAX_VLANS):
    """(new VLANs, skipped) from integration networks {vlan_id, name, subnet}.
    One VLAN per id the site does not have yet, with the subnets that overlap
    nothing at the site."""
    by_vid: dict[int, dict] = {}
    for entry in entries:
        vid = entry.get("vlan_id")
        if type(vid) is not int or not 1 <= vid <= 4094:
            continue
        row = by_vid.setdefault(vid, {"name": "", "subnets": []})
        row["name"] = row["name"] or clean(entry.get("name") or "", 64).strip()
        with suppress(ValueError):
            subnet = str(parse_subnet(entry.get("subnet") or ""))
            if subnet not in row["subnets"]:
                row["subnets"].append(subnet)

    taken = list(existing)
    present = {v["vid"] for v in taken}
    new, skipped = [], []
    for vid, row in sorted(by_vid.items()):
        if vid in present:
            skipped.append({"vid": vid, "reason": "exists at this site"})
            continue
        if len(taken) >= limit:
            skipped.append({"vid": vid, "reason": f"the site has {limit} VLANs"})
            continue
        subnets = []
        for subnet in row["subnets"][:MAX_SUBNETS]:
            if hit := overlap([subnet], taken):
                reason = f"{subnet} overlaps VLAN {label(hit[1])}"
                skipped.append({"vid": vid, "reason": clean(reason, 300)})
            else:
                subnets.append(subnet)
        vlan = {"vid": vid, "name": row["name"] or f"VLAN {vid}", "subnets": subnets}
        new.append(vlan)
        taken.append(vlan)
    return new, skipped
