"""Network adapter: block malicious IPs/domains using nftables (iptables fallback)."""
from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable, Dict, List

from ..models import Action, Outcome
from .base import Adapter, AdapterResult, Rejected, Runner, default_runner

TABLE = "adis"


def _default_resolver(domain: str) -> List[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(domain, None)})


class NetworkAdapter(Adapter):
    actions = [Action.BLOCK_IP.value, Action.BLOCK_DOMAIN.value]

    def __init__(self, runner: Runner = default_runner,
                 resolver: Callable[[str], List[str]] = _default_resolver, backend: str = "nft"):
        if backend not in ("nft", "iptables"):
            raise ValueError("backend must be 'nft' or 'iptables'")
        self.run, self.resolve, self.backend = runner, resolver, backend

    def _check_ip(self, ip_str: Any, policy):
        try:
            ip = ipaddress.ip_address(str(ip_str))
        except ValueError:
            raise Rejected(f"invalid IP address: {ip_str!r}")
        ip = getattr(ip, "ipv4_mapped", None) or ip   # ::ffff:10.0.0.1 is 10.0.0.1
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise Rejected(f"refusing to block special address {ip}")
        for entry in list(policy.p("ips")) + list(policy.a("ips")):
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    raise Rejected(f"{ip} is protected/allowlisted by policy ({entry})")
            except ValueError:
                continue
        return ip

    def _nft_ensure(self):
        self.run(["nft", "add", "table", "inet", TABLE])
        for chain in ("output", "input"):
            self.run(["nft", "add", "chain", "inet", TABLE, chain,
                      f"{{ type filter hook {chain} priority 0 ; policy accept ; }}"])

    def _block_one(self, ip) -> Dict[str, Any]:
        fam = "ip6" if ip.version == 6 else "ip"
        rules = []
        if self.backend == "nft":
            self._nft_ensure()
            for chain, field_ in (("output", "daddr"), ("input", "saddr")):
                rc, out, _ = self.run(["nft", "list", "chain", "inet", TABLE, chain])
                needle = f"{fam} {field_} {ip} drop"
                if rc == 0 and needle in out:
                    rules.append({"chain": chain, "rule": needle, "pre_existing": True})
                    continue
                rc, _, err = self.run(["nft", "add", "rule", "inet", TABLE, chain, fam, field_, str(ip), "drop"])
                if rc != 0:
                    raise RuntimeError(f"nft failed: {err.strip() or rc}")
                rules.append({"chain": chain, "rule": needle, "pre_existing": False})
        else:
            tool = "ip6tables" if ip.version == 6 else "iptables"
            for chain, flag in (("OUTPUT", "-d"), ("INPUT", "-s")):
                rc, _, _ = self.run([tool, "-C", chain, flag, str(ip), "-j", "DROP"])
                if rc == 0:
                    rules.append({"chain": chain, "rule": f"{flag} {ip}", "pre_existing": True})
                    continue
                rc, _, err = self.run([tool, "-I", chain, flag, str(ip), "-j", "DROP"])
                if rc != 0:
                    raise RuntimeError(f"{tool} failed: {err.strip() or rc}")
                rules.append({"chain": chain, "rule": f"{flag} {ip}", "pre_existing": False})
        return {"ip": str(ip), "rules": rules}

    def check(self, action, target: Dict[str, Any], policy) -> "AdapterResult | None":
        found = self._targets(action, target, policy)
        return found if isinstance(found, AdapterResult) else None

    def _targets(self, action, target: Dict[str, Any], policy):
        """Validate the target: returns (domain, ips), or an AdapterResult on failure."""
        domain = None
        if action == Action.BLOCK_IP.value:
            ips = [self._check_ip(target.get("ip"), policy)]
        else:
            domain = str(target.get("domain", "")).strip().lower().rstrip(".")
            if not domain or any(c in domain for c in " /;|&$`'\"") or "." not in domain:
                raise Rejected(f"invalid domain: {target.get('domain')!r}")
            for d in list(policy.a("domains")) + list(policy.p("domains")):
                if domain == d or domain.endswith("." + d):
                    raise Rejected(f"domain {domain} is protected/allowlisted ({d})")
            try:
                resolved = self.resolve(domain)
            except OSError as e:
                return AdapterResult(Outcome.FAILED.value, f"could not resolve {domain}: {e}", {"domain": domain})
            if not resolved:
                return AdapterResult(Outcome.FAILED.value, f"{domain} resolved to no addresses", {"domain": domain})
            ips = [self._check_ip(i, policy) for i in resolved]  # any protected IP rejects the lot
        return domain, ips

    def apply(self, action, target: Dict[str, Any], policy) -> AdapterResult:
        found = self._targets(action, target, policy)
        if isinstance(found, AdapterResult):
            return found
        domain, ips = found
        blocked, all_pre = [], True
        try:
            for ip in ips:
                r = self._block_one(ip)
                blocked.append(r)
                all_pre &= all(x["pre_existing"] for x in r["rules"])
        except RuntimeError as e:
            return AdapterResult(Outcome.FAILED.value, str(e), {"domain": domain, "blocked": blocked, "backend": self.backend})
        details = {"backend": self.backend, "domain": domain, "blocked": blocked}
        if all_pre:
            return AdapterResult(Outcome.ALREADY_APPLIED.value, "already blocked", details)
        return AdapterResult(Outcome.EXECUTED.value, "blocked " + ", ".join(b["ip"] for b in blocked), details)
