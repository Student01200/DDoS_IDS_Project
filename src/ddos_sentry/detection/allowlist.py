"""CIDR allowlist (gateway, DNS server, update servers): never alert for these addresses."""
import ipaddress
from functools import lru_cache


class Allowlist:
    def __init__(self, cidrs=()):
        self.nets = [ipaddress.ip_network(c, strict=False) for c in cidrs or ()]

    def __bool__(self):
        return bool(self.nets)

    @lru_cache(maxsize=65536)
    def __call__(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.nets)
