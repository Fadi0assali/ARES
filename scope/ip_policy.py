"""Politique IP : bloque par défaut les adresses non publiques.

Protège contre le SSRF involontaire : loopback, réseaux privés, link-local
(dont 169.254.169.254, l'endpoint de métadonnées cloud) ne sont jamais ciblés
sauf `allow_private=True` explicite ET règle de scope correspondante.
"""
from __future__ import annotations

import ipaddress


class IPPolicy:
    def __init__(self, allow_private: bool = False):
        self.allow_private = allow_private

    def check(self, ip: str) -> tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, f"adresse IP invalide : {ip}"
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if addr.is_global:
            return True, "IP publique"
        if self.allow_private:
            return True, "IP non publique autorisée par la politique"
        return False, f"IP non publique bloquée ({addr})"
