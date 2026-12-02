"""Résolution DNS (A/AAAA) des domaines en scope.

N'interroge que le résolveur configuré, jamais les serveurs de la cible
directement : mode « passive ». Les IP obtenues sont enregistrées ; elles ne
deviennent des cibles que si une règle CIDR/IP du scope les couvre.
"""
from __future__ import annotations

import socket

from sdk import Asset, BasePlugin, PluginContext, PluginResult, scope_guarded


def system_resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    return sorted({info[4][0].split("%", 1)[0] for info in infos})


class DnsRecordsPlugin(BasePlugin):
    @scope_guarded
    def run(self, ctx: PluginContext, targets: list[Asset]) -> PluginResult:
        resolve = self.config.get("resolver") or system_resolve
        result = PluginResult()
        for target in targets:
            ctx.throttle()
            try:
                addresses = resolve(target.value)
            except Exception as exc:  # une résolution en échec ne bloque pas les autres
                result.errors.append(f"{target.value}: {exc}")
                continue
            for ip in addresses:
                result.assets.append(
                    Asset("ip", ip, source="dns_records",
                          metadata={"resolved_from": [target.value]})
                )
        return result
