"""Passive historical URL discovery; queries the public Internet Archive, not target hosts."""
from __future__ import annotations
import json, urllib.parse, urllib.request
from sdk import Asset, BasePlugin, PluginContext, PluginResult, scope_guarded

def fetch(domain: str, timeout: float=20):
    query=urllib.parse.urlencode({'url':f'*.{domain}/*','output':'json','fl':'original','collapse':'urlkey','filter':'statuscode:200','limit':'500'})
    req=urllib.request.Request('https://web.archive.org/cdx/search/cdx?'+query,headers={'User-Agent':'ARES/1.0 passive-recon'})
    with urllib.request.urlopen(req,timeout=timeout) as r: return json.loads(r.read().decode())
class WaybackPlugin(BasePlugin):
    @scope_guarded
    def run(self,ctx:PluginContext,targets:list[Asset])->PluginResult:
        result=PluginResult(); getter=self.config.get('fetch') or fetch
        for target in targets:
            ctx.throttle()
            try: rows=getter(target.value)
            except Exception as exc: result.errors.append(f'{target.value}: {type(exc).__name__}: {exc}'); continue
            for row in rows:
                value=row[0] if isinstance(row,list) and row else str(row)
                if value.startswith(('http://','https://')):
                    result.assets.append(Asset('url',value,source='wayback_urls',confidence=.65,metadata={'source':'internet_archive_cdx','historical':True}))
        return result
