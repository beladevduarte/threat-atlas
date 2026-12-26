"""Fontes de inteligência.

Cada fonte sabe para quais tipos de IOC serve, como consultar a API pública e
como transformar a resposta em `Observation`. A resposta bruta fica em cache no
banco, então repetir a consulta não gasta cota.

Com ATLAS_OFFLINE=true as fontes leem `atlas/data/fixtures/<fonte>/<valor>.json`
em vez da rede: é o que os testes e a demonstração usam.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from atlas.config import BASE_DIR, Settings
from atlas.ioc import Ioc, IocType, host_of, parse

FIXTURES = BASE_DIR / "data" / "fixtures"
USER_AGENT = "threat-atlas/0.1 (+https://github.com/beladevduarte/threat-atlas)"


class SourceError(Exception):
    """A fonte respondeu, mas não com um resultado."""


@dataclass
class Observation:
    source: str
    malicious: bool
    confidence: int
    summary: str
    reference: str = ""
    family: str = ""
    tags: list[str] = field(default_factory=list)
    link: str = ""
    observed_at: datetime | None = None
    techniques: list[str] = field(default_factory=list)
    related: list[tuple[Ioc, str]] = field(default_factory=list)


def _dt(value: Any) -> datetime | None:
    """Datas das fontes vêm em vários formatos: '2026-12-01 10:00:00 UTC', ISO, epoch."""
    if value in (None, ""):
        return None
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, tz=UTC).replace(tzinfo=None)
    text = str(value).replace(" UTC", "").replace("Z", "+00:00").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is None else parsed.astimezone(UTC).replace(tzinfo=None)


def _abusech(r: httpx.Response) -> dict[str, Any]:
    """O abuse.ch responde 200 até para chave inválida; o resultado de verdade vem em query_status.

    Tratar um erro como "nada encontrado" diria que um endereço malicioso está limpo,
    e a resposta ainda ficaria no cache.
    """
    r.raise_for_status()
    raw = r.json()
    status = raw.get("query_status")
    if status not in ("ok", "no_result", "no_results", "hash_not_found"):
        raise SourceError(f"a fonte recusou a consulta: {status}")
    return raw


def _family(name: str | None) -> str:
    return (name or "").strip()


class Source:
    name = ""
    label = ""
    homepage = ""
    types: frozenset[IocType] = frozenset()
    needs_key = True
    reliability = 0.7

    def supports(self, ioc: Ioc) -> bool:
        return ioc.type in self.types

    def key(self, s: Settings) -> str:
        return ""

    def configured(self, s: Settings) -> bool:
        return s.offline or not self.needs_key or bool(self.key(s))

    def fetch(self, client: httpx.Client, ioc: Ioc, s: Settings) -> dict[str, Any]:
        raise NotImplementedError

    def parse(self, raw: dict[str, Any], ioc: Ioc) -> list[Observation]:
        raise NotImplementedError

    def offline(self, ioc: Ioc) -> dict[str, Any]:
        path = FIXTURES / self.name / f"{re.sub(r'[^a-z0-9.-]', '_', ioc.value.lower())[:120]}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"not_found": True}


class ThreatFox(Source):
    name, label, homepage = "threatfox", "ThreatFox (abuse.ch)", "https://threatfox.abuse.ch"
    types = frozenset({IocType.IPV4, IocType.DOMAIN, IocType.URL, IocType.MD5, IocType.SHA256})
    reliability = 0.9

    def key(self, s):
        return s.abusech_key

    def fetch(self, client, ioc, s):
        body = ({"query": "search_hash", "hash": ioc.value} if ioc.is_hash
                else {"query": "search_ioc", "search_term": ioc.value})
        r = client.post("https://threatfox-api.abuse.ch/api/v1/", json=body, headers={"Auth-Key": s.abusech_key})
        return _abusech(r)

    @staticmethod
    def _same(value: str, ioc: Ioc) -> bool:
        """A busca do ThreatFox é por trecho: 1.2.3.4 também traz 1.2.3.40."""
        found = parse(value) or parse(value.rsplit(":", 1)[0])
        if found is None:
            return False
        return found == ioc or (ioc.type in (IocType.IPV4, IocType.DOMAIN) and host_of(found) == ioc.value)

    def parse(self, raw, ioc):
        if raw.get("query_status") != "ok" or not isinstance(raw.get("data"), list):
            return []
        out = []
        for item in raw["data"]:
            if not ioc.is_hash and not self._same(str(item.get("ioc", "")), ioc):
                continue
            out.append(Observation(
                source=self.name, malicious=True, confidence=int(item.get("confidence_level") or 50),
                family=_family(item.get("malware_printable")), tags=list(item.get("tags") or []),
                summary=f"{item.get('threat_type_desc') or item.get('threat_type')}: {item.get('malware_printable')}",
                reference=str(item.get("id", "")), observed_at=_dt(item.get("first_seen")),
                link=f"https://threatfox.abuse.ch/ioc/{item.get('id')}/",
            ))
        return out


class URLhaus(Source):
    name, label, homepage = "urlhaus", "URLhaus (abuse.ch)", "https://urlhaus.abuse.ch"
    types = frozenset({IocType.URL, IocType.DOMAIN, IocType.IPV4, IocType.MD5, IocType.SHA256})
    reliability = 0.85

    def key(self, s):
        return s.abusech_key

    def fetch(self, client, ioc, s):
        base = "https://urlhaus-api.abuse.ch/v1/"
        if ioc.type is IocType.URL:
            endpoint, data = "url/", {"url": ioc.value}
        elif ioc.is_hash:
            endpoint, data = "payload/", {f"{ioc.type.value}_hash": ioc.value}
        else:
            endpoint, data = "host/", {"host": ioc.value}
        r = client.post(base + endpoint, data=data, headers={"Auth-Key": s.abusech_key})
        return _abusech(r)

    def parse(self, raw, ioc):
        if raw.get("query_status") != "ok":
            return []
        if ioc.type is IocType.URL:
            related = [(h, "drops") for p in raw.get("payloads") or []
                       if (h := parse(p.get("response_sha256") or ""))]
            return [Observation(
                source=self.name, malicious=True, confidence=90 if raw.get("url_status") == "online" else 70,
                summary=f"URL de distribuição de malware ({raw.get('threat')}, {raw.get('url_status')})",
                tags=list(raw.get("tags") or []), reference=str(raw.get("id", raw.get("urlhaus_reference", ""))),
                observed_at=_dt(raw.get("date_added")), link=raw.get("urlhaus_reference", ""),
                family=_family(next((p.get("signature") for p in raw.get("payloads") or [] if p.get("signature")), "")),
                related=related,
            )]
        if ioc.is_hash:
            urls = [(u, "downloaded_from") for x in raw.get("urls") or [] if (u := parse(x.get("url") or ""))]
            return [Observation(
                source=self.name, malicious=True, confidence=85,
                summary=f"Payload distribuído por {raw.get('url_count', len(urls))} URL(s)",
                family=_family(raw.get("signature")), reference=ioc.value, observed_at=_dt(raw.get("firstseen")),
                link=f"https://urlhaus.abuse.ch/browse.php?search={ioc.value}", related=urls[:20],
            )]
        urls = raw.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        tags = sorted({t for u in urls for t in (u.get("tags") or [])})
        return [Observation(
            source=self.name, malicious=True, confidence=85 if online else 60,
            summary=f"{len(urls)} URL(s) maliciosas neste host, {online} no ar",
            tags=tags, reference=ioc.value, observed_at=_dt(raw.get("firstseen")),
            link=raw.get("urlhaus_reference", ""),
            related=[(u, "hosts") for x in urls[:20] if (u := parse(x.get("url") or ""))],
        )]


class MalwareBazaar(Source):
    name, label, homepage = "malwarebazaar", "MalwareBazaar (abuse.ch)", "https://bazaar.abuse.ch"
    types = frozenset({IocType.MD5, IocType.SHA1, IocType.SHA256})
    reliability = 0.95

    def key(self, s):
        return s.abusech_key

    def fetch(self, client, ioc, s):
        r = client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": ioc.value},
                        headers={"Auth-Key": s.abusech_key})
        return _abusech(r)

    def parse(self, raw, ioc):
        if raw.get("query_status") != "ok":
            return []
        out = []
        for item in raw.get("data") or []:
            related = [(h, "same_file") for k in ("sha256_hash", "md5_hash", "sha1_hash")
                       if (h := parse(item.get(k) or "")) and h != ioc]
            out.append(Observation(
                source=self.name, malicious=True, confidence=95, family=_family(item.get("signature")),
                tags=list(item.get("tags") or []),
                summary=f"Amostra {item.get('file_type', '')} '{item.get('file_name', '')}'",
                reference=item.get("sha256_hash", ioc.value), observed_at=_dt(item.get("first_seen")),
                link=f"https://bazaar.abuse.ch/sample/{item.get('sha256_hash', '')}/", related=related,
            ))
        return out


class FeodoTracker(Source):
    """Lista de C2 de botnets (Dridex, Emotet, QakBot...). Arquivo público, sem chave."""

    name, label, homepage = "feodo", "Feodo Tracker (abuse.ch)", "https://feodotracker.abuse.ch"
    types = frozenset({IocType.IPV4})
    needs_key = False
    reliability = 0.9
    FEED = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def fetch(self, client, ioc, s):
        r = client.get(self.FEED)
        r.raise_for_status()
        return {"entries": [e for e in r.json() if e.get("ip_address") == ioc.value]}

    def parse(self, raw, ioc):
        return [Observation(
            source=self.name, malicious=True, confidence=90 if e.get("status") == "online" else 70,
            family=_family(e.get("malware")), summary=f"C2 de botnet {e.get('malware')} na porta {e.get('port')} ({e.get('status')})",
            reference=f"{e.get('ip_address')}:{e.get('port')}", observed_at=_dt(e.get("first_seen")),
            tags=[t for t in (e.get("as_name"), e.get("country")) if t], link=f"{self.homepage}/browse/host/{ioc.value}/",
        ) for e in raw.get("entries") or []]


class AbuseIPDB(Source):
    name, label, homepage = "abuseipdb", "AbuseIPDB", "https://www.abuseipdb.com"
    types = frozenset({IocType.IPV4, IocType.IPV6})
    reliability = 0.7

    def key(self, s):
        return s.abuseipdb_key

    def fetch(self, client, ioc, s):
        r = client.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ioc.value, "maxAgeInDays": 90},
                       headers={"Key": s.abuseipdb_key, "Accept": "application/json"})
        r.raise_for_status()
        return r.json()

    def parse(self, raw, ioc):
        d = raw.get("data")
        if not d or not d.get("totalReports"):
            return []
        score = int(d.get("abuseConfidenceScore") or 0)
        return [Observation(
            source=self.name, malicious=score >= 25, confidence=score,
            summary=f"{d.get('totalReports')} denúncias, confiança de abuso {score}% ({d.get('isp') or '?'}, {d.get('countryCode') or '?'})",
            tags=["tor"] if d.get("isTor") else [], reference=ioc.value, observed_at=_dt(d.get("lastReportedAt")),
            link=f"https://www.abuseipdb.com/check/{ioc.value}",
        )]


class VirusTotal(Source):
    name, label, homepage = "virustotal", "VirusTotal", "https://www.virustotal.com"
    types = frozenset({IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL, IocType.MD5, IocType.SHA1, IocType.SHA256})
    reliability = 0.85

    def key(self, s):
        return s.virustotal_key

    @staticmethod
    def path(ioc: Ioc) -> str:
        if ioc.type in (IocType.IPV4, IocType.IPV6):
            return f"ip_addresses/{ioc.value}"
        if ioc.type is IocType.DOMAIN:
            return f"domains/{ioc.value}"
        if ioc.type is IocType.URL:
            return "urls/" + base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
        return f"files/{ioc.value}"

    def fetch(self, client, ioc, s):
        r = client.get(f"https://www.virustotal.com/api/v3/{self.path(ioc)}", headers={"x-apikey": s.virustotal_key})
        if r.status_code == 404:
            return {"not_found": True}
        r.raise_for_status()
        return r.json()

    def parse(self, raw, ioc):
        attrs = (raw.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats")
        if not stats:
            return []
        engines = sum(int(v) for v in stats.values()) or 1
        bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0)) // 2
        label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or ""
        return [Observation(
            source=self.name, malicious=bad >= 3, confidence=min(100, round(100 * bad / engines * 3)),
            summary=f"{stats.get('malicious', 0)}/{engines} antivírus classificam como malicioso",
            family=label.split("/")[-1].split(".")[0] if label else "", reference=ioc.value,
            observed_at=_dt(attrs.get("last_analysis_date")),
            link=f"https://www.virustotal.com/gui/search/{ioc.value}",
        )]


class OTX(Source):
    """AlienVault OTX: pulses da comunidade, com famílias e técnicas ATT&CK."""

    name, label, homepage = "otx", "AlienVault OTX", "https://otx.alienvault.com"
    types = frozenset({IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL, IocType.MD5, IocType.SHA1,
                       IocType.SHA256, IocType.CVE})
    reliability = 0.6
    SECTION = {IocType.IPV4: "IPv4", IocType.IPV6: "IPv6", IocType.DOMAIN: "domain", IocType.URL: "url",
               IocType.MD5: "file", IocType.SHA1: "file", IocType.SHA256: "file", IocType.CVE: "cve"}

    def key(self, s):
        return s.otx_key

    def fetch(self, client, ioc, s):
        value = quote(ioc.value, safe="")  # uma URL inteira ocupa um único trecho do caminho
        r = client.get(f"https://otx.alienvault.com/api/v1/indicators/{self.SECTION[ioc.type]}/{value}/general",
                       headers={"X-OTX-API-KEY": s.otx_key})
        if r.status_code == 404:
            return {"not_found": True}
        r.raise_for_status()
        return r.json()

    def parse(self, raw, ioc):
        out = []
        for pulse in ((raw.get("pulse_info") or {}).get("pulses") or [])[:10]:
            families = [f.get("display_name") for f in pulse.get("malware_families") or [] if f.get("display_name")]
            out.append(Observation(
                source=self.name, malicious=True, confidence=60, family=families[0] if families else "",
                tags=list(pulse.get("tags") or [])[:10], summary=f"Pulse: {pulse.get('name')}",
                reference=str(pulse.get("id", "")), observed_at=_dt(pulse.get("created")),
                link=f"https://otx.alienvault.com/pulse/{pulse.get('id')}",
                techniques=[a.get("id") for a in pulse.get("attack_ids") or [] if a.get("id")],
            ))
        return out


class CisaKev(Source):
    """Catálogo de vulnerabilidades exploradas ativamente (CISA KEV). Público, sem chave."""

    name, label, homepage = "cisa_kev", "CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    types = frozenset({IocType.CVE})
    needs_key = False
    reliability = 1.0
    FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def fetch(self, client, ioc, s):
        r = client.get(self.FEED)
        r.raise_for_status()
        return {"entries": [v for v in r.json().get("vulnerabilities", []) if v.get("cveID") == ioc.value]}

    def parse(self, raw, ioc):
        return [Observation(
            source=self.name, malicious=True, confidence=100,
            summary=f"{v.get('vendorProject')} {v.get('product')}: {v.get('vulnerabilityName')}. "
                    f"Ação exigida: {v.get('requiredAction')}",
            tags=["ransomware"] if v.get("knownRansomwareCampaignUse") == "Known" else [],
            reference=v.get("cveID", ioc.value), observed_at=_dt(v.get("dateAdded")),
            link=f"https://nvd.nist.gov/vuln/detail/{ioc.value}",
        ) for v in raw.get("entries") or []]


ALL_SOURCES: list[Source] = [
    ThreatFox(), URLhaus(), MalwareBazaar(), FeodoTracker(), AbuseIPDB(), VirusTotal(), OTX(), CisaKev(),
]
SOURCES = {s.name: s for s in ALL_SOURCES}


def http_client() -> httpx.Client:
    return httpx.Client(timeout=10.0, headers={"User-Agent": USER_AGENT}, follow_redirects=True)
