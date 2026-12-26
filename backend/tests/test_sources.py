import httpx

from atlas.ioc import IocType, parse
from atlas.sources import SOURCES, VirusTotal

QAK = "9f2c4b7e1a3d5f60718293a4b5c6d7e8f9012a3b4c5d6e7f8091a2b3c4d5e6f7"


def observations(source, raw_value):
    ioc = parse(raw_value)
    src = SOURCES[source]
    return src.parse(src.offline(ioc), ioc)


def test_threatfox_ip_port_becomes_observation():
    [obs] = observations("threatfox", "203.0.113.45")
    assert obs.family == "QakBot"
    assert obs.confidence == 100
    assert obs.observed_at.isoformat() == "2026-12-02T08:14:11"


def test_urlhaus_url_links_payload_hash():
    [obs] = observations("urlhaus", "https://cdn-arquivos.example/nf/2611.zip")
    assert obs.family == "QakBot"
    assert [(i.type, i.value, k) for i, k in obs.related] == [(IocType.SHA256, QAK, "drops")]


def test_urlhaus_host_counts_online_urls():
    [obs] = observations("urlhaus", "cdn-arquivos.example")
    assert "3 URL(s)" in obs.summary and "2 no ar" in obs.summary
    assert len(obs.related) == 3


def test_malwarebazaar_links_other_hashes_of_same_file():
    [obs] = observations("malwarebazaar", QAK)
    assert {i.type for i, _ in obs.related} == {IocType.MD5}


def test_abuseipdb_without_reports_is_not_evidence():
    assert observations("abuseipdb", "198.51.100.77") == []
    [obs] = observations("abuseipdb", "198.51.100.23")
    assert obs.malicious and obs.confidence == 34


def test_virustotal_ratio_and_label():
    [obs] = observations("virustotal", QAK)
    assert obs.malicious
    assert obs.family == "qbot"
    assert obs.observed_at is not None


def test_otx_brings_attack_techniques():
    [obs] = observations("otx", "fatura-online.example")
    assert obs.techniques == ["T1566.002", "T1204.002"]


def test_unknown_value_is_a_miss():
    assert observations("threatfox", "203.0.113.200") == []


def test_virustotal_url_id_is_unpadded_base64():
    assert VirusTotal.path(parse("http://a.example/")) == "urls/aHR0cDovL2EuZXhhbXBsZS8"


def test_fetch_sends_auth_key_header():
    seen = {}

    def handler(request: httpx.Request):
        seen["key"] = request.headers.get("Auth-Key")
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"query_status": "no_result"})

    from dataclasses import replace

    from atlas.config import Settings
    s = replace(Settings(), abusech_key="k123")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        raw = SOURCES["threatfox"].fetch(client, parse("203.0.113.45"), s)
    assert seen == {"key": "k123", "url": "https://threatfox-api.abuse.ch/api/v1/"}
    assert SOURCES["threatfox"].parse(raw, parse("203.0.113.45")) == []


def test_threatfox_ignores_partial_matches():
    item = {"id": "1", "confidence_level": 100, "malware_printable": "QakBot", "threat_type": "botnet_cc"}
    raw = {"query_status": "ok", "data": [{**item, "ioc": "203.0.113.4:443"}, {**item, "ioc": "203.0.113.45:443"}]}
    assert len(SOURCES["threatfox"].parse(raw, parse("203.0.113.4"))) == 1
    urls = {"query_status": "ok", "data": [{**item, "ioc": "http://a.example/x"}, {**item, "ioc": "http://aa.example/x"}]}
    assert len(SOURCES["threatfox"].parse(urls, parse("a.example"))) == 1
