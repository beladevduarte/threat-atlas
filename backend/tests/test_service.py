from dataclasses import replace
from datetime import timedelta

import httpx

from atlas.feeds import sync
from atlas.ioc import parse
from atlas.models import Indicator, LookupCache
from atlas.service import canonical_family, family_names, graph, lookup, refresh_scores, related_by_family
from tests.conftest import NOW

QAK = "9f2c4b7e1a3d5f60718293a4b5c6d7e8f9012a3b4c5d6e7f8091a2b3c4d5e6f7"


def run(db, settings, attack, value, **kw):
    return lookup(db, parse(value), settings=settings, attack=attack, now=kw.pop("now", NOW), **kw)


def test_c2_ip_is_malicious_with_explained_score(db, settings, attack):
    r = run(db, settings, attack, "203.0.113.45")
    ind = r.indicator
    assert ind.verdict == "malicious"
    assert ind.families == ["QakBot"]
    assert {b["source"] for b in ind.score_breakdown} == {"threatfox", "feodo", "abuseipdb"}
    assert "T1071.001" in ind.techniques and "T1055" in ind.techniques  # do QakBot no ATT&CK
    statuses = {s.source: s.status for s in r.sources}
    assert statuses["threatfox"] == "hit"
    assert statuses["virustotal"] == "miss"


def test_second_lookup_uses_cache(db, settings, attack):
    run(db, settings, attack, "203.0.113.45")
    r = run(db, settings, attack, "203.0.113.45", now=NOW + timedelta(hours=1))
    assert {s.status for s in r.sources} == {"cached"}
    assert db.query(LookupCache).count() == 6
    assert len(r.indicator.sightings) == 3  # não duplica


def test_private_ip_never_leaves(db, settings, attack):
    r = run(db, settings, attack, "10.0.0.5")
    assert r.indicator.verdict == "internal"
    assert {s.status for s in r.sources} == {"skipped"}


def test_missing_keys_skip_source_in_online_mode(db, settings, attack):
    calls = []
    transport = httpx.MockTransport(lambda req: calls.append(req.url.host) or httpx.Response(200, json=[]))
    online = replace(settings, offline=False)
    with httpx.Client(transport=transport) as client:
        r = run(db, online, attack, "8.8.4.4", client=client)
    statuses = {s.source: s.status for s in r.sources}
    assert statuses["threatfox"] == "skipped"
    assert statuses["feodo"] == "miss"  # feed público, sem chave
    assert calls == ["feodotracker.abuse.ch"]


def test_source_error_does_not_break_lookup(db, settings, attack):
    online = replace(settings, offline=False, abuseipdb_key="x")

    def handler(req):
        if req.url.host == "api.abuseipdb.com":
            return httpx.Response(503)
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        r = run(db, online, attack, "8.8.4.4", client=client)
    assert {s.source: s.status for s in r.sources}["abuseipdb"] == "error"


def test_url_builds_graph_to_host_and_payload(db, settings, attack):
    url = run(db, settings, attack, "https://cdn-arquivos.example/nf/2611.zip").indicator
    run(db, settings, attack, QAK)
    g = graph(db, url, depth=2)
    values = {n["value"] for n in g["nodes"]}
    assert {"cdn-arquivos.example", QAK, "a3f1c9e2b7d4605812e9f0a1b2c3d4e5"} <= values
    kinds = {e["kind"] for e in g["edges"]}
    assert {"hosted_on", "drops", "same_file"} <= kinds


def test_family_correlation(db, settings, attack):
    ip = run(db, settings, attack, "203.0.113.45").indicator
    run(db, settings, attack, QAK)
    assert QAK in {i.value for i in related_by_family(db, ip, attack)}


def test_feed_sync_imports_and_scores(db, settings, attack):
    result = sync(db, "feodo", settings=settings, attack=attack, now=NOW)
    assert result == {"feed": "feodo", "entries": 3, "imported": 3}
    old = db.query(Indicator).filter_by(value="192.0.2.10").one()
    fresh = db.query(Indicator).filter_by(value="192.0.2.11").one()
    assert old.families == ["Emotet"]
    assert fresh.score > old.score  # o antigo já decaiu


def test_cve_from_kev(db, settings, attack):
    ind = run(db, settings, attack, "cve-2021-44228").indicator
    assert ind.verdict == "malicious"
    assert "ransomware" in ind.tags


def test_family_aliases_collapse_to_attack_name(attack):
    assert canonical_family("qbot", attack) == "QakBot"
    assert canonical_family("Quack Bot", attack) == "QakBot"
    assert canonical_family("FamíliaNova", attack) == "FamíliaNova"



def test_family_names_finds_every_alias_seen(db, settings, attack):
    run(db, settings, attack, QAK)
    ind = run(db, settings, attack, "203.0.113.45").indicator
    ind.sightings[0].family = "qbot"
    db.flush()
    names = family_names(db, "QakBot", attack)
    assert {"QakBot", "qbot"} <= set(names)
    assert QAK in {i.value for i in related_by_family(db, ind, attack)}


def online_lookup(db, settings, attack, value, handler, **keys):
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        r = run(db, replace(settings, offline=False, **keys), attack, value, client=client)
    return r, {s.source: s for s in r.sources}


def test_rejected_key_is_an_error_and_is_not_cached(db, settings, attack):
    """O abuse.ch responde 200 para chave inválida. "Sem registro" aqui seria falso."""
    _, status = online_lookup(db, settings, attack, "evil.example.com", abusech_key="errada",
                              handler=lambda req: httpx.Response(200, json={"query_status": "unknown_auth_key"}))
    assert status["threatfox"].status == status["urlhaus"].status == "error"
    assert "unknown_auth_key" in status["threatfox"].detail
    assert db.query(LookupCache).count() == 0


def test_unexpected_format_does_not_break_lookup(db, settings, attack):
    _, status = online_lookup(db, settings, attack, "8.8.4.4", abuseipdb_key="x",
                              handler=lambda req: httpx.Response(200, json=["formato", "novo"]))
    assert status["abuseipdb"].status == status["feodo"].status == "error"


def test_internal_url_never_leaves(db, settings, attack):
    calls = []
    r, _ = online_lookup(db, settings, attack, "http://10.0.0.5/admin", virustotal_key="x",
                         handler=lambda req: calls.append(req.url) or httpx.Response(200, json={}))
    assert r.indicator.verdict == "internal"
    assert calls == []


def test_stored_score_follows_the_decay(db, settings, attack):
    ip = run(db, settings, attack, "203.0.113.45").indicator
    file_hash = run(db, settings, attack, QAK).indicator
    before, hash_score = ip.score, file_hash.score

    refresh_scores(db, attack, NOW + timedelta(days=60))
    assert ip.score < before / 2
    assert ip.verdict != "malicious"
    assert file_hash.score == hash_score
