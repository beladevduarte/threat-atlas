from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from atlas.main import create_app
from tests.conftest import NOW

QAK = "9f2c4b7e1a3d5f60718293a4b5c6d7e8f9012a3b4c5d6e7f8091a2b3c4d5e6f7"
KEY = {"X-Api-Key": "segredo"}


@pytest.fixture
def client(settings):
    app = create_app(replace(settings, api_key="segredo"), clock=lambda: NOW)
    with TestClient(app) as c:
        yield c


def test_writes_require_key(client):
    assert client.post("/api/v1/lookup", json={"value": "203.0.113.45"}).status_code == 401
    assert client.post("/api/v1/lookup", json={"value": "203.0.113.45"}, headers={"X-Api-Key": "x"}).status_code == 401
    assert client.get("/api/v1/indicators").status_code == 200


def test_lookup_returns_explained_verdict(client):
    r = client.post("/api/v1/lookup", json={"value": "203[.]0[.]113[.]45"}, headers=KEY)
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "malicious"
    assert body["defanged"] == "203[.]0[.]113[.]45"
    assert body["score_breakdown"][0]["points"] > 0
    assert any(t["id"] == "T1071.001" for t in body["techniques_detail"])
    assert {s["source"] for s in body["sources"]} >= {"threatfox", "feodo"}


def test_lookup_rejects_garbage(client):
    assert client.post("/api/v1/lookup", json={"value": "nota.exe"}, headers=KEY).status_code == 422


def test_extract_marks_known_and_private(client):
    client.post("/api/v1/lookup", json={"value": "203.0.113.45"}, headers=KEY)
    r = client.post("/api/v1/extract", json={"text": "C2 em 203.0.113.45, gateway 10.0.0.1"})
    items = {i["value"]: i for i in r.json()}
    assert items["203.0.113.45"]["known"]["verdict"] == "malicious"
    assert items["10.0.0.1"]["private"] is True


def test_bulk_sorts_by_score(client):
    r = client.post("/api/v1/bulk", json={"text": f"{QAK} 198.51.100.77 fatura-online.example"}, headers=KEY)
    scores = [i["score"] for i in r.json()["results"]]
    assert scores == sorted(scores, reverse=True)
    assert r.json()["count"] == 3


def test_campaign_flow_with_navigator_and_stix(client):
    c = client.post("/api/v1/campaigns", headers=KEY, json={
        "name": "Fatura Falsa", "techniques": ["T1566.002", "T9999"], "tlp": "green"}).json()
    assert c["techniques"] == ["T1566.002"]
    r = client.post(f"/api/v1/campaigns/{c['id']}/indicators", headers=KEY,
                    json={"values": ["203.0.113.45", QAK, "lixo"], "enrich": True})
    body = r.json()
    assert body["rejected"] == ["lixo"]
    assert body["indicator_count"] == 2
    assert body["families"] == ["QakBot"]
    assert body["timeline"] == sorted(body["timeline"], key=lambda e: e["at"])

    layer = client.get(f"/api/v1/campaigns/{c['id']}/navigator").json()
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1055"] == 2  # QakBot no IP e no hash
    assert scores["T1566.002"] == 3  # dos dois indicadores e marcada na campanha

    bundle = client.get(f"/api/v1/campaigns/{c['id']}/stix").json()
    types = {o["type"] for o in bundle["objects"]}
    assert {"campaign", "indicator", "malware", "attack-pattern", "relationship"} <= types

    matrix = client.get(f"/api/v1/attack/matrix?campaign_id={c['id']}").json()
    assert matrix["total"] > 0

    assert client.post("/api/v1/campaigns", headers=KEY, json={"name": "Fatura Falsa"}).status_code == 409


def test_graph_and_analyst_sighting(client):
    url = client.post("/api/v1/lookup", json={"value": "https://cdn-arquivos.example/nf/2611.zip"}, headers=KEY).json()
    g = client.get(f"/api/v1/indicators/{url['id']}/graph").json()
    assert any(n["value"] == "cdn-arquivos.example" for n in g["nodes"])

    clean = client.post("/api/v1/lookup", json={"value": "198.51.100.77"}, headers=KEY).json()
    assert clean["verdict"] == "unknown"
    r = client.post(f"/api/v1/indicators/{clean['id']}/sightings", headers=KEY,
                    json={"summary": "Visto no proxy entregando o ZIP da campanha", "confidence": 90})
    assert r.json()["verdict"] == "malicious"
    assert r.json()["sightings"][0]["source"] == "analyst"


def test_feed_sync_and_stats(client):
    assert client.post("/api/v1/feeds/feodo/sync", headers=KEY).json()["imported"] == 3
    assert client.post("/api/v1/feeds/nada/sync", headers=KEY).status_code == 404
    stats = client.get("/api/v1/stats").json()
    assert stats["indicators"] == 3
    assert stats["top_families"][0]["name"] == "QakBot"
    assert len(stats["sightings_per_day"]) == 31


def test_sources_list_shows_configuration(client):
    names = {s["name"]: s for s in client.get("/api/v1/sources").json()}
    assert names["cisa_kev"]["needs_key"] is False
    assert names["virustotal"]["configured"] is True  # offline conta como configurado


def test_search_ignores_case_and_accepts_defanged_text(client):
    client.post("/api/v1/lookup", json={"value": "CVE-2021-44228"}, headers=KEY)
    client.post("/api/v1/lookup", json={"value": "fatura-online.example"}, headers=KEY)
    assert client.get("/api/v1/indicators", params={"q": "cve-2021"}).json()["total"] == 1
    assert client.get("/api/v1/indicators", params={"q": "fatura-online[.]example"}).json()["total"] == 1
    assert client.get("/api/v1/indicators", params={"q": "%"}).json()["total"] == 0


def test_extract_survives_hostile_text(client):
    r = client.post("/api/v1/extract", json={"text": "http://a.example:99999/ http://b.example/\x00 1.2.3.4"})
    assert r.status_code == 200


def test_ready_checks_the_database(client):
    assert client.get("/api/v1/health/ready").json() == {"status": "ok"}
