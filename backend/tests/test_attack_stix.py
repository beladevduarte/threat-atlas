import re

from atlas import stix
from atlas.ioc import IocType
from tests.conftest import NOW


def test_family_aliases_resolve(attack):
    assert attack.family("qbot").name == "QakBot"
    assert attack.family("Cobalt-Strike").id == "S0154"
    assert attack.family("desconhecido") is None


def test_techniques_from_families_and_tags(attack):
    techs = attack.techniques_for(["Agent Tesla"], ["exfil t1048.003", "T9999"])
    assert "T1056.001" in techs and "T1048.003" in techs
    assert "T9999" not in techs


def test_matrix_columns_follow_tactic_order(attack):
    cols = attack.matrix({"T1055": 3})
    assert cols[0]["shortname"] == "reconnaissance"
    assert cols[-1]["shortname"] == "impact"
    stealth = next(c for c in cols if c["shortname"] == "stealth")
    assert {"id": "T1055", "name": "Process Injection", "count": 3} in stealth["techniques"]


def test_every_technique_has_a_known_tactic(attack):
    known = {t["shortname"] for t in attack.tactics}
    assert {"stealth", "defense-impairment"} <= known and "defense-evasion" not in known
    for tech in attack.techniques.values():
        assert tech.tactics and set(tech.tactics) <= known, tech.id


def test_navigator_layer(attack):
    layer = attack.navigator_layer("x", {"T1055": 2, "T1566.002": 1, "T9999": 4})
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["attack"] == "20"
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1055", "T1566.002"]


def test_stix_loader_reads_official_bundle(tmp_path):
    from atlas.attack import Attack

    bundle = {"type": "bundle", "objects": [
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "tactic_refs": ["x-mitre-tactic--1"]},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Execution", "x_mitre_shortname": "execution",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}]},
        {"type": "attack-pattern", "id": "attack-pattern--1", "name": "PowerShell",
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}]},
        {"type": "attack-pattern", "id": "attack-pattern--2", "name": "Velha", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1086"}]},
        {"type": "relationship", "id": "relationship--2", "relationship_type": "revoked-by",
         "source_ref": "attack-pattern--2", "target_ref": "attack-pattern--1"},
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "20.2"},
        {"type": "malware", "id": "malware--1", "name": "Emotet", "x_mitre_aliases": ["Emotet", "Geodo"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "S0367"}]},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "uses",
         "source_ref": "malware--1", "target_ref": "attack-pattern--1"},
    ]}
    import json
    path = tmp_path / "enterprise.json"
    path.write_text(json.dumps(bundle))
    a = Attack.load(path)
    assert list(a.techniques) == ["T1059.001"]
    assert a.family("geodo").techniques == ["T1059.001"]
    assert a.version == "20.2"
    assert a.techniques_for([], ["T1086"]) == ["T1059.001"]
    assert a.tactics == [{"id": "TA0002", "shortname": "execution", "name": "Execution"}]


def test_stix_bundle_is_consistent(attack):
    inds = [
        {"type": "ipv4", "value": "203.0.113.45", "families": ["QakBot"], "score": 91.2, "verdict": "malicious"},
        {"type": "url", "value": "https://a.example/x'y", "families": [], "score": 50, "verdict": "suspicious"},
        {"type": "cve", "value": "CVE-2021-44228", "families": []},
    ]
    b = stix.bundle(indicators=inds, attack=attack, now=NOW, tlp="green",
                    campaign={"name": "Fatura Falsa", "techniques": ["T1566.002"]})
    ids = {o["id"] for o in b["objects"]}
    assert len(ids) == len(b["objects"])
    for o in b["objects"]:
        assert re.fullmatch(r"[a-z-]+--[0-9a-f-]{36}", o["id"])
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids
        if o["type"] != "identity":
            assert o["object_marking_refs"] == [stix.TLP["green"]]
    patterns = [o["pattern"] for o in b["objects"] if o["type"] == "indicator"]
    assert patterns == ["[ipv4-addr:value = '203.0.113.45']", "[url:value = 'https://a.example/x\\'y']"]
    assert any(o["type"] == "vulnerability" for o in b["objects"])
    assert stix.pattern(IocType.SHA256, "ab") == "[file:hashes.'SHA-256' = 'ab']"


def test_stix_ids_are_stable(attack):
    a = stix.bundle(indicators=[{"type": "domain", "value": "a.example"}], attack=attack, now=NOW)
    b = stix.bundle(indicators=[{"type": "domain", "value": "a.example"}], attack=attack, now=NOW)
    assert a == b


def test_stix_keeps_the_stricter_marking_and_the_verdict(attack):
    b = stix.bundle(attack=attack, now=NOW, tlp="green", campaign={"name": "C"}, indicators=[
        {"type": "domain", "value": "vermelho.example", "tlp": "red", "verdict": "malicious"},
        {"type": "domain", "value": "limpo.example", "tlp": "clear", "verdict": "clean"},
        {"type": "ipv4", "value": "10.0.0.5", "verdict": "internal"},
    ])
    inds = {o["name"]: o for o in b["objects"] if o["type"] == "indicator"}
    assert set(inds) == {"vermelho.example", "limpo.example"}
    assert inds["vermelho.example"]["object_marking_refs"] == [stix.TLP["red"]]
    assert inds["limpo.example"]["object_marking_refs"] == [stix.TLP["green"]]
    assert inds["limpo.example"]["indicator_types"] == ["benign"]


def test_stix_created_does_not_change_between_exports(attack):
    def export(now):
        objects = stix.bundle(indicators=[{"type": "domain", "value": "a.example"}], attack=attack, now=now)["objects"]
        return next(o for o in objects if o["type"] == "indicator")

    first, second = export(NOW), export(NOW.replace(year=2027))
    assert first["id"] == second["id"] and first["created"] == second["created"]
    assert first["modified"] < second["modified"]
