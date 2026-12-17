from datetime import timedelta

from atlas.ioc import IocType
from atlas.scoring import Evidence, decay, score, verdict
from tests.conftest import NOW


def ev(source, reliability=0.9, confidence=100, days_ago=0, malicious=True):
    return Evidence(source, reliability, confidence, malicious, NOW - timedelta(days=days_ago))


def test_independent_sources_reinforce_each_other():
    one, *_ = score(IocType.IPV4, [ev("a", 0.6)], NOW)
    two, *_ = score(IocType.IPV4, [ev("a", 0.6), ev("b", 0.6)], NOW)
    assert one == 60
    assert two == 84  # 1 - 0,4 x 0,4


def test_same_source_counts_once():
    s, _, breakdown = score(IocType.SHA256, [ev("a", 0.5), ev("a", 0.5), ev("a", 0.5)], NOW)
    assert s == 50
    assert len(breakdown) == 1


def test_ip_decays_hash_does_not():
    assert decay(IocType.IPV4, NOW - timedelta(days=14), NOW) == 0.5
    assert decay(IocType.IPV4, NOW - timedelta(days=400), NOW) == 0.1
    assert decay(IocType.SHA256, NOW - timedelta(days=400), NOW) == 1.0


def test_breakdown_adds_up_to_score():
    s, v, breakdown = score(IocType.DOMAIN, [ev("a", 0.9, 80), ev("b", 0.6, 50, 30), ev("c", 0.7, 0)], NOW)
    assert v == verdict(s, True)
    assert round(sum(b["points"] for b in breakdown), 1) == s


def test_benign_reports_do_not_add_risk():
    s, v, _ = score(IocType.IPV4, [ev("a", malicious=False)], NOW)
    assert (s, v) == (0, "clean")
    assert score(IocType.IPV4, [], NOW)[1] == "unknown"
