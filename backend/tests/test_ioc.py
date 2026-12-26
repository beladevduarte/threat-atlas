import pytest

from atlas.ioc import Ioc, IocType, defang, extract, is_private, parse, refang


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.7", Ioc(IocType.IPV4, "203.0.113.7")),
        ("203[.]0[.]113[.]7", Ioc(IocType.IPV4, "203.0.113.7")),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", Ioc(IocType.IPV6, "2001:db8::1")),
        ("Login-Seguro.Example.", Ioc(IocType.DOMAIN, "login-seguro.example")),
        ("hxxps://Login-Seguro[.]example/boleto.php?id=1", Ioc(IocType.URL, "https://login-seguro.example/boleto.php?id=1")),
        ("http://cdn.example:80", Ioc(IocType.URL, "http://cdn.example/")),
        ("44D88612FEA8A8F36DE82E1278ABB02F", Ioc(IocType.MD5, "44d88612fea8a8f36de82e1278abb02f")),
        ("3395856ce81f2b7382dee72602f798b642f14140", Ioc(IocType.SHA1, "3395856ce81f2b7382dee72602f798b642f14140")),
        ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
         Ioc(IocType.SHA256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")),
        ("financeiro[@]fornecedor-falso[.]example", Ioc(IocType.EMAIL, "financeiro@fornecedor-falso.example")),
        ("cve-2024-3400", Ioc(IocType.CVE, "CVE-2024-3400")),
    ],
)
def test_parse(raw, expected):
    assert parse(raw) == expected


@pytest.mark.parametrize("raw", ["", "nota.exe", "abc", "999.1.1.1", "javascript://x", "texto qualquer"])
def test_not_iocs(raw):
    assert parse(raw) is None


def test_refang_and_defang_round_trip():
    assert refang("hxxp://a[.]b(.)example") == "http://a.b.example"
    assert defang("http://a.example") == "hxxp://a[.]example"


def test_private_ips_are_not_sent_out():
    assert is_private(parse("10.1.2.3"))
    assert is_private(parse("203.0.113.9"))  # documentação (RFC 5737) não é global
    assert not is_private(parse("8.8.8.8"))
    assert not is_private(parse("login-seguro.example"))


def test_extract_from_report_text():
    text = """
    A campanha usa o domínio portal-boleto[.]example e baixa o payload de
    hxxps://cdn-arquivos[.]example/nf/2611.zip (SHA256
    275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f). O C2 fica em
    198.51.100[.]23 e explora CVE-2024-3400. Respostas iam para cobranca@portal-boleto.example.
    O arquivo fatura.exe e o domínio cdn-arquivos.example aparecem de novo aqui.
    """
    found = [(i.type.value, i.value) for i in extract(text)]
    assert found == [
        ("domain", "portal-boleto.example"),
        ("url", "https://cdn-arquivos.example/nf/2611.zip"),
        ("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
        ("ipv4", "198.51.100.23"),
        ("cve", "CVE-2024-3400"),
        ("email", "cobranca@portal-boleto.example"),
        ("domain", "cdn-arquivos.example"),  # citado sozinho no texto: vira pivô próprio
    ]


def test_documentation_ranges_allowed_only_in_demo():
    assert not is_private(parse("203.0.113.9"), documentation_ok=True)
    assert is_private(parse("10.1.2.3"), documentation_ok=True)


def test_internal_hosts_inside_urls_and_names_are_private():
    for value in ("http://10.0.0.5/admin", "https://[fd00::1]:8443/", "http://intranet/wiki", "srv01.empresa.local",
                  "http://jenkins.corp/job", "ana@fileserver.lan"):
        assert is_private(parse(value)), value
    for value in ("https://cdn-arquivos.example/nf.zip", "http://8.8.8.8/", "ana@empresa.example"):
        assert not is_private(parse(value)), value


def test_hostile_urls_are_rejected_instead_of_breaking():
    for raw in ("http://a.example:99999/", "http://[::1/x", "http://a.example/\x00", "http://a.example/" + "a" * 3000):
        assert parse(raw) is None, raw[:40]
    assert extract("veja http://a.example:99999/ e http://b.example/ok")[-1].value == "http://b.example/ok"


def test_url_keeps_ipv6_brackets_and_unusual_port():
    assert parse("http://[2001:DB8::1]:8080/x").value == "http://[2001:db8::1]:8080/x"
    assert parse("http://a.example:443/").value == "http://a.example:443/"  # 443 não é a porta padrão do http
    assert parse("https://a.example:443/").value == "https://a.example/"
