"""Reconhecimento, normalização e extração de indicadores de comprometimento.

Relatórios de ameaça publicam IOCs "desarmados" (hxxp://exemplo[.]com) para
ninguém clicar sem querer. Aqui eles são rearmados só como texto, normalizados
para uma forma canônica (o mesmo domínio escrito de três jeitos vira um único
indicador) e validados.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit, urlunsplit


class IocType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"
    CVE = "cve"


@dataclass(frozen=True)
class Ioc:
    type: IocType
    value: str

    @property
    def is_network(self) -> bool:
        return self.type in (IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL)

    @property
    def is_hash(self) -> bool:
        return self.type in (IocType.MD5, IocType.SHA1, IocType.SHA256)


REFANG = [
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\bhxxp(s?)", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
    (re.compile(r"\[://\]"), "://"),
]

MAX_LENGTH = 2048
HEX = {32: IocType.MD5, 40: IocType.SHA1, 64: IocType.SHA256}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")

# Extensões de arquivo que parecem TLD e geram falso domínio em texto livre.
NOT_TLDS = {"exe", "dll", "bin", "zip", "rar", "doc", "docx", "xls", "xlsx", "pdf", "js", "vbs", "ps1",
            "bat", "sh", "py", "txt", "log", "png", "jpg", "gif", "tmp", "dat", "lnk", "iso", "img", "msi"}


def refang(text: str) -> str:
    for pattern, repl in REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    """Forma segura para exibir em relatório ou colar em chat."""
    return value.replace("http", "hxxp", 1).replace(".", "[.]")


DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}


def _normalize_url(raw: str) -> str | None:
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:  # porta fora do intervalo ou colchete de IPv6 sem par
        return None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS or not parts.hostname:
        return None
    host = parts.hostname.lower().rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port in (None, DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def parse(raw: str) -> Ioc | None:
    """Reconhece o tipo e devolve a forma canônica, ou None se não for IOC."""
    value = refang(raw.strip()).strip("\"'<>,;()[]")
    # Texto hostil: o PostgreSQL recusa byte nulo, e a coluna tem limite.
    if not value or len(value) > MAX_LENGTH or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None

    if CVE_RE.match(value):
        return Ioc(IocType.CVE, value.upper())

    lower = value.lower()
    if len(lower) in HEX and re.fullmatch(r"[0-9a-f]+", lower):
        return Ioc(HEX[len(lower)], lower)

    try:
        ip = ipaddress.ip_address(value.strip("[]"))
        return Ioc(IocType.IPV4 if ip.version == 4 else IocType.IPV6, ip.compressed)
    except ValueError:
        pass

    if "://" in value:
        url = _normalize_url(value)
        return Ioc(IocType.URL, url) if url else None

    if EMAIL_RE.match(value):
        local, _, domain = value.rpartition("@")
        return Ioc(IocType.EMAIL, f"{local}@{domain.lower()}")

    domain = lower.rstrip(".")
    if DOMAIN_RE.match(domain) and domain.rsplit(".", 1)[-1] not in NOT_TLDS:
        return Ioc(IocType.DOMAIN, domain)
    return None


DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


# Sufixos que só existem dentro de uma rede. corp e home nunca serão delegados pela ICANN.
INTERNAL_SUFFIXES = ("localhost", "local", "localdomain", "internal", "intranet", "lan", "corp", "home", "home.arpa")


def host_of(ioc: Ioc) -> str | None:
    """Host de uma URL, de um e-mail ou do próprio indicador de rede."""
    if ioc.type is IocType.URL:
        return urlsplit(ioc.value).hostname
    if ioc.type is IocType.EMAIL:
        return ioc.value.rpartition("@")[2]
    return ioc.value if ioc.is_network else None


def is_private(ioc: Ioc, documentation_ok: bool = False) -> bool:
    """Endereços internos, de loopback e de documentação não vão para fontes externas.

    Vale também para o host de uma URL: http://10.0.0.5/admin conta tanto sobre a
    rede quanto 10.0.0.5 sozinho.

    `documentation_ok` libera as faixas de documentação (RFC 5737/3849), que é
    onde mora a demonstração offline.
    """
    host = host_of(ioc)
    if host is None:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or any(host == s or host.endswith(f".{s}") for s in INTERNAL_SUFFIXES)
    if documentation_ok and any(ip in net for net in DOCUMENTATION if net.version == ip.version):
        return False
    return not ip.is_global


# Para extração em texto livre: candidatos amplos, validados depois por parse().
CANDIDATE = re.compile(
    r"(?:h[xt]{2}ps?|ftp)\[?:\]?//[^\s\"'<>]+"
    r"|\bCVE-\d{4}-\d{4,}\b"
    r"|\b[A-Fa-f0-9]{64}\b|\b[A-Fa-f0-9]{40}\b|\b[A-Fa-f0-9]{32}\b"
    r"|[A-Za-z0-9._%+-]+(?:@|\[at\]|\[@\])[A-Za-z0-9.\-\[\]()]+"
    r"|\b(?:\d{1,3}(?:\[?\.\]?|\(\.\))){3}\d{1,3}\b"
    r"|\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b"
    r"|\b(?:[A-Za-z0-9-]+(?:\[\.\]|\(\.\)|\.))+[A-Za-z]{2,63}\b",
    re.IGNORECASE,
)


def extract(text: str) -> list[Ioc]:
    """Todos os IOCs de um texto (relatório, e-mail, log), sem repetição e na ordem em que aparecem."""
    seen: dict[Ioc, None] = {}
    for match in CANDIDATE.finditer(text):
        candidate = match.group(0).rstrip(".,;:)]}>\"'")
        ioc = parse(candidate)
        if ioc is not None:
            seen.setdefault(ioc, None)
    return list(seen)
