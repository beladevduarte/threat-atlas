"""Exportação STIX 2.1, para compartilhar com MISP, OpenCTI ou um TAXII.

Os IDs são UUID v5 derivados do conteúdo: exportar a mesma campanha duas vezes
gera os mesmos objetos, e quem importa atualiza em vez de duplicar.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from atlas.attack import Attack
from atlas.ioc import IocType

NAMESPACE = uuid.UUID("8f3c2a4e-6b1d-5e7f-9a0b-c1d2e3f4a5b6")

# Marcações TLP 1.0 definidas no próprio padrão STIX 2.1 (seção 7.2.1.4).
TLP = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "amber+strict": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

# Do mais aberto ao mais restrito.
TLP_ORDER = ["clear", "white", "green", "amber", "amber+strict", "red"]

# O tipo acompanha o veredito: exportar tudo como malicioso faria quem importa bloquear endereço limpo.
INDICATOR_TYPE = {"malicious": "malicious-activity", "suspicious": "anomalous-activity", "clean": "benign"}

PATTERN = {
    IocType.IPV4: "ipv4-addr:value",
    IocType.IPV6: "ipv6-addr:value",
    IocType.DOMAIN: "domain-name:value",
    IocType.URL: "url:value",
    IocType.EMAIL: "email-addr:value",
    IocType.MD5: "file:hashes.MD5",
    IocType.SHA1: "file:hashes.'SHA-1'",
    IocType.SHA256: "file:hashes.'SHA-256'",
}


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join((kind, *parts)))}"


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def strictest(*levels: str) -> str:
    return max(levels, key=lambda t: TLP_ORDER.index(t) if t in TLP_ORDER else TLP_ORDER.index("amber"))


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def pattern(ioc_type: IocType, value: str) -> str:
    return f"[{PATTERN[ioc_type]} = '{_escape(value)}']"


def bundle(*, indicators: list[dict], attack: Attack, now: datetime, tlp: str = "amber",
           campaign: dict | None = None) -> dict:
    """indicators: dicts com type, value, families, techniques, first_seen, verdict, score."""
    stamp = _ts(now)
    identity = {
        "type": "identity", "spec_version": "2.1", "id": _id("identity", "threat-atlas"),
        "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
        "name": "Threat Atlas", "identity_class": "system",
    }
    marking = [TLP.get(tlp, TLP["amber"])]
    # O ID é estável, então a data de criação também precisa ser; o que muda entre exportações é `modified`.
    common = {"spec_version": "2.1", "created": identity["created"], "modified": stamp,
              "created_by_ref": identity["id"], "object_marking_refs": marking}
    objects: list[dict] = [identity]
    seen: set[str] = set()

    def add(obj: dict) -> str:
        if obj["id"] not in seen:
            seen.add(obj["id"])
            objects.append(obj)
        return obj["id"]

    def rel(src: str, kind: str, dst: str, **extra) -> None:
        add({"type": "relationship", "id": _id("relationship", src, kind, dst), **common, **extra,
             "relationship_type": kind, "source_ref": src, "target_ref": dst})

    def attack_pattern(tid: str) -> str | None:
        tech = attack.techniques.get(tid)
        if not tech:
            return None
        url = f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
        return add({"type": "attack-pattern", "id": _id("attack-pattern", tid), **common, "name": tech.name,
                    "external_references": [{"source_name": "mitre-attack", "external_id": tid, "url": url}],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in tech.tactics]})

    def malware(name: str) -> str:
        sw = attack.family(name)
        obj = {"type": "malware", "id": _id("malware", (sw.name if sw else name).lower()), **common,
               "name": sw.name if sw else name, "is_family": True}
        if sw:
            obj["aliases"] = sw.aliases
            obj["external_references"] = [{"source_name": "mitre-attack", "external_id": sw.id,
                                           "url": f"https://attack.mitre.org/software/{sw.id}/"}]
        mid = add(obj)
        for tid in sw.techniques if sw else []:
            if ap := attack_pattern(tid):
                rel(mid, "uses", ap)
        return mid

    campaign_id = None
    if campaign:
        campaign_id = add({"type": "campaign", "id": _id("campaign", campaign["name"]), **common,
                           "name": campaign["name"], "description": campaign.get("description", "")})
        for tid in campaign.get("techniques", []):
            if ap := attack_pattern(tid):
                rel(campaign_id, "uses", ap)

    for ind in indicators:
        if ind.get("verdict") == "internal":
            continue  # endereço da própria rede não sai num arquivo feito para compartilhar
        kind = IocType(ind["type"])
        # Um indicador vermelho dentro de uma campanha verde continua vermelho.
        own = {"object_marking_refs": [TLP[strictest(tlp, ind.get("tlp") or tlp)]]}
        if kind is IocType.CVE:
            vid = add({"type": "vulnerability", "id": _id("vulnerability", ind["value"]), **common, **own,
                       "name": ind["value"],
                       "external_references": [{"source_name": "cve", "external_id": ind["value"]}]})
            if campaign_id:
                rel(campaign_id, "targets", vid, **own)
            continue
        first = ind.get("first_seen") or now
        iid = add({
            "type": "indicator", "id": _id("indicator", kind.value, ind["value"]), **common, **own,
            "name": ind["value"], "pattern": pattern(kind, ind["value"]), "pattern_type": "stix",
            "valid_from": _ts(first), "indicator_types": [INDICATOR_TYPE.get(ind.get("verdict", ""), "unknown")],
            "confidence": int(round(ind.get("score", 0))), "labels": [ind.get("verdict", "unknown")],
        })
        for fam in ind.get("families", []):
            rel(iid, "indicates", malware(fam), **own)
        if campaign_id:
            rel(iid, "indicates", campaign_id, **own)

    return {"type": "bundle", "id": _id("bundle", stamp, campaign["name"] if campaign else ""), "objects": objects}
