"""MITRE ATT&CK: matriz, famílias de malware e camadas do Navigator.

Lê dois formatos: o recorte enxuto em atlas/data/attack-subset.json e o bundle
STIX 2.1 oficial (enterprise-attack.json), que é o que se usa em produção.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass
class Technique:
    id: str
    name: str
    tactics: list[str]


@dataclass
class Software:
    id: str
    name: str
    type: str
    aliases: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class Attack:
    def __init__(self, tactics: list[dict], techniques: list[Technique], software: list[Software],
                 version: str = "", replaced: dict[str, str] | None = None):
        self.tactics = tactics
        self.version = version
        self.replaced = replaced or {}  # ID revogado -> ID atual
        self.techniques = {t.id: t for t in techniques}
        self.software = {s.id: s for s in software}
        self._by_name: dict[str, Software] = {}
        for s in software:
            for alias in [s.name, *s.aliases]:
                self._by_name.setdefault(_key(alias), s)

    @classmethod
    def load(cls, path: Path) -> Attack:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("type") == "bundle":
            return cls._from_stix(data)
        return cls(
            data["tactics"],
            [Technique(**t) for t in data["techniques"]],
            [Software(**s) for s in data["software"]],
            data.get("version", ""),
            data.get("replaced"),
        )

    @classmethod
    def _from_stix(cls, bundle: dict) -> Attack:
        def ext_id(obj: dict) -> str | None:
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    return ref.get("external_id")
            return None

        objects = [o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
        by_ref = {o["id"]: o for o in objects}

        matrix = next((o for o in objects if o["type"] == "x-mitre-matrix"), None)
        tactic_objs = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic"}
        order = matrix["tactic_refs"] if matrix else list(tactic_objs)
        tactics = [{"id": ext_id(tactic_objs[r]), "shortname": tactic_objs[r]["x_mitre_shortname"],
                    "name": tactic_objs[r]["name"]} for r in order if r in tactic_objs]

        techniques = []
        for o in objects:
            if o["type"] == "attack-pattern" and (tid := ext_id(o)):
                phases = [p["phase_name"] for p in o.get("kill_chain_phases", [])
                          if p.get("kill_chain_name") == "mitre-attack"]
                techniques.append(Technique(tid, o["name"], phases))

        software: dict[str, Software] = {}
        for o in objects:
            if o["type"] in ("malware", "tool") and (sid := ext_id(o)):
                aliases = [a for a in o.get("x_mitre_aliases", []) if a != o["name"]]
                software[o["id"]] = Software(sid, o["name"], o["type"], aliases)
        for o in objects:
            if o["type"] == "relationship" and o.get("relationship_type") == "uses" and o["source_ref"] in software:
                target = by_ref.get(o["target_ref"])
                if target and target["type"] == "attack-pattern" and (tid := ext_id(target)):
                    software[o["source_ref"]].techniques.append(tid)
        # Feeds continuam citando IDs que o MITRE já trocou; o bundle diz qual é o substituto.
        everything = {o["id"]: o for o in bundle["objects"]}
        replaced = {}
        for o in objects:
            if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by":
                old, new = everything.get(o["source_ref"]), by_ref.get(o["target_ref"])
                if old and new and new["type"] == "attack-pattern" and ext_id(old) and ext_id(new):
                    replaced[ext_id(old)] = ext_id(new)

        collection = next((o for o in objects if o["type"] == "x-mitre-collection"), {})
        return cls(tactics, techniques, list(software.values()), collection.get("x_mitre_version", ""), replaced)

    def family(self, name: str) -> Software | None:
        return self._by_name.get(_key(name)) if name else None

    def techniques_for(self, families: list[str], tags: list[str] | None = None) -> list[str]:
        """Técnicas implicadas pelas famílias citadas, mais IDs T#### que venham nas tags."""
        found: dict[str, None] = {}
        for name in families:
            if sw := self.family(name):
                found.update(dict.fromkeys(sw.techniques))
        for tag in tags or []:
            for tid in TECHNIQUE_RE.findall(tag.upper()):
                tid = self.replaced.get(tid, tid)
                if tid in self.techniques:
                    found.setdefault(tid, None)
        return list(found)

    def matrix(self, highlight: dict[str, int] | None = None) -> list[dict]:
        """Colunas por tática, com a contagem de quantas vezes cada técnica aparece."""
        highlight = highlight or {}
        columns = []
        for tactic in self.tactics:
            cells = [
                {"id": t.id, "name": t.name, "count": highlight.get(t.id, 0)}
                for t in sorted(self.techniques.values(), key=lambda t: t.id)
                if tactic["shortname"] in t.tactics
            ]
            columns.append({**tactic, "techniques": cells})
        return columns

    def navigator_layer(self, name: str, counts: dict[str, int], description: str = "",
                        comments: dict[str, str] | None = None) -> dict:
        """Camada para importar em https://mitre-attack.github.io/attack-navigator/."""
        comments = comments or {}
        top = max(counts.values(), default=1)
        versions = {"layer": "4.5", "navigator": "5.1.0"}
        if self.version:
            versions["attack"] = self.version.split(".")[0]
        return {
            "name": name,
            "versions": versions,
            "domain": "enterprise-attack",
            "description": description,
            "sorting": 3,
            "hideDisabled": False,
            "techniques": [
                {"techniqueID": tid, "score": n, "enabled": True, "comment": comments.get(tid, "")}
                for tid, n in sorted(counts.items()) if tid in self.techniques
            ],
            "gradient": {"colors": ["#fde9c9", "#e08a2c", "#a3331a"], "minValue": 0, "maxValue": top},
            "legendItems": [],
            "metadata": [{"name": "gerado por", "value": "threat-atlas"}],
        }
