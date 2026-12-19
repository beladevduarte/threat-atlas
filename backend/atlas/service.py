"""Enriquecimento: consulta as fontes, guarda o que disseram e recalcula o risco."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from atlas.attack import Attack
from atlas.config import Settings
from atlas.ioc import Ioc, IocType, is_private, parse
from atlas.models import Indicator, LookupCache, Relation, Sighting
from atlas.scoring import Evidence, score
from atlas.sources import SOURCES, Observation, Source

# Fontes internas (cadastro manual, seed) não estão em SOURCES.
INTERNAL_RELIABILITY = {"analyst": 1.0, "seed": 0.8}
MAX_GRAPH_NODES = 150


@dataclass
class SourceStatus:
    source: str
    status: str  # hit, miss, cached, skipped, error
    detail: str = ""


@dataclass
class LookupResult:
    indicator: Indicator
    sources: list[SourceStatus] = field(default_factory=list)


def get_or_create(db: Session, ioc: Ioc, now: datetime) -> Indicator:
    ind = db.scalar(select(Indicator).where(Indicator.type == ioc.type.value, Indicator.value == ioc.value))
    if ind is None:
        ind = Indicator(type=ioc.type.value, value=ioc.value, first_seen=now, last_seen=now,
                        tags=[], families=[], techniques=[], score_breakdown=[])
        db.add(ind)
        db.flush()
    return ind


def link(db: Session, src: Indicator, dst: Indicator, kind: str, source: str, now: datetime) -> None:
    if src.id == dst.id:
        return
    exists = db.scalar(select(Relation.id).where(Relation.src_id == src.id, Relation.dst_id == dst.id,
                                                 Relation.kind == kind))
    if exists is None:
        db.add(Relation(src_id=src.id, dst_id=dst.id, kind=kind, source=source, first_seen=now))


def _query(db: Session, client: httpx.Client | None, source: Source, ioc: Ioc, s: Settings,
           now: datetime, force: bool) -> tuple[dict[str, Any] | None, SourceStatus]:
    if not source.configured(s):
        return None, SourceStatus(source.name, "skipped", "sem chave de API configurada")
    row = db.scalar(select(LookupCache).where(LookupCache.source == source.name,
                                              LookupCache.ioc_type == ioc.type.value,
                                              LookupCache.value == ioc.value))
    if row is not None and not force and now - row.fetched_at < timedelta(hours=s.cache_hours):
        return row.payload, SourceStatus(source.name, "cached")
    try:
        if s.offline or client is None:
            raw = source.offline(ioc)
        else:
            raw = source.fetch(client, ioc, s)
    except (httpx.HTTPError, ValueError) as exc:
        return None, SourceStatus(source.name, "error", type(exc).__name__)
    if row is None:
        db.add(LookupCache(source=source.name, ioc_type=ioc.type.value, value=ioc.value, payload=raw, fetched_at=now))
    else:
        row.payload, row.fetched_at = raw, now
    return raw, SourceStatus(source.name, "fetched")


def record(db: Session, ind: Indicator, obs: Observation, now: datetime) -> None:
    ref = (obs.reference or "")[:256]
    sighting = db.scalar(select(Sighting).where(Sighting.indicator_id == ind.id, Sighting.source == obs.source,
                                                Sighting.reference == ref))
    if sighting is None:
        sighting = Sighting(source=obs.source, reference=ref)
        ind.sightings.append(sighting)
    sighting.observed_at = obs.observed_at or now
    sighting.malicious = obs.malicious
    sighting.confidence = obs.confidence
    sighting.family = obs.family[:128]
    sighting.tags = obs.tags[:20]
    sighting.summary = obs.summary
    sighting.link = obs.link[:512]


def canonical_family(name: str, attack: Attack) -> str:
    sw = attack.family(name)
    return sw.name if sw else name


def family_names(db: Session, family: str, attack: Attack) -> list[str]:
    """Todos os nomes com que as fontes chamaram esta família."""
    target = canonical_family(family, attack)
    names = db.scalars(select(Sighting.family).where(Sighting.family != "").distinct()).all()
    return [n for n in names if canonical_family(n, attack) == target]


def rescore(ind: Indicator, attack: Attack, now: datetime, extra_techniques: list[str] | None = None) -> None:
    evidence = [
        Evidence(s.source, SOURCES[s.source].reliability if s.source in SOURCES else INTERNAL_RELIABILITY.get(s.source, 0.5),
                 s.confidence, s.malicious, s.observed_at, s.summary)
        for s in ind.sightings
    ]
    ind.score, ind.verdict, ind.score_breakdown = score(IocType(ind.type), evidence, now)
    # Cada fonte chama a família de um jeito (QakBot, qbot, Quakbot): usa o nome do ATT&CK quando existe.
    families = Counter(canonical_family(s.family, attack) for s in ind.sightings if s.family)
    ind.families = [name for name, _ in families.most_common(5)]
    ind.tags = sorted({t for s in ind.sightings for t in (s.tags or [])})[:30]
    techniques = attack.techniques_for(ind.families, ind.tags)
    for tid in (extra_techniques or []) + list(ind.techniques or []):
        if tid in attack.techniques and tid not in techniques:
            techniques.append(tid)
    ind.techniques = techniques
    seen = [s.observed_at for s in ind.sightings if s.observed_at]
    if seen:
        ind.first_seen = min([ind.first_seen, *seen])
        ind.last_seen = max([ind.last_seen, *seen])


def _derive(db: Session, ind: Indicator, ioc: Ioc, now: datetime) -> None:
    """Relações que não dependem de fonte nenhuma: a URL está no host X."""
    if ioc.type is IocType.URL:
        host = parse(ioc.value.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0])
        if host:
            link(db, ind, get_or_create(db, host, now), "hosted_on", "atlas", now)
    elif ioc.type is IocType.EMAIL:
        domain = parse(ioc.value.rsplit("@", 1)[1])
        if domain:
            link(db, ind, get_or_create(db, domain, now), "sent_from", "atlas", now)


def lookup(db: Session, ioc: Ioc, *, settings: Settings, attack: Attack, now: datetime,
           client: httpx.Client | None = None, force: bool = False, only: list[str] | None = None) -> LookupResult:
    ind = get_or_create(db, ioc, now)
    result = LookupResult(ind)
    _derive(db, ind, ioc, now)

    if is_private(ioc, documentation_ok=settings.offline):
        ind.verdict = "internal"
        ind.score, ind.score_breakdown = 0, []
        result.sources = [SourceStatus(n, "skipped", "endereço interno ou de documentação não sai da rede")
                          for n in SOURCES]
        db.commit()
        return result

    techniques: list[str] = []
    for source in SOURCES.values():
        if not source.supports(ioc) or (only and source.name not in only):
            continue
        raw, status = _query(db, client, source, ioc, settings, now, force)
        if raw is not None:
            observations = source.parse(raw, ioc)
            status.status = ("hit" if observations else "miss") if status.status == "fetched" else status.status
            for obs in observations:
                record(db, ind, obs, now)
                techniques.extend(obs.techniques)
                for other, kind in obs.related:
                    if other != ioc:
                        link(db, ind, get_or_create(db, other, now), kind, source.name, now)
        result.sources.append(status)

    rescore(ind, attack, now, techniques)
    ind.enriched_at = now
    db.commit()
    return result


def graph(db: Session, root: Indicator, depth: int = 2) -> dict:
    """Vizinhança do indicador até `depth` saltos, nos dois sentidos das relações."""
    nodes = {root.id: root}
    edges: dict[int, Relation] = {}
    frontier = deque([(root.id, 0)])
    while frontier and len(nodes) < MAX_GRAPH_NODES:
        current, level = frontier.popleft()
        if level >= depth:
            continue
        rels = db.scalars(select(Relation).where(or_(Relation.src_id == current, Relation.dst_id == current))).all()
        for r in rels:
            edges[r.id] = r
            other = r.dst_id if r.src_id == current else r.src_id
            if other not in nodes and len(nodes) < MAX_GRAPH_NODES:
                nodes[other] = db.get(Indicator, other)
                frontier.append((other, level + 1))
    return {
        "nodes": [{"id": n.id, "type": n.type, "value": n.value, "verdict": n.verdict, "score": n.score,
                   "families": n.families, "root": n.id == root.id} for n in nodes.values()],
        "edges": [{"source": r.src_id, "target": r.dst_id, "kind": r.kind, "via": r.source}
                  for r in edges.values() if r.src_id in nodes and r.dst_id in nodes],
    }


def related_by_family(db: Session, ind: Indicator, attack: Attack, limit: int = 20) -> list[Indicator]:
    """Outros indicadores da mesma família: correlação que o grafo de rede não mostra."""
    if not ind.families:
        return []
    names = family_names(db, ind.families[0], attack)
    ids = db.scalars(select(Sighting.indicator_id).where(Sighting.family.in_(names),
                                                         Sighting.indicator_id != ind.id).distinct().limit(limit)).all()
    return [db.get(Indicator, i) for i in ids]
