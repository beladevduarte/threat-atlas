import hmac
from collections import Counter
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta
from threading import Lock
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from atlas import feeds, stix
from atlas.attack import Attack
from atlas.config import Settings
from atlas.db import Database, utcnow
from atlas.ioc import defang, extract, is_private, parse, refang
from atlas.models import Campaign, Indicator, Relation, Sighting
from atlas.schemas import (
    AnalystSightingIn,
    BulkIn,
    CampaignIn,
    CampaignIndicatorsIn,
    CampaignPatch,
    ExtractIn,
    IndicatorOut,
    IndicatorPatch,
    LookupIn,
    SightingOut,
)
from atlas.service import family_names, get_or_create, graph, lookup, refresh_scores, related_by_family, rescore
from atlas.sources import SOURCES, http_client


def create_app(settings: Settings | None = None, client: httpx.Client | None = None,
               clock: Callable[[], datetime] = utcnow) -> FastAPI:
    settings = settings or Settings()
    database = Database(settings.database_url)
    attack = Attack.load(settings.attack_bundle)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        database.create_all()
        own = client is None and not settings.offline
        app.state.http = http_client() if own else client
        yield
        if own:
            app.state.http.close()

    app = FastAPI(title="Threat Atlas", version="0.1.0", lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"],
                       allow_headers=["Content-Type", "X-Api-Key"])

    scored_on: dict[str, date | None] = {"day": None}
    scoring = Lock()

    def db_session():
        for db in database.session():
            # O decaimento muda pouco de uma hora para outra: uma vez por dia basta.
            with scoring:
                if scored_on["day"] != clock().date():
                    refresh_scores(db, attack, clock())
                    scored_on["day"] = clock().date()
            yield db

    def require_key(x_api_key: Annotated[str | None, Header()] = None) -> None:
        # Sem chave configurada é modo de desenvolvimento. Com chave, toda escrita exige.
        if settings.api_key and not hmac.compare_digest(x_api_key or "", settings.api_key):
            raise HTTPException(401, "X-Api-Key ausente ou inválida")

    Db = Annotated[Session, Depends(db_session)]
    Writer = Depends(require_key)

    def out(ind: Indicator) -> dict:
        data = IndicatorOut.model_validate(ind).model_dump()
        data["defanged"] = defang(ind.value)
        return data

    def detail(db: Session, ind: Indicator, sources: list | None = None) -> dict:
        rel_count = db.scalar(select(func.count(Relation.id)).where(
            or_(Relation.src_id == ind.id, Relation.dst_id == ind.id)))
        return {
            **out(ind),
            "note": ind.note,
            "score_breakdown": ind.score_breakdown,
            "sightings": [SightingOut.model_validate(s).model_dump() for s in
                          sorted(ind.sightings, key=lambda s: s.observed_at, reverse=True)],
            "techniques_detail": [{"id": t, "name": attack.techniques[t].name, "tactics": attack.techniques[t].tactics}
                                  for t in ind.techniques if t in attack.techniques],
            "campaigns": [{"id": c.id, "name": c.name} for c in ind.campaigns],
            "relations": rel_count,
            "same_family": [out(o) for o in related_by_family(db, ind, attack, 10)],
            "sources": [s.__dict__ for s in sources] if sources is not None else None,
        }

    def load(db: Session, model, obj_id: int):
        obj = db.get(model, obj_id)
        if obj is None:
            raise HTTPException(404, "não encontrado")
        return obj

    def run_lookup(request: Request, db: Session, raw: str, force=False, only=None):
        ioc = parse(raw)
        if ioc is None:
            raise HTTPException(422, f"'{raw[:80]}' não é um indicador reconhecido")
        return lookup(db, ioc, settings=settings, attack=attack, now=clock(), client=request.app.state.http,
                      force=force, only=only)

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "offline": settings.offline}

    @app.get("/api/v1/health/ready")
    def ready(db: Db):
        """Pronta para uso: além do processo, o banco responde."""
        db.execute(select(1))
        return {"status": "ok"}

    @app.get("/api/v1/sources")
    def sources():
        return [{"name": s.name, "label": s.label, "homepage": s.homepage, "types": sorted(t.value for t in s.types),
                 "needs_key": s.needs_key, "configured": s.configured(settings), "reliability": s.reliability}
                for s in SOURCES.values()]

    @app.post("/api/v1/extract")
    def extract_iocs(body: ExtractIn, db: Db):
        found = extract(body.text)
        known = {(i.type, i.value): i for i in db.scalars(select(Indicator).where(
            Indicator.value.in_([f.value for f in found]))).all()} if found else {}
        return [{"type": f.type.value, "value": f.value, "defanged": defang(f.value),
                 "private": is_private(f), "known": out(k) if (k := known.get((f.type.value, f.value))) else None}
                for f in found]

    @app.post("/api/v1/lookup", dependencies=[Writer])
    def lookup_one(body: LookupIn, request: Request, db: Db):
        result = run_lookup(request, db, body.value, body.force, body.sources)
        return detail(db, result.indicator, result.sources)

    @app.post("/api/v1/bulk", dependencies=[Writer])
    def bulk(body: BulkIn, request: Request, db: Db):
        iocs = list(dict.fromkeys([*extract(body.text), *filter(None, map(parse, body.values))]))[:100]
        results = []
        for ioc in iocs:
            r = lookup(db, ioc, settings=settings, attack=attack, now=clock(), client=request.app.state.http)
            results.append(out(r.indicator))
        return {"count": len(results), "results": sorted(results, key=lambda r: -r["score"])}

    @app.get("/api/v1/indicators")
    def list_indicators(db: Db, q: str = "", type: str = "", verdict: str = "", family: str = "",
                        limit: Annotated[int, Query(ge=1, le=200)] = 50, offset: Annotated[int, Query(ge=0)] = 0):
        stmt = select(Indicator)
        if q:
            stmt = stmt.where(Indicator.value.icontains(refang(q.strip()), autoescape=True))
        if type:
            stmt = stmt.where(Indicator.type == type)
        if verdict:
            stmt = stmt.where(Indicator.verdict == verdict)
        if family:
            stmt = stmt.where(Indicator.id.in_(
                select(Sighting.indicator_id).where(Sighting.family.in_(family_names(db, family, attack)))))
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        rows = db.scalars(stmt.order_by(Indicator.score.desc(), Indicator.last_seen.desc())
                          .limit(limit).offset(offset)).all()
        return {"total": total, "items": [out(i) for i in rows]}

    @app.get("/api/v1/indicators/{indicator_id}")
    def get_indicator(indicator_id: int, db: Db):
        return detail(db, load(db, Indicator, indicator_id))

    @app.patch("/api/v1/indicators/{indicator_id}", dependencies=[Writer])
    def patch_indicator(indicator_id: int, body: IndicatorPatch, db: Db):
        ind = load(db, Indicator, indicator_id)
        for field, value in body.model_dump(exclude_none=True).items():
            setattr(ind, field, value)
        db.commit()
        return detail(db, ind)

    @app.post("/api/v1/indicators/{indicator_id}/sightings", dependencies=[Writer])
    def add_sighting(indicator_id: int, body: AnalystSightingIn, db: Db):
        ind = load(db, Indicator, indicator_id)
        now = clock()
        ind.sightings.append(Sighting(source="analyst", reference=f"analyst-{now.isoformat()}", observed_at=now,
                                      malicious=body.malicious, confidence=body.confidence, family=body.family,
                                      tags=body.tags, summary=body.summary))
        db.flush()
        rescore(ind, attack, now)
        db.commit()
        return detail(db, ind)

    @app.get("/api/v1/indicators/{indicator_id}/graph")
    def indicator_graph(indicator_id: int, db: Db, depth: Annotated[int, Query(ge=1, le=3)] = 2):
        return graph(db, load(db, Indicator, indicator_id), depth)

    @app.get("/api/v1/indicators/{indicator_id}/stix")
    def indicator_stix(indicator_id: int, db: Db):
        ind = load(db, Indicator, indicator_id)
        return stix.bundle(indicators=[out(ind)], attack=attack, now=clock(), tlp=ind.tlp)

    def technique_counts(c: Campaign) -> Counter:
        counts = Counter(t for ind in c.indicators for t in ind.techniques)
        for t in c.techniques:
            counts[t] += 1
        return counts

    def campaign_out(c: Campaign, full: bool = False) -> dict:
        verdicts = Counter(i.verdict for i in c.indicators)
        seen = [i.first_seen for i in c.indicators]
        data = {
            "id": c.id, "name": c.name, "description": c.description, "actor": c.actor, "status": c.status,
            "tlp": c.tlp, "techniques": c.techniques, "created_at": c.created_at,
            "indicator_count": len(c.indicators), "verdicts": dict(verdicts),
            "families": [f for f, _ in Counter(f for i in c.indicators for f in i.families).most_common(5)],
            "first_seen": min(seen) if seen else None, "last_seen": max(i.last_seen for i in c.indicators) if seen else None,
        }
        if full:
            data["indicators"] = [out(i) for i in sorted(c.indicators, key=lambda i: -i.score)]
            data["technique_counts"] = dict(technique_counts(c))
            events = [(s, i) for i in c.indicators for s in i.sightings]
            data["timeline"] = [{"at": s.observed_at, "source": s.source, "summary": s.summary, "family": s.family,
                                 "indicator": {"id": i.id, "type": i.type, "value": i.value}}
                                for s, i in sorted(events, key=lambda e: e[0].observed_at)]
        return data

    @app.get("/api/v1/campaigns")
    def list_campaigns(db: Db):
        return [campaign_out(c) for c in db.scalars(select(Campaign).order_by(Campaign.created_at.desc())).all()]

    @app.post("/api/v1/campaigns", dependencies=[Writer], status_code=201)
    def create_campaign(body: CampaignIn, db: Db):
        if db.scalar(select(Campaign.id).where(Campaign.name == body.name)):
            raise HTTPException(409, "já existe campanha com esse nome")
        c = Campaign(**body.model_dump(exclude={"techniques"}),
                     techniques=[t for t in body.techniques if t in attack.techniques], created_at=clock())
        db.add(c)
        db.commit()
        return campaign_out(c, full=True)

    @app.get("/api/v1/campaigns/{campaign_id}")
    def get_campaign(campaign_id: int, db: Db):
        return campaign_out(load(db, Campaign, campaign_id), full=True)

    @app.patch("/api/v1/campaigns/{campaign_id}", dependencies=[Writer])
    def patch_campaign(campaign_id: int, body: CampaignPatch, db: Db):
        c = load(db, Campaign, campaign_id)
        for field, value in body.model_dump(exclude_none=True).items():
            if field == "techniques":
                value = [t for t in value if t in attack.techniques]
            setattr(c, field, value)
        db.commit()
        return campaign_out(c, full=True)

    @app.post("/api/v1/campaigns/{campaign_id}/indicators", dependencies=[Writer])
    def add_to_campaign(campaign_id: int, body: CampaignIndicatorsIn, request: Request, db: Db):
        c = load(db, Campaign, campaign_id)
        rejected = []
        for raw in body.values:
            ioc = parse(raw)
            if ioc is None:
                rejected.append(raw)
                continue
            ind = (run_lookup(request, db, raw).indicator if body.enrich else get_or_create(db, ioc, clock()))
            if ind not in c.indicators:
                c.indicators.append(ind)
        db.commit()
        return {**campaign_out(c, full=True), "rejected": rejected}

    @app.delete("/api/v1/campaigns/{campaign_id}/indicators/{indicator_id}", dependencies=[Writer])
    def remove_from_campaign(campaign_id: int, indicator_id: int, db: Db):
        c = load(db, Campaign, campaign_id)
        c.indicators = [i for i in c.indicators if i.id != indicator_id]
        db.commit()
        return campaign_out(c, full=True)

    @app.get("/api/v1/campaigns/{campaign_id}/navigator")
    def campaign_navigator(campaign_id: int, db: Db):
        c = load(db, Campaign, campaign_id)
        return attack.navigator_layer(c.name, dict(technique_counts(c)), c.description[:300])

    @app.get("/api/v1/campaigns/{campaign_id}/stix")
    def campaign_stix(campaign_id: int, db: Db):
        c = load(db, Campaign, campaign_id)
        return stix.bundle(indicators=[out(i) for i in c.indicators], attack=attack, now=clock(), tlp=c.tlp,
                           campaign={"name": c.name, "description": c.description, "techniques": c.techniques})

    @app.get("/api/v1/attack/matrix")
    def attack_matrix(db: Db, campaign_id: int | None = None):
        if campaign_id is not None:
            counts = technique_counts(load(db, Campaign, campaign_id))
        else:
            counts = Counter(t for techs in db.scalars(select(Indicator.techniques)).all() for t in techs or [])
        return {"tactics": attack.matrix(dict(counts)), "total": sum(counts.values())}

    @app.get("/api/v1/attack/software")
    def attack_software():
        return [{"id": s.id, "name": s.name, "type": s.type, "aliases": s.aliases, "techniques": s.techniques}
                for s in sorted(attack.software.values(), key=lambda s: s.name)]

    @app.post("/api/v1/feeds/{name}/sync", dependencies=[Writer])
    def sync_feed(name: str, request: Request, db: Db):
        try:
            return feeds.sync(db, name, settings=settings, attack=attack, now=clock(), client=request.app.state.http)
        except KeyError:
            raise HTTPException(404, f"feed desconhecido; disponíveis: {', '.join(feeds.FEEDS)}") from None
        except httpx.HTTPError as exc:
            raise HTTPException(502, f"falha ao baixar o feed: {type(exc).__name__}") from None

    @app.get("/api/v1/stats")
    def stats(db: Db):
        now = clock()
        since = now - timedelta(days=30)
        by_verdict = dict(db.execute(select(Indicator.verdict, func.count()).group_by(Indicator.verdict)).all())
        by_type = dict(db.execute(select(Indicator.type, func.count()).group_by(Indicator.type)).all())
        # `families` já traz o nome do ATT&CK; contar pelos avistamentos separaria QakBot de qbot.
        families = Counter(f for fams in db.scalars(select(Indicator.families)).all() for f in fams or [])
        techniques = Counter(t for techs in db.scalars(select(Indicator.techniques)).all() for t in techs or [])
        days = Counter(s.date().isoformat() for s in db.scalars(
            select(Sighting.observed_at).where(Sighting.observed_at >= since)).all())
        recent = db.scalars(select(Indicator).where(Indicator.enriched_at.is_not(None))
                            .order_by(Indicator.enriched_at.desc()).limit(8)).all()
        return {
            "indicators": sum(by_type.values()), "by_verdict": by_verdict, "by_type": by_type,
            "campaigns": db.scalar(select(func.count(Campaign.id))),
            "top_families": [{"name": f, "indicators": n} for f, n in families.most_common(8)],
            "top_techniques": [{"id": t, "name": attack.techniques[t].name, "count": n}
                               for t, n in techniques.most_common(8) if t in attack.techniques],
            "sightings_per_day": [{"day": (since + timedelta(days=i)).date().isoformat(),
                                   "count": days.get((since + timedelta(days=i)).date().isoformat(), 0)}
                                  for i in range(31)],
            "recent": [out(i) for i in recent],
        }

    return app


app = create_app()
