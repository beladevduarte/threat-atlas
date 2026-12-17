"""Importação em lote de feeds públicos sem chave (Feodo Tracker e CISA KEV)."""

from __future__ import annotations

import json
from datetime import datetime

import httpx
from sqlalchemy.orm import Session

from atlas.attack import Attack
from atlas.config import Settings
from atlas.ioc import parse
from atlas.service import get_or_create, record, rescore
from atlas.sources import FIXTURES, SOURCES, CisaKev, FeodoTracker

FEEDS = {"feodo": FeodoTracker.FEED, "cisa_kev": CisaKev.FEED}


def _download(name: str, settings: Settings, client: httpx.Client | None):
    if settings.offline or client is None:
        return json.loads((FIXTURES / name / "_feed.json").read_text(encoding="utf-8"))
    r = client.get(FEEDS[name])
    r.raise_for_status()
    return r.json()


def sync(db: Session, name: str, *, settings: Settings, attack: Attack, now: datetime,
         client: httpx.Client | None = None, limit: int = 5000) -> dict:
    if name not in FEEDS:
        raise KeyError(name)
    data = _download(name, settings, client)
    source = SOURCES[name]
    entries = data if name == "feodo" else data.get("vulnerabilities", [])
    imported = 0
    for entry in entries[:limit]:
        value = entry.get("ip_address") if name == "feodo" else entry.get("cveID")
        ioc = parse(value or "")
        if ioc is None:
            continue
        raw = {"entries": [entry]}
        ind = get_or_create(db, ioc, now)
        for obs in source.parse(raw, ioc):
            record(db, ind, obs, now)
        rescore(ind, attack, now)
        imported += 1
    db.commit()
    return {"feed": name, "entries": len(entries), "imported": imported}
