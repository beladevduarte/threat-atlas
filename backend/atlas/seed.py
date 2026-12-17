"""Popula o banco com uma campanha fictícia, usando só os exemplos offline.

Os indicadores são de documentação (RFC 5737, domínios .example) e os hashes
são inventados: nada aqui aponta para infraestrutura real.

    python -m atlas.seed
"""

from dataclasses import replace

from sqlalchemy import select

from atlas.attack import Attack
from atlas.config import Settings
from atlas.db import Database, utcnow
from atlas.feeds import sync
from atlas.ioc import parse
from atlas.models import Campaign
from atlas.service import lookup

CAMPAIGN = {
    "name": "Fatura Falsa",
    "actor": "não atribuído",
    "tlp": "amber",
    "description": (
        "E-mails de cobrança com link para 'segunda via' de nota fiscal. O ZIP baixado traz um loader "
        "do QakBot, que fala com C2 na porta 443 e, em parte das vítimas, entrega um beacon de Cobalt Strike "
        "para movimentação lateral."
    ),
    "techniques": ["T1566.002", "T1204.002", "T1583.001"],
}

INDICATORS = [
    "cobranca@fatura-online.example",
    "fatura-online.example",
    "hxxps://cdn-arquivos[.]example/nf/2611.zip",
    "cdn-arquivos.example",
    "9f2c4b7e1a3d5f60718293a4b5c6d7e8f9012a3b4c5d6e7f8091a2b3c4d5e6f7",
    "203.0.113.45",
    "198.51.100.23",
    "4e8a2d61f0b9c37e5a1d4f8b2c6e9a0d3f7b1e5c8a2d6f0b4e7a1c5d9f3b6e2a",
    "CVE-2021-44228",
]


def run(settings: Settings | None = None) -> Campaign:
    settings = replace(settings or Settings(), offline=True)
    database = Database(settings.database_url)
    database.create_all()
    attack = Attack.load(settings.attack_bundle)
    now = utcnow()
    with database.SessionLocal() as db:
        campaign = db.scalar(select(Campaign).where(Campaign.name == CAMPAIGN["name"]))
        if campaign is None:
            campaign = Campaign(**CAMPAIGN, created_at=now)
            db.add(campaign)
        for raw in INDICATORS:
            ind = lookup(db, parse(raw), settings=settings, attack=attack, now=now).indicator
            if ind not in campaign.indicators:
                campaign.indicators.append(ind)
        db.commit()
        for feed in ("feodo", "cisa_kev"):
            sync(db, feed, settings=settings, attack=attack, now=now)
        return campaign


if __name__ == "__main__":
    c = run()
    print(f"campanha '{c.name}' com {len(c.indicators)} indicadores")
