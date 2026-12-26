"""Grava as respostas da API para a demonstração online do painel.

Roda a campanha fictícia de atlas/seed.py com as fontes offline e guarda o que
a API responde: score, grafo e STIX saem do motor, não são escritos à mão.

O relógio fica parado em MOMENTO. As evidências da campanha têm data fixa e o
score decai com a idade: sem isso, cada gravação contaria uma história diferente.

    cd backend && python -m tools.gravar_demo ../frontend/src/demo-data/snapshot.json
"""

import asyncio
import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

import httpx

from atlas import seed
from atlas.config import Settings
from atlas.main import create_app


MOMENTO = datetime(2026, 12, 19, 14, 0, tzinfo=UTC)


async def gravar(destino: Path) -> dict:
    with (tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as pasta,
          mock.patch("atlas.db.datetime") as relogio):
        relogio.now.return_value = MOMENTO
        settings = Settings(database_url=f"sqlite:///{pasta}/demo.db", api_key="", offline=True)
        seed.run(settings)
        app = create_app(settings)
        app.state.http = None

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://demo/api/v1") as c:
            async def get(path, **params):
                r = await c.get(path, params=params)
                r.raise_for_status()
                return r.json()

            indicadores = (await get("/indicators", limit=200))["items"]
            campanhas = await get("/campaigns")
            respostas = {
                "/stats": await get("/stats"),
                "/sources": await get("/sources"),
                "/campaigns": campanhas,
                "/attack/matrix": await get("/attack/matrix"),
                "/attack/software": await get("/attack/software"),
            }
            lookups = {}
            for i in indicadores:
                base = f"/indicators/{i['id']}"
                respostas[base] = await get(base)
                respostas[f"{base}/stix"] = await get(f"{base}/stix")
                for salto in (1, 2, 3):
                    respostas[f"{base}/graph?depth={salto}"] = await get(f"{base}/graph", depth=salto)
                r = await c.post("/lookup", json={"value": i["value"]})
                r.raise_for_status()
                lookups[i["id"]] = r.json()
            for camp in campanhas:
                base = f"/campaigns/{camp['id']}"
                respostas[base] = await get(base)
                respostas[f"{base}/stix"] = await get(f"{base}/stix")
                respostas[f"{base}/navigator"] = await get(f"{base}/navigator")
                respostas[f"/attack/matrix?campaign_id={camp['id']}"] = await get(
                    "/attack/matrix", campaign_id=camp["id"])

    dados = {"indicators": indicadores, "responses": respostas, "lookups": lookups}
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(dados, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(indicadores)} indicadores, {len(campanhas)} campanhas, {len(respostas)} respostas")
    return dados


if __name__ == "__main__":
    asyncio.run(gravar(Path(sys.argv[1])))
