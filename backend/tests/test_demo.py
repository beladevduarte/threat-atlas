import asyncio
import json
from pathlib import Path

from tools.gravar_demo import gravar

PUBLICADO = Path(__file__).parents[2] / "frontend/src/demo-data/snapshot.json"


def test_demonstracao_publicada_e_o_que_a_api_responde(tmp_path):
    destino = tmp_path / "snapshot.json"
    asyncio.run(gravar(destino))
    gravado = json.loads(destino.read_text(encoding="utf-8"))
    publicado = json.loads(PUBLICADO.read_text(encoding="utf-8"))

    diferentes = [rota for rota, corpo in gravado["responses"].items() if publicado["responses"].get(rota) != corpo]
    assert diferentes == [], "regrave com: python -m tools.gravar_demo ../frontend/src/demo-data/snapshot.json"
    assert publicado == gravado
