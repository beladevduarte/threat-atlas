"""Pontuação de risco explicável.

Cada fonte contribui com: confiabilidade da fonte x confiança da observação x
decaimento pela idade. As contribuições se somam como probabilidades
independentes (1 - produto dos complementos), então três fontes medianas
concordando pesam mais que uma sozinha, mas nada passa de 100.

A idade importa de forma diferente por tipo: um IP de C2 troca de dono em
semanas, um domínio dura meses e um hash de malware é malicioso para sempre.
Cada ponto do score fica registrado no `breakdown` para quem for auditar.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime

from atlas.ioc import IocType

# Meia-vida em dias. None = não decai.
HALF_LIFE: dict[IocType, float | None] = {
    IocType.IPV4: 14,
    IocType.IPV6: 14,
    IocType.URL: 30,
    IocType.DOMAIN: 60,
    IocType.EMAIL: 90,
    IocType.MD5: None,
    IocType.SHA1: None,
    IocType.SHA256: None,
    IocType.CVE: None,
}

MALICIOUS = 75
SUSPICIOUS = 40


@dataclass(frozen=True)
class Evidence:
    source: str
    reliability: float
    confidence: int
    malicious: bool
    observed_at: datetime | None
    summary: str = ""


def decay(ioc_type: IocType, observed_at: datetime | None, now: datetime) -> float:
    half = HALF_LIFE.get(ioc_type)
    if half is None or observed_at is None:
        return 1.0
    age = max(0.0, (now - observed_at).total_seconds() / 86400)
    # Piso de 10%: indicador antigo continua sendo contexto, só não alarma sozinho.
    return max(0.1, math.pow(0.5, age / half))


def verdict(score: float, has_evidence: bool) -> str:
    if score >= MALICIOUS:
        return "malicious"
    if score >= SUSPICIOUS:
        return "suspicious"
    if score > 0:
        return "low"
    return "clean" if has_evidence else "unknown"


def score(ioc_type: IocType, evidence: list[Evidence], now: datetime) -> tuple[float, str, list[dict]]:
    """Devolve (score 0-100, veredito, detalhamento por fonte)."""
    best: dict[str, tuple[float, Evidence, float]] = {}
    for ev in evidence:
        if not ev.malicious:
            continue
        d = decay(ioc_type, ev.observed_at, now)
        weight = ev.reliability * max(0, min(ev.confidence, 100)) / 100 * d
        # Uma fonte com dez registros não conta dez vezes: vale o mais forte dela.
        if ev.source not in best or weight > best[ev.source][0]:
            best[ev.source] = (weight, ev, d)

    remaining = 1.0
    breakdown = []
    for source, (weight, ev, d) in sorted(best.items(), key=lambda kv: -kv[1][0]):
        before = 1 - remaining
        remaining *= 1 - weight
        breakdown.append({
            "source": source,
            "points": round(100 * ((1 - remaining) - before), 1),
            "reliability": ev.reliability,
            "confidence": ev.confidence,
            "decay": round(d, 2),
            "summary": ev.summary,
        })

    total = round(100 * (1 - remaining), 1)
    return total, verdict(total, bool(evidence)), breakdown
