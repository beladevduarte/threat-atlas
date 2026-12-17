import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=lambda: _env("ATLAS_DATABASE_URL", "sqlite:///./atlas.db"))
    # Chave para rotas que gravam (lookup, campanhas, feeds). Vazia = desenvolvimento.
    api_key: str = field(default_factory=lambda: _env("ATLAS_API_KEY"))
    # Sem rede: as fontes respondem com os exemplos em atlas/data/fixtures.
    offline: bool = field(default_factory=lambda: _env("ATLAS_OFFLINE", "false").lower() == "true")
    # abuse.ch (ThreatFox, URLhaus, MalwareBazaar) exige Auth-Key gratuita: https://auth.abuse.ch
    abusech_key: str = field(default_factory=lambda: _env("ABUSECH_AUTH_KEY"))
    abuseipdb_key: str = field(default_factory=lambda: _env("ABUSEIPDB_API_KEY"))
    virustotal_key: str = field(default_factory=lambda: _env("VIRUSTOTAL_API_KEY"))
    otx_key: str = field(default_factory=lambda: _env("OTX_API_KEY"))
    cache_hours: int = field(default_factory=lambda: int(_env("ATLAS_CACHE_HOURS", "12")))
    attack_bundle: Path = field(
        default_factory=lambda: Path(_env("ATLAS_ATTACK_BUNDLE", str(BASE_DIR / "data" / "attack-subset.json")))
    )
    cors_origins: list[str] = field(
        default_factory=lambda: [o for o in _env("ATLAS_CORS", "http://localhost:4200").split(",") if o]
    )


settings = Settings()
