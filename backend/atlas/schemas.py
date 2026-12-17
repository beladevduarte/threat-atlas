from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Tlp = Literal["clear", "green", "amber", "amber+strict", "red"]


class LookupIn(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    force: bool = False
    sources: list[str] | None = None


class BulkIn(BaseModel):
    text: str = Field(default="", max_length=200_000)
    values: list[str] = Field(default_factory=list, max_length=100)


class ExtractIn(BaseModel):
    text: str = Field(max_length=200_000)


class IndicatorPatch(BaseModel):
    tlp: Tlp | None = None
    note: str | None = Field(default=None, max_length=5000)


class AnalystSightingIn(BaseModel):
    malicious: bool = True
    confidence: int = Field(default=80, ge=0, le=100)
    family: str = Field(default="", max_length=128)
    summary: str = Field(min_length=3, max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=20)


class CampaignIn(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=10_000)
    actor: str = Field(default="", max_length=160)
    tlp: Tlp = "amber"
    techniques: list[str] = Field(default_factory=list)


class CampaignPatch(BaseModel):
    description: str | None = Field(default=None, max_length=10_000)
    actor: str | None = Field(default=None, max_length=160)
    status: Literal["active", "dormant", "closed"] | None = None
    tlp: Tlp | None = None
    techniques: list[str] | None = None


class CampaignIndicatorsIn(BaseModel):
    values: list[str] = Field(min_length=1, max_length=200)
    enrich: bool = False


class IndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    type: str
    value: str
    defanged: str = ""
    score: float
    verdict: str
    tlp: str
    tags: list[str]
    families: list[str]
    techniques: list[str]
    first_seen: datetime
    last_seen: datetime
    enriched_at: datetime | None


class SightingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    reference: str
    observed_at: datetime
    malicious: bool
    confidence: int
    family: str
    tags: list[str]
    summary: str
    link: str
