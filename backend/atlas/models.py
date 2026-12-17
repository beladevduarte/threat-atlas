from datetime import datetime

from sqlalchemy import JSON, Column, DateTime, Float, ForeignKey, Integer, String, Table, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from atlas.db import Base, utcnow

campaign_indicators = Table(
    "campaign_indicators",
    Base.metadata,
    Column("campaign_id", ForeignKey("campaigns.id", ondelete="CASCADE"), primary_key=True),
    Column("indicator_id", ForeignKey("indicators.id", ondelete="CASCADE"), primary_key=True),
)


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("type", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    type: Mapped[str] = mapped_column(String(16), index=True)
    value: Mapped[str] = mapped_column(String(2048), index=True)
    score: Mapped[float] = mapped_column(Float, default=0)
    verdict: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    tlp: Mapped[str] = mapped_column(String(16), default="clear")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    families: Mapped[list] = mapped_column(JSON, default=list)
    techniques: Mapped[list] = mapped_column(JSON, default=list)
    score_breakdown: Mapped[list] = mapped_column(JSON, default=list)
    note: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    sightings: Mapped[list["Sighting"]] = relationship(
        back_populates="indicator", cascade="all, delete-orphan", order_by="Sighting.observed_at"
    )
    campaigns: Mapped[list["Campaign"]] = relationship(secondary=campaign_indicators, back_populates="indicators")


class Sighting(Base):
    """O que uma fonte disse sobre o indicador, e quando."""

    __tablename__ = "sightings"
    __table_args__ = (UniqueConstraint("indicator_id", "source", "reference"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(32))
    reference: Mapped[str] = mapped_column(String(256), default="")
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    malicious: Mapped[bool] = mapped_column(default=True)
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    family: Mapped[str] = mapped_column(String(128), default="")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    summary: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(String(512), default="")

    indicator: Mapped[Indicator] = relationship(back_populates="sightings")


class Relation(Base):
    """Aresta do grafo: domínio resolve para IP, URL hospedada em domínio, hash baixado de URL..."""

    __tablename__ = "relations"
    __table_args__ = (UniqueConstraint("src_id", "dst_id", "kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    dst_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(32), default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Campaign(Base):
    __tablename__ = "campaigns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str] = mapped_column(String(160), default="")
    status: Mapped[str] = mapped_column(String(16), default="active")
    tlp: Mapped[str] = mapped_column(String(16), default="amber")
    techniques: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    indicators: Mapped[list[Indicator]] = relationship(secondary=campaign_indicators, back_populates="campaigns")


class LookupCache(Base):
    """Resposta bruta de cada fonte, para não gastar a cota das APIs repetindo consulta."""

    __tablename__ = "lookup_cache"
    __table_args__ = (UniqueConstraint("source", "ioc_type", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(32))
    ioc_type: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(2048))
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
