import os
from dataclasses import replace
from datetime import datetime

import pytest

from atlas.attack import Attack
from atlas.config import Settings
from atlas.db import Base, Database

NOW = datetime(2026, 12, 15, 12, 0, 0)


# O CI repete a suíte no PostgreSQL: limite de coluna, byte nulo e busca sem caixa só aparecem lá.
DATABASE_URL = os.getenv("ATLAS_TEST_DATABASE_URL", "sqlite://")


@pytest.fixture(autouse=True)
def empty_database():
    if DATABASE_URL != "sqlite://":
        database = Database(DATABASE_URL)
        database.create_all()
        Base.metadata.drop_all(database.engine)
        database.engine.dispose()


@pytest.fixture
def settings():
    return replace(Settings(), database_url=DATABASE_URL, offline=True, api_key="", cache_hours=12)


@pytest.fixture
def attack(settings):
    return Attack.load(settings.attack_bundle)


@pytest.fixture
def db(settings):
    database = Database(settings.database_url)
    database.create_all()
    with database.SessionLocal() as session:
        yield session
