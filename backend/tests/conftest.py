from dataclasses import replace
from datetime import datetime

import pytest

from atlas.attack import Attack
from atlas.config import Settings
from atlas.db import Database

NOW = datetime(2026, 12, 15, 12, 0, 0)


@pytest.fixture
def settings():
    return replace(Settings(), database_url="sqlite://", offline=True, api_key="", cache_hours=12)


@pytest.fixture
def attack(settings):
    return Attack.load(settings.attack_bundle)


@pytest.fixture
def db(settings):
    database = Database(settings.database_url)
    database.create_all()
    with database.SessionLocal() as session:
        yield session
