"""Initial administrator seeding tests."""

from __future__ import annotations

import asyncio

import pytest

from app.core.config import Settings
from app.modules.auth.security import verify_password
from app.modules.users.service import seed_initial_admin
from tests.fakes import FakeUserRepository


def _settings(**overrides: str) -> Settings:
    values = {
        "admin_username": "admin",
        "admin_password": "admin-password",
        "admin_full_name": "SOC Administrator",
    }
    values.update(overrides)
    return Settings(**values)


def _run(coro):
    return asyncio.run(coro)


def test_first_run_seeds_the_administrator() -> None:
    repo = FakeUserRepository()

    created = _run(seed_initial_admin(repo, _settings()))

    assert created is True
    row = _run(repo.get_by_username("admin"))
    assert row is not None
    assert row.role == "admin"
    assert row.full_name == "SOC Administrator"
    assert row.status == "active"
    assert verify_password("admin-password", row.password_hash)


def test_second_run_does_not_duplicate() -> None:
    repo = FakeUserRepository()

    first = _run(seed_initial_admin(repo, _settings()))
    second = _run(seed_initial_admin(repo, _settings()))

    assert first is True
    assert second is False
    assert len(repo.users) == 1


def test_existing_password_is_never_overwritten() -> None:
    repo = FakeUserRepository()
    original = repo.add_user("admin", role="admin", password="original-password")

    created = _run(seed_initial_admin(repo, _settings()))

    row = repo.users[original.id]
    assert created is False
    assert row.password_hash == original.password_hash
    assert verify_password("original-password", row.password_hash)
    assert not verify_password("admin-password", row.password_hash)


@pytest.mark.parametrize(
    "overrides, missing",
    [
        ({"admin_username": "  "}, "ADMIN_USERNAME"),
        ({"admin_password": ""}, "ADMIN_PASSWORD"),
        ({"admin_full_name": ""}, "ADMIN_FULL_NAME"),
    ],
)
def test_missing_variables_fail_fast(overrides: dict[str, str], missing: str) -> None:
    repo = FakeUserRepository()

    with pytest.raises(RuntimeError) as excinfo:
        _run(seed_initial_admin(repo, _settings(**overrides)))

    assert missing in str(excinfo.value)
    assert repo.users == {}


def test_short_password_fails_fast() -> None:
    repo = FakeUserRepository()

    with pytest.raises(RuntimeError) as excinfo:
        _run(seed_initial_admin(repo, _settings(admin_password="short")))

    assert "at least 8 characters" in str(excinfo.value)
    assert repo.users == {}
