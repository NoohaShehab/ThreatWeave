"""Schema bootstrap and verification tests (no live database required)."""

from __future__ import annotations

import asyncio
import re

import pytest

from app.core import db as db_module


class FakeConnection:
    def __init__(self) -> None:
        self.executed: list[str] = []
        self.fetched: list[str] = []

    async def execute(self, query: str, *args: object) -> str:
        self.executed.append(query)
        return "OK"

    async def fetch(self, query: str, *args: object) -> list[dict[str, str]]:
        self.fetched.append(query)
        if "information_schema.columns" in query:
            return [
                {
                    "table_name": table,
                    "column_name": column,
                    "is_nullable": (
                        "NO"
                        if column in db_module.EXPECTED_NOT_NULL.get(table, set())
                        else "YES"
                    ),
                }
                for table, columns in db_module.EXPECTED_COLUMNS.items()
                for column in columns
            ]
        if "pg_indexes" in query:
            return [
                {"indexname": index} for index in db_module.EXPECTED_INDEXES
            ]
        if "pg_constraint" in query:
            return [
                {"table_name": table, "contype": code}
                for table, expected in db_module.EXPECTED_CONSTRAINTS.items()
                for code, minimum in expected.items()
                for _ in range(minimum)
            ]
        return []


class FakeAcquire:
    def __init__(self, connection: FakeConnection) -> None:
        self._connection = connection

    async def __aenter__(self) -> FakeConnection:
        return self._connection

    async def __aexit__(self, *args: object) -> None:
        return None


class FakePool:
    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    def acquire(self) -> FakeAcquire:
        return FakeAcquire(self.connection)


def _run(coro):
    return asyncio.run(coro)


def test_schema_file_is_idempotent_and_asyncpg_safe() -> None:
    script = db_module.SCHEMA_PATH.read_text(encoding="utf-8")

    assert script.count("CREATE TABLE IF NOT EXISTS") == len(
        db_module.EXPECTED_COLUMNS
    )
    assert script.count("CREATE INDEX IF NOT EXISTS") == len(
        db_module.EXPECTED_INDEXES
    )
    assert "\\gexec" not in script
    assert "CREATE DATABASE" not in script


def test_apply_schema_executes_script_twice_without_error() -> None:
    connection = FakeConnection()
    pool = FakePool(connection)

    _run(db_module.apply_schema(pool))
    _run(db_module.apply_schema(pool))

    assert len(connection.executed) == 2
    assert connection.executed[0] == connection.executed[1]


def test_verify_schema_accepts_expected_shape() -> None:
    _run(db_module.verify_schema(FakePool(FakeConnection())))


def test_verify_schema_reports_missing_constraints() -> None:
    class MissingConstraintConnection(FakeConnection):
        async def fetch(self, query: str, *args: object):
            if "pg_constraint" in query:
                return []
            return await super().fetch(query, *args)

    with pytest.raises(RuntimeError) as excinfo:
        _run(db_module.verify_schema(FakePool(MissingConstraintConnection())))

    message = str(excinfo.value)
    assert "users missing primary key constraints" in message
    assert "investigations missing foreign key constraints" in message
    assert "reports missing check constraints" in message


def test_verify_schema_reports_missing_not_null() -> None:
    class NullableColumnConnection(FakeConnection):
        async def fetch(self, query: str, *args: object):
            if "information_schema.columns" in query:
                return [
                    {
                        "table_name": "users",
                        "column_name": "id",
                        "is_nullable": "YES",
                    }
                ]
            return await super().fetch(query, *args)

    with pytest.raises(RuntimeError) as excinfo:
        _run(db_module.verify_schema(FakePool(NullableColumnConnection())))

    assert "users missing NOT NULL on" in str(excinfo.value)


def test_verify_schema_reports_missing_table_and_column() -> None:
    class MissingTableConnection(FakeConnection):
        async def fetch(self, query: str, *args: object):
            if "information_schema.columns" in query:
                return [
                    {"table_name": "users", "column_name": "id"},
                ]
            return []

    with pytest.raises(RuntimeError) as excinfo:
        _run(db_module.verify_schema(FakePool(MissingTableConnection())))

    message = str(excinfo.value)
    assert "missing table: alerts" in message
    assert "users missing columns" in message


def test_schema_columns_match_data_model() -> None:
    script = db_module.SCHEMA_PATH.read_text(encoding="utf-8")
    for table, columns in db_module.EXPECTED_COLUMNS.items():
        block = script.split(f"CREATE TABLE IF NOT EXISTS {table} (", 1)[1]
        block = block.split(");", 1)[0]
        for column in columns:
            assert re.search(rf"^\s*{column}\s", block, re.MULTILINE), (
                f"{table}.{column} missing from CREATE_DB.sql"
            )
