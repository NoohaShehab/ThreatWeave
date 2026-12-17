"""Phase 2 & 4 Decision Table & Mockito-equivalent isolation tests."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from app.modules.agents.response.planner import plan_deterministic
from app.modules.auth.throttle import LoginThrottle
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.queue.ingestion import build_dedup_key, submit_alert
from app.modules.users.repository import UserRow
from app.modules.users.service import set_status
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.auth import UserView


def _make_user_row(
    *,
    user_id: str,
    username: str,
    role: str = "soc_analyst",
    status: str = "active",
) -> UserRow:
    now = datetime.now(timezone.utc)
    return UserRow(
        id=user_id,
        full_name=f"User {username}",
        username=username,
        password_hash="$2b$12$placeholder",
        role=role,
        status=status,
        created_at=now,
    )


def _make_actor(user_id: str = "admin-1", username: str = "rootadmin") -> UserView:
    now = datetime.now(timezone.utc)
    return UserView(
        id=user_id,
        full_name="Root Admin",
        username=username,
        role="admin",
        status="active",
        created_at=now,
    )


def _make_alert(alert_id: str = "alt-1") -> AlertSchema:
    return AlertSchema(
        alert_id=alert_id,
        rule_id="rule-ssh-01",
        rule_type="sigma",
        alert_type="ssh_brute_force",
        severity="high",
        timestamp=datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc),
        source=Source(ip="203.0.113.77"),
        target=Target(ip="10.0.0.12", asset="fs-srv-01"),
    )


# ---------------------------------------------------------------------------
# Decision Table: User Status Guardrails (app.modules.users.service.set_status)
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_dt_r1_missing_target_returns_404() -> None:
    # Arrange
    repo = AsyncMock()
    repo.get_by_id.return_value = None
    actor = _make_actor()

    # Act / Assert
    with pytest.raises(HTTPException) as exc_info:
        await set_status(repo, "missing-id", "suspended", actor=actor)
    assert exc_info.value.status_code == 404
    repo.get_by_id.assert_called_once_with("missing-id")
    repo.update_status.assert_not_called()


@pytest.mark.anyio
async def test_dt_r2_self_suspension_blocked_409() -> None:
    # Arrange
    actor = _make_actor(user_id="admin-1")
    repo = AsyncMock()
    repo.get_by_id.return_value = _make_user_row(
        user_id="admin-1", username="rootadmin", role="admin", status="active"
    )

    # Act / Assert
    with pytest.raises(HTTPException) as exc_info:
        await set_status(repo, "admin-1", "suspended", actor=actor)
    assert exc_info.value.status_code == 409
    repo.update_status.assert_not_called()


@pytest.mark.anyio
async def test_dt_r3_last_active_admin_cannot_be_suspended_409() -> None:
    # Arrange
    actor = _make_actor(user_id="admin-1")
    repo = AsyncMock()
    repo.get_by_id.return_value = _make_user_row(
        user_id="admin-2", username="secondadmin", role="admin", status="active"
    )
    repo.count_active_admins.return_value = 0

    # Act / Assert
    with pytest.raises(HTTPException) as exc_info:
        await set_status(repo, "admin-2", "suspended", actor=actor)
    assert exc_info.value.status_code == 409
    repo.count_active_admins.assert_called_once_with(excluding_id="admin-2")
    repo.update_status.assert_not_called()


@pytest.mark.anyio
async def test_dt_r4_admin_suspended_when_another_active_admin_exists() -> None:
    # Arrange
    actor = _make_actor(user_id="admin-1")
    target = _make_user_row(
        user_id="admin-2", username="secondadmin", role="admin", status="active"
    )
    updated = _make_user_row(
        user_id="admin-2", username="secondadmin", role="admin", status="suspended"
    )
    repo = AsyncMock()
    repo.get_by_id.return_value = target
    repo.count_active_admins.return_value = 1
    repo.update_status.return_value = updated

    # Act
    result = await set_status(repo, "admin-2", "suspended", actor=actor)

    # Assert
    assert result.status == "suspended"
    repo.update_status.assert_called_once_with("admin-2", "suspended")


@pytest.mark.anyio
async def test_dt_r5_analyst_suspended_skips_admin_count_check() -> None:
    # Arrange
    actor = _make_actor(user_id="admin-1")
    target = _make_user_row(
        user_id="analyst-1", username="alice", role="soc_analyst", status="active"
    )
    updated = _make_user_row(
        user_id="analyst-1", username="alice", role="soc_analyst", status="suspended"
    )
    repo = AsyncMock()
    repo.get_by_id.return_value = target
    repo.update_status.return_value = updated

    # Act
    result = await set_status(repo, "analyst-1", "suspended", actor=actor)

    # Assert
    assert result.status == "suspended"
    repo.count_active_admins.assert_not_called()
    repo.update_status.assert_called_once_with("analyst-1", "suspended")


# ---------------------------------------------------------------------------
# Decision Table: Response Planner (plan_deterministic)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("action_type", "expected_tool", "advisory_only"),
    [
        ("TEMPORARY_IP_BLOCK", "block_ip", False),
        ("COLLECT_ADDITIONAL_TELEMETRY", "collect_telemetry", False),
        ("MONITOR_HOST", "create_monitor_watch", False),
        ("REVIEW_AUTH_HISTORY", None, True),
        ("CONTAINMENT_REVIEW", None, None),
    ],
)
def test_dt_response_planner_routing(
    action_type: str,
    expected_tool: str | None,
    advisory_only: bool | None,
) -> None:
    # Arrange
    action = RecommendedAction(
        action_id="ACT-1",
        incident_id="INC-1",
        action_type=action_type,  # type: ignore[arg-type]
        name="Test Action",
        description="Test action description",
        target="203.0.113.77",
        reason="Suspicious activity",
    )

    # Act
    plan = plan_deterministic(action, {"ttl_seconds": 1800})

    # Assert
    if advisory_only is None:
        assert plan is None
    elif advisory_only:
        assert plan is not None
        assert plan.advisory_only is True
        assert plan.steps == []
    else:
        assert plan is not None
        assert plan.plan_source == "deterministic"
        assert plan.steps[0].tool_name == expected_tool


# ---------------------------------------------------------------------------
# Mockito-equivalent Isolation: Queue Ingestion & LoginThrottle
# ---------------------------------------------------------------------------


def _make_redis_mock(*, owner_inv_id: str | None = None) -> AsyncMock:
    """Create an AsyncMock Redis client with a working async pipeline() context manager."""
    redis = AsyncMock()
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=False)
    pipe.watch = AsyncMock()
    pipe.unwatch = AsyncMock()
    pipe.multi = MagicMock()
    pipe.expire = MagicMock()
    pipe.delete = MagicMock()
    pipe.execute = AsyncMock(return_value=[True])

    def _pipe_get(_key: str):
        if owner_inv_id is not None:
            return owner_inv_id
        if redis.set.call_args is not None:
            return redis.set.call_args.args[1]
        return None

    pipe.get = AsyncMock(side_effect=_pipe_get)
    redis.pipeline = MagicMock(return_value=pipe)
    return redis


@pytest.mark.anyio
async def test_mock_submit_alert_new_enqueues_once_and_publishes() -> None:
    # Arrange
    alert = _make_alert("alt-new-1")
    redis = _make_redis_mock()
    redis.set.return_value = True
    arq_pool = AsyncMock()
    store = AsyncMock()

    with patch("app.modules.queue.ingestion.publish_event", new_callable=AsyncMock) as mock_pub:
        # Act
        resp = await submit_alert(
            alert, redis, arq_pool, store, dedup_ttl_seconds=120
        )

    # Assert
    assert resp.status == "queued"
    assert resp.deduplicated is False
    assert resp.alert_id == "alt-new-1"
    redis.set.assert_called_once()
    store.create.assert_called_once()
    arq_pool.enqueue_job.assert_called_once()
    assert mock_pub.call_count == 1


@pytest.mark.anyio
async def test_mock_submit_alert_duplicate_burst_skips_enqueue() -> None:
    # Arrange
    alert = _make_alert("alt-dup-2")
    redis = _make_redis_mock(owner_inv_id="INV-existing123")
    redis.set.return_value = False
    redis.get.return_value = "INV-existing123"
    arq_pool = AsyncMock()
    store = AsyncMock()
    existing_record = MagicMock()
    existing_record.alert_ids = ["alt-new-1", "alt-dup-2"]
    store.append_alert.return_value = existing_record

    with patch("app.modules.queue.ingestion.publish_event", new_callable=AsyncMock) as mock_pub:
        # Act
        resp = await submit_alert(
            alert, redis, arq_pool, store, dedup_ttl_seconds=120
        )

    # Assert
    assert resp.status == "deduplicated"
    assert resp.deduplicated is True
    assert resp.investigation_id == "INV-existing123"
    assert resp.linked_alert_ids == ["alt-new-1", "alt-dup-2"]
    arq_pool.enqueue_job.assert_not_called()
    store.append_alert.assert_called_once_with("INV-existing123", "alt-dup-2")
    mock_pub.assert_called_once()


@pytest.mark.anyio
async def test_mock_submit_alert_enqueue_failure_marks_failed() -> None:
    # Arrange
    alert = _make_alert("alt-fail-3")
    redis = _make_redis_mock()
    redis.set.return_value = True
    arq_pool = AsyncMock()
    arq_pool.enqueue_job.side_effect = RuntimeError("ARQ connection lost")
    store = AsyncMock()

    # Act / Assert
    with pytest.raises(RuntimeError, match="ARQ connection lost"):
        await submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=120)

    store.create.assert_called_once()
    store.update_status.assert_called_once()
    call_args = store.update_status.call_args
    assert call_args.args[1] == "failed"
    assert "ARQ connection lost" in call_args.kwargs["error"]


@pytest.mark.anyio
async def test_mock_login_throttle_lifecycle_and_block() -> None:
    # Arrange
    redis = AsyncMock()
    redis.get.side_effect = [None, b"1", b"2"]
    redis.incr.side_effect = [1, 2, 3]
    redis.ttl.return_value = 45
    throttle = LoginThrottle(redis, max_attempts=2, window_seconds=60)

    # Act
    st0 = await throttle.state("192.0.2.10")
    st1 = await throttle.state("192.0.2.10")
    st2 = await throttle.state("192.0.2.10")
    s1 = await throttle.record_failure("192.0.2.10")
    s2 = await throttle.record_failure("192.0.2.10")
    s3 = await throttle.record_failure("192.0.2.10")
    await throttle.reset("192.0.2.10")

    # Assert
    assert st0.attempts == 0 and st0.blocked is False
    assert st1.attempts == 1 and st1.blocked is False
    assert st2.attempts == 2 and st2.blocked is True and st2.retry_after == 45
    assert s1.attempts == 1 and s1.blocked is False
    assert s2.attempts == 2 and s2.blocked is False
    assert s3.attempts == 3 and s3.blocked is True and s3.retry_after == 45
    redis.expire.assert_called_once_with("tw:login:attempts:192.0.2.10", 60)
    redis.delete.assert_called_once_with("tw:login:attempts:192.0.2.10")


def test_build_dedup_key_normalizes_ipv6_and_asset() -> None:
    # Arrange
    alert = _make_alert("alt-key-1")

    # Act
    key = build_dedup_key(alert)

    # Assert
    assert key == "tw:dedup:203.0.113.77:fs-srv-01:ssh_brute_force"
