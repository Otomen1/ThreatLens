from datetime import UTC, datetime

from threatlens.api.routes.backup import BackupBundle, _digest, _errors
from threatlens.api.routes.backup import test_backup as verify_backup


def test_backup_digest_is_stable_and_valid() -> None:
    bundle = BackupBundle(exported_at=datetime(2026, 1, 1, tzinfo=UTC), schema_version=1)
    signed = bundle.model_copy(update={"digest": _digest(bundle)})
    assert _errors(signed) == []
    assert _digest(signed) == signed.digest


def test_backup_integrity_detects_tampering() -> None:
    bundle = BackupBundle(
        exported_at=datetime(2026, 1, 1, tzinfo=UTC), digest="bad", schema_version=1
    )
    assert _errors(bundle) == ["Backup integrity check failed."]


def test_backup_test_performs_isolated_round_trip() -> None:
    bundle = BackupBundle(exported_at=datetime(2026, 1, 1, tzinfo=UTC), schema_version=1)
    signed = bundle.model_copy(update={"digest": _digest(bundle)})
    result = verify_backup(signed)
    assert result.valid
    assert result.digest_verified
    assert result.round_trip_verified


def test_restore_preview_uses_merge_counts_without_writing(tmp_path) -> None:
    from unittest.mock import Mock

    from threatlens.api.routes.backup import validate_backup
    from threatlens.workspace.models import SaveInvestigationRequest
    from threatlens.workspace.service import WorkspaceService
    from threatlens.workspace.storage import LocalFileStorage

    ws = WorkspaceService(LocalFileStorage(tmp_path))
    request = SaveInvestigationRequest.model_validate(
        {"title": "Test", "investigation_type": "domain"}
    )
    first, second, third = (ws.save(request) for _ in range(3))
    ws.delete(third.id)
    newer = first.model_copy(update={"updated_at": datetime(2040, 1, 1, tzinfo=UTC)})
    bundle = BackupBundle(
        schema_version=1, exported_at=datetime.now(UTC), investigations=[newer, second, third]
    )
    signed = bundle.model_copy(update={"digest": _digest(bundle)})
    cases = Mock()
    cases.snapshot.return_value = []
    preview = validate_backup(signed, ws, cases)
    assert (preview.added, preview.updated, preview.kept) == (1, 1, 1)
    assert preview.conflicts == 2 and preview.legacy_confirmation_required
    assert ws.get(first.id) == first and len(ws.snapshot()) == 2


def test_pre_usage_backup_still_verifies_without_ignoring_new_data(tmp_path):
    from threatlens.providers import AggregatedResult
    from threatlens.reasoning import reason
    from threatlens.search import detect
    from threatlens.workspace.models import InvestigationSnapshot, SaveInvestigationRequest
    from threatlens.workspace.service import WorkspaceService
    from threatlens.workspace.storage import LocalFileStorage

    entity = detect("example.org")
    empty = AggregatedResult(entity_type=entity.type, entity_value=entity.value)
    snapshot = InvestigationSnapshot(
        entity=entity,
        threat_intelligence=empty,
        knowledge=empty,
        investigation_summary=reason(entity, empty, empty),
    )
    record = WorkspaceService(LocalFileStorage(tmp_path)).save(
        SaveInvestigationRequest(
            title="Test", investigation_type=entity.type, investigation_snapshot=snapshot
        )
    )
    bundle = BackupBundle(exported_at=datetime.now(UTC), schema_version=1, investigations=[record])
    bundle.digest = _digest(bundle, legacy_usage=True)
    assert verify_backup(bundle).valid
    snapshot.new_requests = 5
    assert not verify_backup(bundle).valid
