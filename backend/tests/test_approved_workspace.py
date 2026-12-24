import pytest

from threatlens.workspace.models import SaveInvestigationRequest, UpdateInvestigationRequest
from threatlens.workspace.service import WorkspaceService
from threatlens.workspace.storage import LocalFileStorage


def test_approved_rule_survives_other_edits_and_rejects_replacement(tmp_path):
    service = WorkspaceService(LocalFileStorage(tmp_path))
    package = {
        "id": "pkg",
        "metadata": {
            "engine_version": "1",
            "source_engine_version": "1",
            "entity_type": "domain",
            "entity_value": "example.org",
            "generated_at": "2026-02-01T00:00:00Z",
        },
        "artifacts": [
            {
                "id": "rule",
                "title": "Rule",
                "language": "sigma",
                "target": {"language": "sigma"},
                "review_status": "approved",
                "content": "original",
            }
        ],
    }
    record = service.save(
        SaveInvestigationRequest.model_validate(
            {
                "title": "Example",
                "investigation_type": "domain",
                "detection_package": package,
            }
        )
    )
    change = UpdateInvestigationRequest.model_validate({"detection_package": package})
    assert service.update(record.id, change).detection_package.artifacts[0].content == "original"
    package["artifacts"][0]["content"] = "changed"
    for value in (package, None):
        with pytest.raises(ValueError, match="Approved"):
            service.update(
                record.id,
                UpdateInvestigationRequest.model_validate(
                    {
                        "detection_package": value,
                    }
                ),
            )
    assert service.get(record.id).detection_package.artifacts[0].content == "original"
