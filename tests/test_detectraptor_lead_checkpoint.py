"""DetectRaptor checkpoints retain a lead's ref and saved-item link only."""

import json

from vraptor.analyze import coordinator


def test_all_detectraptor_checkpoint_copies_reduce_lead_evidence(tmp_path):
    item_id = "a" * 64
    row = {
        "ref": "S0001-R1", "candidate_id": "A0001:F1", "summary": "Review the event.",
        "source": {
            "flagged_item_id": item_id, "hostname": "private-host",
            "native_scope_fields": {"TimeCreated": "private-time", "Computer": "private-host"},
        },
        "fields": {"Detection": "Rule", "OccurrenceCount": 2, "Command": "private-payload", "Computer": "private-host"},
        "_full_fields": {"EventData": "private-full-event"},
        "native_scope_fields": {"Computer": "private-host"},
    }
    review = {"investigative_leads": [row]}
    state = {
        "detectraptor_stack": {},
        "checkpoint": {"result": review, "accepted_result": review},
        "partial_candidates": {"accepted_result": review},
        "detectraptor_recovery": {"partitions": [
            {"status": "completed", "result": review},
            {"status": "failed", "initial_result": review},
        ]},
    }
    path = tmp_path / coordinator.STATE_FILENAME
    coordinator.write_state(path, state)
    content = path.read_text()
    for raw in ("private-host", "private-time", "private-payload", "private-full-event", "native_scope_fields"):
        assert raw not in content
    saved = json.loads(content)
    completed, failed = saved["detectraptor_recovery"]["partitions"]
    for result in (
        saved["checkpoint"]["result"], saved["checkpoint"]["accepted_result"],
        saved["partial_candidates"]["accepted_result"], completed["result"], failed["initial_result"],
    ):
        assert result["investigative_leads"] == [{
            "ref": "S0001-R1", "candidate_id": "A0001:F1", "summary": "Review the event.",
            "source": {"flagged_item_id": item_id}, "fields": {"Detection": "Rule", "OccurrenceCount": "2"},
        }]
    assert row["fields"]["Command"] == "private-payload"
