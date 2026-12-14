from cybertwin.state import InvestigationState


def _state():
    return InvestigationState({"prior-process"}, {("PROCESS", "OPEN", "FILE"): 2}, 2, [])


def test_state_has_all_nine_components_and_independent_unknown_confidence():
    snapshot = _state().snapshot()
    assert all(key in snapshot for key in "A E R P T H C V U".split())
    assert snapshot["C"] == {
        "c_ev": None,
        "c_er": None,
        "c_co": None,
        "c_mo": None,
        "c_si": None,
    }


def test_observation_transition_preserves_observation_and_model_origins():
    state = _state()
    row = {"event_uuid": "event-1", "src_node": "prior-process", "operation": "WRITE",
           "dst_node": "new-file", "timestamp_rec": 123, "source_ref": "day.parquet#event_uuid=event-1",
           "source_sha256": "abc"}
    transition = state.apply_observation(row, "PROCESS", "FILE", {
        "method": "baseline", "rank": 1, "score": 9.5, "calibrated_probability": None,
    })
    assert transition["evidence"]["data_origin"] == "OBSERVED"
    assert transition["model_assessment"]["data_origin"] == "DERIVED"
    assert transition["prior"]["version"] == 0
    assert transition["resulting"]["version"] == 1
    assert transition["resulting"]["state"]["E"]["evidence_count"] == 3
    assert transition["resulting"]["state"]["A"]["entity_count"] == 2
    assert transition["resulting"]["state"]["R"]["relationship_count"] == 3
    assert transition["resulting"]["confidence"] == {key: None for key in state.confidence}
    assert "ground_truth" not in str(transition).lower()


def test_transition_is_deterministic_for_same_ordered_evidence():
    row = {"event_uuid": "event-1", "src_node": "prior-process", "operation": "READ",
           "dst_node": "new-file", "timestamp_rec": 123}
    left = _state().apply_observation(row, "PROCESS", "FILE")
    right = _state().apply_observation(row, "PROCESS", "FILE")
    assert left["resulting"]["state_hash_sha256"] == right["resulting"]["state_hash_sha256"]
