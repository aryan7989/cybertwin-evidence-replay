from cybertwin.normalization.validators import validate_event
def test_invalid_confidence():assert any("confidence" in x for x in validate_event({"confidence":{"model":2}}))
