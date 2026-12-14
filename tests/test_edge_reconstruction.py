import pytest
from cybertwin.models.edge_reconstruction import EdgeSurprisalModel

def test_fit_and_score_unseen_operation():
    types=lambda value: "PROCESS" if value.startswith("p") else "FILE"
    model=EdgeSurprisalModel().fit([
        {"src_node":"p1","operation":"READ","dst_node":"f1"},
        {"src_node":"p2","operation":"READ","dst_node":"f2"},
        {"src_node":"p1","operation":"READ","dst_node":"f2"},
    ],types)
    common=model.score({"src_node":"p1","operation":"READ","dst_node":"f1"},types)
    rare=model.score({"src_node":"p9","operation":"DELETE","dst_node":"f9"},types)
    assert rare["score"]>common["score"]
    assert rare["novel_endpoints"]==2

def test_requires_training_and_positive_smoothing():
    with pytest.raises(ValueError): EdgeSurprisalModel(alpha=0)
    with pytest.raises(ValueError): EdgeSurprisalModel().fit([],lambda _: "UNKNOWN")
