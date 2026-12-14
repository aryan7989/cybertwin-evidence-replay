from cybertwin.normalization.event_normalizer import normalize_event
def test_preservation():
 r={"ts":"x"};m={"event_type":"X","timestamp":"2026-11-20T10:00:00Z","subject_id":"p","object_id":"f","relation":"READ"};e=normalize_event(r,m,"a",1,"s","e","h")
 assert e["raw_record"]==r and e["evidence"]["raw_record_reference"]=="a#record=1" and e["normalization_status"]=="NORMALIZED"
def test_review():assert normalize_event({},{},"a",1,"s","e","h")["normalization_status"]=="NEEDS_REVIEW"
