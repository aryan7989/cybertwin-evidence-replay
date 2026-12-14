import json
from cybertwin.ingestion.ingestion_pipeline import run_ingestion
from cybertwin.evidence.integrity import sha256_file
def test_pipeline(tmp_path):
 i=tmp_path/"in";i.mkdir();p=i/"e.jsonl";row='{"event_type":"X","timestamp":"2026-11-20T10:00:00Z","subject":{"id":"p"},"object":{"id":"f"},"relation":"READ"}';p.write_text(row+"\n"+row+"\n");o=tmp_path/"processed";s=run_ingestion(i,o)
 assert s["records_read"]==2 and s["duplicate_candidates"]==1
 e=json.loads((o/"e.jsonl.normalized.jsonl").read_text().splitlines()[0]);assert e["evidence"]["raw_file_sha256"]==sha256_file(p)
 assert (tmp_path/"manifests/evidence_manifest.json").exists() and (o/"ingestion_report.txt").exists()
def test_empty(tmp_path):
 i=tmp_path/"empty";i.mkdir();assert run_ingestion(i,tmp_path/"out")["records_read"]==0
