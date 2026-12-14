from cybertwin.ingestion.file_reader import read_file
from cybertwin.ingestion.parser import iter_records
from cybertwin.ingestion.ingestion_pipeline import run_ingestion
def test_invalid_json_rejected(tmp_path):
 p=tmp_path/"bad.json";p.write_text("{broken");fmt,rows=read_file(p);n,rec,error=next(iter(rows));assert fmt=="json" and rec is None and error
def test_jsonl_yields_before_consuming_file(tmp_path):
 p=tmp_path/"large.jsonl";p.write_text('{"n":1}\n'+'{"n":2}\n'*10000);it=iter_records(p,"jsonl");assert next(it)[1]=={"n":1}
def test_malformed_record_goes_to_rejected(tmp_path):
 p=tmp_path/"input";p.mkdir();(p/"x.jsonl").write_text("{bad\n");s=run_ingestion(p,tmp_path/"processed");assert s["rejected"]==1
