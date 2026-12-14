import gzip
from cybertwin.ingestion.file_reader import read_file
def test_formats(tmp_path):
 p=tmp_path/"a.jsonl.gz"
 with gzip.open(p,"wt") as f:f.write('{"x":1}\n')
 assert list(read_file(p)[1])[0][1]=={"x":1}
 q=tmp_path/"a.json";q.write_text('[{"x":1}]');assert list(read_file(q)[1])[0][1]=={"x":1}
 c=tmp_path/"a.csv";c.write_text("a\n1\n");assert list(read_file(c)[1])[0][1]=={"a":"1"}
