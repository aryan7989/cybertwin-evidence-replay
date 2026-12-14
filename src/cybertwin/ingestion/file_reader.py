from pathlib import Path
from .format_detector import detect_format
from .parser import iter_records
def discover_files(p):
 if p.is_file():return [p]
 if not p.is_dir():raise FileNotFoundError(p)
 ends=(".json",".jsonl",".ndjson",".csv",".json.gz",".jsonl.gz",".ndjson.gz",".csv.gz")
 return sorted(x for x in p.rglob("*") if x.is_file() and x.name.lower().endswith(ends))
def read_file(p):
 f=detect_format(p);return f,iter_records(p,f)
