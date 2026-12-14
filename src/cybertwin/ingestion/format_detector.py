from pathlib import Path
import gzip
def detect_format(p):
 n=p.name.lower();z=n.endswith(".gz");s=Path(n[:-3] if z else n).suffix
 if s==".csv":return "csv"
 if s in {".jsonl",".ndjson"}:return "jsonl"
 if s==".json":return "json"
 raise ValueError(f"Unsupported input format: {p.name}")
