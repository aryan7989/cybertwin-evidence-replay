import json
def write_report(s,j,t):
 j.write_text(json.dumps(s,indent=2),encoding="utf-8");keys=("dataset","input","files_total","files_processed","records_read","normalized","needs_review","rejected","duplicate_candidates","duration_seconds");t.write_text("CyberTwin ingestion report\n"+"\n".join(f"{k}: {s.get(k)}" for k in keys)+"\n",encoding="utf-8")
