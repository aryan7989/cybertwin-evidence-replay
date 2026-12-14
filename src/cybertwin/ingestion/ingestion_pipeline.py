import hashlib,json,logging,time
from .file_reader import discover_files,read_file
from .source_registry import GenericAdapter
from ..evidence.evidence_registry import source_id,evidence_id
from ..evidence.integrity import sha256_file
from ..normalization.event_normalizer import normalize_event
from ..reporting.ingestion_report import write_report
log=logging.getLogger(__name__)
def run_ingestion(input_path,output_path,dataset="generic",config_path=None,batch_size=1000):
 if batch_size<1:raise ValueError("batch-size must be positive")
 cfg={}
 if config_path:
  import yaml;cfg=yaml.safe_load(config_path.read_text()) or {}
 adapter=GenericAdapter(cfg.get("field_mappings",{}));start=time.monotonic();files=discover_files(input_path);output_path.mkdir(parents=True,exist_ok=True)
 root=output_path.parent;rej=root/"rejected";rej.mkdir(parents=True,exist_ok=True);man=root/"manifests";man.mkdir(parents=True,exist_ok=True)
 s={"dataset":dataset,"input":str(input_path),"output":str(output_path),"files_total":len(files),"files_processed":0,"records_read":0,"normalized":0,"needs_review":0,"rejected":0,"duplicate_candidates":0,"files":[]};manifest=[];seen=set()
 for p in files:
  try:fmt,records=read_file(p);digest=sha256_file(p)
  except Exception:log.exception("Cannot read %s",p);s["rejected"]+=1;continue
  try:file_ref=p.relative_to(input_path).as_posix() if input_path.is_dir() else p.name
  except ValueError:file_ref=p.name
  src=source_id(file_ref);manifest.append({"source_id":src,"source_file":file_ref,"path":str(p),"sha256":digest,"integrity_status":"UNVERIFIED"})
  good=output_path/(file_ref+".normalized.jsonl");bad=rej/(file_ref+".rejected.jsonl");good.parent.mkdir(parents=True,exist_ok=True);bad.parent.mkdir(parents=True,exist_ok=True);n=0
  with good.open("w",encoding="utf-8") as out,bad.open("w",encoding="utf-8") as err:
   for num,raw,error in records:
    n+=1;s["records_read"]+=1
    if error:err.write(json.dumps({"source_file":file_ref,"record_number":num,"error":error})+"\n");s["rejected"]+=1;continue
    e=normalize_event(raw,adapter.map_record(raw),file_ref,num,src,evidence_id(src,num),digest);k=hashlib.sha256(json.dumps(raw,sort_keys=True,default=str).encode()).hexdigest();e["duplicate_candidate"]=k in seen
    if k in seen:s["duplicate_candidates"]+=1
    seen.add(k);out.write(json.dumps(e)+"\n");s[e["normalization_status"].lower()]+=1
  s["files_processed"]+=1;s["files"].append({"source_file":file_ref,"format":fmt,"records_read":n,"normalized_output":str(good),"rejected_output":str(bad)});log.info("Processed %s (%d)",file_ref,n)
 s["duration_seconds"]=round(time.monotonic()-start,3);mp=man/"evidence_manifest.json";mp.write_text(json.dumps(manifest,indent=2));s["manifest_path"]=str(mp);write_report(s,output_path/"ingestion_summary.json",output_path/"ingestion_report.txt");return s

