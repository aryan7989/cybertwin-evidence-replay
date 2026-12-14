import hashlib,json
from datetime import datetime,timezone
from .. import __version__
from .timestamp_normalizer import normalize_timestamp
from .validators import validate_event
def normalize_event(raw,m,filename,num,src,evid,digest):
 ts0=m.get("timestamp");ts,err=normalize_timestamp(ts0)
 def ent(p):
  i=m.get(p+"_id");return {"entity_id":i,"entity_type":m.get(p+"_type") or ("UNKNOWN" if i else None)}
 eid=hashlib.sha256((evid+json.dumps(raw,sort_keys=True,default=str)).encode()).hexdigest()[:24].upper()
 e={"event_id":"EVT_"+eid,"event_type":m.get("event_type"),"subject":ent("subject"),"object":ent("object"),"relation":m.get("relation"),"timestamp":ts,"raw_timestamp":ts0,"source":{"source_id":src,"source_file":filename,"record_number":num},"asset":{"asset_id":m.get("host_id"),"hostname":m.get("hostname")},"evidence":{"evidence_id":evid,"raw_record_reference":f"{filename}#record={num}","raw_file_sha256":digest,"integrity_status":"UNVERIFIED"},"confidence":{"evidence_quality":None,"entity_resolution":None,"correlation":None,"model":None,"simulation":None},"data_origin":"OBSERVED","parser_version":__version__,"normalization_status":"NORMALIZED","validation_errors":[err] if err else [],"raw_record":raw,"processing_timestamp":datetime.now(timezone.utc).isoformat()}
 e["validation_errors"]=validate_event(e)
 if e["validation_errors"]:e["normalization_status"]="NEEDS_REVIEW"
 return e
