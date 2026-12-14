KNOWN={"PROCESS","FILE","USER","HOST","SOCKET","NETWORK_ENDPOINT","SERVICE","DEVICE","UNKNOWN"}
def validate_event(e):
 x=list(e.get("validation_errors",[]))
 for k,l in (("event_type","event type"),("timestamp","timestamp"),("relation","relationship")):
  if not e.get(k):x.append("Missing "+l)
 for side in ("subject","object"):
  a=e.get(side,{})
  if not a.get("entity_id"):x.append("Missing "+side+" entity")
  if a.get("entity_type") and a["entity_type"] not in KNOWN:x.append("Unknown entity type: "+a["entity_type"])
 for k,v in e.get("confidence",{}).items():
  if v is not None and (not isinstance(v,(int,float)) or not 0<=v<=1):x.append("Invalid confidence: "+k)
 return x
