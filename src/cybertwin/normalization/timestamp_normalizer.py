from datetime import datetime,timezone
def normalize_timestamp(v):
 if v is None or v=="":return None,"Missing timestamp"
 try:
  if isinstance(v,(int,float)) or (isinstance(v,str) and v.strip().replace(".","",1).isdigit()):
   n=float(v);a=abs(n);d=1e6 if a>=1e14 else 1e3 if a>=1e11 else 1;dt=datetime.fromtimestamp(n/d,timezone.utc)
  else:
   t=str(v).strip();dt=datetime.fromisoformat(t[:-1]+"+00:00" if t.endswith(("Z","z")) else t)
   if dt.tzinfo is None:return None,"Timezone missing; local offset unknown"
   dt=dt.astimezone(timezone.utc)
  x=dt.isoformat(timespec="microseconds").replace("+00:00","Z");h,f=x.split(".",1);f=f[:-1].rstrip("0");return h+("."+f if f else "")+"Z",None
 except (ValueError,TypeError,OverflowError,OSError):return None,f"Invalid timestamp: {v!r}"
