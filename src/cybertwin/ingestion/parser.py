import csv,json,gzip
def iter_records(p,fmt):
 op=gzip.open if p.name.lower().endswith(".gz") else open
 try:
  if fmt=="jsonl":
   with op(p,"rt",encoding="utf-8-sig") as f:
    for n,line in enumerate(f,1):
     if not line.strip():continue
     try:
      x=json.loads(line);yield n,x if isinstance(x,dict) else None,None if isinstance(x,dict) else "Expected object"
     except json.JSONDecodeError as e:yield n,None,str(e)
  elif fmt=="csv":
   with op(p,"rt",encoding="utf-8-sig",newline="") as f:
    for n,row in enumerate(csv.DictReader(f),2):yield n,dict(row),None
  elif fmt=="json":
   with op(p,"rt",encoding="utf-8-sig") as f:
    try:x=json.load(f)
    except json.JSONDecodeError as e:yield 1,None,str(e);return
   for n,row in enumerate(x if isinstance(x,list) else [x],1):yield n,row if isinstance(row,dict) else None,None if isinstance(row,dict) else "Expected object"
 except (OSError,UnicodeError,csv.Error) as e:yield 1,None,str(e)
