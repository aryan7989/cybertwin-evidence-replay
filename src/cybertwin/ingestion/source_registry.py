class GenericAdapter:
 def __init__(self,mappings):self.mappings=mappings
 def map_record(self,record):
  out={}
  for target,paths in self.mappings.items():
   for path in paths if isinstance(paths,list) else [paths]:
    v=record
    for k in path.split("."):v=v.get(k) if isinstance(v,dict) else None
    if v is not None:out[target]=v;break
   else:out[target]=None
  return out
