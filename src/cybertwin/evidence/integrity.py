import hashlib
def sha256_file(p,chunk_size=1048576):
 h=hashlib.sha256()
 with p.open("rb") as f:
  for b in iter(lambda:f.read(chunk_size),b""):h.update(b)
 return h.hexdigest()
