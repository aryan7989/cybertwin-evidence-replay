import hashlib
def source_id(n):return "SRC_"+hashlib.sha256(n.encode()).hexdigest()[:16].upper()
def evidence_id(s,n):return "EVD_"+hashlib.sha256(f"{s}:{n}".encode()).hexdigest()[:20].upper()
