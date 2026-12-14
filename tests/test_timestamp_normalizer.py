from cybertwin.normalization.timestamp_normalizer import normalize_timestamp
def test_times():
 assert normalize_timestamp("2026-11-20T10:15:30Z")[0]=="2026-11-20T10:15:30Z"
 for n in (1795169730,1795169730000,1795169730000000):assert normalize_timestamp(n)[0].endswith("Z")
def test_errors():
 assert normalize_timestamp(None)[1] and normalize_timestamp("bad")[1] and normalize_timestamp("2026-11-20T10:00:00")[1]
