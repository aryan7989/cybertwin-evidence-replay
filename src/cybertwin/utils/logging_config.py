import logging
def configure_logging(p):
 p.mkdir(parents=True,exist_ok=True);logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s",handlers=[logging.StreamHandler(),logging.FileHandler(p/"ingestion.log",encoding="utf-8")],force=True)
