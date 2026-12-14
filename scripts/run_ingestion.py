import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from cybertwin.ingestion.ingestion_pipeline import run_ingestion
from cybertwin.utils.logging_config import configure_logging
def main():
 p=argparse.ArgumentParser();p.add_argument("--input",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--dataset",choices=("generic","cadets"),default="generic");p.add_argument("--batch-size",type=int,default=1000);p.add_argument("--config",type=Path,default=Path("configs/ingestion.yaml"));a=p.parse_args();configure_logging(Path("logs"))
 try:r=run_ingestion(a.input,a.output,a.dataset,a.config if a.config.exists() else None,a.batch_size)
 except (ValueError,FileNotFoundError,RuntimeError) as e:p.error(str(e))
 print(json.dumps(r,indent=2));return 0
if __name__=="__main__":raise SystemExit(main())
