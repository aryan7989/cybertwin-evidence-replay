# CyberTwin

M1 builds evidence-preserving ingestion for historical cyber-forensic reconstruction. It provides JSON/JSONL/CSV and gzip readers, generic configurable field mapping, timestamp normalization, canonical events, quality checks, duplicate candidate flags, raw record retention, SHA-256 manifests, reports, logging, CLI, and synthetic tests. It does not implement graph ML or assumed CADETS mappings.

## Setup (Windows)
Python 3.11+ (development uses 3.14): create a venv with python -m venv .venv, activate .venv\\Scripts\\Activate.ps1, then python -m pip install -r requirements.txt.

Run: python scripts/run_ingestion.py --input data/sample --output data/processed. Later use --input data/raw/cadets --dataset cadets; that label does not apply an adapter.

Parseable events retain raw_record, source file and record number, raw timestamp, evidence reference, SHA-256, parser version, OBSERVED origin, and separate confidence values (null by default). Deterministic EVT/SRC/EVD values are bookkeeping IDs. Offset timestamps become UTC; seconds/milliseconds/microseconds are detected by magnitude. Naive times are not assumed UTC. Duplicate candidates are kept. Hashes are fingerprints marked UNVERIFIED, not authenticity proof.

Statuses are NORMALIZED, NEEDS_REVIEW, REJECTED. Incomplete events remain in normalized JSONL as NEEDS_REVIEW; malformed records are in data/rejected. JSONL and CSV stream; JSON arrays use json.load and need memory proportional to size. batch-size currently processes one event at a time.

Outputs: data/processed normalized JSONL, summaries; data/rejected records; data/manifests/evidence_manifest.json; logs/ingestion.log. Generic YAML paths are examples only. The actual CADETS E3 schema is not yet validated; inspect actual data and docs before implementing its adapter. Run synthetic tests with python -m pytest; results are not CADETS results. Entity resolution is deferred to M2.



## Non-CADETS dataset: DARPA OpTC (h201)

CyberTwin now uses the PIDSMaker-preprocessed OpTC h201 provenance subset for its first data-backed baseline. The complete source collection is very large; this workspace contains seven benign event-day partitions (2019-09-16 through 2019-09-22) for training, the 2019-09-23 attack-day partition for held-out evaluation, the source manifest, two node-type lookup tables, and PIDSMaker's attack-node ground truth. Raw downloaded files are under `data/raw/optc/optc_201` and are not altered by the model.

The event table contains source UUID, operation, destination UUID, event UUID, and nanosecond timestamp. Subject/file node tables identify two node classes; remaining endpoints are treated as netflow according to the dataset's three-node-family schema. A download manifest with source URLs, byte sizes, and SHA-256 hashes is in `data/manifests/optc_download_manifest.json`.

## First model: benign edge-surprisal reconstruction baseline

Run:

```powershell
.\.venv\Scripts\python.exe scripts\run_optc_reconstruction.py
```

The CPU-only, streaming baseline trains smoothed frequency counts for (source type, operation, destination type) and operation on benign days. It ranks attack-day events by edge/operation surprisal plus an unseen-endpoint penalty. It writes ranked candidate edges with timestamps and score explanations, model counts, and AUROC / average precision metrics under `reports/optc_h201_day1`.

The published ground truth is a list of attack-involved node UUIDs. It is used only after scoring to define an evaluation proxy: an edge is positive if either endpoint appears in that list. Ground truth does not enter training or model scores. This is a first interpretable anomaly-ranking baseline, not a Temporal R-GCN, calibrated probability, or proof that every high-ranked event is malicious. The ranking is evidence for analyst review and attack-timeline reconstruction.

The OpTC release is public domain according to the official DARPA/Five Directions repository; PIDSMaker distributes its preprocessed files under the original dataset terms and recommends citation. This selection does not download the full OpTC release. See [the official OpTC data release](https://github.com/FiveDirections/OpTC-data), [PIDSMaker dataset documentation](https://ubc-provenance.github.io/PIDSMaker/guide/datasets/), and [PIDSMaker OpTC files](https://huggingface.co/datasets/pidsmaker/datasets).

Additional model dependencies are PyArrow for bounded Parquet batches and scikit-learn for evaluation metrics. Run tests with `python -m pytest`.
## Investigation-state replay (M1)The state engine applies the master prompt's `S_(t+1) = Phi(S_t, e_t)` definition as a deterministic reducer. It initializes `A` and `R` from the seven benign training partitions, then replays each held-out event in `(timestamp_rec, event_uuid)` order. `E` keeps source file references and local SHA-256 fingerprints marked `UNVERIFIED`; `P` and `T` explicitly record that physical state and CTI are not represented by these tables; `H` stores the top 2,000 model-ranked items as unconfirmed review hypotheses; `U` is empty because no intervention is proposed.The five confidence fields are `C = (c_ev, c_er, c_co, c_mo, c_si)`. They remain null because this dataset and baseline do not provide calibrated confidence values. Anomaly scores are stored separately as `DERIVED` assessments and do not change confidence. Candidate transition records include prior and resulting state hashes. Checkpoints are written every 100,000 observations; the final state and artifacts are under `reports/optc_h201_day1`.## Local web dashboardThe dashboard in `web/` presents the OpTC replay as a local case workspace with a relationship graph, held-out event timeline, ranked review findings, evidence references, state checkpoints, the nine state components, and the five unknown confidence fields. Findings remain unconfirmed model hypotheses; the interface excludes ground-truth labels from the findings view. Notes stay in this browser on this device. The server binds only to `127.0.0.1` and uses Python's standard library, so no additional package install or internet connection is needed.### Upload your own caseStart the dashboard as described above, choose **New case**, then select incident evidence files. Supported inputs are CSV, JSON, JSONL/NDJSON, and gzip-compressed CSV/JSONL/NDJSON. Each collection must use a consistent schema. Map the required timestamp, source entity, action/relationship, and target entity fields; nested JSON paths such as `actor.id` are supported. Type, event type, host ID, and hostname are optional. Every normalized event retains its original row and a reference to the unchanged uploaded source file. Uploads are limited to 25 MB per file and 100 MB per case.You can optionally add a benign-period baseline using the same field mapping. CyberTwin fits its unsupervised edge-surprisal ranking model on that baseline, then replays the incident in timestamp order using `S_(t+1) = Phi(S_t, e_t)`. Scores are uncalibrated review rankings, not probabilities or confirmed attacks. Without a baseline, the dashboard still replays and visualizes the evidence but provides no anomaly score or attack verdict. The equation-driven state reducer is deterministic and separate from the learned baseline frequency model.Uploaded cases are stored locally under `data/uploads/<case-id>`; originals are retained under `raw/`, with normalized records, manifests, replay transitions, checkpoints, and reports alongside them. The dashboard is local-only and uploads are not sent to an external service.Start the dashboard from the project root:```powershell.\.venv\Scripts\python.exe web\server.py```Then open `http://127.0.0.1:8765` in a browser. If the replay reports are missing, run `scripts\run_optc_reconstruction.py` first. Stop the local server with `Ctrl+C` in the PowerShell window.


## First OpTC baseline result

The current single-host/day holdout used 27,546,042 benign edges from Sep 16–22 for training and 4,076,547 Sep 23 edges for evaluation. PIDSMaker ground truth labels nodes, so the main reconstruction metric is node ranking: the smoothed node score reached ROC-AUC 0.884 and average precision 0.027 against a 0.0046 positive-node prevalence. Precision among the top 500 nodes was 0.8%; the top 100 contained no labeled attack node. This is a measurable but still weak early baseline, not a dependable incident verdict.

At event level, “either endpoint is labeled” marks 81.4% of test edges positive and yields ROC-AUC 0.174; this broad proxy is not a useful event-level target. Requiring both endpoints to be labeled yields ROC-AUC 0.837 and average precision 0.0468 at 1.17% prevalence. Treat these as separate evaluation views of node ground truth. Do not interpret anomaly scores as probabilities or conclusions.
