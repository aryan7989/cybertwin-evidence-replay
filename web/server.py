"""Serve the local CyberTwin evidence review dashboard on 127.0.0.1 only."""
from __future__ import annotations

import json
import re
import sys
import uuid
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
REPORTS = ROOT / "reports" / "optc_h201_day1"
WEB = ROOT / "web"
UPLOADS = ROOT / "data" / "uploads"


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def compact_state(state: dict) -> dict:
    return {
        "version": state["V"]["version"], "rule_id": state["V"]["rule_id"],
        "state_hash_sha256": state["state_hash_sha256"],
        "entities": state["A"]["entity_count"], "entity_digest_sha256": state["A"]["entity_digest_sha256"],
        "evidence_count": state["E"]["evidence_count"], "observation_count": state["E"]["observation_count"],
        "relationship_count": state["R"]["relationship_count"],
        "relation_types": state["R"]["counts_by_type_and_operation"],
        "physical_state": state["P"]["status"], "cti": state["T"]["status"],
        "hypotheses": state["H"]["count"], "confidence": state["C"],
        "interventions": state["U"]["candidate_interventions"],
    }


def load_data(report_dir: Path = REPORTS):
    final_path = report_dir / "final_investigation_state.json"
    metrics_path = report_dir / "metrics.json"
    if not final_path.exists() or not metrics_path.exists():
        return {"ready": False, "message": "Run scripts\\run_optc_reconstruction.py to generate the OpTC replay first."}
    final, metrics = read_json(final_path), read_json(metrics_path)
    candidates = []
    with (report_dir / "ranked_attack_candidates.jsonl").open(encoding="utf-8") as stream:
        for rank, line in enumerate(stream, 1):
            raw = json.loads(line)
            # Published labels are evaluation-only and must not appear as investigation findings.
            candidates.append({
                "rank": rank, "event_uuid": raw["event_uuid"], "timestamp_utc": raw["timestamp_utc"],
                "timestamp_ns": raw["timestamp_ns"], "src_node": raw["src_node"], "src_type": raw["src_type"],
                "operation": raw["operation"], "dst_node": raw["dst_node"], "dst_type": raw["dst_type"],
                "anomaly_score": raw.get("anomaly_score"), "score_components": raw.get("score_components", {}),
            })
    by_id = {row["event_uuid"]: row for row in candidates}
    transitions = {}
    with (report_dir / "candidate_state_transitions.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            record = json.loads(line)
            event_id = record["evidence"]["event_uuid"]
            if event_id not in by_id:
                continue
            transitions[event_id] = {
                "rule": record["transition_rule"], "evidence": record["evidence"],
                "assessment": record.get("model_assessment"), "prior": compact_state(record["prior"]["state"]),
                "resulting": compact_state(record["resulting"]["state"]),
            }
    checkpoints = []
    with (report_dir / "state_checkpoints.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            checkpoints.append({"observation_count": row["observation_count"],
                                "state": compact_state(row["state"])})
    timeline = []
    timeline_path = report_dir / "candidate_timeline.jsonl"
    if timeline_path.exists():
        with timeline_path.open(encoding="utf-8") as stream:
            for line in stream:
                raw = json.loads(line)
                item = by_id.get(raw["event_uuid"])
                if item:
                    timeline.append(item)
    return {"ready": True, "final": final, "metrics": metrics, "report_dir": report_dir,
            "final_state_path": str(final_path), "candidates": candidates,
            "by_id": by_id, "transitions": transitions, "checkpoints": checkpoints, "timeline": timeline}


DATA = load_data()
UPLOAD_DATA: dict[str, dict] = {}


ALLOWED_SUFFIXES = (".csv", ".json", ".jsonl", ".ndjson", ".csv.gz", ".jsonl.gz", ".ndjson.gz")
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_REQUEST_BYTES = 100 * 1024 * 1024


def case_data(case_id: str) -> dict:
    if case_id == "optc-h201":
        return DATA
    if not re.fullmatch(r"[a-f0-9-]{36}", case_id):
        return {"ready": False, "message": "Unknown case id"}
    if case_id not in UPLOAD_DATA:
        report_dir = UPLOADS / case_id / "reports"
        UPLOAD_DATA[case_id] = load_data(report_dir)
    return UPLOAD_DATA[case_id]


def list_cases() -> list[dict]:
    items = [{"case_id": "optc-h201", "case_name": "DARPA OpTC · h201 · Sep 23, 2019",
              "kind": "sample", "ready": DATA["ready"]}]
    if UPLOADS.exists():
        for summary_path in UPLOADS.glob("*/case_summary.json"):
            try:
                row = read_json(summary_path)
                items.append({"case_id": row["case_id"], "case_name": row["case_name"],
                              "kind": "uploaded", "ready": True,
                              "incident_events": row["incident_events"],
                              "scoring_mode": "baseline" if row["baseline_edges"] else "evidence only"})
            except (OSError, ValueError, KeyError):
                continue
    return items


def parse_multipart(content_type: str, body: bytes):
    envelope = BytesParser(policy=policy.default).parsebytes(
        b"MIME-Version: 1.0\r\nContent-Type: " + content_type.encode("ascii") + b"\r\n\r\n" + body)
    if not envelope.is_multipart():
        raise ValueError("Expected a multipart upload")
    fields, files = {}, {"incident_files": [], "baseline_files": []}
    for part in envelope.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename is not None:
            if name not in files:
                raise ValueError("Unexpected upload field")
            files[name].append((filename, payload))
        else:
            charset = part.get_content_charset() or "utf-8"
            fields[name] = payload.decode(charset)
    return fields, files


def store_uploads(case_dir: Path, group: str, entries: list[tuple[str, bytes]]) -> None:
    if group == "baseline" and not entries:
        return
    if group == "incident" and not entries:
        raise ValueError("Choose at least one incident evidence file")
    target = case_dir / "raw" / group
    target.mkdir(parents=True, exist_ok=True)
    names = set()
    for original_name, payload in entries:
        name = Path(original_name.replace("\\", "/")).name
        lower = name.lower()
        if not name or not lower.endswith(ALLOWED_SUFFIXES):
            raise ValueError(f"Unsupported file type: {name}. Use CSV, JSON, JSONL/NDJSON, or compressed CSV/JSONL.")
        if len(payload) > MAX_FILE_BYTES:
            raise ValueError(f"{name} exceeds the 25 MB per-file limit")
        if name in names:
            raise ValueError(f"The {group} upload contains duplicate filenames: {name}")
        names.add(name)
        (target / name).write_bytes(payload)


def create_uploaded_case(fields: dict, files: dict) -> dict:
    case_name = fields.get("case_name", "").strip()[:80]
    if not case_name:
        raise ValueError("Enter a case name")
    try:
        incident_map = json.loads(fields.get("incident_mappings", "{}"))
        baseline_map = json.loads(fields.get("baseline_mappings", "{}"))
    except json.JSONDecodeError as error:
        raise ValueError("Field mapping data is invalid") from error
    required = ("timestamp", "subject_id", "relation", "object_id")
    missing = [key for key in required if not incident_map.get(key)]
    if missing:
        raise ValueError("Map required incident fields: " + ", ".join(missing))
    incident_map.setdefault("event_type", incident_map["relation"])
    if files.get("baseline_files"):
        missing = [key for key in required if not baseline_map.get(key)]
        if missing:
            raise ValueError("Map required baseline fields: " + ", ".join(missing))
        baseline_map.setdefault("event_type", baseline_map["relation"])
    total_bytes = sum(len(payload) for group in files.values() for _, payload in group)
    if total_bytes > MAX_REQUEST_BYTES:
        raise ValueError("Combined upload exceeds the 100 MB case limit")
    case_id = str(uuid.uuid4())
    case_dir = UPLOADS / case_id
    case_dir.mkdir(parents=True, exist_ok=False)
    store_uploads(case_dir, "incident", files.get("incident_files", []))
    store_uploads(case_dir, "baseline", files.get("baseline_files", []))
    (case_dir / "case_meta.json").write_text(json.dumps({"case_id": case_id, "case_name": case_name}, indent=2), encoding="utf-8")
    from cybertwin.uploads.case_processor import process_case
    summary = process_case(case_dir, case_id, case_name, incident_map,
                           baseline_map if files.get("baseline_files") else None)
    UPLOAD_DATA[case_id] = load_data(case_dir / "reports")
    return summary


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[CyberTwin UI] {self.address_string()} {fmt % args}")

    def send_bytes(self, body: bytes, content_type: str, status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, value, status=200):
        self.send_bytes(json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        case_id = query.get("case_id", ["optc-h201"])[0]
        selected = case_data(case_id)
        if path == "/":
            target = WEB / "index.html"
            self.send_bytes(target.read_bytes(), "text/html; charset=utf-8")
        elif path == "/app.css":
            self.send_bytes((WEB / "app.css").read_bytes(), "text/css; charset=utf-8")
        elif path == "/app.js":
            self.send_bytes((WEB / "app.js").read_bytes(), "text/javascript; charset=utf-8")
        elif path == "/api/cases":
            self.send_json(list_cases())
        elif path == "/api/bootstrap":
            if not selected["ready"]:
                self.send_json({"ready": False, "message": selected["message"]})
            else:
                final_state = selected["final"]["state"]
                self.send_json({"ready": True, "case_id": case_id, "dataset": selected["final"]["dataset"],
                    "replay_order": selected["final"]["replay_order"], "training_edges": selected["final"]["training_edge_count"],
                    "metrics": selected["metrics"], "state": compact_state(final_state),
                    "candidates": selected["candidates"], "timeline": selected["timeline"],
                    "checkpoint_count": len(selected["checkpoints"]),
                    "sources": final_state["E"]["source_refs"], "final_state_path": selected["final_state_path"]})
        elif path.startswith("/api/event/"):
            event_id = path.removeprefix("/api/event/")
            candidate = selected.get("by_id", {}).get(event_id)
            if candidate is None:
                self.send_json({"error": "Finding not found"}, 404)
            else:
                self.send_json({"candidate": candidate, "transition": selected["transitions"].get(event_id)})
        elif path == "/api/checkpoints":
            rows = list(selected.get("checkpoints", []))
            if selected["ready"]:
                final_state = compact_state(selected["final"]["state"])
                if not rows or rows[-1]["state"]["observation_count"] < final_state["observation_count"]:
                    rows.append({"observation_count": final_state["observation_count"],
                                 "state": final_state, "final": True})
            self.send_json(rows)
        elif path == "/api/export":
            if not selected["ready"]:
                self.send_json({"error": selected["message"]}, 503)
            else:
                report = {"equation": selected["final"]["equation"], "dataset": selected["final"]["dataset"],
                          "state": selected["final"]["state"], "metrics": selected["metrics"],
                          "top_findings": selected["candidates"][:100]}
                self.send_bytes(json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8"),
                                "application/json; charset=utf-8")
        else:
            self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        if urlparse(self.path).path != "/api/cases":
            self.send_json({"error": "Not found"}, 404)
            return
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            self.send_json({"error": "Cross-origin uploads are not allowed"}, 403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("Upload must be between 1 byte and 100 MB")
            fields, files = parse_multipart(self.headers.get("Content-Type", ""), self.rfile.read(length))
            result = create_uploaded_case(fields, files)
            self.send_json(result, 201)
        except (ValueError, OSError, RuntimeError) as error:
            self.send_json({"error": str(error)}, 400)


def main():
    if not DATA["ready"]:
        print(DATA["message"])
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    print("CyberTwin local dashboard: http://127.0.0.1:8765")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCyberTwin dashboard stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
