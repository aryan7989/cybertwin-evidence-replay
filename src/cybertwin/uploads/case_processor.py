"""Normalize, score (when a benign baseline exists), and replay an uploaded case."""
from __future__ import annotations

import heapq
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from cybertwin.evidence.integrity import sha256_file
from cybertwin.ingestion.ingestion_pipeline import run_ingestion
from cybertwin.models.edge_reconstruction import EdgeSurprisalModel
from cybertwin.state import InvestigationState


def normalized_events(root: Path):
    for path in sorted(root.rglob("*.normalized.jsonl")):
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                event = json.loads(line)
                if event.get("normalization_status") == "NORMALIZED":
                    yield event


def edge_row(event: dict) -> dict:
    return {"src_node": event["subject"]["entity_id"],
            "operation": str(event.get("relation") or event.get("event_type") or "UNKNOWN"),
            "dst_node": event["object"]["entity_id"]}


def timestamp_ns(value: str) -> int:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(parsed.timestamp() * 1_000_000_000)


def iso_ns(value: int) -> str:
    return datetime.fromtimestamp(value / 1_000_000_000, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def process_case(case_dir: Path, case_id: str, case_name: str, incident_mappings: dict,
                 baseline_mappings: dict | None = None, top_k: int = 2_000) -> dict:
    """Process persisted uploads. Original files are kept unchanged under case_dir."""
    raw_root = case_dir / "raw"
    incident_raw = raw_root / "incident"
    baseline_raw = raw_root / "baseline"
    processed_root = case_dir / "processed"
    incident_out = processed_root / "incident" / "normalized"
    baseline_out = processed_root / "baseline" / "normalized"
    incident_config = case_dir / "incident_mappings.json"
    incident_config.write_text(json.dumps({"field_mappings": incident_mappings}, indent=2), encoding="utf-8")
    incident_summary = run_ingestion(incident_raw, incident_out, "user_upload", incident_config)
    baseline_summary = None
    if baseline_mappings and baseline_mappings.get("subject_id") and any(baseline_raw.iterdir()):
        baseline_config = case_dir / "baseline_mappings.json"
        baseline_config.write_text(json.dumps({"field_mappings": baseline_mappings}, indent=2), encoding="utf-8")
        baseline_summary = run_ingestion(baseline_raw, baseline_out, "user_baseline", baseline_config)

    # Build a type lookup and a disk-backed, chronological incident stream. SQLite
    # avoids holding a potentially large uploaded event collection in RAM.
    type_by_id: dict[str, str] = {}
    baseline_edge_rows = []
    baseline_sources = []
    if baseline_summary:
        for event in normalized_events(baseline_out):
            edge = edge_row(event)
            baseline_edge_rows.append(edge)
            type_by_id[edge["src_node"]] = event["subject"].get("entity_type") or "UNKNOWN"
            type_by_id[edge["dst_node"]] = event["object"].get("entity_type") or "UNKNOWN"
        manifest_path = processed_root / "baseline" / "manifests" / "evidence_manifest.json"
        baseline_sources = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else []
    incident_manifest_path = processed_root / "incident" / "manifests" / "evidence_manifest.json"
    incident_sources = json.loads(incident_manifest_path.read_text(encoding="utf-8")) if incident_manifest_path.exists() else []
    source_refs = ([{"path": f"baseline/{item['source_file']}", "sha256": item["sha256"], "integrity": "UNVERIFIED"}
                    for item in baseline_sources] +
                   [{"path": f"incident/{item['source_file']}", "sha256": item["sha256"], "integrity": "UNVERIFIED"}
                    for item in incident_sources])

    db_path = case_dir / "event_order.sqlite3"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE events (timestamp_ns INTEGER NOT NULL, event_id TEXT NOT NULL, source_ref TEXT NOT NULL, source_sha256 TEXT NOT NULL, src TEXT NOT NULL, src_type TEXT NOT NULL, operation TEXT NOT NULL, dst TEXT NOT NULL, dst_type TEXT NOT NULL, row_json TEXT NOT NULL)")
    source_hash = {item["source_file"]: item["sha256"] for item in incident_sources}
    incident_count = 0
    for event in normalized_events(incident_out):
        edge = edge_row(event)
        src_type = event["subject"].get("entity_type") or "UNKNOWN"
        dst_type = event["object"].get("entity_type") or "UNKNOWN"
        type_by_id.setdefault(edge["src_node"], src_type)
        type_by_id.setdefault(edge["dst_node"], dst_type)
        ns = timestamp_ns(event["timestamp"])
        evidence = event["evidence"]
        record = {**edge, "event_uuid": event["event_id"], "timestamp_rec": ns,
                  "source_ref": f"incident/{evidence['raw_record_reference']}", "source_sha256": evidence["raw_file_sha256"]}
        conn.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (ns, event["event_id"], evidence["raw_record_reference"], evidence["raw_file_sha256"],
                      edge["src_node"], src_type, edge["operation"], edge["dst_node"], dst_type,
                      json.dumps(record, ensure_ascii=False, separators=(",", ":"))))
        incident_count += 1
    conn.execute("CREATE INDEX event_order_idx ON events(timestamp_ns,event_id)")
    conn.commit()
    if incident_count == 0:
        conn.close()
        raise ValueError("No valid incident events were found. Check the field mapping and timestamps.")

    model = None
    if baseline_edge_rows:
        model = EdgeSurprisalModel().fit(baseline_edge_rows, lambda node: type_by_id.get(node, "UNKNOWN"))
    ranked = []
    seen = 0
    if model:
        cursor = conn.execute("SELECT row_json FROM events ORDER BY timestamp_ns,event_id")
        for (raw,) in cursor:
            row = json.loads(raw)
            result = model.score(row, lambda node: type_by_id.get(node, "UNKNOWN"))
            item = {"event_uuid": row["event_uuid"], "timestamp_ns": row["timestamp_rec"],
                    "timestamp_utc": iso_ns(row["timestamp_rec"]), "src_node": row["src_node"],
                    "src_type": type_by_id.get(row["src_node"], "UNKNOWN"), "operation": row["operation"],
                    "dst_node": row["dst_node"], "dst_type": type_by_id.get(row["dst_node"], "UNKNOWN"),
                    "anomaly_score": result["score"], "score_components": {k:v for k,v in result.items() if k!="score"}}
            entry = (result["score"], -seen, item)
            if len(ranked) < top_k: heapq.heappush(ranked, entry)
            elif entry[:2] > ranked[0][:2]: heapq.heapreplace(ranked, entry)
            seen += 1
        ranked.sort(key=lambda x:(x[0],x[1]),reverse=True)
        candidates = [item for _,_,item in ranked]
    else:
        # No unsupported OpTC scoring is applied. Surface a small, chronological
        # evidence sample so the case still has a usable graph and timeline.
        cursor = conn.execute("SELECT row_json FROM events ORDER BY timestamp_ns,event_id LIMIT ?", (top_k,))
        candidates = []
        for index,(raw,) in enumerate(cursor,1):
            row=json.loads(raw)
            candidates.append({"event_uuid":row["event_uuid"],"timestamp_ns":row["timestamp_rec"],
                "timestamp_utc":iso_ns(row["timestamp_rec"]),"src_node":row["src_node"],
                "src_type":type_by_id.get(row["src_node"],"UNKNOWN"),"operation":row["operation"],
                "dst_node":row["dst_node"],"dst_type":type_by_id.get(row["dst_node"],"UNKNOWN"),
                "anomaly_score":None,"score_components":{},"rank":index})
    candidate_by_id = {item["event_uuid"]:(rank,item) for rank,item in enumerate(candidates,1)}

    training_nodes = model.training_nodes if model else set()
    edge_counts = model.edge_counts if model else Counter()
    training_edges = model.total_edges if model else 0
    state = InvestigationState(training_nodes, edge_counts, training_edges, source_refs)
    reports = case_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports/"ranked_attack_candidates.jsonl").write_text(
        "".join(json.dumps({**item,"rank":rank},ensure_ascii=False)+"\n" for rank,item in enumerate(candidates,1)),encoding="utf-8")
    timeline=sorted(candidates,key=lambda x:(x["timestamp_ns"],x["event_uuid"]))
    (reports/"candidate_timeline.jsonl").write_text("".join(json.dumps(item,ensure_ascii=False)+"\n" for item in timeline),encoding="utf-8")
    transitions_path=reports/"candidate_state_transitions.jsonl"
    checkpoint_path=reports/"state_checkpoints.jsonl"
    count=0
    with transitions_path.open("w",encoding="utf-8") as transitions,checkpoint_path.open("w",encoding="utf-8") as checkpoints:
        for (raw,) in conn.execute("SELECT row_json FROM events ORDER BY timestamp_ns,event_id"):
            row=json.loads(raw)
            match=candidate_by_id.get(row["event_uuid"])
            assessment=None
            if model and match:
                rank,item=match
                assessment={"method":"Benign edge-type surprisal + operation surprisal + unseen-endpoint penalty",
                            "rank":rank,"score":item["anomaly_score"],"score_components":item["score_components"],
                            "calibrated_probability":None,"ground_truth_used":False}
            transition=state.apply_observation(row,row["src_type"],row["dst_type"],assessment)
            if match:
                transition["candidate_rank"]=match[0]
                transitions.write(json.dumps(transition,ensure_ascii=False)+"\n")
            count+=1
            if count%100_000==0:
                checkpoints.write(json.dumps({"observation_count":count,"state":state.snapshot()},ensure_ascii=False)+"\n")
    conn.close()
    state.register_training_entities(reports/"entity_registry.jsonl")
    final={"equation":"S_(t+1) = Phi(S_t, e_t)","rule_id":"cybertwin.optc.edge_observation.v1",
           "dataset":case_name,"case_id":case_id,"replay_order":"timestamp, event_id",
           "training_edge_count":training_edges,"replayed_observation_count":count,"state":state.snapshot(),
           "model_assessment_note":"Scores are derived and uncalibrated. Without a benign baseline, no attack verdict is produced.",
           "candidate_transitions_path":str(transitions_path),"checkpoints_path":str(checkpoint_path)}
    (reports/"final_investigation_state.json").write_text(json.dumps(final,indent=2,ensure_ascii=False),encoding="utf-8")
    metrics={"dataset":case_name,"case_id":case_id,"scoring_mode":"benign baseline" if model else "evidence replay only",
             "baseline_edges":training_edges,"incident_events":count,"scored_events":count if model else 0,
             "candidate_count":len(candidates),"evaluation_available":False,"score_is_calibrated_probability":False,
             "ground_truth_used_for_training_or_scoring":False,
             "note":"No ground-truth labels were supplied for this uploaded case." if model else "No baseline was supplied; anomaly scores and attack verdicts are unavailable."}
    (reports/"metrics.json").write_text(json.dumps(metrics,indent=2),encoding="utf-8")
    summary={"case_id":case_id,"case_name":case_name,"baseline_edges":training_edges,
             "incident_events":count,"scored_events":count if model else 0,"candidate_count":len(candidates),
             "normalization":{"incident":incident_summary,"baseline":baseline_summary},"reports_path":str(reports)}
    (case_dir/"case_summary.json").write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding="utf-8")
    return summary
