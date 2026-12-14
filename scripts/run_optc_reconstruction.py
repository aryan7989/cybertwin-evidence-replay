"""Train on benign OpTC days and rank attack-day provenance edges and nodes."""
import argparse
import csv
import heapq
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.metrics import average_precision_score, roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from cybertwin.models.edge_reconstruction import EdgeSurprisalModel
from cybertwin.state import InvestigationState

FIELDS=["src_node","src_index_id","operation","dst_node","dst_index_id","event_uuid","timestamp_rec"]

def parquet_rows(paths,batch_size):
    for path in paths:
        parquet=pq.ParquetFile(path)
        for batch in parquet.iter_batches(batch_size=batch_size,columns=FIELDS):
            yield from batch.to_pylist()

def load_types(root):
    subjects,files=set(),set()
    for filename,target in (("subject_nodes.parquet",subjects),("file_nodes.parquet",files)):
        for batch in pq.ParquetFile(root/filename).iter_batches(batch_size=100_000,columns=["node_uuid"]):
            target.update(x for x in batch.column(0).to_pylist() if x)
    def node_type(node):
        if node in subjects:return "PROCESS"
        if node in files:return "FILE"
        return "NETFLOW"  # Remaining node family in the published h201 schema.
    return node_type

def load_attack_nodes(path):
    nodes=set()
    with path.open(encoding="utf-8",newline="") as stream:
        for row in csv.reader(stream):
            if row and row[0]:nodes.add(row[0])
    return nodes

def iso_ns(value):
    return datetime.fromtimestamp(value/1_000_000_000,tz=timezone.utc).isoformat().replace("+00:00","Z")

def binary_metrics(labels,scores):
    return {"prevalence":float(np.mean(labels)),
            "average_precision":float(average_precision_score(labels,scores)),
            "roc_auc":float(roc_auc_score(labels,scores))}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data",type=Path,default=Path("data/raw/optc/optc_201"))
    p.add_argument("--output",type=Path,default=Path("reports/optc_h201_day1"))
    p.add_argument("--batch-size",type=int,default=25_000)
    p.add_argument("--top-k",type=int,default=2_000)
    p.add_argument("--node-prior-strength",type=float,default=10.0,help="shrink low-support node scores toward the graph-wide mean")
    a=p.parse_args()
    if a.batch_size<1 or a.top_k<1 or a.node_prior_strength<=0:p.error("batch-size, top-k, and node-prior-strength must be positive")
    types=load_types(a.data)
    train_dates=[f"2019-09-{d:02}" for d in range(16,23)]
    train_paths=[a.data/f"part-{date}.parquet" for date in train_dates]
    test_path=a.data/"part-2019-09-23.parquet"
    missing=[str(f) for f in train_paths+[test_path,a.data/"node_h201_0923.csv",a.data/"file_nodes.parquet",a.data/"subject_nodes.parquet"] if not f.exists()]
    if missing:p.error("Missing downloaded OpTC files: "+", ".join(missing))
    model=EdgeSurprisalModel().fit(parquet_rows(train_paths,a.batch_size),types)
    attack_nodes=load_attack_nodes(a.data/"node_h201_0923.csv")
    row_count=pq.ParquetFile(test_path).metadata.num_rows
    scores=np.empty(row_count,dtype=np.float32)
    labels_any=np.empty(row_count,dtype=np.uint8)
    labels_both=np.empty(row_count,dtype=np.uint8)
    heap=[];seen=0
    node_stats={}
    for row in parquet_rows([test_path],a.batch_size):
        result=model.score(row,types);src=row["src_node"];dst=row["dst_node"]
        src_label=src in attack_nodes;dst_label=dst in attack_nodes
        any_label=int(src_label or dst_label);both_label=int(src_label and dst_label)
        labels_any[seen]=any_label;labels_both[seen]=both_label;scores[seen]=result["score"]
        timestamp=int(row["timestamp_rec"])
        item={"event_uuid":row["event_uuid"],"timestamp_ns":timestamp,"timestamp_utc":iso_ns(timestamp),
              "src_node":src,"src_type":types(src),"operation":row["operation"],
              "dst_node":dst,"dst_type":types(dst),"anomaly_score":result["score"],
              "score_components":{k:v for k,v in result.items() if k!="score"},
              "ground_truth_any_endpoint":bool(any_label),"ground_truth_both_endpoints":bool(both_label)}
        entry=(result["score"],-seen,item)
        if len(heap)<a.top_k:heapq.heappush(heap,entry)
        elif entry[:2]>heap[0][:2]:heapq.heapreplace(heap,entry)
        for node in {src,dst}:
            stats=node_stats.get(node)
            if stats is None:node_stats[node]=[result["score"],result["score"],1,types(node)]
            else:stats[0]+=result["score"];stats[1]=max(stats[1],result["score"]);stats[2]+=1
        seen+=1
    if seen!=row_count:raise RuntimeError(f"Read {seen} test rows but metadata declares {row_count}")
    ranking=sorted(heap,key=lambda x:(x[0],x[1]),reverse=True)
    a.output.mkdir(parents=True,exist_ok=True)
    ranked_path=a.output/"ranked_attack_candidates.jsonl"
    ranked_path.write_text("".join(json.dumps(x[2],ensure_ascii=False)+"\n" for x in ranking),encoding="utf-8")
    timeline=sorted((x[2] for x in ranking),key=lambda x:(x["timestamp_ns"],x["event_uuid"]))
    (a.output/"candidate_timeline.jsonl").write_text("".join(json.dumps(x,ensure_ascii=False)+"\n" for x in timeline),encoding="utf-8")
    # Replay the held-out observations through S(t+1)=Phi(S(t), e(t)).
    download_manifest=json.loads(Path("data/manifests/optc_download_manifest.json").read_text(encoding="utf-8"))
    file_meta={Path(item["path"]).name:item for item in download_manifest["files"]}
    source_names=[p.name for p in train_paths]+[test_path.name,"subject_nodes.parquet","file_nodes.parquet"]
    source_refs=[{"path":name,"sha256":file_meta[name]["sha256"],"integrity":"UNVERIFIED"}
                 for name in source_names if name in file_meta]
    state=InvestigationState(model.training_nodes,model.edge_counts,model.total_edges,source_refs)
    candidate_by_id={item[2]["event_uuid"]:(rank,item[2]) for rank,item in enumerate(ranking,1)}
    transition_path=a.output/"candidate_state_transitions.jsonl"
    checkpoint_path=a.output/"state_checkpoints.jsonl"
    replay_count=0
    with transition_path.open("w",encoding="utf-8") as transitions, checkpoint_path.open("w",encoding="utf-8") as checkpoints:
        for row in parquet_rows([test_path],a.batch_size):
            event_uuid=row["event_uuid"]
            item_info=candidate_by_id.get(event_uuid)
            assessment=None
            if item_info:
                rank,item=item_info
                assessment={"method":metrics_model_name(),"rank":rank,"score":item["anomaly_score"],
                            "score_components":item["score_components"],"calibrated_probability":None,
                            "ground_truth_used":False}
            row["source_ref"]=f"{test_path.name}#event_uuid={event_uuid}"
            row["source_sha256"]=file_meta[test_path.name]["sha256"]
            transition=state.apply_observation(row,types(row["src_node"]),types(row["dst_node"]),assessment)
            if item_info:
                transition["candidate_rank"]=item_info[0]
                transitions.write(json.dumps(transition,ensure_ascii=False)+"\n")
            replay_count+=1
            if replay_count%100_000==0:
                snap=state.snapshot()
                checkpoints.write(json.dumps({"observation_count":replay_count,"state":snap},ensure_ascii=False)+"\n")
    if replay_count!=seen:raise RuntimeError(f"State replay read {replay_count} events; scorer read {seen}")
    state.register_training_entities(a.output/"entity_registry.jsonl")
    final_state={"equation":"S_(t+1) = Phi(S_t, e_t)","rule_id":"cybertwin.optc.edge_observation.v1",
                 "dataset":"DARPA OpTC / PIDSMaker optc_h201","replay_order":"timestamp_rec, event_uuid",
                 "training_edge_count":model.total_edges,"replayed_observation_count":replay_count,
                 "state":state.snapshot(),"model_assessment_note":"Anomaly scores are derived review hypotheses, not confidence or observed facts.",
                 "entity_registry_path":str(a.output/"entity_registry.jsonl"),
                 "candidate_transitions_path":str(transition_path),"checkpoints_path":str(checkpoint_path)}
    (a.output/"final_investigation_state.json").write_text(json.dumps(final_state,indent=2,ensure_ascii=False),encoding="utf-8")
    node_ids=list(node_stats)
    node_labels=np.fromiter((node in attack_nodes for node in node_ids),dtype=np.uint8,count=len(node_ids))
    node_mean=np.fromiter((node_stats[node][0]/node_stats[node][2] for node in node_ids),dtype=np.float32,count=len(node_ids))
    node_max=np.fromiter((node_stats[node][1] for node in node_ids),dtype=np.float32,count=len(node_ids))
    global_mean=float(scores.mean())
    node_shrunk={node:(node_stats[node][0]+a.node_prior_strength*global_mean)/(node_stats[node][2]+a.node_prior_strength) for node in node_ids}
    node_rank=sorted(node_ids,key=lambda node:(node_shrunk[node],node_stats[node][2]),reverse=True)[:a.top_k]
    node_path=a.output/"ranked_node_candidates.jsonl"
    node_path.write_text("".join(json.dumps({"node_uuid":n,"node_type":node_stats[n][3],"incident_test_edges":node_stats[n][2],
        "mean_incident_score":node_stats[n][0]/node_stats[n][2],"max_incident_score":node_stats[n][1],"shrunk_mean_score":node_shrunk[n],
        "ground_truth_attack_node":n in attack_nodes})+"\n" for n in node_rank),encoding="utf-8")
    any_metrics=binary_metrics(labels_any,scores);both_metrics=binary_metrics(labels_both,scores)
    node_max_metrics=binary_metrics(node_labels,node_max);node_mean_metrics=binary_metrics(node_labels,node_mean)
    node_shrunk_values=np.fromiter((node_shrunk[node] for node in node_ids),dtype=np.float32,count=len(node_ids))
    node_shrunk_metrics=binary_metrics(node_labels,node_shrunk_values)
    top_any=sum(int(x[2]["ground_truth_any_endpoint"]) for x in ranking)/len(ranking)
    top_both=sum(int(x[2]["ground_truth_both_endpoints"]) for x in ranking)/len(ranking)
    node_precision={str(k):sum(node in attack_nodes for node in node_rank[:k])/min(k,len(node_rank)) for k in (100,500,1000,a.top_k) if node_rank[:k]}
    metrics={"dataset":"DARPA OpTC / PIDSMaker optc_h201","train_dates":train_dates,"test_date":"2019-09-23",
      "train_edges":model.total_edges,"test_edges":seen,"attack_node_count":len(attack_nodes),
      "attack_nodes_present_in_test_graph":int(node_labels.sum()),"test_graph_nodes":len(node_ids),
      "edge_metrics_any_attack_endpoint":any_metrics,"edge_metrics_both_attack_endpoints":both_metrics,
      "node_metrics_max_incident_edge_score":node_max_metrics,"node_metrics_mean_incident_edge_score":node_mean_metrics,
      "node_metrics_shrunk_mean_incident_edge_score":node_shrunk_metrics,"node_score_prior_strength":a.node_prior_strength,
      "node_precision_at_k_shrunk_mean_score":node_precision,
      "edge_precision_at_k_any_endpoint":top_any,"edge_precision_at_k_both_endpoints":top_both,
      "top_k":len(ranking),"model":"Benign edge-type surprisal + operation surprisal + unseen-endpoint penalty",
      "score_is_calibrated_probability":False,"ground_truth_used_for_training_or_scoring":False,
      "label_notes":"Published ground truth labels nodes. Edge labels are evaluation proxies only: any endpoint or both endpoints are tested separately.",
      "ranked_edges_path":str(ranked_path),"candidate_timeline_path":str(a.output/"candidate_timeline.jsonl"),
      "ranked_nodes_path":str(node_path)}
    metrics["investigation_state_path"]=str(a.output/"final_investigation_state.json")
    metrics["candidate_state_transitions_path"]=str(transition_path)
    (a.output/"metrics.json").write_text(json.dumps(metrics,indent=2),encoding="utf-8")
    meta={"alpha":model.alpha,"training_edges":model.total_edges,"edge_patterns":len(model.edge_counts),
      "operations":len(model.operation_counts),"training_nodes":len(model.training_nodes),
      "training_edge_counts":[{"src_type":k[0],"operation":k[1],"dst_type":k[2],"count":v} for k,v in model.edge_counts.most_common()]}
    (a.output/"model.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
    print(json.dumps(metrics,indent=2))

def metrics_model_name():
    return "Benign edge-type surprisal + operation surprisal + unseen-endpoint penalty"

if __name__=="__main__":main()


