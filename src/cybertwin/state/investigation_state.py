"""Evidence-linked implementation of the master prompt's S(t+1)=Phi(S(t),e(t)).

This is a deterministic investigation-state reducer, not a trainable neural model.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any


CONFIDENCE_FIELDS = (
    "c_ev", "c_er", "c_co", "c_mo", "c_si"
)
RULE_ID = "cybertwin.optc.edge_observation.v1"


class InvestigationState:
    """Replay observed edges into A,E,R,P,T,H,C,V,U without inventing certainty."""

    def __init__(self, training_nodes, edge_counts, training_edges: int, source_refs):
        self.known_entities = training_nodes
        self.entities: dict[str, str] = {}
        self.relations: Counter[tuple[str, str, str]] = Counter(edge_counts)
        self.evidence_count = int(training_edges)
        self.observation_count = 0
        self.version = 0
        self.hypotheses: list[dict[str, Any]] = []
        self.hypothesis_digest = hashlib.sha256()
        self.confidence = {key: None for key in CONFIDENCE_FIELDS}
        self.source_refs = list(source_refs)
        self.entity_count = 0
        self.entity_digest = hashlib.sha256()
        # The training entity IDs are represented by their stable digest and count;
        # they remain available in the fitted model's training_nodes set.
        for node in sorted(training_nodes):
            self.entity_digest.update(node.encode("utf-8"))
            self.entity_digest.update(b"\n")
        self.entity_count = len(training_nodes)

    def _snapshot(self) -> dict[str, Any]:
        relations = [
            {"src_type": key[0], "operation": key[1], "dst_type": key[2], "count": count}
            for key, count in sorted(self.relations.items())
        ]
        state = {
            "A": {"entity_count": self.entity_count, "entity_digest_sha256": self.entity_digest.copy().hexdigest(),
                  "registry": "entity_registry.jsonl (entities first seen during held-out replay; baseline IDs summarized by digest)"},
            "E": {"evidence_count": self.evidence_count, "observation_count": self.observation_count,
                  "source_refs": self.source_refs, "integrity": "UNVERIFIED"},
            "R": {"relationship_count": sum(self.relations.values()), "counts_by_type_and_operation": relations},
            "P": {"status": "NOT_REPRESENTED_BY_SELECTED_OPTC_TABLES"},
            "T": {"status": "NOT_ENRICHED", "cti_references": []},
            "H": {"count": len(self.hypotheses), "hypothesis_digest_sha256": self.hypothesis_digest.copy().hexdigest()},
            "C": dict(self.confidence),
            "V": {"version": self.version, "rule_id": RULE_ID},
            "U": {"candidate_interventions": []},
        }
        canonical = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return {**state, "state_hash_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest()}

    def apply_observation(self, row: dict, src_type: str, dst_type: str,
                          model_assessment: dict | None = None) -> dict[str, Any]:
        """Apply one observed event, optionally attaching a separate derived assessment."""
        prior = self._snapshot()
        src, dst = str(row["src_node"]), str(row["dst_node"])
        for node, kind in ((src, src_type), (dst, dst_type)):
            if node not in self.known_entities:
                self.known_entities.add(node)
                self.entities[node] = kind
                self.entity_count += 1
                self.entity_digest.update(node.encode("utf-8"))
                self.entity_digest.update(b"\n")
        key = (src_type, str(row["operation"]), dst_type)
        self.relations[key] += 1
        self.evidence_count += 1
        self.observation_count += 1
        self.version += 1
        assessment = None
        if model_assessment is not None:
            assessment = {"data_origin": "DERIVED", **model_assessment}
            hypothesis = {"event_uuid": row.get("event_uuid"), "kind": "ANOMALY_REVIEW",
                          "status": "UNCONFIRMED", "assessment": assessment}
            self.hypotheses.append(hypothesis)
            self.hypothesis_digest.update(json.dumps(hypothesis, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            self.hypothesis_digest.update(b"\n")
        resulting = self._snapshot()
        return {
            "transition_rule": RULE_ID,
            "evidence": {"data_origin": "OBSERVED", "event_uuid": row.get("event_uuid"),
                         "source_ref": row.get("source_ref"), "source_sha256": row.get("source_sha256"),
                         "timestamp_ns": int(row["timestamp_rec"])},
            "model_assessment": assessment,
            "prior": {"version": prior["V"]["version"], "state_hash_sha256": prior["state_hash_sha256"],
                      "state": prior, "confidence": prior["C"]},
            "resulting": {"version": resulting["V"]["version"], "state_hash_sha256": resulting["state_hash_sha256"],
                          "state": resulting, "confidence": resulting["C"]},
        }

    def register_training_entities(self, path):
        """Write typed held-out entities first seen beyond the baseline, without labels."""
        with path.open("w", encoding="utf-8") as stream:
            for node, kind in sorted(self.entities.items()):
                stream.write(json.dumps({"entity_id": node, "entity_type": kind,
                                         "data_origin": "OBSERVED"}, ensure_ascii=False) + "\n")

    def snapshot(self) -> dict[str, Any]:
        state = self._snapshot()
        state["H"]["items"] = self.hypotheses
        return state
