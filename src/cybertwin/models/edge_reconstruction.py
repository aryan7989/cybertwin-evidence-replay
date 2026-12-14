"""Streaming benign-edge surprisal baseline for historical attack triage."""
from collections import Counter
from math import log
from typing import Callable, Iterable

class EdgeSurprisalModel:
    """Rank edges by rarity under a benign training graph.

    This is an interpretable unsupervised baseline, not a temporal GNN and not
    a calibrated probability. Ground-truth labels are not accepted by fit/score.
    """
    def __init__(self, alpha: float = 0.5):
        if alpha <= 0:
            raise ValueError("alpha must be positive")
        self.alpha = alpha
        self.edge_counts: Counter[tuple[str, str, str]] = Counter()
        self.operation_counts: Counter[str] = Counter()
        self.training_nodes: set[str] = set()
        self.total_edges = 0

    @staticmethod
    def edge_key(row: dict, node_type: Callable[[str], str]) -> tuple[str, str, str]:
        return (node_type(row["src_node"]), str(row["operation"]), node_type(row["dst_node"]))

    def fit(self, rows: Iterable[dict], node_type: Callable[[str], str]) -> "EdgeSurprisalModel":
        for row in rows:
            key = self.edge_key(row, node_type)
            self.edge_counts[key] += 1
            self.operation_counts[key[1]] += 1
            self.training_nodes.add(row["src_node"])
            self.training_nodes.add(row["dst_node"])
            self.total_edges += 1
        if not self.total_edges:
            raise ValueError("No training edges were provided")
        return self

    def score(self, row: dict, node_type: Callable[[str], str]) -> dict[str, float]:
        if not self.total_edges:
            raise RuntimeError("Fit the model before scoring")
        key = self.edge_key(row, node_type)
        edge_vocab = len(self.edge_counts) + 1
        op_vocab = len(self.operation_counts) + 1
        edge_probability = (self.edge_counts[key] + self.alpha) / (self.total_edges + self.alpha * edge_vocab)
        op_probability = (self.operation_counts[key[1]] + self.alpha) / (self.total_edges + self.alpha * op_vocab)
        edge_surprisal = -log(edge_probability)
        operation_surprisal = -log(op_probability)
        novel_endpoints = float(row["src_node"] not in self.training_nodes) + float(row["dst_node"] not in self.training_nodes)
        score = edge_surprisal + 0.25 * operation_surprisal + 0.5 * novel_endpoints
        return {"score": score, "edge_surprisal": edge_surprisal,
                "operation_surprisal": operation_surprisal, "novel_endpoints": novel_endpoints}
