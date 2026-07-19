"""
PathDefend Local Stack — Pattern Miner
----------------------------------------
Reads attack paths from Postgres and collapses them into abstract patterns.

Collapsing strategy:
  Paths are grouped by their "signature":
    (entry_point_type, target_type, edge_sequence_tuple, sorted_mitre_tuple)

  Paths with the same signature → one pattern.
  Pattern ID = AP-{sequential number}, e.g. AP-001, AP-042.

Output: writes attack_patterns table to Postgres (consumed by the Uploader).
"""

from __future__ import annotations
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, field

import psycopg2
import psycopg2.extras

sys.path.insert(0, "/app")

DB_DSN = os.environ.get("DATABASE_URL", "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")


@dataclass
class PathGroup:
    entry_point_type: str
    target_type: str
    edge_sequence: list[str]
    paths: list[dict] = field(default_factory=list)

    @property
    def frequency(self) -> int:
        return len(self.paths)

    @property
    def avg_risk(self) -> float:
        if not self.paths:
            return 0.0
        return round(sum(p["risk_score"] for p in self.paths) / len(self.paths), 2)

    @property
    def max_risk(self) -> float:
        return max((p["risk_score"] for p in self.paths), default=0.0)

    @property
    def avg_hops(self) -> float:
        if not self.paths:
            return 0.0
        return round(sum(p["hop_count"] for p in self.paths) / len(self.paths), 1)

    @property
    def all_mitre(self) -> list[str]:
        seen = set()
        result = []
        for p in self.paths:
            for t in (p.get("mitre_techniques") or []):
                if t and t not in seen:
                    seen.add(t)
                    result.append(t)
        return result

    @property
    def all_cves(self) -> list[str]:
        seen = set()
        result = []
        for p in self.paths:
            for c in (p.get("cves_involved") or []):
                if c and c not in seen:
                    seen.add(c)
                    result.append(c)
        return result

    @property
    def all_tech(self) -> list[str]:
        seen = set()
        result = []
        for p in self.paths:
            for t in (p.get("technology_stack") or []):
                if t and t not in seen:
                    seen.add(t)
                    result.append(t)
        return result

    @property
    def target_criticality(self) -> str:
        # Take the worst criticality across paths in this group
        order = ["Critical", "High", "Medium", "Low", "Info"]
        for crit in order:
            if any(p.get("target_criticality") == crit for p in self.paths):
                return crit
        return "Medium"


def _make_signature(path: dict) -> tuple:
    """Create a grouping key for a path."""
    steps = path.get("steps") or []
    # Edge sequence: look at step pairs to infer traversal type
    edge_seq = tuple(path.get("edge_sequence") or [])
    mitre_key = tuple(sorted(set(path.get("mitre_techniques") or [])))
    return (
        path["entry_point_type"],
        path["target_type"],
        edge_seq,
        mitre_key,
    )


def run():
    print("[miner] Starting pattern mining...")

    pg = psycopg2.connect(DB_DSN)

    # Load all attack paths
    with pg.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("""
            SELECT
                path_id, entry_point_type, target_type, target_criticality,
                steps, hop_count, risk_score,
                mitre_techniques, cves_involved, technology_stack
            FROM attack_paths
            ORDER BY risk_score DESC
        """)
        paths = [dict(row) for row in cur.fetchall()]

    print(f"[miner] Loaded {len(paths)} paths to mine")

    # Group paths by signature
    groups: dict[tuple, PathGroup] = {}
    for path in paths:
        # Reconstruct edge sequence from steps
        steps = path.get("steps") or []
        edge_seq = []
        for i in range(len(steps) - 1):
            # Edge type is stored in the connection, approximate from node types
            edge_seq.append(f"{steps[i].get('node_type','?')}→{steps[i+1].get('node_type','?')}")
        path["edge_sequence"] = edge_seq

        sig = _make_signature(path)
        if sig not in groups:
            groups[sig] = PathGroup(
                entry_point_type=path["entry_point_type"],
                target_type=path["target_type"],
                edge_sequence=edge_seq,
            )
        groups[sig].paths.append(path)

    # Sort groups by (frequency × avg_risk) descending — most impactful first
    sorted_groups = sorted(
        groups.values(),
        key=lambda g: g.frequency * g.avg_risk,
        reverse=True,
    )

    print(f"[miner] Collapsed into {len(sorted_groups)} patterns")

    # Write patterns table
    with pg.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS attack_patterns (
                pattern_id TEXT PRIMARY KEY,
                frequency INT,
                risk_score FLOAT,
                entry_point_type TEXT,
                target_type TEXT,
                target_criticality TEXT,
                hop_count_avg FLOAT,
                mitre_techniques JSONB,
                cves JSONB,
                technology_stack JSONB,
                edge_sequence JSONB,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
            TRUNCATE attack_patterns;
        """)
    pg.commit()

    for i, group in enumerate(sorted_groups, start=1):
        pattern_id = f"AP-{i:03d}"
        with pg.cursor() as cur:
            cur.execute("""
                INSERT INTO attack_patterns
                    (pattern_id, frequency, risk_score, entry_point_type, target_type,
                     target_criticality, hop_count_avg, mitre_techniques, cves,
                     technology_stack, edge_sequence)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (
                pattern_id,
                group.frequency,
                group.max_risk,
                group.entry_point_type,
                group.target_type,
                group.target_criticality,
                group.avg_hops,
                psycopg2.extras.Json(group.all_mitre),
                psycopg2.extras.Json(group.all_cves),
                psycopg2.extras.Json(group.all_tech),
                psycopg2.extras.Json(group.edge_sequence),
            ))
        pg.commit()

    pg.close()
    print(f"[miner] Done — {len(sorted_groups)} patterns written")
    return {"patterns": len(sorted_groups), "paths_mined": len(paths)}


if __name__ == "__main__":
    run()
