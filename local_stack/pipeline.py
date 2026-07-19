"""
PathDefend Local Stack — Pipeline Orchestrator
------------------------------------------------
Runs the full pipeline in sequence:
  normalizer → ontology → engine → miner → uploader

Can be triggered on a schedule (cron) or manually.
Each step is a Python module with a run() function.
"""

from __future__ import annotations
import sys
import time
import os

sys.path.insert(0, "/app")


def wait_for_postgres(max_retries=30):
    import psycopg2
    db_dsn = os.environ.get("DATABASE_URL", "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")
    for i in range(max_retries):
        try:
            conn = psycopg2.connect(db_dsn)
            conn.close()
            print("[pipeline] Postgres ready")
            return
        except Exception:
            print(f"[pipeline] Waiting for Postgres ({i+1}/{max_retries})...")
            time.sleep(2)
    raise RuntimeError("Postgres not available")


def wait_for_neo4j(max_retries=30):
    from neo4j import GraphDatabase
    uri  = os.environ.get("NEO4J_URI",     "bolt://neo4j:7687")
    user = os.environ.get("NEO4J_USER",    "neo4j")
    pwd  = os.environ.get("NEO4J_PASSWORD","PathDefend!")
    for i in range(max_retries):
        try:
            driver = GraphDatabase.driver(uri, auth=(user, pwd))
            with driver.session() as s:
                s.run("RETURN 1")
            driver.close()
            print("[pipeline] Neo4j ready")
            return
        except Exception:
            print(f"[pipeline] Waiting for Neo4j ({i+1}/{max_retries})...")
            time.sleep(3)
    raise RuntimeError("Neo4j not available")


def run_pipeline():
    print("=" * 60)
    print("[pipeline] PathDefend Local Stack Pipeline")
    print("=" * 60)

    wait_for_postgres()
    wait_for_neo4j()

    steps = [
        ("Normalizer",          "normalizer.main",  "run"),
        ("Ontology Builder",    "ontology.main",    "run"),
        ("Attack Path Engine",  "engine.main",      "run"),
        ("Pattern Miner",       "miner.main",       "run"),
        ("Uploader",            "uploader.main",    "run"),
    ]

    results = {}
    for name, module_path, fn_name in steps:
        print(f"\n[pipeline] ── {name} ──")
        t0 = time.time()
        try:
            import importlib
            mod = importlib.import_module(module_path)
            result = getattr(mod, fn_name)()
            elapsed = round(time.time() - t0, 1)
            print(f"[pipeline] {name} completed in {elapsed}s — {result}")
            results[name] = {"status": "ok", "elapsed_s": elapsed, "result": result}
        except Exception as e:
            elapsed = round(time.time() - t0, 1)
            print(f"[pipeline] {name} FAILED after {elapsed}s: {e}")
            results[name] = {"status": "error", "error": str(e)}
            # Continue pipeline even if one step fails (except normalizer/ontology)
            if name in ("Normalizer", "Ontology Builder"):
                print("[pipeline] Critical step failed — aborting")
                break

    print("\n" + "=" * 60)
    print("[pipeline] Pipeline complete")
    for step, r in results.items():
        status = "✓" if r["status"] == "ok" else "✗"
        print(f"  {status} {step}: {r.get('elapsed_s', '?')}s")
    print("=" * 60)
    return results


if __name__ == "__main__":
    run_pipeline()
