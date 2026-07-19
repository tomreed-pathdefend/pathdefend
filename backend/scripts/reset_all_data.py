"""
Full data reset script — wipes all scan/entity/snapshot data from Postgres and Neo4j.

KEEPS: tenants, tenant_members, industry_templates, knowledge_packages,
       chat_conversations, chat_messages, public_chat_sessions

WIPES (all tenants):
  Postgres: scans, tenant_assets, tenant_vulnerabilities, tenant_alerts, daily_snapshots
  Neo4j:    all (:Asset) nodes and relationships

Usage:
    cd backend
    python scripts/reset_all_data.py
    python scripts/reset_all_data.py --confirm   # skip interactive prompt
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlalchemy import create_engine, text
from app.core.config import settings
from app.core.neo4j import driver as neo4j_driver

engine = create_engine(settings.database_url)

TABLES = [
    "daily_snapshots",
    "tenant_alerts",
    "tenant_vulnerabilities",
    "tenant_assets",
    "scans",
]

def reset_postgres():
    with engine.connect() as conn:
        for table in TABLES:
            result = conn.execute(text(f"DELETE FROM {table}"))
            print(f"  [{table}] deleted {result.rowcount} rows")
        conn.commit()
    print("Postgres: done.")

def reset_neo4j():
    with neo4j_driver.session() as session:
        result = session.run("MATCH (n:Asset) DETACH DELETE n RETURN count(n) AS deleted")
        record = result.single()
        deleted = record["deleted"] if record else 0
        print(f"  Neo4j: deleted {deleted} Asset nodes (+ all relationships)")
    print("Neo4j: done.")

def main():
    confirm = "--confirm" in sys.argv
    if not confirm:
        print("\n⚠️  This will permanently delete ALL scan/asset/vuln/alert/snapshot data.")
        print("    (tenants, members, templates, chat history are preserved)")
        ans = input("\n    Type YES to continue: ").strip()
        if ans != "YES":
            print("Aborted.")
            sys.exit(0)

    print("\nResetting Postgres...")
    reset_postgres()

    print("\nResetting Neo4j...")
    reset_neo4j()

    print("\n✅  Reset complete. Upload new scans to rebuild data from scratch.")

if __name__ == "__main__":
    main()
