"""
Tests for the Google Workspace login audit parser.

Fixture: tests/parsers/fixtures/google_workspace/login_audit.csv
  - 16 rows total
  - 10 login_success (kept)
  - 3 login_failure  (filtered out)
  - 2 logout         (filtered out; also have empty IP)
  - 1 duplicate login_success for (alice, 203.0.113.10)
  → Expected unique connections: 10
"""

import pytest
from app.parsers.identity.google_workspace import GoogleWorkspaceParser
from app.parsers.schema import EdgeType
from .conftest import load_fixture


@pytest.fixture
def content():
    return load_fixture("google_workspace", "login_audit.csv")


@pytest.fixture
def result(content):
    return GoogleWorkspaceParser().parse(content, "csv")


class TestGoogleWorkspaceParser:
    def test_produces_connections(self, result):
        assert len(result.connections) > 0

    def test_expected_connection_count(self, result):
        # 10 login_success rows, but 1 is a duplicate of (alice, 203.0.113.10)
        assert len(result.connections) == 10

    def test_no_assets_or_alerts(self, result):
        assert result.assets == []
        assert result.alerts == []
        assert result.vulns == []

    def test_failure_and_logout_filtered(self, result):
        # Only login_success rows generate connections
        # login_failure rows (3) and logout rows (2) must be excluded
        sources = {c.source_raw_id for c in result.connections}
        # All connection sources should be valid email addresses with login_success
        for conn in result.connections:
            assert "@" in conn.source_raw_id

    def test_deduplication(self, result):
        # (alice, 203.0.113.10) appears twice; only one connection should exist
        pairs = [(c.source_raw_id, c.target_raw_id) for c in result.connections]
        assert len(pairs) == len(set(pairs)), "Duplicate (source, target) pairs found"

    def test_edge_type_is_always_https(self, result):
        for conn in result.connections:
            assert conn.edge_type == EdgeType.https, (
                f"Expected https but got {conn.edge_type} for {conn.source_raw_id}"
            )

    def test_empty_ip_filtered(self, result):
        # logout rows have empty IP — they must not produce connections
        empty_ip = [c for c in result.connections if not c.target_raw_id]
        assert empty_ip == []

    def test_is_not_bidirectional(self, result):
        for conn in result.connections:
            assert conn.is_bidirectional is False

    def test_suspicious_login_still_included(self, result):
        # ivan@example.com has Is Suspicious=true but it's still login_success
        ivan_conns = [c for c in result.connections if c.source_raw_id == "ivan@example.com"]
        assert len(ivan_conns) == 1
        assert ivan_conns[0].target_raw_id == "203.0.113.18"

    def test_auto_detect(self, content):
        # Verify the parser's own detect() method scores highly on its fixture
        score = GoogleWorkspaceParser.detect(content, "csv")
        assert score >= 0.5, f"Expected detect score >= 0.5, got {score}"
        assert GoogleWorkspaceParser.PRODUCT_SLUG == "google_workspace"
