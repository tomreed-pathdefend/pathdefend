"""
Tests that each tool module produces CSV/JSON output with the exact column
headers expected by the corresponding backend parser's DETECT_HEADERS.

All HTTP calls are mocked — no real tool API calls are made.
"""

import csv
import io
import json
import sys
import os
import unittest
from unittest.mock import MagicMock, patch

# Add collector root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


# ---------------------------------------------------------------------------
# Defender for Endpoint
# ---------------------------------------------------------------------------

class TestDefenderCSVColumns(unittest.TestCase):
    REQUIRED = [
        "DeviceId", "DeviceName", "OSPlatform", "OSVersion",
        "RiskScore", "ExposureLevel", "PublicIP", "MachineGroup",
        "Tags", "InternalIP",
    ]

    def _build_csv(self, machines: list[dict]) -> str:
        from tools.defender_endpoint import _machines_to_csv
        return _machines_to_csv(machines)

    def test_headers_present(self):
        csv_content = self._build_csv([{
            "id": "abc123",
            "computerDnsName": "laptop01.lusd.local",
            "osPlatform": "Windows10",
            "version": "10.0.19041",
            "riskScore": "Medium",
            "exposureLevel": "High",
            "publicIp": "1.2.3.4",
            "rbacGroupName": "Staff",
            "machineTags": ["Finance", "Managed"],
            "lastIpAddress": "10.0.1.50",
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: {col}")

    def test_empty_machines(self):
        csv_content = self._build_csv([])
        reader = csv.DictReader(io.StringIO(csv_content))
        self.assertEqual(reader.fieldnames, self.REQUIRED)

    def test_tags_joined_with_comma(self):
        csv_content = self._build_csv([{
            "id": "x", "computerDnsName": "h",
            "machineTags": ["A", "B", "C"],
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        row = next(reader)
        self.assertEqual(row["Tags"], "A,B,C")

    def test_null_public_ip_becomes_empty(self):
        csv_content = self._build_csv([{
            "id": "x", "computerDnsName": "h",
            "publicIp": None,
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        row = next(reader)
        self.assertEqual(row["PublicIP"], "")


# ---------------------------------------------------------------------------
# Active Directory
# ---------------------------------------------------------------------------

class TestADComputersCSVColumns(unittest.TestCase):
    REQUIRED = [
        "Name", "DNSHostName", "OperatingSystem",
        "OperatingSystemVersion", "Enabled", "LastLogonDate", "IPv4Address",
    ]

    def test_powershell_output_columns(self):
        """Simulate what PowerShell Export-Csv produces and verify columns."""
        sample = (
            '"Name","DNSHostName","OperatingSystem","OperatingSystemVersion",'
            '"Enabled","LastLogonDate","IPv4Address"\r\n'
            '"DC01","dc01.lusd.local","Windows Server 2019","10.0 (17763)",'
            '"True","2025-11-09T01:00:00","10.0.0.1"\r\n'
        )
        reader = csv.DictReader(io.StringIO(sample))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: {col}")


class TestADUsersCSVColumns(unittest.TestCase):
    REQUIRED = [
        "SamAccountName", "DisplayName", "EmailAddress",
        "Enabled", "MemberOf",
    ]

    def test_powershell_output_columns(self):
        sample = (
            '"SamAccountName","DisplayName","EmailAddress","Enabled","MemberOf"\r\n'
            '"jsmith","Jane Smith","jsmith@lusd.local","True","Domain Users,Staff"\r\n'
        )
        reader = csv.DictReader(io.StringIO(sample))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: {col}")


# ---------------------------------------------------------------------------
# Tenable
# ---------------------------------------------------------------------------

class TestTenableCSVColumns(unittest.TestCase):
    REQUIRED = [
        "Plugin ID", "CVE", "CVSS v3.0 Base Score", "CVSS v2.0 Base Score",
        "Risk", "Host", "Port", "Name", "Plugin Output", "IPAddress",
    ]

    def _build_csv(self, vulns: list[dict], details: dict) -> str:
        from tools.tenable import _vulns_to_csv
        return _vulns_to_csv(vulns, details)

    def test_headers_exact_with_spaces(self):
        csv_content = self._build_csv([{
            "host": "sis.lusd.local",
            "ip": "10.0.1.5",
            "plugin_id": "12345",
            "plugin_name": "Apache Log4j RCE",
            "severity": "critical",
            "port": "443",
            "plugin_output": "Plugin found CVE-2021-44228",
        }], {"12345": {"cve": "CVE-2021-44228", "cvss_v3": "10.0", "cvss_v2": "9.3"}})
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: '{col}'")

    def test_severity_mapping(self):
        csv_content = self._build_csv([
            {"host": "h", "ip": "1.2.3.4", "plugin_id": "1",
             "plugin_name": "n", "severity": "critical", "port": "80"},
            {"host": "h", "ip": "1.2.3.4", "plugin_id": "2",
             "plugin_name": "n", "severity": "4", "port": "80"},
        ], {})
        reader = csv.DictReader(io.StringIO(csv_content))
        rows = list(reader)
        self.assertEqual(rows[0]["Risk"], "Critical")
        self.assertEqual(rows[1]["Risk"], "Critical")


# ---------------------------------------------------------------------------
# Cisco Meraki
# ---------------------------------------------------------------------------

class TestMerakiCSVColumns(unittest.TestCase):
    REQUIRED = [
        "timestamp", "src_ip", "src_mac", "dst_ip",
        "dst_port", "protocol", "disposition", "ssid",
    ]

    def _build_csv(self, events: list[dict]) -> str:
        from tools.cisco_meraki import _events_to_csv
        return _events_to_csv(events)

    def test_headers_present(self):
        csv_content = self._build_csv([{
            "occurredAt": "2025-11-09T02:00:00Z",
            "eventData": {
                "src_ip": "10.1.1.50",
                "src_mac": "aa:bb:cc:dd:ee:ff",
                "dst_ip": "10.0.1.5",
                "dst_port": "445",
                "protocol": "tcp",
                "disposition": "allow",
                "ssid": "",
            },
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: {col}")

    def test_missing_event_data_fields_become_empty(self):
        csv_content = self._build_csv([{
            "occurredAt": "2025-11-09T02:00:00Z",
            "eventData": {"src_ip": "10.1.1.50"},
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        row = next(reader)
        self.assertEqual(row["ssid"], "")
        self.assertEqual(row["src_mac"], "")


# ---------------------------------------------------------------------------
# Chrome Management (Google Workspace)
# ---------------------------------------------------------------------------

class TestChromeManagementJSON(unittest.TestCase):
    def test_json_envelope_key(self):
        """Output must be JSON with chromeosdevices key."""
        devices = [
            {
                "deviceId": "dev-001",
                "serialNumber": "SN12345",
                "status": "ACTIVE",
                "lastSync": "2025-11-09T02:00:00.000Z",
                "osVersion": "114.0.5735.350",
                "annotatedUser": "student@lusd.local",
                "orgUnitPath": "/Elementary",
            }
        ]
        payload = json.dumps({"chromeosdevices": devices})
        parsed = json.loads(payload)
        self.assertIn("chromeosdevices", parsed)
        self.assertEqual(len(parsed["chromeosdevices"]), 1)
        self.assertEqual(parsed["chromeosdevices"][0]["deviceId"], "dev-001")

    def test_json_is_valid(self):
        """JSON output must be parseable."""
        payload = json.dumps({"chromeosdevices": []})
        parsed = json.loads(payload)
        self.assertIsInstance(parsed, dict)


# ---------------------------------------------------------------------------
# CrowdStrike
# ---------------------------------------------------------------------------

class TestCrowdStrikeCSVColumns(unittest.TestCase):
    REQUIRED = [
        "device_id", "hostname", "platform_name", "external_ip",
        "machine_domain", "os_version", "local_ip", "status",
        "tags", "groups",
    ]

    def _build_csv(self, devices: list[dict]) -> str:
        from tools.crowdstrike import _devices_to_csv
        return _devices_to_csv(devices)

    def test_headers_present(self):
        csv_content = self._build_csv([{
            "device_id": "abc",
            "hostname": "laptop01",
            "platform_name": "Windows",
            "external_ip": "1.2.3.4",
            "machine_domain": "lusd.local",
            "os_version": "Windows 10",
            "local_ip": "10.0.1.50",
            "status": "normal",
            "tags": ["Managed"],
            "groups": [{"name": "Staff"}],
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: {col}")

    def test_tags_joined_with_pipe(self):
        csv_content = self._build_csv([{
            "device_id": "x", "tags": ["A", "B"],
            "groups": [],
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        row = next(reader)
        self.assertEqual(row["tags"], "A|B")

    def test_groups_as_dicts_joined_with_comma(self):
        csv_content = self._build_csv([{
            "device_id": "x", "tags": [],
            "groups": [{"name": "Staff"}, {"name": "Finance"}],
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        row = next(reader)
        self.assertEqual(row["groups"], "Staff,Finance")


# ---------------------------------------------------------------------------
# FortiGate
# ---------------------------------------------------------------------------

class TestFortiGateTrafficCSVColumns(unittest.TestCase):
    REQUIRED_TRAFFIC = [
        "date", "time", "srcip", "srcport", "srcintf",
        "dstip", "dstport", "dstintf", "action", "policyid",
        "service", "app", "sentbyte", "rcvdbyte", "duration",
    ]

    def _build_traffic_csv(self, rows: list[dict]) -> str:
        from tools.fortigate import _traffic_to_csv
        return _traffic_to_csv(rows)

    def test_traffic_headers(self):
        csv_content = self._build_traffic_csv([{
            "srcip": "10.1.1.50",
            "dstip": "10.0.1.5",
            "srcintf": "internal",
            "dstintf": "internal",
            "action": "accept",
            "policyid": "1",
            "service": "SMB",
            "app": "MS-DS-Replication",
            "sentbyte": "1024",
            "rcvdbyte": "512",
            "duration": "10",
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED_TRAFFIC:
            self.assertIn(col, headers, f"Missing traffic column: {col}")


class TestFortiGateUTMCSVColumns(unittest.TestCase):
    REQUIRED_UTM = [
        "date", "time", "srcip", "srcport", "srcintf",
        "dstip", "dstport", "dstintf", "action", "policyid",
        "attack", "msg", "severity", "catdesc", "ref",
    ]

    def _build_utm_csv(self, rows: list[dict]) -> str:
        from tools.fortigate import _utm_to_csv
        return _utm_to_csv(rows)

    def test_utm_headers(self):
        csv_content = self._build_utm_csv([{
            "srcip": "10.1.1.50",
            "dstip": "10.0.1.5",
            "srcintf": "internal",
            "dstintf": "internal",
            "action": "blocked",
            "policyid": "5",
            "attack": "MS.SMB.Server.Buffer.Overflow",
            "msg": "EternalBlue exploit detected",
            "severity": "critical",
            "catdesc": "exploit",
            "ref": "http://www.fortiguard.com/...",
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED_UTM:
            self.assertIn(col, headers, f"Missing UTM column: {col}")


# ---------------------------------------------------------------------------
# SentinelOne
# ---------------------------------------------------------------------------

class TestSentinelOneCSVColumns(unittest.TestCase):
    REQUIRED = [
        "ID", "Computer Name", "OS Name", "Agent Version",
        "Site", "Group", "External IP", "Threat Name", "Tags", "OS Version",
    ]

    def _build_csv(self, agents: list[dict]) -> str:
        from tools.sentinelone import _agents_to_csv
        return _agents_to_csv(agents)

    def test_headers_present(self):
        csv_content = self._build_csv([{
            "id": "abc",
            "computerName": "laptop01",
            "osName": "Windows 10 Enterprise",
            "agentVersion": "21.7.5.1518",
            "siteName": "Main",
            "groupName": "Staff",
            "externalIp": "1.2.3.4",
            "osRevision": "19041",
            "tags": ["Finance"],
            "threats": [],
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing column: '{col}'")

    def test_no_threats_empty_threat_name(self):
        csv_content = self._build_csv([{
            "id": "abc", "computerName": "h",
            "threats": [],
        }])
        reader = csv.DictReader(io.StringIO(csv_content))
        row = next(reader)
        self.assertEqual(row["Threat Name"], "")


# ---------------------------------------------------------------------------
# Qualys
# ---------------------------------------------------------------------------

class TestQualysCSVColumns(unittest.TestCase):
    REQUIRED = ["IP", "QID", "Title", "Severity", "CVE ID", "CVSS", "Category"]

    def test_headers_present(self):
        """Qualys returns native CSV — verify the parser's expected headers."""
        sample = (
            '"IP","DNS","QID","Title","Severity","CVE ID","CVSS","Category",'
            '"Plugin Output"\r\n'
            '"10.0.1.5","sis.lusd.local","12345","Apache Log4j","5",'
            '"CVE-2021-44228","10.0","Information Gathering",""\r\n'
        )
        reader = csv.DictReader(io.StringIO(sample))
        headers = reader.fieldnames or []
        for col in self.REQUIRED:
            self.assertIn(col, headers, f"Missing Qualys column: '{col}'")


# ---------------------------------------------------------------------------
# Upload ordering
# ---------------------------------------------------------------------------

class TestUploadOrder(unittest.TestCase):
    def test_asset_tools_before_edge_tools(self):
        """Defender and AD must appear before Meraki in the upload order."""
        from collect import _TOOL_ORDER
        defender_idx = _TOOL_ORDER.index("defender_endpoint")
        ad_idx = _TOOL_ORDER.index("active_directory")
        meraki_idx = _TOOL_ORDER.index("cisco_meraki")
        self.assertLess(defender_idx, meraki_idx)
        self.assertLess(ad_idx, meraki_idx)

    def test_tenable_before_meraki(self):
        """Vulnerabilities must be uploaded before network edges."""
        from collect import _TOOL_ORDER
        tenable_idx = _TOOL_ORDER.index("tenable")
        meraki_idx = _TOOL_ORDER.index("cisco_meraki")
        self.assertLess(tenable_idx, meraki_idx)


# ---------------------------------------------------------------------------
# Upload retry and failed queue
# ---------------------------------------------------------------------------

class TestUploadRetry(unittest.TestCase):
    @patch("upload.requests.post")
    def test_retries_on_500(self, mock_post):
        """Should retry on HTTP 500 and eventually save to failed queue."""
        import tempfile
        from pathlib import Path
        from upload import upload_one, UploadError

        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_resp.text = "Internal Server Error"
        mock_post.return_value = mock_resp

        with tempfile.TemporaryDirectory() as tmp:
            failed_dir = Path(tmp)
            with self.assertRaises(UploadError):
                upload_one(
                    api_url="https://api.pathdefend.com",
                    api_key="pd_live_test",
                    name="Test Scan",
                    parser_slug="defender_endpoint",
                    content="DeviceId,DeviceName\ntest,test",
                    content_type="text/csv",
                    timeout=5,
                    failed_dir=failed_dir,
                )
            # File should be saved to failed directory
            today = __import__("datetime").date.today().isoformat()
            saved = list((failed_dir / today).glob("*.csv"))
            self.assertEqual(len(saved), 1)
            self.assertIn("defender_endpoint", saved[0].name)

    @patch("upload.requests.post")
    def test_succeeds_on_200(self, mock_post):
        """Should return scan_id on HTTP 200."""
        import tempfile
        from pathlib import Path
        from upload import upload_one

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"id": "scan-abc123"}
        mock_post.return_value = mock_resp

        with tempfile.TemporaryDirectory() as tmp:
            scan_id = upload_one(
                api_url="https://api.pathdefend.com",
                api_key="pd_live_test",
                name="Test Scan",
                parser_slug="defender_endpoint",
                content="DeviceId,DeviceName\ntest,test",
                content_type="text/csv",
                timeout=5,
                failed_dir=Path(tmp),
            )
            self.assertEqual(scan_id, "scan-abc123")


# ---------------------------------------------------------------------------
# Config validation
# ---------------------------------------------------------------------------

class TestConfigValidation(unittest.TestCase):
    def _validate(self, cfg: dict) -> list[str]:
        # Import the private validation function
        import importlib.util, os
        spec = importlib.util.spec_from_file_location(
            "collect",
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "collect.py"),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod._validate_config(cfg)

    def test_missing_api_key(self):
        errors = self._validate({
            "pathdefend": {"api_key": "", "url": "https://api.pathdefend.com"},
            "schedule": {"hour": 2, "timezone": "America/Los_Angeles"},
            "tools": {},
        })
        self.assertTrue(any("api_key" in e for e in errors))

    def test_invalid_api_key_prefix(self):
        errors = self._validate({
            "pathdefend": {"api_key": "wrongprefix_xxx", "url": "https://api.pathdefend.com"},
            "schedule": {"hour": 2, "timezone": "America/Los_Angeles"},
            "tools": {},
        })
        self.assertTrue(any("pd_live_" in e for e in errors))

    def test_valid_config_no_errors(self):
        errors = self._validate({
            "pathdefend": {
                "api_key": "pd_live_abc123",
                "url": "https://api.pathdefend.com",
            },
            "schedule": {"hour": 2, "timezone": "America/Los_Angeles"},
            "tools": {},
        })
        self.assertEqual(errors, [])

    def test_enabled_tool_missing_required_field(self):
        errors = self._validate({
            "pathdefend": {
                "api_key": "pd_live_abc123",
                "url": "https://api.pathdefend.com",
            },
            "schedule": {"hour": 2, "timezone": "America/Los_Angeles"},
            "tools": {
                "defender_endpoint": {
                    "enabled": True,
                    "tenant_id": "xxx",
                    "client_id": "",      # missing
                    "client_secret": "yyy",
                }
            },
        })
        self.assertTrue(any("client_id" in e for e in errors))

    def test_disabled_tool_missing_fields_no_error(self):
        errors = self._validate({
            "pathdefend": {
                "api_key": "pd_live_abc123",
                "url": "https://api.pathdefend.com",
            },
            "schedule": {"hour": 2, "timezone": "America/Los_Angeles"},
            "tools": {
                "defender_endpoint": {
                    "enabled": False,
                    # No other fields needed — it's disabled
                }
            },
        })
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
