# PathDefend Collector

Automated nightly export and upload for PathDefend. Connects to your existing security tools, downloads their latest data, and uploads it to PathDefend automatically — replacing the manual CSV export workflow.

**Install once. Runs every night. Your attack graph stays current.**

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Create your config file
cp config.example.yaml config.yaml
# Edit config.yaml — add your PathDefend API key and enable your tools

# 3. Test connections
python collect.py --test

# 4. Run once to verify
python collect.py --once

# 5. Schedule nightly run
# Windows (run PowerShell as Administrator):
powershell -File install\windows_task.ps1

# Linux / Mac:
bash install/cron_install.sh
```

## Supported Tools

| Tool | Parser |
|------|--------|
| Microsoft Defender for Endpoint | `defender_endpoint` |
| Active Directory (computers + users) | `active_directory` |
| Tenable.io / Nessus | `tenable` |
| Cisco Meraki | `cisco_meraki` |
| Google Workspace / Chrome Management | `chrome_management` |
| CrowdStrike Falcon | `crowdstrike` |
| FortiGate (traffic + UTM) | `fortigate` |
| SentinelOne | `sentinelone` |
| Qualys VM | `qualys` |

## Documentation

- **Setup guide (per-tool credentials):** [`docs/collector-user-manual.md`](../docs/collector-user-manual.md)
- **Technical spec:** [`docs/collector-functional-spec.md`](../docs/collector-functional-spec.md)
- **Architecture overview:** [`docs/collector.md`](../docs/collector.md)

## Security

- Credentials stay on your machine — PathDefend never sees them
- Only collected CSV/JSON data is uploaded (not credentials)
- The PathDefend API key has upload-only scope — cannot read data
- Open source (MIT) — inspect the code before running it on your network

## License

MIT License — see LICENSE file.
