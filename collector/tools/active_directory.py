"""
Active Directory — collector tool.

Runs PowerShell on the local machine (or a remote DC via WinRM).
No credentials needed if the Collector runs on a domain-joined Windows machine
under a service account with AD read access.

Produces two CollectionResult objects:
  1. Computers CSV (parser_slug: active_directory)
  2. Users CSV    (parser_slug: active_directory)

The backend parser auto-detects which is which from the headers.

Output columns — computers:
  Name, DNSHostName, OperatingSystem, OperatingSystemVersion,
  Enabled, LastLogonDate, IPv4Address

Output columns — users:
  SamAccountName, DisplayName, EmailAddress, Enabled, MemberOf
"""

from __future__ import annotations
import logging
import platform
import subprocess
import tempfile
from pathlib import Path

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.active_directory")

_COMPUTERS_PS = r"""
Get-ADComputer -Filter * {server_arg}-Properties Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate,IPv4Address |
Select-Object Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate,IPv4Address |
Export-Csv -NoTypeInformation -Encoding UTF8 -Path '{output_path}'
"""

_USERS_PS = r"""
Get-ADUser -Filter * {server_arg}-Properties SamAccountName,DisplayName,EmailAddress,Enabled,MemberOf |
Select-Object SamAccountName,DisplayName,EmailAddress,Enabled,@{{Name='MemberOf';Expression={{($_.MemberOf | Get-ADGroup | Select-Object -ExpandProperty Name) -join ','}}}} |
Export-Csv -NoTypeInformation -Encoding UTF8 -Path '{output_path}'
"""

_TEST_PS = r"""
$c = (Get-ADComputer -Filter * {server_arg}| Measure-Object).Count
$u = (Get-ADUser -Filter * {server_arg}| Measure-Object).Count
Write-Output "$c computers $u users"
"""


def _powershell_exe() -> str:
    """Return the PowerShell executable name available on this system."""
    for exe in ("powershell.exe", "pwsh.exe", "pwsh"):
        try:
            result = subprocess.run(
                [exe, "-Command", "echo ok"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                return exe
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    raise ToolError(
        "PowerShell not found. Install PowerShell or RSAT AD tools. "
        "See the user manual for instructions."
    )


def _run_ps(exe: str, script: str) -> str:
    """Run a PowerShell script string, return stdout. Raise ToolError on failure."""
    result = subprocess.run(
        [exe, "-NonInteractive", "-NoProfile", "-Command", script],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        raise ToolError(
            f"PowerShell error (exit {result.returncode}): "
            f"{result.stderr.strip()[:500]}"
        )
    return result.stdout.strip()


def _server_arg(server: str) -> str:
    return f"-Server '{server}' " if server.strip() else ""


class ActiveDirectoryTool(BaseTool):
    SLUG = "active_directory"

    def test(self) -> tuple[bool, str]:
        if platform.system() != "Windows":
            return False, "Active Directory collection requires Windows"
        try:
            exe = _powershell_exe()
            server = self.config.get("server", "")
            s_arg = _server_arg(server)
            script = _TEST_PS.format(server_arg=s_arg)
            out = _run_ps(exe, script)
            # out: "602 computers 421 users"
            return True, out
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        if platform.system() != "Windows":
            raise ToolError(
                "Active Directory collection requires Windows. "
                "Skipping on this platform."
            )
        try:
            exe = _powershell_exe()
            server = self.config.get("server", "")
            s_arg = _server_arg(server)

            results = []

            with tempfile.TemporaryDirectory() as tmp:
                comp_path = Path(tmp) / "computers.csv"
                user_path = Path(tmp) / "users.csv"

                # Computers
                logger.info("[active_directory] Exporting computers...")
                comp_script = _COMPUTERS_PS.format(
                    server_arg=s_arg,
                    output_path=str(comp_path),
                )
                _run_ps(exe, comp_script)
                comp_csv = comp_path.read_text(encoding="utf-8-sig")
                comp_count = max(0, comp_csv.count("\n") - 1)
                logger.info(f"[active_directory] Exported {comp_count} computers")
                results.append(CollectionResult(
                    tool_slug=self.SLUG,
                    parser_slug="active_directory",
                    content=comp_csv,
                    content_type="text/csv",
                    upload_name="Active Directory Computers",
                    row_count=comp_count,
                ))

                # Users
                logger.info("[active_directory] Exporting users...")
                user_script = _USERS_PS.format(
                    server_arg=s_arg,
                    output_path=str(user_path),
                )
                _run_ps(exe, user_script)
                user_csv = user_path.read_text(encoding="utf-8-sig")
                user_count = max(0, user_csv.count("\n") - 1)
                logger.info(f"[active_directory] Exported {user_count} users")
                results.append(CollectionResult(
                    tool_slug=self.SLUG,
                    parser_slug="active_directory",
                    content=user_csv,
                    content_type="text/csv",
                    upload_name="Active Directory Users",
                    row_count=user_count,
                ))

            return results

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"active_directory collection failed: {exc}") from exc
