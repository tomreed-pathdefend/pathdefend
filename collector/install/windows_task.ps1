# PathDefend Collector — Windows Task Scheduler installer
# Run as Administrator in PowerShell:
#   powershell -File install\windows_task.ps1

param(
    [string]$CollectorPath = $PSScriptRoot | Split-Path,
    [string]$PythonPath    = "python",
    [string]$TaskName      = "PathDefend Collector"
)

# Read hour from config.yaml if it exists
$Hour = 2
$ConfigPath = Join-Path $CollectorPath "config.yaml"
if (Test-Path $ConfigPath) {
    $Content = Get-Content $ConfigPath -Raw
    if ($Content -match "^\s*hour:\s*(\d+)") {
        $Hour = [int]$Matches[1]
    }
}

$TimeStr = "{0:D2}:00AM" -f $Hour

$Action = New-ScheduledTaskAction `
    -Execute $PythonPath `
    -Argument "collect.py --once" `
    -WorkingDirectory $CollectorPath

$Trigger = New-ScheduledTaskTrigger -Daily -At $TimeStr

$Settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
    -RestartCount 2 `
    -RestartInterval (New-TimeSpan -Minutes 5) `
    -StartWhenAvailable $true `
    -RunOnlyIfNetworkAvailable $true

try {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $Action `
        -Trigger $Trigger `
        -Settings $Settings `
        -RunLevel Highest `
        -Force | Out-Null

    Write-Host ""
    Write-Host "PathDefend Collector scheduled successfully." -ForegroundColor Green
    Write-Host "  Task name:  $TaskName"
    Write-Host "  Runs daily: $TimeStr"
    Write-Host "  Working dir: $CollectorPath"
    Write-Host ""
    Write-Host "To verify: open Task Scheduler and look for '$TaskName'"
    Write-Host "To run now: right-click the task -> Run"
}
catch {
    Write-Host "ERROR: Failed to register task: $_" -ForegroundColor Red
    Write-Host "Make sure you are running PowerShell as Administrator."
    exit 1
}
