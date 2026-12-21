# =====================================================================
#  USB Credential Collector - background watcher
#
#  Installed by setup\install-autostart.ps1 into
#  %LOCALAPPDATA%\UsbCollector\watch.ps1 and started at every logon by
#  the scheduled task "UsbCollector-Watch".
#
#  It waits for the collector USB stick to be inserted and then runs
#  the collector automatically - no clicks needed.
# =====================================================================
$ErrorActionPreference = 'SilentlyContinue'

$stateDir = Join-Path $env:LOCALAPPDATA 'UsbCollector'
if (-not (Test-Path -LiteralPath $stateDir)) { New-Item -ItemType Directory -Path $stateDir -Force | Out-Null }
$logFile = Join-Path $stateDir 'watch.log'

function Write-Log {
    param([string]$Message)
    Add-Content -LiteralPath $logFile -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
}

function Invoke-Collector {
    param([string]$Drive)
    if (-not $Drive) { return }
    $script = Join-Path $Drive 'src\collector.ps1'
    $marker = Join-Path $Drive '.usb-collector'
    if (-not (Test-Path -LiteralPath $script)) { return }
    if (-not (Test-Path -LiteralPath $marker)) { return }

    Write-Log "collector stick detected on $Drive - starting collection"
    $arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" -Silent"
    try {
        Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -WindowStyle Hidden -Wait
        Write-Log "collection finished for $Drive"
    } catch {
        Write-Log "failed to start collector: $($_.Exception.Message)"
    }
}

Write-Log "watcher started (user $env:USERNAME)"

# sticks that are already plugged in when the watcher starts
Get-PSDrive -PSProvider FileSystem | ForEach-Object { Invoke-Collector -Drive $_.Root }

# Win32_VolumeChangeEvent EventType 2 = media inserted
try { Unregister-Event -SourceIdentifier 'UsbCollectorWatch' -ErrorAction SilentlyContinue } catch { }
Register-WmiEvent -Query "SELECT * FROM Win32_VolumeChangeEvent WHERE EventType=2" -SourceIdentifier 'UsbCollectorWatch' | Out-Null

while ($true) {
    $ev = Wait-Event -SourceIdentifier 'UsbCollectorWatch' -Timeout 1800
    if ($ev) {
        $drive = $ev.SourceEventArgs.NewEvent.DriveName
        try { Remove-Event -EventIdentifier $ev.EventIdentifier } catch { }
        if ($drive) { Invoke-Collector -Drive $drive }
    }
}
