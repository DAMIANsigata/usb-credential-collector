# =====================================================================
#  Installs automatic collection on this PC.
#  After this, every time a USB Credential Collector stick is plugged
#  in, the data is collected automatically - no clicks required.
#  Run once per computer (needs administrator rights).
# =====================================================================
param([string]$SourceDir)
$ErrorActionPreference = 'Stop'
if (-not $SourceDir) { $SourceDir = $PSScriptRoot }
$target = Join-Path $env:LOCALAPPDATA 'UsbCollector'

$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Requesting administrator rights (accept the UAC prompt)..."
    $copy = Join-Path $env:TEMP 'usb-collector-install.ps1'
    Copy-Item -LiteralPath $MyInvocation.MyCommand.Path -Destination $copy -Force
    Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$copy`"", '-SourceDir', "`"$SourceDir`""
    exit
}

New-Item -ItemType Directory -Path $target -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $SourceDir 'watch.ps1') -Destination (Join-Path $target 'watch.ps1') -Force

# stop an older watcher instance
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like '*UsbCollector*watch.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

$action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$target\watch.ps1`""
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'UsbCollector-Watch' -Action $action -Trigger $trigger -Settings $settings -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'UsbCollector-Watch'

Write-Host ""
Write-Host "Automatic collection installed."
Write-Host "From now on, any Collector stick plugged into this PC is collected automatically."
Write-Host ("Watcher : {0}" -f $target)
Write-Host ("Log     : {0}" -f (Join-Path $target 'watch.log'))
Write-Host ""
Write-Host "Uninstall with setup\uninstall-autostart.bat"
Start-Sleep -Seconds 3
