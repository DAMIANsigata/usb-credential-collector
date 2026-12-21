# =====================================================================
#  Removes automatic collection from this PC.
# =====================================================================
$ErrorActionPreference = 'SilentlyContinue'

$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Requesting administrator rights (accept the UAC prompt)..."
    $copy = Join-Path $env:TEMP 'usb-collector-uninstall.ps1'
    Copy-Item -LiteralPath $MyInvocation.MyCommand.Path -Destination $copy -Force
    Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$copy`""
    exit
}

Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like '*UsbCollector*watch.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Unregister-ScheduledTask -TaskName 'UsbCollector-Watch' -Confirm:$false
Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA 'UsbCollector') -Recurse -Force
Write-Host "Automatic collection removed from this PC."
Start-Sleep -Seconds 2
