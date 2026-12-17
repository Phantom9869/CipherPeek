# Windows PowerShell wrapper for the controlled browser.
#   .\scripts\controlled_browser.ps1 en.wikipedia.org [-ProxyHost IP] [-Headless] [-NoHold]
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Site,
    [string]$ProxyHost = "127.0.0.1",
    [int]$ProxyPort = 9050,
    [switch]$Headless,
    [switch]$NoHold
)
Set-Location (Join-Path $PSScriptRoot "..")
$argsList = @("-m", "collector.controlled_browser", $Site, "--proxy-host", $ProxyHost, "--proxy-port", "$ProxyPort")
if ($Headless) { $argsList += "--headless" }
if ($NoHold) { $argsList += "--no-hold" }
$venv = Join-Path (Get-Location) ".venv\Scripts\python.exe"
if (Test-Path $venv) {
    & $venv @argsList
} else {
    & py -3.11 @argsList
}
exit $LASTEXITCODE
