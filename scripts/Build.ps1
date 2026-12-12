[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '..\build'))

$ErrorActionPreference = 'Stop'
if ($env:VSCMD_ARG_TGT_ARCH -notin @('x64','arm64')) {
    throw 'Run this from an x64 or ARM64 Visual Studio Native Tools PowerShell prompt.'
}
$compiler = (Get-Command cl.exe -ErrorAction Stop).Source
$source = (Resolve-Path (Join-Path $PSScriptRoot '..\src\main.cpp')).Path
$output = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
Push-Location $output
try {
    & $compiler /nologo /std:c++20 /EHsc /W4 /O2 /MT /utf-8 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DWIN32_LEAN_AND_MEAN /DNOMINMAX $source /link /OUT:vpn-guard-core.exe Fwpuclnt.lib Iphlpapi.lib Ws2_32.lib Ole32.lib Advapi32.lib Rpcrt4.lib Shell32.lib Uuid.lib Setupapi.lib
    if ($LASTEXITCODE -ne 0) { throw "Build failed with exit code $LASTEXITCODE" }
    Get-Item -LiteralPath (Join-Path $output 'vpn-guard-core.exe')
} finally {
    Pop-Location
}
