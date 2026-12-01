[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$driverRoot = Join-Path $repoRoot 'SafelyAI.Minifilter'
$vsDevCmd = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat'
$kitRoot = 'C:\Program Files (x86)\Windows Kits\10'
$kitVersion = '10.0.26100.0'
$inf2cat = Join-Path $kitRoot "bin\$kitVersion\x86\Inf2Cat.exe"
$kitInclude = Join-Path $kitRoot "Include\$kitVersion"
$kitLib = Join-Path $kitRoot "Lib\$kitVersion\km\x64"
$outputRoot = Join-Path $repoRoot "artifacts\minifilter\$Configuration"
$objectRoot = Join-Path $repoRoot "artifacts\minifilter\obj\$Configuration"

foreach ($required in @($vsDevCmd, $inf2cat, (Join-Path $kitInclude 'km\fltKernel.h'), (Join-Path $kitLib 'fltMgr.lib'))) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Prérequis manquant : $required" }
}

New-Item -ItemType Directory -Force -Path $outputRoot, $objectRoot | Out-Null
$environment = & $env:ComSpec /d /s /c "`"$vsDevCmd`" -arch=amd64 -host_arch=amd64 >nul && set"
if ($LASTEXITCODE -ne 0) { throw "Impossible d'initialiser l'environnement MSVC x64." }
foreach ($line in $environment) {
    if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
}

$env:INCLUDE = "$kitInclude\km;$kitInclude\shared;$env:INCLUDE"
$env:LIB = "$kitLib;$env:LIB"
$cl = Join-Path $env:VCToolsInstallDir 'bin\Hostx64\x64\cl.exe'
$link = Join-Path $env:VCToolsInstallDir 'bin\Hostx64\x64\link.exe'
if (-not (Test-Path -LiteralPath $cl) -or -not (Test-Path -LiteralPath $link)) { throw 'Compilateur ou éditeur de liens MSVC x64 introuvable.' }

$optimization = if ($Configuration -eq 'Release') { '/O1' } else { '/Od' }
$objectFile = Join-Path $objectRoot 'Driver.obj'
Push-Location $driverRoot
try {
    & $cl /nologo /c /kernel /GS /W4 /WX /external:W0 "/external:I$kitInclude\km" "/external:I$kitInclude\shared" /Zl $optimization /D_AMD64_ /DAMD64 /D_WIN64 /DWIN64 /DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 "/Fo$objectFile" Driver.c
    if ($LASTEXITCODE -ne 0) { throw "Compilation C échouée (code $LASTEXITCODE)." }

    $driverPath = Join-Path $outputRoot 'SafelyAIMinifilter.sys'
    $pdbPath = Join-Path $outputRoot 'SafelyAIMinifilter.pdb'
    & $link /nologo /driver /subsystem:native /machine:x64 /nodefaultlib /entry:GsDriverEntry /integritycheck /osversion:10.0 /opt:ref /opt:icf "/out:$driverPath" "/pdb:$pdbPath" $objectFile FltMgr.lib ntoskrnl.lib hal.lib wmilib.lib wdmsec.lib rtlver.lib BufferOverflowK.lib
    if ($LASTEXITCODE -ne 0) { throw "Édition de liens échouée (code $LASTEXITCODE)." }

    Copy-Item -LiteralPath (Join-Path $driverRoot 'SafelyAI.Minifilter.inf') -Destination $outputRoot -Force
    & $inf2cat "/driver:$outputRoot" /os:10_X64
    if ($LASTEXITCODE -ne 0) { throw "Validation du paquet INF échouée avec Inf2Cat (code $LASTEXITCODE)." }
    Write-Output "Pilote x64 compilé : $driverPath"
    Write-Output "Paquet x64 validé et catalogue créé dans : $outputRoot"
    Write-Output "Aucun pilote n'a été installé, signé ou chargé sur ce PC."
}
finally {
    Pop-Location
}
