[CmdletBinding()]
param()

$ErrorActionPreference = 'SilentlyContinue'
$results = [System.Collections.Generic.List[object]]::new()

function Add-Result([string]$Area, [string]$Name, [string]$Status, [string]$Details) {
    $results.Add([pscustomobject]@{ Domaine = $Area; Element = $Name; Etat = $Status; Details = $Details })
}

$kitRootCandidates = @(
    'C:\Program Files (x86)\Windows Kits\10',
    'C:\Program Files\Windows Kits\10'
)
$kitRoot = $kitRootCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$wdkHeader = $null
if ($kitRoot) {
    $wdkHeader = Get-ChildItem -LiteralPath (Join-Path $kitRoot 'Include') -Recurse -File -Filter 'fltKernel.h' | Select-Object -First 1
}
if ($wdkHeader) { Add-Result 'Build' 'WDK minifilter headers' 'Présent' $wdkHeader.FullName }
else { Add-Result 'Build' 'WDK minifilter headers' 'MANQUANT' 'fltKernel.h introuvable; le Windows SDK seul ne suffit pas.' }

$toolPaths = @{}
foreach ($tool in @('msbuild.exe', 'cl.exe', 'inf2cat.exe', 'signtool.exe')) {
    $command = Get-Command $tool -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) {
        $toolPaths[$tool] = if ($command.Path) { $command.Path } else { $command.Source }
    }
}

# Build Tools and MSVC are commonly installed without adding their binaries to PATH.
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsInstall = if (Test-Path -LiteralPath $vswhere) {
    & $vswhere -latest -products * -property installationPath 2>$null | Select-Object -First 1
}
if ($vsInstall) {
    $msbuild = Join-Path $vsInstall 'MSBuild\Current\Bin\MSBuild.exe'
    if (-not $toolPaths.ContainsKey('msbuild.exe') -and (Test-Path -LiteralPath $msbuild)) {
        $toolPaths['msbuild.exe'] = $msbuild
    }

    $vcRoot = Join-Path $vsInstall 'VC\Tools\MSVC'
    if (-not $toolPaths.ContainsKey('cl.exe') -and (Test-Path -LiteralPath $vcRoot)) {
        $compiler = Get-ChildItem -LiteralPath $vcRoot -Recurse -File -Filter 'cl.exe' |
            Where-Object { $_.FullName -match '\\bin\\Hostx64\\x64\\cl\.exe$' } |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($compiler) { $toolPaths['cl.exe'] = $compiler.FullName }
    }
}

if ($kitRoot) {
    $binRoot = Join-Path $kitRoot 'bin'
    foreach ($sdkTool in @('inf2cat.exe', 'signtool.exe')) {
        if ($toolPaths.ContainsKey($sdkTool)) { continue }
        $fileName = if ($sdkTool -eq 'inf2cat.exe') { 'Inf2Cat.exe' } else { 'SignTool.exe' }
        $candidates = @(Get-ChildItem -LiteralPath $binRoot -Recurse -File -Filter $fileName)
        # Prefer x64 tools where available. Inf2Cat is also commonly shipped only in x86.
        $preferred = $candidates | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
        if (-not $preferred) { $preferred = $candidates | Select-Object -First 1 }
        if ($preferred) { $toolPaths[$sdkTool] = $preferred.FullName }
    }
}

foreach ($tool in @('msbuild.exe', 'cl.exe', 'inf2cat.exe', 'signtool.exe')) {
    if ($toolPaths.ContainsKey($tool)) { Add-Result 'Build' $tool 'Présent' $toolPaths[$tool] }
    else { Add-Result 'Build' $tool 'MANQUANT' 'Outil absent du PATH et des dossiers Visual Studio/SDK connus.' }
}

$fltmc = Join-Path $env:WINDIR 'System32\fltmc.exe'
if (Test-Path -LiteralPath $fltmc) { Add-Result 'Windows' 'Filter Manager (fltmc)' 'Présent' $fltmc }
else { Add-Result 'Windows' 'Filter Manager (fltmc)' 'MANQUANT' 'Impossible de trouver fltmc.exe.' }

try {
    $secureBoot = Confirm-SecureBootUEFI
    Add-Result 'Démarrage' 'Secure Boot' $(if ($secureBoot) { 'Activé' } else { 'Désactivé' }) 'Lecture seule; ne change pas le firmware.'
} catch {
    Add-Result 'Démarrage' 'Secure Boot' 'Indéterminé' 'Machine non-UEFI, accès non disponible ou environnement virtualisé.'
}

$hvciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
$hvci = (Get-ItemProperty -LiteralPath $hvciKey -Name Enabled).Enabled
Add-Result 'Démarrage' 'HVCI / intégrité mémoire' $(if ($hvci -eq 1) { 'Activée' } elseif ($null -eq $hvci) { 'Indéterminée' } else { 'Désactivée' }) 'Lecture seule; ne change pas les paramètres de sécurité.'

$testSigningOutput = & bcdedit.exe /enum '{current}' 2>&1 | Out-String
if ($LASTEXITCODE -eq 0) {
    $testSigning = [regex]::Match($testSigningOutput, '(?im)^\s*testsigning\s+(Yes|No)\s*$')
    if ($testSigning.Success) { Add-Result 'Démarrage' 'Test Signing' $testSigning.Groups[1].Value 'Lecture seule; le script ne modifie jamais BCD.' }
    else { Add-Result 'Démarrage' 'Test Signing' 'Par défaut/non affiché' 'Aucune option testsigning explicite trouvée.' }
} else {
    Add-Result 'Démarrage' 'Test Signing' 'Indéterminé' 'BCD non consultable dans cette session.'
}

$computer = Get-CimInstance Win32_ComputerSystem
if ($computer) {
    Add-Result 'Test' 'Hyperviseur détecté' $(if ($computer.HypervisorPresent) { 'Oui' } else { 'Non' }) 'Un hyperviseur détecté ne garantit pas une VM jetable avec snapshot.'
}

$ready = ($results | Where-Object { $_.Domaine -eq 'Build' -and $_.Etat -eq 'MANQUANT' }).Count -eq 0
Write-Output 'Pré-vérification minifiltre SAFELY AI — aucune configuration système modifiée.'
$results | Format-Table -AutoSize -Wrap
if ($ready) { Write-Output 'Outils de build trouvés. Cela ne valide ni la signature ni le chargement du pilote.'; exit 0 }
Write-Output 'Prérequis de build manquants. Installer le SDK/WDK et les outils C++ avant de compiler un pilote.'
exit 1
