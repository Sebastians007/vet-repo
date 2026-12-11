# Downloads the two scanners vet-repo uses into ..\tools, and refuses them unless their SHA-256
# fingerprints match the values pinned here (checked against each maker's published checksum file
# when these versions were added). Installed copies are re-checked every run and replaced if changed.
# To upgrade: change the version, the download hash AND the program hash together.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'

$tools = Join-Path (Split-Path $PSScriptRoot -Parent) 'tools'
New-Item -ItemType Directory -Force $tools | Out-Null

$pinned = @(
    @{ Name = 'osv-scanner'; Version = '2.7.1'
       Url  = 'https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe'
       Sha  = '7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800'
       ExeSha = '7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800'; Zip = $false }
    @{ Name = 'gitleaks'; Version = '8.30.1'
       Url  = 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip'
       Sha  = 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e'
       ExeSha = '17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c'; Zip = $true }
)

$failed = 0
foreach ($t in $pinned) {
    $target = Join-Path $tools "$($t.Name).exe"
    if (Test-Path $target) {
        if ((Get-FileHash $target -Algorithm SHA256).Hash.ToLower() -eq $t.ExeSha) { Write-Host "OK  $($t.Name) $($t.Version) installed and fingerprint matches"; continue }
        Write-Host "!!  $($t.Name) on disk does not match its pinned fingerprint. Replacing it."
        Remove-Item $target -Force
    }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("vr-setup-" + [guid]::NewGuid().ToString('n'))
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        $file = Join-Path $tmp ([IO.Path]::GetFileName($t.Url))
        Invoke-WebRequest $t.Url -OutFile $file -UseBasicParsing
        $got = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
        if ($got -ne $t.Sha) { throw "Fingerprint mismatch for $($t.Name) download: expected $($t.Sha), got $got. Not installed." }
        $exe = $file
        if ($t.Zip) { Expand-Archive $file (Join-Path $tmp 'x') -Force; $exe = Join-Path $tmp "x\$($t.Name).exe" }
        if ((Get-FileHash $exe -Algorithm SHA256).Hash.ToLower() -ne $t.ExeSha) { throw "Fingerprint mismatch for $($t.Name) program. Not installed." }
        Copy-Item $exe $target
        Write-Host "OK  $($t.Name) $($t.Version) installed (fingerprint verified)"
    } catch { Write-Host "XX  $($_.Exception.Message)"; $failed++ }
    finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
if ($failed) { exit 1 }
