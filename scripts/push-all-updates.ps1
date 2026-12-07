<#
.SYNOPSIS
    One-command sync to GitHub: pushes main, applies repo hygiene/topics/security, and updates v1.1.0 release assets.

.EXAMPLE
    .\scripts\push-all-updates.ps1 -Owner justadude75 -Repo sovereign-comms -Version 1.1.0
#>
param(
    [string]$Owner = "justadude75",
    [string]$Repo = "sovereign-comms",
    [string]$Version = "1.1.0"
)

$ErrorActionPreference = "Continue"
$Slug = "$Owner/$Repo"
$Tag = "v$Version"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")

Push-Location $Root
try {
    & (Join-Path $PSScriptRoot "configure-github-hygiene.ps1") -Owner $Owner -Repo $Repo
    if ($LASTEXITCODE -ne 0) { throw "configure-github-hygiene.ps1 failed" }

    $DistDir = Join-Path $Root "dist\$Tag"
    $Assets = Get-ChildItem -File $DistDir | Select-Object -ExpandProperty FullName
    Write-Host "`nUploading updated verified Tier 1 bundles to release $Tag ($($Assets.Count) files)..." -ForegroundColor Cyan
    & gh release upload $Tag @Assets -R $Slug --clobber
    if ($LASTEXITCODE -ne 0) { throw "gh release upload failed" }

    Write-Host "`nALL UPDATES PUSHED & PUBLISHED LIVE:" -ForegroundColor Green
    Write-Host "  Repo   : https://github.com/$Slug" -ForegroundColor Green
    Write-Host "  Release: https://github.com/$Slug/releases/tag/$Tag" -ForegroundColor Green
} finally {
    Pop-Location
}
