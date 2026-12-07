<#
.SYNOPSIS
    Publish Public Tier 1 v1.1.0 Repository & GitHub Release via `gh` CLI and HTTPS `git`.

.EXAMPLE
    .\scripts\publish-github.ps1 -Owner justadude75 -Repo sovereign-comms -Version 1.1.0
#>
param(
    [Parameter(Mandatory=$true)][string]$Owner,
    [string]$Repo = "sovereign-comms",
    [string]$Version = "1.1.0"
)

# Note: In Windows PowerShell 5.1, native tools (git/gh) write normal progress/404s to stderr.
# Use Continue + explicit $LASTEXITCODE checks so stderr does not throw false NativeCommandError.
$ErrorActionPreference = "Continue"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $Root
try {
    & gh auth status
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub CLI is not authenticated. Run: gh auth login -h github.com -p https -w -s workflow"
    }

    $Slug = "$Owner/$Repo"
    $Tag = "v$Version"
    $DistDir = Join-Path $Root "dist\$Tag"
    if (-not (Test-Path $DistDir)) {
        throw "Missing release assets at $DistDir. Build & package Tier 1 first."
    }

    # Replace OWNER/REPO badge placeholders in README if still present
    $readmePath = Join-Path $Root "README.md"
    $readme = Get-Content -Raw $readmePath
    if ($readme.Contains("OWNER/REPO")) {
        $readme.Replace("OWNER/REPO", $Slug) | Set-Content -Encoding UTF8 $readmePath
        & git add README.md
        & git commit -m "docs: point README badges and release links to $Slug"
        & git tag -f -a $Tag -m "Sovereign Comms & Edge SDK $Tag (Public Tier 1)"
    }

    # Check if repository already exists on GitHub (404 is expected on first publish)
    & gh repo view $Slug 1>$null 2>$null
    $repoExists = ($LASTEXITCODE -eq 0)

    if (-not $repoExists) {
        Write-Host "Creating public GitHub repository https://github.com/$Slug ..." -ForegroundColor Cyan
        & gh repo create $Slug --public --description "Post-Quantum Consumer Messaging, TLS 1.3 Blind PQ Relay & LoRa SF12 Edge SDK (NIST FIPS 203/204 + Ascon-AEAD128)" --source . --remote origin --push
        if ($LASTEXITCODE -ne 0) { throw "gh repo create failed (exit $LASTEXITCODE)" }
    } else {
        $remotes = & git remote
        if ($remotes -notcontains "origin") {
            & git remote add origin "https://github.com/$Slug.git"
        }
        & git push -u origin main
        if ($LASTEXITCODE -ne 0) { throw "git push main failed (exit $LASTEXITCODE)" }
    }

    Write-Host "Pushing annotated tag $Tag ..." -ForegroundColor Cyan
    & git push origin $Tag --force
    if ($LASTEXITCODE -ne 0) { throw "git push $Tag failed (exit $LASTEXITCODE)" }

    $Assets = Get-ChildItem -File $DistDir | Select-Object -ExpandProperty FullName
    & gh release view $Tag -R $Slug 1>$null 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Release $Tag already exists on $Slug; uploading assets (--clobber)..." -ForegroundColor Cyan
        & gh release upload $Tag @Assets -R $Slug --clobber
        if ($LASTEXITCODE -ne 0) { throw "gh release upload failed (exit $LASTEXITCODE)" }
    } else {
        Write-Host "Publishing GitHub Release $Tag on $Slug with $($Assets.Count) verified assets..." -ForegroundColor Cyan
        & gh release create $Tag @Assets `
            -R $Slug `
            --title "Sovereign Comms & Edge SDK $Tag" `
            --notes-file (Join-Path $Root "RELEASE_NOTES_$Tag.md")
        if ($LASTEXITCODE -ne 0) { throw "gh release create failed (exit $LASTEXITCODE)" }
    }

    Write-Host "`nPUBLISHED PUBLICLY: https://github.com/$Slug/releases/tag/$Tag" -ForegroundColor Green
} finally {
    Pop-Location
}
