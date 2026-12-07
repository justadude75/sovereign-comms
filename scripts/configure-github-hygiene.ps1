<#
.SYNOPSIS
    Apply GitHub Repository Hygiene (topics, description, merge policy, security reporting) & push latest docs.

.EXAMPLE
    .\scripts\configure-github-hygiene.ps1 -Owner justadude75 -Repo sovereign-comms
#>
param(
    [string]$Owner = "justadude75",
    [string]$Repo = "sovereign-comms"
)

$ErrorActionPreference = "Continue"
$Slug = "$Owner/$Repo"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")

Push-Location $Root
try {
    & gh auth status
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub CLI is not authenticated. Run: gh auth login -h github.com -p https -w -s workflow"
    }

    Write-Host "1. Pushing latest hygiene, docs, screenshots & CI refinements to origin/main ..." -ForegroundColor Cyan
    & git push origin main
    if ($LASTEXITCODE -ne 0) { throw "git push origin main failed" }

    Write-Host "2. Configuring repository metadata, topics & merge hygiene on $Slug ..." -ForegroundColor Cyan
    & gh repo edit $Slug `
        --description "Post-quantum E2EE messaging, TLS 1.3 blind PQ relay & LoRa SF12 edge SDK (NIST FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, Ascon-AEAD128)" `
        --homepage "https://github.com/$Slug/releases/tag/v1.1.0" `
        --enable-issues `
        --enable-discussions `
        --delete-branch-on-merge `
        --enable-squash-merge `
        --add-topic "post-quantum" `
        --add-topic "ml-kem" `
        --add-topic "ml-dsa" `
        --add-topic "ascon" `
        --add-topic "e2ee" `
        --add-topic "tls13" `
        --add-topic "lora" `
        --add-topic "schc" `
        --add-topic "rust" `
        --add-topic "messaging"
    if ($LASTEXITCODE -ne 0) { throw "gh repo edit failed" }

    Write-Host "3. Enabling Private Vulnerability Reporting & Dependabot security updates ..." -ForegroundColor Cyan
    & gh api -X PUT "repos/$Slug/private-vulnerability-reporting" 1>$null 2>$null
    & gh api -X PUT "repos/$Slug/vulnerability-alerts" 1>$null 2>$null
    & gh api -X PUT "repos/$Slug/automated-security-fixes" 1>$null 2>$null

    Write-Host "`nGitHub hygiene complete! View your polished public repo:" -ForegroundColor Green
    Write-Host "  https://github.com/$Slug" -ForegroundColor Green
} finally {
    Pop-Location
}
