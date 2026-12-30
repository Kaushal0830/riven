<#
.SYNOPSIS
  Install the riven-security-audit AI skill for Antigravity, Claude Code, Gemini CLI,
  Codex, Cursor, Windsurf, GitHub Copilot, OpenCode, or ALL agents at once.
.EXAMPLE
  .\install.ps1 -Global -Agent all
  .\install.ps1 -Global -Agent claude
  .\install.ps1 -TargetRepo C:\path\to\my-project -Agent all
#>
param(
    [string]$TargetRepo = "",
    [ValidateSet("all", "antigravity", "claude", "gemini", "codex", "cursor", "windsurf", "copilot", "opencode")]
    [string]$Agent = "all",
    [switch]$Global
)

$ErrorActionPreference = "Stop"
$SourceDir = Join-Path $PSScriptRoot ".agents\skills\riven-security-audit"

if (-not (Test-Path $SourceDir)) {
    throw "Skill source not found at $SourceDir"
}

function Copy-SkillTo([string]$DestBase) {
    $DestDir = Join-Path $DestBase "riven-security-audit"
    New-Item -ItemType Directory -Force -Path $DestBase | Out-Null
    if (Test-Path $DestDir) {
        Remove-Item -Recurse -Force $DestDir
    }
    Copy-Item -Recurse -Force $SourceDir $DestDir
    Write-Host "  [installed] $DestDir"
}

$Targets = @()

if ($Global) {
    $GlobalMap = @{
        "antigravity" = (Join-Path $HOME ".gemini\config\skills")
        "gemini"      = (Join-Path $HOME ".gemini\skills")
        "claude"      = (Join-Path $HOME ".claude\skills")
        "codex"       = (Join-Path $HOME ".codex\skills")
        "cursor"      = (Join-Path $HOME ".cursor\skills")
        "windsurf"    = (Join-Path $HOME ".codeium\windsurf\skills")
        "opencode"    = (Join-Path $HOME ".config\opencode\skills")
    }
    if ($Agent -eq "all") {
        $Targets = $GlobalMap.Values | Select-Object -Unique
    } elseif ($Agent -eq "copilot") {
        throw "GitHub Copilot skills are repository-scoped (.github/skills). Pass -TargetRepo <path> -Agent copilot."
    } else {
        $Targets = @($GlobalMap[$Agent])
    }
} else {
    if (-not $TargetRepo) {
        throw "Provide -TargetRepo <path> or pass -Global."
    }
    $ResolvedRepo = (Resolve-Path $TargetRepo).Path
    $RepoMap = @{
        "antigravity" = (Join-Path $ResolvedRepo ".agents\skills")
        "codex"       = (Join-Path $ResolvedRepo ".agents\skills")
        "opencode"    = (Join-Path $ResolvedRepo ".agents\skills")
        "claude"      = (Join-Path $ResolvedRepo ".claude\skills")
        "gemini"      = (Join-Path $ResolvedRepo ".gemini\skills")
        "cursor"      = (Join-Path $ResolvedRepo ".cursor\skills")
        "windsurf"    = (Join-Path $ResolvedRepo ".windsurf\skills")
        "copilot"     = (Join-Path $ResolvedRepo ".github\skills")
    }
    if ($Agent -eq "all") {
        $Targets = $RepoMap.Values | Select-Object -Unique
    } else {
        $Targets = @($RepoMap[$Agent])
    }
}

Write-Host "Installing riven-security-audit ($Agent)..."
foreach ($DestBase in $Targets) {
    Copy-SkillTo $DestBase
}

Write-Host ""
Write-Host "Done. Verify directly with:"
$SampleScript = Join-Path (Join-Path $Targets[0] "riven-security-audit") "scripts\audit.py"
Write-Host "  python `"$SampleScript`" . --no-network"
