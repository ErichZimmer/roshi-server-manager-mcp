<#
.SYNOPSIS
  Creates missing Roshi MCP GitHub repos, applies discovery topics (MCP, Hermes, Copilot, VS Code, Antigravity, Codex, TWiN),
  pushes main + tags, and publishes GitHub Releases — triggering automated Official MCP Registry (GitHub/VS Code MCP Gallery)
  and PyPI Trusted Publishing workflows across all 9 Roshi MCPs.

.NOTES
  Requires an authenticated GitHub CLI session (`gh auth refresh -h github.com` or `gh auth login`).
#>
$ErrorActionPreference = "Stop"

gh auth status | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "GitHub CLI is not authenticated. Run: gh auth refresh -h github.com" -ForegroundColor Yellow
    exit 1
}

$scratch = Join-Path $HOME ".gemini\antigravity\scratch"
$topics = @(
    "mcp", "mcp-server", "model-context-protocol",
    "antigravity", "hermes", "codex", "claude-code",
    "github-copilot", "vscode", "windows-mcp",
    "roshi-mcp", "twin", "local-first"
)

$repos = @(
    @{ Name="roshi-server-manager-mcp";  Ver="0.1.0"; New=$true;  Desc="Cross-platform local server & port manager, roshi.*.local hostnames, exposure audit, live traffic monitor, and Roshi's Keisaku threat guardian." },
    @{ Name="roshi-model-manager-mcp";   Ver="0.1.1"; New=$true;  Desc="100% local universal AI model manager, task resolver, deduplicator, and collaborative VRAM governor (roshi.models.local)." },
    @{ Name="roshi-agent-board-mcp";     Ver="0.1.1"; New=$true;  Desc="100% local cross-project, cross-AI real-time message board and orchestration bus (roshi.board.local)." },
    @{ Name="roshi-speech-mcp";          Ver="0.1.1"; New=$false; Desc="100% local Kokoro-82M, Magpie 357M & Qwen3-TTS speech output, chimes, hooks & daemon (roshi.speech.local)." },
    @{ Name="roshi-recorder-mcp";        Ver="0.1.2"; New=$false; Desc="Google Recorder & local SHA-256 audio vault MCP with transcript search, clips & automations (roshi.recorder.local)." },
    @{ Name="roshi-signal-mcp";          Ver="0.2.1"; New=$false; Desc="Signal Desktop search, export, watch, redact & send MCP with privacy policies (roshi.signal.local)." },
    @{ Name="roshi-google-chat-mcp";     Ver="0.1.1"; New=$false; Desc="Multi-account Google Chat MCP with SHA-256 FTS5 vault, watch rules & redaction (roshi.chat.local)." },
    @{ Name="roshi-google-messages-mcp"; Ver="0.1.1"; New=$false; Desc="SMS, MMS & RCS MCP via Google Messages with SHA-256 FTS5 vault & OTP redaction (roshi.messages.local)." },
    @{ Name="roshi-transcription-mcp";   Ver="0.1.1"; New=$false; Desc="Local GPU NVIDIA Nemotron diarization & multi-pass ASR court-reporter transcript MCP (roshi.transcription.local)." }
)

foreach ($r in $repos) {
    $dir = Join-Path $scratch $r.Name
    $tag = "v$($r.Ver)"
    $full = "RIAEvangelist/$($r.Name)"

    if ($r.New) {
        gh repo view $full *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Creating public GitHub repo $full..." -ForegroundColor Cyan
            gh repo create $full --public --description $r.Desc --homepage "https://riaevangelist.github.io/$($r.Name)/"
        }
        git -C $dir push -u origin main --follow-tags
    } else {
        git -C $dir push origin main --follow-tags
    }

    # Apply multi-platform discovery topics
    $topicArgs = @()
    foreach ($t in $topics) { $topicArgs += "--add-topic"; $topicArgs += $t }
    gh repo edit $full @topicArgs | Out-Null

    # Create GitHub Release (triggers Official MCP Registry + GitHub/VS Code MCP Gallery + PyPI workflows!)
    gh release view $tag --repo $full *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Publishing GitHub Release $full $tag..." -ForegroundColor Green
        gh release create $tag --repo $full --title "$($r.Name) $tag" --generate-notes
    } else {
        Write-Host "Release $full $tag already exists." -ForegroundColor DarkGray
    }
}

Write-Host ""
Write-Host "All 9 Roshi MCPs published! GitHub Actions is now publishing server.json to the Official MCP Registry / GitHub MCP Registry / VS Code MCP Gallery and packages to PyPI." -ForegroundColor Green
Write-Host "Verify MCP Registry indexing: https://registry.modelcontextprotocol.io/v0/servers?search=RIAEvangelist"
Write-Host "Verify Glama directory:       https://glama.ai/mcp/servers?query=RIAEvangelist"
