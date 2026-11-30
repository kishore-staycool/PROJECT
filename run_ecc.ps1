# CHIPI x ECC - one-click setup + automated run
# Usage (normal, NON-admin PowerShell):
#   cd D:\ECC_IDPS
#   powershell -ExecutionPolicy Bypass -File .\run_ecc.ps1

$ErrorActionPreference = "Stop"
$Root = "D:\ECC_IDPS"
Set-Location $Root

function Fail($msg) { Write-Host "STOP: $msg" -ForegroundColor Red; exit 1 }

# 1. Safety checks
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) { Fail "This window is running as Administrator. Open a normal PowerShell window and run again." }
foreach ($tool in "git","claude","python") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { Fail "'$tool' not found on PATH." }
}
$branch = (git branch --show-current).Trim()
if ($branch -ne "ecc-optimisation") { Fail "Current branch is '$branch', expected 'ecc-optimisation'." }
$dirty = git status --porcelain -- . ':!docs/ecc' ':!run_ecc.ps1'
if ($dirty) { Fail "Uncommitted changes found. Commit or stash them first:`n$dirty" }
Write-Host "Checks passed: $Root on branch $branch" -ForegroundColor Green

# 2. Fetch ECC into .ecc (kept out of git)
$EccDir = Join-Path $Root ".ecc"
if (Test-Path (Join-Path $EccDir ".git")) {
    Write-Host "Updating ECC..." ; git -C $EccDir pull --ff-only
} else {
    Write-Host "Downloading ECC..." ; git clone --depth 1 https://github.com/affaan-m/everything-claude-code.git $EccDir
}

# 3. Add ECC agents/commands/skills to this project's .claude folder
$ClaudeDir = Join-Path $Root ".claude"
foreach ($sub in "agents","commands","skills") {
    $src = Join-Path $EccDir $sub
    if (Test-Path $src) {
        $dst = Join-Path $ClaudeDir $sub
        New-Item -ItemType Directory -Force -Path $dst | Out-Null
        Copy-Item -Path (Join-Path $src "*") -Destination $dst -Recurse -Force
        $n = (Get-ChildItem $dst -Recurse -File).Count
        Write-Host "Added ECC $sub ($n files)" -ForegroundColor Green
    } else {
        Write-Host "ECC has no '$sub' folder - skipped" -ForegroundColor Yellow
    }
}
# ECC hooks are NOT installed on purpose (they run scripts automatically).

# 4. Keep ECC files and the venv out of git (local-only ignore)
$exclude = Join-Path $Root ".git\info\exclude"
foreach ($line in ".ecc/",".claude/",".venv/") {
    if (-not (Select-String -Path $exclude -SimpleMatch $line -Quiet -ErrorAction SilentlyContinue)) {
        Add-Content -Path $exclude -Value $line
    }
}

# 5. Commit the task file so the run starts from a clean tree
git add docs/ecc/ECC_TASK.md run_ecc.ps1
git diff --cached --quiet
if ($LASTEXITCODE -ne 0) { git commit -m "Add ECC automated task + launcher" | Out-Null }

# 6. Make sure the project venv exists
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating .venv and installing requirements..."
    python -m venv .venv
    & .\.venv\Scripts\python.exe -m pip install -q -r requirements.txt
    & .\.venv\Scripts\python.exe -m pip install -q pytest flake8 playwright pandas
}
& .\.venv\Scripts\Activate.ps1

# 7. Launch the automated run (interactive, so you can watch progress)
Write-Host "Starting automated ECC run..." -ForegroundColor Cyan
claude --dangerously-skip-permissions "Read docs/ecc/ECC_TASK.md and carry out the entire task end to end without stopping to ask me anything. Use the ECC agents, commands and skills in .claude/. Use the Python in .venv."

Write-Host "`nDone. Review: docs\ecc\CHANGES.md and 'git log --oneline main..HEAD'" -ForegroundColor Green
