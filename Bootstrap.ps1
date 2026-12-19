#Requires -Version 7.0
# Run from the repository root:  pwsh -File ./Bootstrap.ps1

$missing = @()
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { $missing += 'cargo (install Rust from https://rustup.rs)' }
if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) { $missing += 'rustup (https://rustup.rs)' }
if ($missing.Count -gt 0) {
    Write-Host 'Missing tools:'
    $missing | ForEach-Object { Write-Host "  - $_" }
    Write-Host 'Install them, then run Bootstrap.ps1 again.'
    exit 1
}

if (-not (Test-Path .env)) {
    Write-Host '.env not found. Create it from the template:  Copy-Item dot-env .env'
    exit 1
}
Get-Content .env | Where-Object { $_ -match '^\s*[^#\s][^=]*=' } | ForEach-Object {
    $name, $value = $_ -split '=', 2
    [Environment]::SetEnvironmentVariable($name.Trim(), $value.Trim(), 'Process')
}

rustup component add rustfmt clippy | Out-Null
Write-Host 'Ready. Try: cargo test'
