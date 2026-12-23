param(
    [string]$Version = "0.6.0"
)

$ErrorActionPreference = "Stop"
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $true
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )
    $global:LASTEXITCODE = 0
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

Write-Host "[1/5] Building React + TypeScript frontend..."
Push-Location (Join-Path $PSScriptRoot "frontend")
try {
    if (-not (Test-Path "node_modules")) {
        Invoke-Checked "npm ci" { npm.cmd ci }
    }
    Invoke-Checked "frontend utility tests" { node --test src/utils/ports.test.mjs src/utils/proxySwitch.test.mjs }
    Invoke-Checked "npm run build" { npm.cmd run build }
} finally {
    Pop-Location
}

Write-Host "[2/5] Generating Windows DPI Manifest & Icon resource (.syso)..."
$env:CGO_ENABLED = "0"
Invoke-Checked "rsrc" {
    go run github.com/akavel/rsrc@v0.10.2 `
        -arch amd64 `
        -manifest "cmd/mini-proxifier-gui/MiniProxifier.manifest" `
        -ico "MiniProxifier.ico" `
        -o "cmd/mini-proxifier-gui/rsrc_windows_amd64.syso"
}

Write-Host "[3/5] Running Go vet..."
Invoke-Checked "go vet" { go vet ./... }

Write-Host "[4/5] Running Go unit tests..."
Invoke-Checked "go test" { go test -count=1 -v ./... }

Write-Host "[5/5] Compiling MiniProxifier.exe (GUI) & mini-proxifier.exe (CLI) [v$Version]..."
$verFlag = "-X mini-proxifier/internal/version.Version=$Version"
Invoke-Checked "go build GUI" {
    go build -trimpath -ldflags "-H windowsgui -s -w $verFlag" -o MiniProxifier.exe ./cmd/mini-proxifier-gui
}
Invoke-Checked "go build CLI" {
    go build -trimpath -ldflags "-s -w $verFlag" -o mini-proxifier.exe ./cmd/mini-proxifier
}

Write-Host "Build completed successfully (v$Version)!"
Get-Item MiniProxifier.exe, mini-proxifier.exe | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
