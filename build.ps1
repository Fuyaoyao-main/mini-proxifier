$ErrorActionPreference = "Stop"

Write-Host "[1/4] Building React + TypeScript frontend..."
Push-Location (Join-Path $PSScriptRoot "frontend")
if (-not (Test-Path "node_modules")) {
    npm.cmd ci
}
npm.cmd run build
Pop-Location

Write-Host "[2/4] Generating Windows DPI Manifest & Icon resource (.syso)..."
$env:CGO_ENABLED = "0"
go run github.com/akavel/rsrc@v0.10.2 `
    -arch amd64 `
    -manifest "cmd/mini-proxifier-gui/MiniProxifier.manifest" `
    -ico "MiniProxifier.ico" `
    -o "cmd/mini-proxifier-gui/rsrc_windows_amd64.syso"

Write-Host "[3/4] Running Go vet & unit tests..."
go vet ./...
go test -v ./...

Write-Host "[4/4] Compiling MiniProxifier.exe (GUI) & mini-proxifier.exe (CLI)..."
go build -trimpath -ldflags "-H windowsgui -s -w" -o MiniProxifier.exe ./cmd/mini-proxifier-gui
go build -trimpath -ldflags "-s -w" -o mini-proxifier.exe ./cmd/mini-proxifier

Write-Host "Build completed successfully!"
Get-Item MiniProxifier.exe, mini-proxifier.exe | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
