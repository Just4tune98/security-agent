# SyntaX Security Agent V2 -- Packaging Script
# Crea un archivio ZIP portatile pronto per nuovo PC
# Uso: .\make_package.ps1

$ErrorActionPreference = "Stop"
$SourceDir  = $PSScriptRoot
$Timestamp  = Get-Date -Format "yyyyMMdd-HHmm"
$OutputZip  = Join-Path (Split-Path $SourceDir -Parent) "SyntaX_SecurityAgent_v2_$Timestamp.zip"

Write-Host ""
Write-Host "=================================================" -ForegroundColor Cyan
Write-Host "  SyntaX Security Agent -- Package Builder" -ForegroundColor Cyan
Write-Host "=================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "[INFO] Sorgente : $SourceDir"
Write-Host "[INFO] Output   : $OutputZip"
Write-Host ""

# Cartelle e file da ESCLUDERE
$Excludes = @(
    "venv",
    "venv_old",
    "venv_old_broken",
    "__pycache__",
    ".git",
    "dist",
    "codeql",            # molto pesante, opzionale
    "security_agent.db", # DB storico locale, non portabile
    "test_bench*",
    "temp_verification*",
    "polyglot_bench",
    "trivy_test",
    "test_suite",
    "test_sca",
    "test_sca_dir",
    "test_taint",
    "test_bench_trivy",
    "test_bench_v2",
    "test_bench_polyglot",
    "test_bench_modern",
    # File di debug e verifiche
    "*.log",
    "debug_*.txt",
    "verify_*.txt",
    "dist_*.txt",
    "scan_ids_*.txt",
    "manual_scan*.txt",
    "manual_with*.txt",
    "deps_test.txt",
    "detection_log.txt",
    "ver.txt",
    # Report PDF temporanei
    "Report_*.pdf",
    "test_enterprise_report.pdf",
    # ZIP precedenti
    "*.zip",
    # Script/file di sviluppo
    "app_legacy.py",
    "convert_log.py",
    "debug_eval.py",
    "detect_secrets.py",
    "genera.py",
    "master_verify.py",
    "semgrep_wrapper.py",
    "server.py",
    "ultimate_Gen.py",
    "verify_*.py",
    "vulnerab.py",
    "technical_whitepaper.tex",
    "analisi_enterprise.md",
    "make_package.ps1"    # questo stesso script
)

# Costruisce lista file da includere
Write-Host "[SCAN] Raccolta file in corso..." -ForegroundColor Yellow

$AllFiles = Get-ChildItem -Path $SourceDir -Recurse -File

$FilesToPack = $AllFiles | Where-Object {
    $rel = $_.FullName.Substring($SourceDir.Length + 1)
    $include = $true

    foreach ($ex in $Excludes) {
        # Match esatto su segmento di path o wildcard sul nome
        $segments = $rel -split '[\\\/]'
        foreach ($seg in $segments) {
            if ($seg -like $ex) { $include = $false; break }
        }
        if (-not $include) { break }
        if ($_.Name -like $ex) { $include = $false; break }
    }
    $include
}

$TotalSize = ($FilesToPack | Measure-Object -Property Length -Sum).Sum
$TotalSizeMB = [math]::Round($TotalSize / 1MB, 1)

Write-Host "[INFO] File da includere : $($FilesToPack.Count)"
Write-Host "[INFO] Dimensione totale : $TotalSizeMB MB (prima compressione)"
Write-Host ""

# Crea ZIP
Write-Host "[PACK] Creazione archivio ZIP..." -ForegroundColor Yellow

if (Test-Path $OutputZip) { Remove-Item $OutputZip -Force }

Add-Type -Assembly System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($OutputZip, 'Create')

foreach ($file in $FilesToPack) {
    $entryName = $file.FullName.Substring($SourceDir.Length + 1)
    try {
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip,
            $file.FullName,
            $entryName,
            [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    } catch {
        Write-Host "[WARN] Skip (locked?): $entryName" -ForegroundColor DarkYellow
    }
}

$zip.Dispose()

$ZipSize = [math]::Round((Get-Item $OutputZip).Length / 1MB, 1)

Write-Host ""
Write-Host "=================================================" -ForegroundColor Green
Write-Host "  PACKAGE PRONTO!" -ForegroundColor Green
Write-Host "=================================================" -ForegroundColor Green
Write-Host "  File  : $OutputZip" -ForegroundColor White
Write-Host "  Size  : $ZipSize MB" -ForegroundColor White
Write-Host ""
Write-Host "  Su nuovo PC:" -ForegroundColor Cyan
Write-Host "    1. Scompatta lo ZIP"
Write-Host "    2. Lancia INSTALL.bat  (solo prima volta)"
Write-Host "    3. Lancia START.bat"
Write-Host ""
