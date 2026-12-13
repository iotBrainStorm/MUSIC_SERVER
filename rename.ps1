$Base = Join-Path $PSScriptRoot "backup"
$SongsDir = Join-Path $Base "songs"

if (-not (Test-Path -LiteralPath $SongsDir)) {
    Write-Host "Songs folder not found: $SongsDir" -ForegroundColor Red
    exit 1
}

$subDirs = @(Get-ChildItem -LiteralPath $SongsDir -Directory | Sort-Object Name)
if ($subDirs.Count -eq 0) {
    Write-Host "No folders found under backup\songs."
    exit 0
}

Write-Host "`nFolders under backup\songs:" -ForegroundColor Cyan
foreach ($d in $subDirs) {
    $cnt = @(Get-ChildItem -LiteralPath $d.FullName -File | Where-Object { $_.Extension -ieq ".mp3" }).Count
    Write-Host ("  - {0} ({1} mp3)" -f $d.Name, $cnt)
}

Write-Host ""
$choice = (Read-Host "Type exact folder name (e.g. 90s) or '-all'").Trim()

if ($choice -eq "-all") {
    $targets = $subDirs
} else {
    $targets = @($subDirs | Where-Object { $_.Name -eq $choice })
    if ($targets.Count -eq 0) {
        Write-Host "Folder '$choice' not found. No files changed." -ForegroundColor Red
        exit 1
    }
}

function Format-SongBaseName([string]$raw) {
    $s = $raw
    # Split CamelCase / PascalCase (case-sensitive)
    $s = $s -creplace '([a-z0-9])([A-Z])', '$1_$2'
    $s = $s -creplace '([A-Z]+)([A-Z][a-z])', '$1_$2'
    # Replace spaces, symbols, and repeated underscores with single '_'
    $s = ($s -replace '[^A-Za-z0-9]+', '_').Trim('_')
    if ([string]::IsNullOrWhiteSpace($s)) { return "Track" }

    $words = $s -split '_' | ForEach-Object {
        if ($_ -cmatch '^[A-Z]{2,4}$') { $_ } # Keep short acronyms like DJ, HD
        else { $_.Substring(0, 1).ToUpper() + $_.Substring(1).ToLower() }
    }
    return ($words -join '_')
}

$renamedCount = 0

foreach ($dir in $targets) {
    Write-Host "`n[$($dir.Name)]" -ForegroundColor Yellow
    $mp3s = @(Get-ChildItem -LiteralPath $dir.FullName -File |
              Where-Object { $_.Extension -ieq ".mp3" } |
              Sort-Object Name)

    foreach ($f in $mp3s) {
        $newBase = Format-SongBaseName $f.BaseName
        $targetName = "$newBase.mp3"

        if ($f.Name -ceq $targetName) { continue }

        # Case-only rename on Windows requires a 2-step temp rename
        if ($f.Name -ieq $targetName) {
            $tmpName = "__tmp_$([guid]::NewGuid().ToString('N')).mp3"
            Rename-Item -LiteralPath $f.FullName -NewName $tmpName
            Rename-Item -LiteralPath (Join-Path $dir.FullName $tmpName) -NewName $targetName
        } else {
            # Prevent collision if target name already exists
            $n = 2
            while (Test-Path -LiteralPath (Join-Path $dir.FullName $targetName)) {
                $targetName = "${newBase}_${n}.mp3"
                $n++
            }
            Rename-Item -LiteralPath $f.FullName -NewName $targetName
        }

        Write-Host "  $($f.Name)  ->  $targetName"
        $renamedCount++
    }
}

Write-Host "`nRenamed $renamedCount file(s)." -ForegroundColor Green

$scanScript = Join-Path $PSScriptRoot "scan_db.ps1"
if (Test-Path -LiteralPath $scanScript) {
    Write-Host "Updating DB JSON files..." -ForegroundColor Cyan
    & $scanScript
}