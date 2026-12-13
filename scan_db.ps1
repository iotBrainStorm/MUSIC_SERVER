$Base = Join-Path $PSScriptRoot "backup"
$SongsDir = Join-Path $Base "songs"
$DbDir = Join-Path $Base "db"
$ShardsDir = Join-Path $DbDir "songs"
$PlDir = Join-Path $DbDir "playlists"
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$TitleCase = (Get-Culture).TextInfo

New-Item -ItemType Directory -Force -Path $SongsDir, $ShardsDir, $PlDir | Out-Null

# Remove old per-folder or songs_01 JSON files
Get-ChildItem -LiteralPath $ShardsDir -Filter "*.json" -File | Remove-Item -Force

$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$folders = [System.Collections.Generic.List[object]]::new()
$songId = 1
$totalSongs = 0

$subDirs = @(Get-ChildItem -LiteralPath $SongsDir -Directory | Sort-Object Name)
foreach ($sub in $subDirs) {
    $mp3s = @(Get-ChildItem -LiteralPath $sub.FullName -File |
              Where-Object { $_.Extension -ieq ".mp3" } |
              Sort-Object Name)

    $folderSongs = [ordered]@{}
    foreach ($f in $mp3s) {
        $relPath = "songs/$($sub.Name)/$($f.Name)"
        $cleanTitle = (($f.BaseName -replace '_', ' ') -replace '\s+', ' ').Trim()
        $folderSongs[[string]$songId] = @($relPath, $cleanTitle, "Unknown", $sub.Name, 0)
        $songId++
        $totalSongs++
    }

    $jsonText = if ($folderSongs.Count -eq 0) { "{}" } else { ConvertTo-Json $folderSongs -Depth 5 }
    [System.IO.File]::WriteAllText((Join-Path $ShardsDir "$($sub.Name).json"), $jsonText, $Utf8NoBom)

    $folderLabel = $TitleCase.ToTitleCase($sub.Name.Replace("_", " ").ToLower())
    $folders.Add([ordered]@{
        id    = $sub.Name
        name  = $folderLabel
        count = $mp3s.Count
        v     = $now
    })
}

# Preserve existing playlists or create defaults
$plFiles = @(Get-ChildItem -LiteralPath $PlDir -Filter "pl_*.json" -File | Sort-Object Name)
if ($plFiles.Count -eq 0) {
    foreach ($name in @("pl_favorites.json", "pl_90s_hits.json")) {
        [System.IO.File]::WriteAllText((Join-Path $PlDir $name), "[]", $Utf8NoBom)
    }
    $plFiles = @(Get-ChildItem -LiteralPath $PlDir -Filter "pl_*.json" -File | Sort-Object Name)
}

$playlists = [System.Collections.Generic.List[object]]::new()
foreach ($pf in $plFiles) {
    $cnt = 0
    try {
        $raw = [System.IO.File]::ReadAllText($pf.FullName)
        if ($raw.Trim() -ne "[]" -and $raw.Trim() -ne "") {
            $cnt = @($raw | ConvertFrom-Json).Count
        }
    } catch { $cnt = 0 }
    $label = $TitleCase.ToTitleCase(($pf.BaseName -replace '^pl_', '').Replace('_', ' ').ToLower())
    $playlists.Add([ordered]@{ id = $pf.BaseName; name = $label; type = "cat"; count = $cnt; v = $now })
}

# Write master index.json (each folder maps directly to db/songs/<id>.json)
$index = [ordered]@{
    schema    = 2
    nextId    = $songId
    updated   = $now
    folders   = @($folders)
    playlists = @($playlists)
}
[System.IO.File]::WriteAllText((Join-Path $DbDir "index.json"), (ConvertTo-Json $index -Depth 6), $Utf8NoBom)

$settingsPath = Join-Path $DbDir "settings.json"
if (-not (Test-Path -LiteralPath $settingsPath)) {
    $settings = [ordered]@{
        deviceName      = "MusicBox"
        mdns            = "music.local"
        wifiMode        = "STA_AP_FALLBACK"
        requirePin      = $false
        defaultRepeat   = "all"
        spectrumEnabled = $true
        spectrumFftSize = 256
    }
    [System.IO.File]::WriteAllText($settingsPath, (ConvertTo-Json $settings -Depth 4), $Utf8NoBom)
}

Write-Host "Indexed $totalSongs songs into $($folders.Count) folder JSON file(s)."