import json, re, time
from pathlib import Path

BASE = Path(__file__).resolve().parent / "backup"
SONGS_DIR = BASE / "songs"
DB_DIR = BASE / "db"
SHARDS_DIR = DB_DIR / "songs"
PL_DIR = DB_DIR / "playlists"
SHARD_LIMIT = 500

SHARDS_DIR.mkdir(parents=True, exist_ok=True)
PL_DIR.mkdir(parents=True, exist_ok=True)

now = int(time.time())
folders = []
all_songs = []
song_id = 1

for sub in sorted(p for p in SONGS_DIR.iterdir() if p.is_dir()):
    mp3s = sorted(f for f in sub.iterdir() if f.is_file() and f.suffix.lower() == ".mp3")
    folders.append({
        "id": sub.name,
        "name": sub.name.replace("_", " ").title(),
        "count": len(mp3s)
    })
    for f in mp3s:
        rel_path = f"songs/{sub.name}/{f.name}"
        clean_title = re.sub(r"^\d+_", "", f.stem).replace("_", " ").strip()
        all_songs.append((str(song_id), [rel_path, clean_title, "Unknown", sub.name, 0]))
        song_id += 1

# Write song shards (500 per file)
for old in SHARDS_DIR.glob("songs_*.json"):
    old.unlink()

song_shards = []
if not all_songs:
    (SHARDS_DIR / "songs_01.json").write_text("{}", encoding="utf-8")
    song_shards.append({"id": "songs_01", "minId": 1, "maxId": SHARD_LIMIT, "count": 0, "v": now})
else:
    for i in range(0, len(all_songs), SHARD_LIMIT):
        chunk = all_songs[i:i + SHARD_LIMIT]
        num = (i // SHARD_LIMIT) + 1
        shard_id = f"songs_{num:02d}"
        data = {k: v for k, v in chunk}
        (SHARDS_DIR / f"{shard_id}.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        song_shards.append({
            "id": shard_id,
            "minId": i + 1,
            "maxId": i + SHARD_LIMIT,
            "count": len(chunk),
            "v": now
        })

# Preserve existing playlists or create defaults
pl_files = sorted(PL_DIR.glob("pl_*.json"))
if not pl_files:
    for name in ("pl_favorites.json", "pl_90s_hits.json"):
        (PL_DIR / name).write_text("[]", encoding="utf-8")
    pl_files = sorted(PL_DIR.glob("pl_*.json"))

playlists = []
for pf in pl_files:
    try:
        items = json.loads(pf.read_text(encoding="utf-8"))
    except Exception:
        items = []
    label = pf.stem.replace("pl_", "", 1).replace("_", " ").title()
    playlists.append({"id": pf.stem, "name": label, "type": "cat", "count": len(items), "v": now})

# Write index.json
index = {
    "schema": 1,
    "nextId": song_id,
    "updated": now,
    "folders": folders,
    "songShards": song_shards,
    "playlists": playlists
}
(DB_DIR / "index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False), encoding="utf-8")

# Ensure settings.json exists
settings_path = DB_DIR / "settings.json"
if not settings_path.exists():
    settings_path.write_text(json.dumps({
        "deviceName": "MusicBox",
        "mdns": "music.local",
        "wifiMode": "STA_AP_FALLBACK",
        "requirePin": False,
        "defaultRepeat": "all",
        "spectrumEnabled": True,
        "spectrumFftSize": 256,
        "shardSizeLimit": 500
    }, indent=2), encoding="utf-8")

print(f"Indexed {len(all_songs)} songs across {len(folders)} folders.")