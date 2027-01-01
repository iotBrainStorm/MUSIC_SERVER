// ============================================================================
// ESP MusicStation — ESP32-S3 N16R8 CAM (Built-in SD_MMC) Full Firmware
// ============================================================================
// Required Arduino IDE Settings (ESP32-S3 Dev Module):
//   - Flash Size:        16MB (128Mb)
//   - Partition Scheme:  16M Flash (3MB APP/9.9MB FATFS) or Custom 16MB SPIFFS
//   - PSRAM:             OPI PSRAM
//   - USB CDC On Boot:   Enabled (if using native USB port)
//   - CPU Frequency:     240MHz (WiFi)
// ============================================================================

#include <fcntl.h>
#include <unistd.h>
#include "esp_wifi.h"
#include "turbo_server.h"
#include <Arduino.h>

#if !defined(CONFIG_IDF_TARGET_ESP32S3)
#error "This firmware targets ESP32-S3 N16R8 CAM only. Select ESP32S3 Dev Module."
#endif

#include "esp_heap_caps.h"
#include "esp_partition.h"
#include "esp_vfs_fat.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "mbedtls/sha256.h"
#include "time.h"
#include "esp_system.h"
#include <sys/time.h>

#include <WiFi.h>
#include <Wire.h>
#include <FS.h>
#include <SPIFFS.h>
#include <FFat.h>
#include <SD_MMC.h>
#include <Preferences.h>
#include <ESPmDNS.h>
#include <WiFiManager.h>
#include <ESPAsyncWebServer.h>
#include <ArduinoJson.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <math.h>
#include <new>
#include <vector>
#include <algorithm>

// Explicit ESPAsyncWebServer method bitmasks (avoids collision with WebServer.h from WiFiManager.h)
static constexpr WebRequestMethod ASYNC_GET = AsyncWebRequestMethod::HTTP_GET;
static constexpr WebRequestMethod ASYNC_POST = AsyncWebRequestMethod::HTTP_POST;
static constexpr WebRequestMethod ASYNC_DELETE = AsyncWebRequestMethod::HTTP_DELETE;
static constexpr WebRequestMethod ASYNC_OPTIONS = AsyncWebRequestMethod::HTTP_OPTIONS;

// UNIFIED ENCRYPTED AUTH, SESSIONS, POLICY & VERIFY TOKEN STATE
enum AuthScope : uint8_t {
  SCOPE_PLAYER = 1,
  SCOPE_CONFIG = 2,
  SCOPE_UPLOAD = 3
};
struct OledUploadState;

// ============================================================================
// 1. HARDWARE PINS (ESP32-S3 N16R8 CAM) & SYSTEM LIMITS
// ============================================================================
#define HUB_BOARD_NAME "ESP32-S3-CAM"
#define HAS_BUILTIN_RGB_LED 1
#define S3_RGB_LED_PIN 48  // Onboard WS2812B RGB LED (change to 38 only if board silkscreen states)

// Built-in SD Card Slot (1-bit SD_MMC on standard ESP32-S3 N16R8 CAM boards)
static constexpr int SD_MMC_CLK_PIN = 39;
static constexpr int SD_MMC_CMD_PIN = 38;
static constexpr int SD_MMC_D0_PIN = 40;

// Safe GPIOs (avoiding OPI PSRAM 33-37, SD_MMC 38-40, USB 19-20, strapping 3/45/46 & camera pins)
static constexpr uint8_t UPLOAD_LED_PIN = 1;    // Blinks faster as upload speed rises
static constexpr uint8_t DOWNLOAD_LED_PIN = 2;  // Blinks faster as download/stream speed rises
static constexpr uint8_t BUZZER_PIN = 14;       // Status buzzer
static constexpr uint8_t BOOT_BUTTON = 0;       // Physical BOOT button

// 128x64 I2C OLED Display Pins
static constexpr uint8_t I2C_SDA_PIN = 21;
static constexpr uint8_t I2C_SCL_PIN = 47;
static constexpr uint32_t I2C_CLOCK_HZ = 400000UL;

// Flash & SD Limits
static constexpr uint8_t FS_MAX_OPEN_FILES = 5;
static constexpr uint8_t SD_MAX_OPEN_FILES = 6;
static constexpr uint8_t MAX_CONCURRENT_SD_STREAMS = 4;
static constexpr size_t SD_STREAM_CHUNK_BYTES = 8192;       // Fallback chunk size if PSRAM is off
static constexpr size_t SD_STREAM_READAHEAD_BYTES = 65536;  // 64 KB PSRAM read-ahead per stream
static constexpr size_t SD_UPLOAD_BUF_BYTES = 32768;        // 32 KB aligned SD write buffer
static constexpr size_t MAX_CONFIG_BYTES = 524288;          // 512 KB for /config.json in flash
static constexpr size_t MAX_SMALL_JSON_BYTES = 4096;        // 4 KB for small control POSTs

static const char *CONFIG_PATH = "/config.json";
static const char *CONFIG_TMP_PATH = "/config.tmp";

// SD Card Root Directories (auto-created on boot)
static const char *SD_DIR_DB = "/db";
static const char *SD_DIR_DB_SONGS = "/db/songs";
static const char *SD_DIR_DB_PL = "/db/playlists";
static const char *SD_DIR_SONGS = "/songs";
static const char *SD_SETTINGS_PATH = "/db/settings.json";
static const char *SD_INDEX_PATH = "/db/index.json";
static const char *SD_ACCESS_PATH = "/db/access.json";

static const uint32_t MIN_FREE_HEAP_FOR_FILES = 16000;
static const uint32_t MIN_FREE_HEAP_FOR_UPLOAD = 20000;
static const uint32_t CRITICAL_LOW_HEAP_BYTES = 10000;

static const int WIFI_BOOT_MAX_ATTEMPTS = 12;                 // 12 * 500ms = 6s max boot wait
static const unsigned long WIFI_RETRY_INTERVAL_MS = 15000UL;  // Silent reconnect every 15s
static const unsigned long NTP_RETRY_UNSYNCED_MS = 60000UL;   // Retry every 60s until synced
static const unsigned long NTP_PERIODIC_SYNC_MS = 3600000UL;  // Hourly background sync

// Shared Auth Salt & Built-in /upload Security Constants (identical to Home Access)
static const char *HUB_AUTH_SALT = "esp32_nvs_hub_v1_secret";
static constexpr uint8_t UPLOAD_AUTH_MAX_ATTEMPTS = 3;
static const char *UPLOAD_DEFAULT_ADMIN_USER = "esp";
static const char *UPLOAD_DEFAULT_ADMIN_PASS = "456456";
static const unsigned long UPLOAD_SESSION_TTL_MS = 900000UL;        // 15 min inactivity timeout
static const unsigned long UPLOAD_FORGET_PRESS_WINDOW_MS = 5000UL;  // 5s window to press BOOT
static const unsigned long UPLOAD_FORGET_HOLD_MS = 10000UL;         // 10s continuous hold
static const unsigned long UPLOAD_FORGET_DEBOUNCE_MS = 120UL;       // Switch bounce tolerance

// ============================================================================
// 2. PSRAM ALLOCATOR (ARDUINOJSON v7) & PSRAM STATIC ASSET CACHE
// ============================================================================
bool hasPsram = false;

struct PsramAllocator : ArduinoJson::Allocator {
  void *allocate(size_t size) override {
    if (hasPsram) {
      void *ptr = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
      if (ptr) return ptr;
    }
    return malloc(size);
  }
  void deallocate(void *pointer) override {
    free(pointer);
  }
  void *reallocate(void *ptr, size_t new_size) override {
    if (hasPsram) {
      void *newPtr = heap_caps_realloc(ptr, new_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
      if (newPtr) return newPtr;
    }
    return realloc(ptr, new_size);
  }
};
static PsramAllocator psramAllocator;

// Static web file cache in 8 MB OPI PSRAM (eliminates repeated flash reads)
static constexpr size_t MAX_PSRAM_CACHE_ENTRIES = 14;
static constexpr size_t MAX_PSRAM_CACHE_FILE_BYTES = 524288;  // 512 KB per static UI asset

struct PsramCacheEntry {
  char path[48] = "";
  uint8_t *data = nullptr;
  size_t len = 0;
  bool isGzip = false;
  bool valid = false;
};
static PsramCacheEntry psramCache[MAX_PSRAM_CACHE_ENTRIES];
static size_t psramCacheTotalBytes = 0;
static uint32_t psramCacheGen = 1;

// Must be called ONLY while holding fsMutex
void clearPsramCacheLocked() {
  psramCacheGen++;
  for (size_t i = 0; i < MAX_PSRAM_CACHE_ENTRIES; i++) {
    if (psramCache[i].data) {
      free(psramCache[i].data);
      psramCache[i].data = nullptr;
    }
    psramCache[i].path[0] = '\0';
    psramCache[i].len = 0;
    psramCache[i].isGzip = false;
    psramCache[i].valid = false;
  }
  psramCacheTotalBytes = 0;
}

// ============================================================================
// 3. UNIFIED FLASH FILESYSTEM ABSTRACTION (SPIFFS / FFat AUTO-DETECT)
// ============================================================================
fs::FS *hubFS = nullptr;
bool fsIsFFat = false;
const char *fsTypeName = "NONE";

uint64_t fsUsedBytes() {
  if (!hubFS) return 0;
  return fsIsFFat ? (uint64_t)FFat.usedBytes() : (uint64_t)SPIFFS.usedBytes();
}

uint64_t fsTotalBytes() {
  if (!hubFS) return 0;
  return fsIsFFat ? (uint64_t)FFat.totalBytes() : (uint64_t)SPIFFS.totalBytes();
}

bool initFlashStorage() {
  const esp_partition_t *spiffsPart = esp_partition_find_first(
    ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_SPIFFS, nullptr);
  const esp_partition_t *fatPart = esp_partition_find_first(
    ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_FAT, nullptr);

  // Prefer SPIFFS if present (matches data/ upload via SPIFFS), else FFat
  if (spiffsPart) {
    if (SPIFFS.begin(true, "/spiffs", FS_MAX_OPEN_FILES)) {
      hubFS = &SPIFFS;
      fsIsFFat = false;
      fsTypeName = "SPIFFS";
      return true;
    }
    Serial.println("[ERROR] SPIFFS mount failed!");
  }

  if (fatPart) {
    Serial.println("[FS] Detected FAT partition - mounting FFat...");
    if (FFat.begin(true, "/ffat", FS_MAX_OPEN_FILES)) {
      hubFS = &FFat;
      fsIsFFat = true;
      fsTypeName = "FFat";
      return true;
    }
    Serial.println("[ERROR] FFat mount failed!");
  }

  return false;
}

// ============================================================================
// 4. BUILT-IN /upload FLASH FILE MANAGER UI (PASSWORD PROTECTED)
// ============================================================================
#include "upload_html.h"

// ============================================================================
// 5. GLOBAL OBJECTS, THREAD SAFETY, WEBSOCKET & THROUGHPUT STATE
// ============================================================================
AsyncWebServer server(80);
AsyncWebSocket ws("/ws");
Preferences prefs;

// Strict lock hierarchy to prevent deadlocks:
//   fsMutex (Flash), sdMutex (SD_MMC), streamSlotMutex (active playback table),
//   asyncReqMutex (auth/alerts/flags), mdnsMutex (mDNS)
SemaphoreHandle_t fsMutex = nullptr;
SemaphoreHandle_t sdMutex = nullptr;
SemaphoreHandle_t streamSlotMutex = nullptr;
SemaphoreHandle_t asyncReqMutex = nullptr;
SemaphoreHandle_t mdnsMutex = nullptr;

// Spinlock for ultra-fast lock-free byte throughput accumulation across both S3 cores
portMUX_TYPE trafficMux = portMUX_INITIALIZER_UNLOCKED;
uint64_t txUploadBytesAccum = 0;
uint64_t rxDownloadBytesAccum = 0;

// Smoothed live aggregate transfer speeds (bytes/sec)
volatile uint32_t currentUploadBps = 0;
volatile uint32_t currentDownloadBps = 0;

// SD Card Runtime State (64-bit values protected by sdStatMux against torn reads across cores)
bool sdReady = false;
const char *sdCardTypeStr = "NONE";
uint64_t sdTotalBytesCached = 0;
uint64_t sdUsedBytesCached = 0;
unsigned long lastSdStatsRefreshMs = 0;
portMUX_TYPE sdStatMux = portMUX_INITIALIZER_UNLOCKED;

void updateCachedSdStats(uint64_t totalB, uint64_t usedB) {
  portENTER_CRITICAL(&sdStatMux);
  sdTotalBytesCached = totalB;
  sdUsedBytesCached = usedB;
  portEXIT_CRITICAL(&sdStatMux);
}

void readCachedSdStats(uint64_t &totalOut, uint64_t &usedOut) {
  portENTER_CRITICAL(&sdStatMux);
  totalOut = sdTotalBytesCached;
  usedOut = sdUsedBytesCached;
  portEXIT_CRITICAL(&sdStatMux);
}

// Shared 1-second RAM / PSRAM snapshot (used by OLED, /api/status, and WebSocket)
uint32_t memHeapTotalCached = 0;
uint32_t memHeapUsedCached = 0;
uint32_t memHeapMinFreeCached = 0;
uint32_t memPsramTotalCached = 0;
uint32_t memPsramUsedCached = 0;
unsigned long lastMemSampleMs = 0;
portMUX_TYPE memMux = portMUX_INITIALIZER_UNLOCKED;

uint8_t calcRoundedPct(uint64_t used, uint64_t total) {
  if (total == 0) return 0;
  long pct = lround(((double)used * 100.0) / (double)total);
  if (pct < 0L) return 0;
  if (pct > 100L) return 100;
  return (uint8_t)pct;
}

void sampleMemoryStats() {
  unsigned long now = millis();
  if (memHeapTotalCached > 0 && (now - lastMemSampleMs < 1000UL)) return;
  lastMemSampleMs = now;

  uint32_t hTot = ESP.getHeapSize();
  uint32_t hFree = ESP.getFreeHeap();
  uint32_t hUsed = (hTot > hFree) ? (hTot - hFree) : 0;
  uint32_t hMin = ESP.getMinFreeHeap();

  uint32_t pTot = hasPsram ? ESP.getPsramSize() : 0;
  uint32_t pFree = hasPsram ? ESP.getFreePsram() : 0;
  uint32_t pUsed = (pTot > pFree) ? (pTot - pFree) : 0;

  portENTER_CRITICAL(&memMux);
  memHeapTotalCached = hTot;
  memHeapUsedCached = hUsed;
  memHeapMinFreeCached = hMin;
  memPsramTotalCached = pTot;
  memPsramUsedCached = pUsed;
  portEXIT_CRITICAL(&memMux);
}

void readCachedMemory(uint32_t &hTot, uint32_t &hUsed, uint32_t &hMin,
                      uint32_t &pTot, uint32_t &pUsed) {
  if (memHeapTotalCached == 0) sampleMemoryStats();
  portENTER_CRITICAL(&memMux);
  hTot = memHeapTotalCached;
  hUsed = memHeapUsedCached;
  hMin = memHeapMinFreeCached;
  pTot = memPsramTotalCached;
  pUsed = memPsramUsedCached;
  portEXIT_CRITICAL(&memMux);
}

// Active Playback / Stream Slot Table (protects playing files from overwrite/delete/rename)
struct ActiveStreamSlot {
  bool inUse = false;
  char path[192] = "";
  unsigned long lastReadMs = 0;
};
static ActiveStreamSlot activeStreams[MAX_CONCURRENT_SD_STREAMS];
volatile uint8_t activeStreamCount = 0;

// 128x64 I2C OLED Object & State
uint8_t detectedI2cDisplayAddr = 0;
#define OLED_WIDTH 128
#define OLED_HEIGHT 64
#define OLED_RESET -1
Adafruit_SSD1306 display(OLED_WIDTH, OLED_HEIGHT, &Wire, OLED_RESET);
bool oledReady = false;

struct OledAlertState {
  bool active = false;
  bool critical = false;
  char title[22] = "";
  char line1[22] = "";
  char line2[22] = "";
  char line3[22] = "";
  unsigned long expiresAt = 0;
};
OledAlertState oledAlert;
volatile bool oledForceRedraw = false;
unsigned long lastOledDrawMs = 0;
static char oledBootLog[3][22] = { "", "", "" };

// Live Upload Progress State (drives dual-bar OLED Upload Screen)
struct OledUploadState {
  bool active = false;
  bool batchManaged = false;
  char songName[32] = "";
  uint16_t fileIndex = 1;
  uint16_t fileTotal = 1;
  uint64_t songDone = 0;
  uint64_t songTotal = 0;
  uint64_t batchDone = 0;
  uint64_t batchTotal = 0;
  unsigned long lastUpdateMs = 0;
};
OledUploadState oledUpload;

// Alert cooldown timers (prevents repeated alert spam)
unsigned long lastTempAlertMs = 0;
unsigned long lastHeapAlertMs = 0;

// Cached saved WiFi SSID (avoids opening NVS every second on OLED when disconnected)
static char savedSsidCache[33] = "";

// Unique per-boot token
static char bootIdStr[12] = "00000000";

// ============================================================================
// 6. RUNTIME CONFIGURATION STATE (PERSISTED IN NVS + /db/settings.json)
// ============================================================================
struct HubNetworkConfig {
  bool dhcp = true;
  String staticIp = "";
  String subnet = "255.255.255.0";
  String gateway = "192.168.0.1";
  String dns = "8.8.8.8";
  String dns2 = "1.1.1.1";
  String apName = "Mplayer";
  String apPass = "";
  int apTimeout = 180;
  bool mdnsEnabled = true;
  String mdnsHost = "mplayer";  // Stored WITHOUT ".local"
};
HubNetworkConfig netCfg;

// Player / SD API PIN Guard (synced from /db/settings.json)
struct PlayerSettings {
  String deviceName = "ESP MusicStation";
  bool requirePin = false;
  String pin = "1234";
};
PlayerSettings playerCfg;

// Time / NTP State
static char ntpServerBuf[64] = "pool.ntp.org";
static char ntpServer2Buf[64] = "time.google.com";
static char tzIanaBuf[40] = "Asia/Kolkata";
float tzOffsetHours = 5.5f;
long gmtOffsetSec = 19800L;
String lastSyncTimeStr = "Never";
bool sntpConfigured = false;

// ============================================================================
// 7. VOLATILE FLAGS & NON-BLOCKING STATE MACHINES
// ============================================================================
volatile bool wifiGotIpFlag = false;
volatile bool wifiDisconnectedFlag = false;
volatile bool timeSynced = false;
volatile bool syncTimestampPending = false;
volatile bool apLedBlinkActive = false;
volatile bool notifyStoragePending = false;
TaskHandle_t apLedTaskHandle = nullptr;

bool webServerRunning = false;
bool mdnsRunning = false;
bool pendingMdnsRefresh = false;
bool pendingNtpResync = false;
bool pendingIpReapply = false;
unsigned long ipReapplyAt = 0;

bool portalPending = false;
volatile bool portalActive = false;
bool portalForgetWifi = false;
unsigned long portalStartAt = 0;

bool restartPending = false;
unsigned long restartAt = 0;
bool factoryWifiWipePending = false;

unsigned long lastWifiRetryMs = 0;
unsigned long lastNtpSyncAttemptMs = 0;
unsigned long lowHeapSinceMs = 0;
unsigned long notifyStorageOffAt = 0;
unsigned long lastTrafficSampleMs = 0;
unsigned long lastWsBroadcastMs = 0;

// Deferred WiFi connect / forget & SD format (fixed buffers = zero heap fragmentation)
bool pendingWifiConnect = false;
unsigned long wifiConnectAt = 0;
char pendingWifiSsid[33] = "";
char pendingWifiPass[65] = "";

bool pendingWifiForget = false;
unsigned long wifiForgetAt = 0;

enum SdFormatResult : uint8_t {
  SDFMT_IDLE = 0,
  SDFMT_RUNNING,
  SDFMT_DONE,
  SDFMT_FAILED
};
struct SdFormatProgress {
  uint8_t state = SDFMT_IDLE;
  char phase[48] = "";
  char currentFile[128] = "";
  uint32_t deleted = 0;
  uint32_t total = 0;
  uint8_t percent = 0;
  char error[80] = "";
};
SdFormatProgress sdFmtProg;
volatile bool sdFormatInProgress = false;
bool pendingSdFormat = false;

// Dynamic LED blink timers (External GPIO 1/2 + Onboard RGB GPIO 48)
bool uploadLedState = false;
bool downloadLedState = false;
bool rgbLedState = false;
bool rgbTrafficActive = false;
unsigned long lastUploadBlinkMs = 0;
unsigned long lastDownloadBlinkMs = 0;
unsigned long lastRgbBlinkMs = 0;

// Streaming Upload Session: Flash /api/config
struct FlashStreamSession {
  bool active = false;
  AsyncWebServerRequest *owner = nullptr;
  File file;
  const char *tmpPath = nullptr;
  const char *finalPath = nullptr;
  size_t maxBytes = 0;
  size_t bytesWritten = 0;
  bool failed = false;
  int errorCode = 500;
  char errorMsg[64] = "";
  char firstNonWs = 0;
  char lastNonWs = 0;
};
FlashStreamSession flashUploadSession;

// Streaming Multipart Upload Session: Flash /api/fs/upload
struct FsFileUploadSession {
  bool active = false;
  AsyncWebServerRequest *owner = nullptr;
  File file;
  char path[64] = "";
  size_t bytesWritten = 0;
  bool ok = false;
  char errorMsg[64] = "";
};
FsFileUploadSession fsUploadSession;

// High-Speed Async SD Upload Session (Persistent 512 KB PSRAM Ring Buffer + Core 1 DMA Writer)
static constexpr size_t SD_UP_RING_SIZE = 512 * 1024;  // 512 KB PSRAM buffer (power of 2)
static constexpr size_t SD_UP_DMA_CHUNK = 32768;       // 32 KB aligned internal DMA write block

struct FastSdUpload {
  volatile bool active = false;
  AsyncWebServerRequest *owner = nullptr;

  uint8_t *ringBuf = nullptr;  // Persistent 512 KB PSRAM ring buffer (allocated once)
  uint8_t *dmaBuf = nullptr;   // Persistent 32 KB internal DMA buffer (allocated once)
  portMUX_TYPE ringMux = portMUX_INITIALIZER_UNLOCKED;
  volatile size_t head = 0;
  volatile size_t tail = 0;
  volatile size_t used = 0;

  volatile bool finished = false;
  volatile bool aborted = false;
  volatile bool failed = false;
  volatile bool taskStarted = false;
  volatile bool cleanupPending = false;
  int errorCode = 200;
  char errorMsg[80] = "";

  char finalPath[192] = "";
  char tmpPath[200] = "";
  char vfsTmpPath[216] = "";
  size_t expectedTotal = 0;
  volatile size_t bytesReceived = 0;
  volatile size_t bytesWritten = 0;

  SemaphoreHandle_t wakeSem = nullptr;
  SemaphoreHandle_t doneSem = nullptr;
};
FastSdUpload sdUploadSession;

// Lightweight fixed buffer for tiny JSON POSTs (allocated via malloc/free for ESPAsyncWebServer compatibility)
struct SmallJsonBody {
  char data[MAX_SMALL_JSON_BYTES + 1];
  size_t len;
  bool overflow;
};

// ============================================================================
// UNIFIED ENCRYPTED AUTH, SESSIONS, POLICY & VERIFY TOKEN STATE
// ============================================================================

struct AuthPolicyConfig {
  bool requireLoginPlayer = false;
  bool requireLoginConfig = false;
  uint32_t playerTimeoutMin = 60;   // 0 = Never Expire
  uint32_t configTimeoutMin = 60;   // 0 = Never Expire
  bool playerRequireAdmin = false;  // false = standard+admin, true = admin only
  bool configRequireAdmin = true;   // false = standard+admin, true = admin only
  uint8_t maxAttempts = 5;          // 0 = Unlimited
  uint16_t lockoutMin = 10;         // 0 = Locked until fresh ESP restart
};
AuthPolicyConfig authPolicy;

uint8_t authFailedAttempts = 0;
bool authLockedPermanent = false;
unsigned long authLockUntilMs = 0;

static constexpr uint8_t MAX_AUTH_NONCES = 8;
struct AuthNonceSlot {
  bool active = false;
  char nonce[33] = "";
  unsigned long expiresAtMs = 0;
};
static AuthNonceSlot authNonces[MAX_AUTH_NONCES];

static constexpr uint8_t MAX_AUTH_SESSIONS = 8;
struct AuthSessionSlot {
  bool active = false;
  AuthScope scope = SCOPE_PLAYER;
  bool isAdmin = false;
  char username[28] = "";
  char token[65] = "";
  unsigned long lastSeenMs = 0;
};
static AuthSessionSlot authSessions[MAX_AUTH_SESSIONS];

static constexpr uint8_t MAX_VERIFY_TOKENS = 4;
struct AdminVerifySlot {
  bool active = false;
  char username[28] = "";
  char token[65] = "";
  unsigned long lastUsedMs = 0;
  unsigned long expiresAtMs = 0;
};
static AdminVerifySlot adminVerifyTokens[MAX_VERIFY_TOKENS];

enum UploadForgetState : uint8_t {
  UF_IDLE = 0,
  UF_WAIT_PRESS,
  UF_HOLDING,
  UF_DONE,
  UF_TIMEOUT,
  UF_RELEASED_EARLY
};
UploadForgetState ufState = UF_IDLE;
bool ufResetUsersOnDone = true;
unsigned long ufWindowDeadlineMs = 0;
unsigned long ufHoldStartMs = 0;
unsigned long ufReleaseSinceMs = 0;
char ufStatusMsg[96] = "";

static constexpr uint8_t MAX_TRACKED_CLIENTS = 10;
struct TrackedClient {
  bool active = false;
  char ip[24] = "";
  char agent[24] = "";
  char activity[20] = "";
  unsigned long firstSeenMs = 0;
  unsigned long lastSeenMs = 0;
};
static TrackedClient trackedClients[MAX_TRACKED_CLIENTS];

void touchClientFromTurbo(const char *rawIp, const char *uaStr, const char *activity, bool isForwarded) {
  if (!rawIp || !rawIp[0] || !asyncReqMutex) return;

  IPAddress parsedIp;
  bool viaGateway = (!isForwarded && parsedIp.fromString(rawIp) && parsedIp == WiFi.gatewayIP());

  char ipBuf[24];
  if (viaGateway) {
    snprintf(ipBuf, sizeof(ipBuf), "%s (NAT)", rawIp);
  } else {
    snprintf(ipBuf, sizeof(ipBuf), "%s", rawIp);
  }

  const char *agentLabel = "Web Client";
  if (uaStr && uaStr[0]) {
    if (strstr(uaStr, "Android") || strstr(uaStr, "stagefright")) agentLabel = "Android Browser";
    else if (strstr(uaStr, "iPhone") || strstr(uaStr, "iPad") || strstr(uaStr, "AppleCoreMedia")) agentLabel = "iOS Browser";
    else if (strstr(uaStr, "Edg")) agentLabel = "Edge Desktop";
    else if (strstr(uaStr, "Chrome")) agentLabel = "Chrome Desktop";
    else if (strstr(uaStr, "Firefox")) agentLabel = "Firefox";
    else if (strstr(uaStr, "Safari")) agentLabel = "Safari";
  }

  unsigned long now = millis();
  if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
    int slot = -1;
    int oldest = 0;
    for (int i = 0; i < MAX_TRACKED_CLIENTS; i++) {
      bool sameClient = trackedClients[i].active && strcmp(trackedClients[i].ip, ipBuf) == 0 && (!viaGateway || strcmp(trackedClients[i].agent, agentLabel) == 0);
      if (sameClient) {
        slot = i;
        break;
      }
      if (!trackedClients[i].active && slot < 0) slot = i;
      if (trackedClients[i].lastSeenMs < trackedClients[oldest].lastSeenMs) oldest = i;
    }
    if (slot < 0) slot = oldest;

    bool isNewSlot = !trackedClients[slot].active || strcmp(trackedClients[slot].ip, ipBuf) != 0 || (viaGateway && strcmp(trackedClients[slot].agent, agentLabel) != 0);
    if (isNewSlot) {
      trackedClients[slot].active = true;
      trackedClients[slot].firstSeenMs = now;
      strncpy(trackedClients[slot].ip, ipBuf, sizeof(trackedClients[slot].ip) - 1);
      trackedClients[slot].ip[sizeof(trackedClients[slot].ip) - 1] = '\0';
      strncpy(trackedClients[slot].agent, agentLabel, sizeof(trackedClients[slot].agent) - 1);
      trackedClients[slot].agent[sizeof(trackedClients[slot].agent) - 1] = '\0';
    } else if (strcmp(agentLabel, "Web Client") != 0) {
      strncpy(trackedClients[slot].agent, agentLabel, sizeof(trackedClients[slot].agent) - 1);
      trackedClients[slot].agent[sizeof(trackedClients[slot].agent) - 1] = '\0';
    }

    if (activity && activity[0]) {
      strncpy(trackedClients[slot].activity, activity, sizeof(trackedClients[slot].activity) - 1);
      trackedClients[slot].activity[sizeof(trackedClients[slot].activity) - 1] = '\0';
    }
    trackedClients[slot].lastSeenMs = now;
    xSemaphoreGive(asyncReqMutex);
  }
}

void touchClientActivity(AsyncWebServerRequest *req, const char *activity) {
  if (!req || !req->client()) return;

  IPAddress remIp = req->client()->remoteIP();
  bool isForwarded = false;
  String resolvedIp = remIp.toString();

  if (remIp == WiFi.gatewayIP()) {
    if (req->hasHeader("X-Forwarded-For")) {
      String xff = req->getHeader("X-Forwarded-For")->value();
      int comma = xff.indexOf(',');
      if (comma > 0) xff = xff.substring(0, comma);
      xff.trim();
      if (!xff.isEmpty()) {
        resolvedIp = xff;
        isForwarded = true;
      }
    } else if (req->hasHeader("X-Real-IP")) {
      String xri = req->getHeader("X-Real-IP")->value();
      xri.trim();
      if (!xri.isEmpty()) {
        resolvedIp = xri;
        isForwarded = true;
      }
    }
  }

  const char *ua = req->hasHeader("User-Agent") ? req->getHeader("User-Agent")->value().c_str() : "";
  touchClientFromTurbo(resolvedIp.c_str(), ua, activity, isForwarded);
}

// ============================================================================
// 8. FORWARD DECLARATIONS
// ============================================================================
void setupWebServer();
bool syncTime(bool forceReconfig = false);
void startOrRefreshMdns();
bool readCurrentLocalTime(struct tm *ti);
bool getSavedWifiCredentials(String &ssid, String &pass);
void loadPlayerSettingsFromSd();
bool isAuthLockedNow(uint32_t &remainingSecOut, bool &permanentOut);
bool isAdminRoleEntry(JsonObjectConst u);
void serviceSdUploadCleanup();

// ============================================================================
// 9. CRASH GUARD, RGB LED, TRAFFIC LEDS, BUZZER & THROUGHPUT MONITOR
// ============================================================================
static void oomNewHandler() {
  ets_printf("[OOM] Heap allocation failed - restarting cleanly\n");
  esp_restart();
}

inline void recordUploadBytes(size_t n) {
  if (!n) return;
  portENTER_CRITICAL(&trafficMux);
  txUploadBytesAccum += n;
  portEXIT_CRITICAL(&trafficMux);
}

inline void recordDownloadBytes(size_t n) {
  if (!n) return;
  portENTER_CRITICAL(&trafficMux);
  rxDownloadBytesAccum += n;
  portEXIT_CRITICAL(&trafficMux);
}

void setBuiltinLed(bool on, uint8_t r = 0, uint8_t g = 18, uint8_t b = 48) {
#if HAS_BUILTIN_RGB_LED
  uint8_t rv = on ? r : 0;
  uint8_t gv = on ? g : 0;
  uint8_t bv = on ? b : 0;
#if defined(ESP_ARDUINO_VERSION_MAJOR) && (ESP_ARDUINO_VERSION_MAJOR >= 3)
  rgbLedWrite(S3_RGB_LED_PIN, rv, gv, bv);
#else
  neopixelWrite(S3_RGB_LED_PIN, rv, gv, bv);
#endif
#else
  (void)on;
  (void)r;
  (void)g;
  (void)b;
#endif
}

void apLedBlinkTask(void *param) {
  (void)param;
  bool state = false;
  while (apLedBlinkActive) {
    state = !state;
    setBuiltinLed(state, 0, 18, 48);
    digitalWrite(UPLOAD_LED_PIN, state ? HIGH : LOW);
    digitalWrite(DOWNLOAD_LED_PIN, state ? LOW : HIGH);
    vTaskDelay(pdMS_TO_TICKS(250));
  }
  setBuiltinLed(false);
  digitalWrite(UPLOAD_LED_PIN, LOW);
  digitalWrite(DOWNLOAD_LED_PIN, LOW);
  apLedTaskHandle = nullptr;
  vTaskDelete(nullptr);
}

void startApLedBlink() {
  if (apLedTaskHandle != nullptr) return;
  apLedBlinkActive = true;
  xTaskCreate(apLedBlinkTask, "apLedBlink", 2048, nullptr, 1, &apLedTaskHandle);
}

void stopApLedBlink() {
  apLedBlinkActive = false;
  unsigned long deadline = millis() + 600;
  while (apLedTaskHandle != nullptr && millis() < deadline) {
    delay(10);
  }
  setBuiltinLed(false);
  digitalWrite(UPLOAD_LED_PIN, LOW);
  digitalWrite(DOWNLOAD_LED_PIN, LOW);
}

void notifyStorage() {
  notifyStoragePending = true;
}

void serviceNotifyStorage() {
  unsigned long now = millis();
  if (notifyStoragePending) {
    notifyStoragePending = false;
    bool alreadyActive = (notifyStorageOffAt != 0);
    notifyStorageOffAt = now + 80;
    if (notifyStorageOffAt == 0) notifyStorageOffAt = 1;
    if (!alreadyActive) {
      digitalWrite(BUZZER_PIN, HIGH);
      setBuiltinLed(true, 0, 36, 0);  // Subtle green confirmation pulse
    }
    return;
  }
  if (notifyStorageOffAt && (int32_t)(now - notifyStorageOffAt) >= 0) {
    notifyStorageOffAt = 0;
    digitalWrite(BUZZER_PIN, LOW);
    if (ufState != UF_HOLDING && !portalActive) {
      setBuiltinLed(false);
    }
  }
}

void beepShort(uint8_t count = 1) {
  for (uint8_t i = 0; i < count; i++) {
    digitalWrite(BUZZER_PIN, HIGH);
    delay(75);
    digitalWrite(BUZZER_PIN, LOW);
    if (i + 1 < count) delay(75);
  }
}

// Maps live throughput (bytes/sec) to LED half-period in ms.
uint16_t speedToBlinkIntervalMs(uint32_t bps, bool fastMode = false) {
  if (bps == 0) return 0;
  const uint32_t maxBps = 524288UL;  // 512 KB/s ceiling for maximum blink speed
  const uint16_t minMs = fastMode ? 12 : 15;
  const uint16_t maxMs = fastMode ? 70 : 95;
  if (bps >= maxBps) return minMs;
  float ratio = logf(1.0f + (float)bps / 2048.0f) / logf(1.0f + (float)maxBps / 2048.0f);
  if (ratio < 0.0f) ratio = 0.0f;
  if (ratio > 1.0f) ratio = 1.0f;
  return (uint16_t)((float)maxMs - ratio * (float)(maxMs - minMs));
}

// Samples throughput every 100 ms & drives external LEDs + onboard RGB LED
void serviceTrafficAndLeds() {
  if (portalActive) return;
  unsigned long now = millis();

  if (now - lastTrafficSampleMs >= 100UL) {
    unsigned long elapsedMs = now - lastTrafficSampleMs;
    lastTrafficSampleMs = now;

    uint64_t upBytes = 0;
    uint64_t dnBytes = 0;
    portENTER_CRITICAL(&trafficMux);
    upBytes = txUploadBytesAccum;
    dnBytes = rxDownloadBytesAccum;
    txUploadBytesAccum = 0;
    rxDownloadBytesAccum = 0;
    portEXIT_CRITICAL(&trafficMux);

    uint32_t instUpBps = (uint32_t)((upBytes * 1000ULL) / (elapsedMs ? elapsedMs : 1));
    uint32_t instDnBps = (uint32_t)((dnBytes * 1000ULL) / (elapsedMs ? elapsedMs : 1));

    if (instUpBps > 0) {
      currentUploadBps = (currentUploadBps == 0) ? instUpBps : (uint32_t)((currentUploadBps * 2UL + instUpBps * 3UL) / 5UL);
    } else {
      currentUploadBps = (currentUploadBps > 1024) ? (currentUploadBps / 2UL) : 0;
    }

    if (instDnBps > 0) {
      currentDownloadBps = (currentDownloadBps == 0) ? instDnBps : (uint32_t)((currentDownloadBps * 2UL + instDnBps * 3UL) / 5UL);
    } else {
      currentDownloadBps = (currentDownloadBps > 1024) ? (currentDownloadBps / 2UL) : 0;
    }
  }

  // 1. External Upload LED (GPIO 1 — extra fast during uploads)
  uint16_t upPeriod = speedToBlinkIntervalMs(currentUploadBps, true);
  if (upPeriod == 0 && (turboUploadActive || sdUploadSession.active)) {
    upPeriod = 60;  // Keep rapid blink alive during SD card flush pauses
  }
  if (upPeriod == 0) {
    if (uploadLedState) {
      uploadLedState = false;
      digitalWrite(UPLOAD_LED_PIN, LOW);
    }
  } else if (now - lastUploadBlinkMs >= upPeriod) {
    lastUploadBlinkMs = now;
    uploadLedState = !uploadLedState;
    digitalWrite(UPLOAD_LED_PIN, uploadLedState ? HIGH : LOW);
  }

  // 2. External Download / Data Transmit LED (GPIO 2 — extra fast)
  uint16_t dnPeriod = speedToBlinkIntervalMs(currentDownloadBps, true);
  if (dnPeriod == 0) {
    if (downloadLedState) {
      downloadLedState = false;
      digitalWrite(DOWNLOAD_LED_PIN, LOW);
    }
  } else if (now - lastDownloadBlinkMs >= dnPeriod) {
    lastDownloadBlinkMs = now;
    downloadLedState = !downloadLedState;
    digitalWrite(DOWNLOAD_LED_PIN, downloadLedState ? HIGH : LOW);
  }

  // 3. Onboard WS2812B RGB LED (GPIO 48) — yields during green save flash or BOOT hold
  if (notifyStorageOffAt != 0 || ufState == UF_HOLDING) return;

  bool uploading = (upPeriod > 0);
  bool downloading = false;  // Only GPIO 2 small blue LED blinks during streaming

  if (!uploading && !downloading) {
    if (rgbTrafficActive) {
      rgbTrafficActive = false;
      rgbLedState = false;
      setBuiltinLed(false);
    }
    return;
  }

  rgbTrafficActive = true;
  uint16_t rgbPeriod = (uploading && downloading)
                         ? ((upPeriod < dnPeriod) ? upPeriod : dnPeriod)
                         : (uploading ? upPeriod : dnPeriod);
  if (rgbPeriod < 45) rgbPeriod = 45;

  if (now - lastRgbBlinkMs >= rgbPeriod) {
    lastRgbBlinkMs = now;
    rgbLedState = !rgbLedState;
    if (!rgbLedState) {
      setBuiltinLed(false);
    } else if (uploading && downloading) {
      setBuiltinLed(true, 0, 45, 60);  // Cyan: both upload & download active
    } else if (uploading) {
      uint32_t upKbps = currentUploadBps / 1024UL;
      if (upKbps < 100) setBuiltinLed(true, 45, 25, 0);       // Amber/Yellow: slow upload (<100 KB/s)
      else if (upKbps < 300) setBuiltinLed(true, 60, 12, 0);  // Orange: medium upload (100-300 KB/s)
      else setBuiltinLed(true, 55, 0, 55);                    // Magenta/Purple: fast upload (>300 KB/s)
    } else {
      setBuiltinLed(true, 0, 12, 70);  // Fast Bright Blue: download / streaming
    }
  }
}

// ============================================================================
// 10. 128x64 I2C OLED DISPLAY MANAGER
// ============================================================================
void oledShowBoot(const char *msg, uint8_t progressPct = 0) {
  if (!oledReady) return;
  strncpy(oledBootLog[0], oledBootLog[1], sizeof(oledBootLog[0]) - 1);
  oledBootLog[0][sizeof(oledBootLog[0]) - 1] = '\0';
  strncpy(oledBootLog[1], oledBootLog[2], sizeof(oledBootLog[1]) - 1);
  oledBootLog[1][sizeof(oledBootLog[1]) - 1] = '\0';
  strncpy(oledBootLog[2], msg, sizeof(oledBootLog[2]) - 1);
  oledBootLog[2][sizeof(oledBootLog[2]) - 1] = '\0';

  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 2);
  display.print("MUSIC STATION [S3]");
  display.drawFastHLine(0, 14, 128, SSD1306_WHITE);

  for (int i = 0; i < 3; i++) {
    if (oledBootLog[i][0] != '\0') {
      display.setCursor(0, 18 + (i * 11));
      display.print(i == 2 ? ">" : " ");
      display.print(oledBootLog[i]);
    }
  }

  if (progressPct > 100) progressPct = 100;
  display.drawRect(0, 54, 128, 9, SSD1306_WHITE);
  int fillW = (int)((124UL * progressPct) / 100UL);
  if (fillW > 0) display.fillRect(2, 56, fillW, 5, SSD1306_WHITE);
  display.display();
}

void oledPostAlert(const char *title, const char *l1, const char *l2 = "",
                   const char *l3 = "", unsigned long durationMs = 4000, bool critical = false) {
  if (!asyncReqMutex) return;
  if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
    oledAlert.active = true;
    oledAlert.critical = critical;
    strncpy(oledAlert.title, title ? title : "", sizeof(oledAlert.title) - 1);
    oledAlert.title[sizeof(oledAlert.title) - 1] = '\0';
    strncpy(oledAlert.line1, l1 ? l1 : "", sizeof(oledAlert.line1) - 1);
    oledAlert.line1[sizeof(oledAlert.line1) - 1] = '\0';
    strncpy(oledAlert.line2, l2 ? l2 : "", sizeof(oledAlert.line2) - 1);
    oledAlert.line2[sizeof(oledAlert.line2) - 1] = '\0';
    strncpy(oledAlert.line3, l3 ? l3 : "", sizeof(oledAlert.line3) - 1);
    oledAlert.line3[sizeof(oledAlert.line3) - 1] = '\0';
    oledAlert.expiresAt = (durationMs == 0) ? 0 : (millis() + durationMs);
    oledForceRedraw = true;
    xSemaphoreGive(asyncReqMutex);
  }
}

void oledShowApMode() {
  if (!oledReady) return;
  display.clearDisplay();
  display.fillRect(0, 0, 128, 14, SSD1306_WHITE);
  display.setTextSize(1);
  display.setTextColor(SSD1306_BLACK);
  display.setCursor(14, 3);
  display.print("!! AP SETUP MODE !!");
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 18);
  display.printf("SSID: %.15s", netCfg.apName.c_str());
  display.setCursor(0, 29);
  if (netCfg.apPass.length() >= 8) display.printf("PASS: %.15s", netCfg.apPass.c_str());
  else display.print("PASS: (OPEN)");
  display.setCursor(0, 41);
  display.print("OPEN: 192.168.4.1");
  display.setCursor(0, 53);
  display.printf("Timeout: %ds", netCfg.apTimeout);
  display.display();
}

void initI2cDisplayBus() {
  Wire.begin(I2C_SDA_PIN, I2C_SCL_PIN);
  Wire.setClock(I2C_CLOCK_HZ);

  const uint8_t probeAddrs[2] = { 0x3C, 0x3D };
  detectedI2cDisplayAddr = 0;
  for (uint8_t addr : probeAddrs) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      detectedI2cDisplayAddr = addr;
      break;
    }
  }

  if (detectedI2cDisplayAddr) {
    if (display.begin(SSD1306_SWITCHCAPVCC, detectedI2cDisplayAddr, false, false)) {
      oledReady = true;
      display.cp437(true);
      display.setTextWrap(false);
      display.clearDisplay();
      display.display();
      Serial.printf("[I2C] 128x64 OLED ACTIVE at 0x%02X (SDA=%u, SCL=%u)\n",
                    detectedI2cDisplayAddr, I2C_SDA_PIN, I2C_SCL_PIN);
      oledShowBoot("OLED Ready", 5);
    } else {
      Serial.println("[I2C] OLED detected but SSD1306 init failed!");
    }
  } else {
    Serial.printf("[I2C] No OLED detected (SDA=%u, SCL=%u)\n", I2C_SDA_PIN, I2C_SCL_PIN);
  }
}

void drawWifiSignalBars(int x, int y, int rssi) {
  int bars = 0;
  if (rssi >= -55) bars = 4;
  else if (rssi >= -67) bars = 3;
  else if (rssi >= -77) bars = 2;
  else if (rssi >= -88) bars = 1;

  for (int i = 0; i < 4; i++) {
    int h = (i + 1) * 2 + 1;
    int bx = x + (i * 4);
    int by = y + (9 - h);
    if (i < bars) display.fillRect(bx, by, 3, h, SSD1306_WHITE);
    else display.drawRect(bx, by, 3, h, SSD1306_WHITE);
  }
}

void drawOledAlertBox(const char *title, const char *l1, const char *l2, const char *l3, bool invertedHeader) {
  display.clearDisplay();
  display.setTextSize(1);
  if (invertedHeader) {
    display.fillRect(0, 0, 128, 14, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK);
  } else {
    display.setTextColor(SSD1306_WHITE);
    display.drawFastHLine(0, 14, 128, SSD1306_WHITE);
  }
  display.setCursor(3, 3);
  display.print(title);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 19);
  display.print(l1);
  display.setCursor(0, 32);
  display.print(l2);
  display.setCursor(0, 46);
  display.print(l3);
  display.display();
}

// Compact speed formatter: "700.6K" or "1.2M" (never exceeds 6 chars)
void formatCompactSpeed(uint32_t bps, char *buf, size_t sz) {
  float kb = bps / 1024.0f;
  if (kb >= 999.95f) {
    snprintf(buf, sz, "%.1fM", bps / 1048576.0f);
  } else {
    snprintf(buf, sz, "%.1fK", kb);
  }
}

// Compact size formatter for Upload Screen: "3.2M", "512K", "1.4G"
void formatCompactSize(uint64_t bytes, char *buf, size_t sz) {
  if (bytes >= 1073741824ULL) {
    snprintf(buf, sz, "%.1fG", bytes / 1073741824.0f);
  } else if (bytes >= 1048576ULL) {
    snprintf(buf, sz, "%.1fM", bytes / 1048576.0f);
  } else {
    snprintf(buf, sz, "%luK", (unsigned long)(bytes / 1024ULL));
  }
}

// Counts active clients (tracked HTTP/Turbo clients in last 3 min, WS, or active streams)
uint8_t getActiveClientCount() {
  uint8_t tracked = 0;
  unsigned long now = millis();
  if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
    for (int i = 0; i < MAX_TRACKED_CLIENTS; i++) {
      if (!trackedClients[i].active) continue;
      if (now - trackedClients[i].lastSeenMs > 180000UL) {
        trackedClients[i].active = false;
        continue;
      }
      tracked++;
    }
    xSemaphoreGive(asyncReqMutex);
  }
  uint8_t wsCnt = (uint8_t)ws.count();
  uint8_t stCnt = (uint8_t)activeStreamCount;
  uint8_t best = (tracked > wsCnt) ? tracked : wsCnt;
  return (best > stCnt) ? best : stCnt;
}

// Updates OLED upload progress safely (non-blocking 5ms lock so upload speed is never slowed)
void updateOledUploadProgress(const char *filePathOrName,
                              uint16_t fileIdx, uint16_t fileTot,
                              uint64_t sDone, uint64_t sTotal,
                              uint64_t bDone, uint64_t bTotal,
                              bool fromFrontend = false) {
  if (!asyncReqMutex || xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(5)) != pdTRUE) return;

  oledUpload.active = true;
  if (fromFrontend) oledUpload.batchManaged = true;
  if (filePathOrName && filePathOrName[0]) {
    const char *slash = strrchr(filePathOrName, '/');
    const char *base = slash ? (slash + 1) : filePathOrName;
    strncpy(oledUpload.songName, base, sizeof(oledUpload.songName) - 1);
    oledUpload.songName[sizeof(oledUpload.songName) - 1] = '\0';
  }
  oledUpload.fileIndex = (fileIdx > 0) ? fileIdx : 1;
  oledUpload.fileTotal = (fileTot >= oledUpload.fileIndex) ? fileTot : oledUpload.fileIndex;
  oledUpload.songDone = sDone;
  oledUpload.songTotal = sTotal;
  oledUpload.batchDone = (bTotal > 0) ? bDone : sDone;
  oledUpload.batchTotal = (bTotal > 0) ? bTotal : sTotal;
  oledUpload.lastUpdateMs = millis();
  oledForceRedraw = true;

  xSemaphoreGive(asyncReqMutex);
}

void clearOledUploadProgress() {
  if (!asyncReqMutex || xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
  oledUpload.active = false;
  oledUpload.batchManaged = false;
  oledUpload.songName[0] = '\0';
  oledForceRedraw = true;
  xSemaphoreGive(asyncReqMutex);
}

// Sleek Dual-Bar Upload Screen (Current Song bar + Total Batch bar)
void drawOledUploadScreen(const OledUploadState &up) {
  display.clearDisplay();
  display.setTextSize(1);

  // 1. Inverted Top Header: Up-arrow icon + "UP 3/12" + live speed right-aligned
  display.fillRect(0, 0, 128, 12, SSD1306_WHITE);
  display.fillTriangle(4, 2, 1, 6, 7, 6, SSD1306_BLACK);
  display.fillRect(3, 6, 3, 4, SSD1306_BLACK);

  display.setTextColor(SSD1306_BLACK);
  display.setCursor(11, 2);
  if (up.active) {
    display.printf("UP %u/%u", (unsigned)up.fileIndex, (unsigned)up.fileTotal);
  } else {
    display.print("UPLOADING");
  }

  char spdBuf[10];
  formatCompactSpeed(currentUploadBps, spdBuf, sizeof(spdBuf));
  int spdX = 126 - (int)strlen(spdBuf) * 6;
  display.setCursor(spdX, 2);
  display.print(spdBuf);

  display.setTextColor(SSD1306_WHITE);

  // 2. Current Song Name (max 21 chars, trailing ".." when too long)
  display.setCursor(0, 15);
  if (up.songName[0] != '\0') {
    char nameBuf[22];
    size_t nameLen = strlen(up.songName);
    if (nameLen > 21) {
      memcpy(nameBuf, up.songName, 19);
      nameBuf[19] = '.';
      nameBuf[20] = '.';
      nameBuf[21] = '\0';
    } else {
      memcpy(nameBuf, up.songName, nameLen + 1);
    }
    display.print(nameBuf);
  } else {
    display.print("Receiving file...");
  }

  // Calculate percentages
  uint8_t songPct = 0;
  if (up.songTotal > 0) {
    songPct = (uint8_t)((up.songDone * 100ULL) / up.songTotal);
    if (songPct > 100) songPct = 100;
  }
  uint8_t totalPct = 0;
  if (up.batchTotal > 0) {
    totalPct = (uint8_t)((up.batchDone * 100ULL) / up.batchTotal);
    if (totalPct > 100) totalPct = 100;
  } else {
    totalPct = songPct;
  }

  // 3. Bar 1: Current Song Progress
  char sDoneStr[8], sTotStr[8], pctBuf[6];
  formatCompactSize(up.songDone, sDoneStr, sizeof(sDoneStr));
  formatCompactSize(up.songTotal, sTotStr, sizeof(sTotStr));

  display.setCursor(0, 26);
  if (up.songTotal > 0) {
    display.printf("%s/%s", sDoneStr, sTotStr);
  } else {
    display.print("SONG");
  }
  snprintf(pctBuf, sizeof(pctBuf), "%u%%", (unsigned)songPct);
  display.setCursor(128 - (int)strlen(pctBuf) * 6, 26);
  display.print(pctBuf);

  display.drawRoundRect(0, 35, 128, 7, 2, SSD1306_WHITE);
  if (up.songTotal > 0) {
    int fillW = (int)((124UL * songPct) / 100UL);
    if (fillW > 0) display.fillRect(2, 37, fillW, 3, SSD1306_WHITE);
  } else {
    int pos = (int)((millis() / 40UL) % 96UL);
    display.fillRect(2 + pos, 37, 28, 3, SSD1306_WHITE);
  }

  // 4. Bar 2: Total Batch Progress (slightly taller for visual hierarchy)
  char bDoneStr[8], bTotStr[8];
  formatCompactSize(up.batchDone, bDoneStr, sizeof(bDoneStr));
  formatCompactSize(up.batchTotal, bTotStr, sizeof(bTotStr));

  display.setCursor(0, 45);
  if (up.batchTotal > 0) {
    display.printf("%s/%s", bDoneStr, bTotStr);
  } else {
    display.print("TOTAL");
  }
  snprintf(pctBuf, sizeof(pctBuf), "%u%%", (unsigned)totalPct);
  display.setCursor(128 - (int)strlen(pctBuf) * 6, 45);
  display.print(pctBuf);

  display.drawRoundRect(0, 54, 128, 9, 2, SSD1306_WHITE);
  if (up.batchTotal > 0) {
    int fillW = (int)((124UL * totalPct) / 100UL);
    if (fillW > 0) display.fillRect(2, 56, fillW, 5, SSD1306_WHITE);
  } else {
    int pos = (int)((millis() / 60UL) % 96UL);
    display.fillRect(2 + pos, 56, 28, 5, SSD1306_WHITE);
  }

  display.display();
}

// Live progress screen while cleaning SD card
void drawOledSdFormatScreen() {
  SdFormatProgress localFmt;
  if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(30)) == pdTRUE) {
    localFmt = sdFmtProg;
    xSemaphoreGive(asyncReqMutex);
  }

  display.clearDisplay();
  display.fillRect(0, 0, 128, 12, SSD1306_WHITE);
  display.setTextSize(1);
  display.setTextColor(SSD1306_BLACK);
  display.setCursor(16, 2);
  display.print("! CLEANING SD !");

  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 17);
  display.printf("%.21s", localFmt.phase);

  display.setCursor(0, 30);
  display.printf("Files: %lu / %lu", (unsigned long)localFmt.deleted, (unsigned long)localFmt.total);

  char pctBuf[6];
  snprintf(pctBuf, sizeof(pctBuf), "%u%%", (unsigned)localFmt.percent);
  display.setCursor(128 - (int)strlen(pctBuf) * 6, 41);
  display.print(pctBuf);

  display.drawRoundRect(0, 51, 128, 10, 2, SSD1306_WHITE);
  int w = (int)((124UL * localFmt.percent) / 100UL);
  if (w > 0) display.fillRect(2, 53, w, 6, SSD1306_WHITE);
  display.display();
}

void serviceOledDisplay() {
  if (!oledReady) return;
  unsigned long now = millis();

  // Check if an upload is active (with 6s safety auto-expire if browser disconnects)
  OledUploadState localUp;
  bool showUploadScreen = false;
  if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
    if (oledUpload.active) {
      if (!sdUploadSession.active && !turboUploadActive && (now - oledUpload.lastUpdateMs > 6000UL)) {
        oledUpload.active = false;
        oledUpload.batchManaged = false;
      } else {
        localUp = oledUpload;
        showUploadScreen = true;
      }
    }
    xSemaphoreGive(asyncReqMutex);
  }
  if (!showUploadScreen && (sdUploadSession.active || turboUploadActive)) {
    showUploadScreen = true;  // Fallback if upload started without metadata
  }

  // Smooth refresh rate: fast during BOOT hold / Upload / SD Format, gentle during audio streaming
  unsigned long refreshPeriod = 1000UL;
  if (ufState == UF_WAIT_PRESS || ufState == UF_HOLDING) refreshPeriod = 200UL;
  else if (showUploadScreen || sdFormatInProgress) refreshPeriod = 450UL;
  else if (activeStreamCount > 0) refreshPeriod = 2000UL;

  if (!oledForceRedraw && (now - lastOledDrawMs < refreshPeriod)) return;
  oledForceRedraw = false;
  lastOledDrawMs = now;

  // Background health checks -> trigger important alerts automatically
  float cpuTemp = temperatureRead();
  if (cpuTemp >= 78.0f && (now - lastTempAlertMs >= 30000UL)) {
    lastTempAlertMs = now;
    char tBuf[22];
    snprintf(tBuf, sizeof(tBuf), "CPU Temp: %.1f C", cpuTemp);
    oledPostAlert("!! HIGH TEMP !!", tBuf, "Check cooling / airflow", "", 3500, true);
  }
  uint32_t freeHeap = ESP.getFreeHeap();
  if (freeHeap < 25000UL && freeHeap >= CRITICAL_LOW_HEAP_BYTES && (now - lastHeapAlertMs >= 30000UL)) {
    lastHeapAlertMs = now;
    char hBuf[22];
    snprintf(hBuf, sizeof(hBuf), "Free RAM: %lu KB", (unsigned long)(freeHeap / 1024UL));
    oledPostAlert("! LOW MEMORY !", hBuf, "Close extra tabs", "", 3000, true);
  }

  // Priority 1: Explicit Alert (Reboot, Upload Fail/Done, Temp, Low RAM, Auth Fail, etc.)
  OledAlertState localAlert;
  bool showLocalAlert = false;
  if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
    if (oledAlert.active) {
      if (oledAlert.expiresAt != 0 && (int32_t)(now - oledAlert.expiresAt) >= 0) {
        oledAlert.active = false;
      } else {
        localAlert = oledAlert;
        showLocalAlert = true;
      }
    }
    xSemaphoreGive(asyncReqMutex);
  }
  if (showLocalAlert) {
    drawOledAlertBox(localAlert.title, localAlert.line1, localAlert.line2, localAlert.line3, localAlert.critical);
    return;
  }

  // Priority 2: Physical BOOT Hold Flow
  if (ufState == UF_WAIT_PRESS || ufState == UF_HOLDING) {
    display.clearDisplay();
    display.fillRect(0, 0, 128, 14, SSD1306_WHITE);
    display.setTextSize(1);
    display.setTextColor(SSD1306_BLACK);
    display.setCursor(10, 3);
    display.print("HARDWARE VERIFY");
    display.setTextColor(SSD1306_WHITE);
    if (ufState == UF_WAIT_PRESS) {
      uint32_t rem = ((int32_t)(ufWindowDeadlineMs - now) > 0) ? (uint32_t)(ufWindowDeadlineMs - now) : 0;
      display.setCursor(0, 20);
      display.print("Press & Hold BOOT");
      display.setCursor(0, 33);
      display.printf("Window: %.1fs left", rem / 1000.0f);
      int w = (int)((124UL * (UPLOAD_FORGET_PRESS_WINDOW_MS - rem)) / UPLOAD_FORGET_PRESS_WINDOW_MS);
      display.drawRect(0, 50, 128, 10, SSD1306_WHITE);
      if (w > 0) display.fillRect(2, 52, w, 6, SSD1306_WHITE);
    } else {
      uint32_t held = (uint32_t)(now - ufHoldStartMs);
      if (held > UPLOAD_FORGET_HOLD_MS) held = UPLOAD_FORGET_HOLD_MS;
      display.setCursor(0, 20);
      display.print("KEEP HOLDING BOOT...");
      display.setCursor(0, 33);
      display.printf("Held: %.1fs / 10.0s", held / 1000.0f);
      int w = (int)((124UL * held) / UPLOAD_FORGET_HOLD_MS);
      display.drawRect(0, 50, 128, 10, SSD1306_WHITE);
      if (w > 0) display.fillRect(2, 52, w, 6, SSD1306_WHITE);
    }
    display.display();
    return;
  }

  // Priority 3: Critical Conditions (Auth Lock, Flash Error, WiFi Disconnected)
  {
    uint32_t lockRemSec = 0;
    bool permLock = false;
    if (isAuthLockedNow(lockRemSec, permLock)) {
      char l2[22];
      if (permLock) {
        snprintf(l2, sizeof(l2), "Restart ESP32 or");
      } else {
        snprintf(l2, sizeof(l2), "Wait %02lu:%02lu or",
                 (unsigned long)(lockRemSec / 60UL), (unsigned long)(lockRemSec % 60UL));
      }
      drawOledAlertBox("!! AUTH LOCKED !!", "Max Failed Logins!", l2, "Restart / Forget", true);
      return;
    }
  }
  if (!hubFS) {
    drawOledAlertBox("!! FLASH ERROR !!", "SPIFFS/FFat failed", "Check 16MB Flash", "partition scheme", true);
    return;
  }
  if (WiFi.status() != WL_CONNECTED) {
    char l2[22] = "No saved WiFi";
    if (savedSsidCache[0] != '\0') {
      snprintf(l2, sizeof(l2), "SSID: %.15s", savedSsidCache);
    }
    drawOledAlertBox("! WIFI DISCONNECTED !", "Reconnecting...", l2, "Retry every 15s", true);
    return;
  }

  // Priority 4: SD Clean / Format Progress Screen
  if (sdFormatInProgress) {
    drawOledSdFormatScreen();
    return;
  }

  // Priority 5: Dual-Bar Upload Screen
  if (showUploadScreen) {
    drawOledUploadScreen(localUp);
    return;
  }

  // Priority 6: Clean Single-Screen Main Dashboard
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  // Header: Time + Date + WiFi RSSI Bars
  struct tm ti;
  if (readCurrentLocalTime(&ti)) {
    static const char *MON[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    display.setCursor(0, 2);
    display.printf("%02d:%02d:%02d", ti.tm_hour, ti.tm_min, ti.tm_sec);
    display.setCursor(55, 2);
    display.printf("%02d %s", ti.tm_mday, MON[ti.tm_mon % 12]);
  } else {
    display.setCursor(0, 2);
    display.print("--:--:-- NTP WAIT");
  }
  drawWifiSignalBars(112, 1, WiFi.RSSI());
  display.drawFastHLine(0, 13, 128, SSD1306_WHITE);

  // 1st Line => RAM: 44%            PSR: 2% (right-aligned like SD %)
  uint32_t heapTot, heapUsed, heapMin, psrTot, psrUsed;
  readCachedMemory(heapTot, heapUsed, heapMin, psrTot, psrUsed);
  (void)heapMin;
  uint8_t ramPct = calcRoundedPct(heapUsed, heapTot);

  display.setCursor(0, 17);
  display.printf("RM: %u%%", (unsigned)ramPct);

  char psrBuf[12];
  if (hasPsram && psrTot > 0) {
    uint8_t psrPct = calcRoundedPct(psrUsed, psrTot);
    snprintf(psrBuf, sizeof(psrBuf), "PSR: %u%%", (unsigned)psrPct);
  } else {
    snprintf(psrBuf, sizeof(psrBuf), "PSR: OFF");
  }
  display.setCursor(128 - (int)strlen(psrBuf) * 6, 17);
  display.print(psrBuf);

  // 2nd Line => SD: 1.4/59.5GB  2%
  uint64_t sdTot = 0, sdUsed = 0;
  readCachedSdStats(sdTot, sdUsed);
  if (sdReady && sdTot > 0) {
    float sdUsedG = sdUsed / 1073741824.0f;
    float sdTotalG = sdTot / 1073741824.0f;
    uint8_t sdPct = calcRoundedPct(sdUsed, sdTot);

    display.setCursor(0, 29);
    display.printf("SD: %.1f/%.1fGB", sdUsedG, sdTotalG);

    char sdPctBuf[8];
    snprintf(sdPctBuf, sizeof(sdPctBuf), sdPct >= 95 ? "!%u%%" : "%u%%", (unsigned)sdPct);
    display.setCursor(128 - (int)strlen(sdPctBuf) * 6, 29);
    display.print(sdPctBuf);
  } else {
    // Highlighted alert bar on SD row (keeps IP visible below!)
    display.fillRoundRect(0, 27, 128, 11, 2, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK);
    display.setCursor(14, 29);
    display.print("! SD NOT MOUNTED !");
    display.setTextColor(SSD1306_WHITE);
  }

  // 3rd Line => DL: 900.6K/s             [3] (download speed only)
  char dnStr[10];
  formatCompactSpeed(currentDownloadBps, dnStr, sizeof(dnStr));

  display.setCursor(0, 41);
  display.printf("DL: %s/s", dnStr);

  uint8_t clients = getActiveClientCount();
  char cliBuf[5];
  snprintf(cliBuf, sizeof(cliBuf), "%u", (unsigned)clients);
  int textW = (int)strlen(cliBuf) * 6;
  int badgeW = (textW + 6 < 13) ? 13 : (textW + 6);
  int badgeX = 128 - badgeW;
  display.fillRoundRect(badgeX, 39, badgeW, 11, 2, SSD1306_WHITE);
  display.setTextColor(SSD1306_BLACK);
  display.setCursor(badgeX + (badgeW - textW) / 2, 41);
  display.print(cliBuf);
  display.setTextColor(SSD1306_WHITE);

  // 4th Line => IP: 192.168.0.241 (zero heap allocation)
  IPAddress ip = WiFi.localIP();
  display.setCursor(0, 54);
  display.printf("IP: %u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);

  display.display();
}

// ============================================================================
// 11. STRING, URL DECODE, PATH SANITIZATION & TIME UTILITIES
// ============================================================================
String sanitizeMdnsHost(String raw) {
  raw.trim();
  raw.toLowerCase();
  if (raw.startsWith("http://")) raw.remove(0, 7);
  if (raw.startsWith("https://")) raw.remove(0, 8);
  while (raw.endsWith("/")) raw.remove(raw.length() - 1);
  if (raw.endsWith(".local")) raw.remove(raw.length() - 6);

  String clean;
  clean.reserve(32);
  for (size_t i = 0; i < raw.length() && clean.length() < 32; i++) {
    char c = raw[i];
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') clean += c;
  }
  while (clean.startsWith("-")) clean.remove(0, 1);
  while (clean.endsWith("-")) clean.remove(clean.length() - 1);
  return clean.isEmpty() ? String("mplayer") : clean;
}

String sanitizeFlashUploadPath(String raw) {
  raw.trim();
  int slash = raw.lastIndexOf('/');
  int bslash = raw.lastIndexOf('\\');
  int cut = (slash > bslash) ? slash : bslash;
  if (cut >= 0) raw = raw.substring(cut + 1);
  raw.trim();
  if (raw.isEmpty() || raw.indexOf("..") >= 0 || raw.length() > 56) return "";
  return String("/") + raw;
}

String urlDecode(const String &src) {
  String out;
  out.reserve(src.length());
  for (size_t i = 0; i < src.length(); i++) {
    char c = src[i];
    if (c == '%' && i + 2 < src.length()) {
      auto hexVal = [](char h) -> int {
        if (h >= '0' && h <= '9') return h - '0';
        if (h >= 'A' && h <= 'F') return h - 'A' + 10;
        if (h >= 'a' && h <= 'f') return h - 'a' + 10;
        return -1;
      };
      int hi = hexVal(src[i + 1]);
      int lo = hexVal(src[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out += (char)((hi << 4) | lo);
        i += 2;
        continue;
      }
    }
    out += c;
  }
  return out;
}

// Strictly enforces that SD paths resolve inside /songs/... or /db/... with zero traversal
String sanitizeSdPath(String raw, bool allowRootDirs = false) {
  raw = urlDecode(raw);
  raw.replace("\\", "/");
  raw.trim();

  // Collapse duplicate slashes & strip query string if accidentally attached
  int qIdx = raw.indexOf('?');
  if (qIdx >= 0) raw = raw.substring(0, qIdx);

  if (raw.isEmpty() || raw.indexOf("..") >= 0) return "";
  if (!raw.startsWith("/")) raw = String("/") + raw;
  while (raw.indexOf("//") >= 0) raw.replace("//", "/");
  while (raw.length() > 1 && raw.endsWith("/")) raw.remove(raw.length() - 1);

  if (raw.length() > 185) return "";

  if (allowRootDirs) {
    if (raw == "/songs" || raw == "/db") return raw;
  }
  if (raw.startsWith("/songs/") || raw.startsWith("/db/")) {
    return raw;
  }
  return "";
}

String getContentTypeForSdPath(const String &path) {
  String lower = path;
  lower.toLowerCase();
  if (lower.endsWith(".mp3")) return "audio/mpeg";
  if (lower.endsWith(".json")) return "application/json";
  if (lower.endsWith(".wav")) return "audio/wav";
  if (lower.endsWith(".ogg")) return "audio/ogg";
  if (lower.endsWith(".flac")) return "audio/flac";
  if (lower.endsWith(".m4a")) return "audio/mp4";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".png")) return "image/png";
  return "application/octet-stream";
}

void formatUptimeStr(char *out, size_t outSize) {
  uint64_t totalSec = (uint64_t)(esp_timer_get_time() / 1000000ULL);
  uint32_t days = (uint32_t)(totalSec / 86400ULL);
  uint32_t hours = (uint32_t)((totalSec % 86400ULL) / 3600ULL);
  uint32_t mins = (uint32_t)((totalSec % 3600ULL) / 60ULL);
  uint32_t secs = (uint32_t)(totalSec % 60ULL);

  if (days > 0) snprintf(out, outSize, "%lud %02luh %02lum", (unsigned long)days, (unsigned long)hours, (unsigned long)mins);
  else if (hours > 0) snprintf(out, outSize, "%luh %02lum %02lus", (unsigned long)hours, (unsigned long)mins, (unsigned long)secs);
  else snprintf(out, outSize, "%lum %02lus", (unsigned long)mins, (unsigned long)secs);
}

bool readCurrentLocalTime(struct tm *ti) {
  if (!ti) return false;
  time_t nowEpoch = time(nullptr);
  if (nowEpoch <= 1577836800L) return false;
  localtime_r(&nowEpoch, ti);
  return (ti->tm_year + 1900) >= 2020;
}

void formatSyncTimestamp(const struct tm *ti, char *buf, size_t bufSize) {
  static const char *MONTHS[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
  int mon = (ti->tm_mon >= 0 && ti->tm_mon < 12) ? ti->tm_mon : 0;
  snprintf(buf, bufSize, "%02d %s %04d %02d:%02d:%02d",
           ti->tm_mday, MONTHS[mon], ti->tm_year + 1900,
           ti->tm_hour, ti->tm_min, ti->tm_sec);
}

void updateLastSyncTimestamp() {
  struct tm ti;
  if (readCurrentLocalTime(&ti)) {
    char buf[32];
    formatSyncTimestamp(&ti, buf, sizeof(buf));
    timeSynced = true;
    lastSyncTimeStr = String(buf);
    Preferences p;
    p.begin("hubtime", false);
    p.putString("lastSync", lastSyncTimeStr);
    p.end();
    Serial.printf("[TIME] Synced: %s (UTC%+.2fh)\n", buf, tzOffsetHours);
  }
}

void sntpTimeAvailableCallback(struct timeval *tv) {
  (void)tv;
  timeSynced = true;
  syncTimestampPending = true;
}

struct TzMapEntry {
  const char *iana;
  const char *posix;
};
static const TzMapEntry TZ_MAP[] PROGMEM = {
  { "Etc/GMT+12", "UTC12" },
  { "Pacific/Pago_Pago", "SST11" },
  { "Pacific/Honolulu", "HST10" },
  { "America/Anchorage", "AKST9AKDT,M3.2.0,M11.1.0" },
  { "America/Los_Angeles", "PST8PDT,M3.2.0,M11.1.0" },
  { "America/Denver", "MST7MDT,M3.2.0,M11.1.0" },
  { "America/Chicago", "CST6CDT,M3.2.0,M11.1.0" },
  { "America/New_York", "EST5EDT,M3.2.0,M11.1.0" },
  { "America/Santiago", "<-04>4<-03>,M9.1.6/24,M4.1.6/24" },
  { "America/St_Johns", "NST3:30NDT,M3.2.0,M11.1.0" },
  { "America/Sao_Paulo", "<-03>3" },
  { "Atlantic/South_Georgia", "<-02>2" },
  { "Atlantic/Azores", "<-01>1<+00>,M3.5.0/0,M10.5.0/1" },
  { "UTC", "UTC0" },
  { "Europe/London", "GMT0BST,M3.5.0/1,M10.5.0" },
  { "Europe/Berlin", "CET-1CEST,M3.5.0,M10.5.0/3" },
  { "Africa/Cairo", "EET-2" },
  { "Europe/Moscow", "MSK-3" },
  { "Asia/Tehran", "<+0330>-3:30" },
  { "Asia/Dubai", "<+04>-4" },
  { "Asia/Kabul", "<+0430>-4:30" },
  { "Asia/Karachi", "PKT-5" },
  { "Asia/Kolkata", "IST-5:30" },
  { "Asia/Kathmandu", "<+0545>-5:45" },
  { "Asia/Dhaka", "<+06>-6" },
  { "Asia/Yangon", "<+0630>-6:30" },
  { "Asia/Bangkok", "<+07>-7" },
  { "Asia/Singapore", "<+08>-8" },
  { "Asia/Tokyo", "JST-9" },
  { "Australia/Adelaide", "ACST-9:30ACDT,M10.1.0,M4.1.0/3" },
  { "Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3" },
  { "Pacific/Noumea", "<+11>-11" },
  { "Pacific/Auckland", "NZST-12NZDT,M9.5.0,M4.1.0/3" }
};

const char *ianaToPosixTz(const char *iana) {
  if (!iana || !iana[0]) return "IST-5:30";
  for (size_t i = 0; i < (sizeof(TZ_MAP) / sizeof(TZ_MAP[0])); i++) {
    if (strcasecmp(iana, TZ_MAP[i].iana) == 0) return TZ_MAP[i].posix;
  }
  return "IST-5:30";
}

const char *getResetReasonStr() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "Power On";
    case ESP_RST_SW: return "Software";
    case ESP_RST_PANIC: return "Exception";
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT: return "Watchdog";
    case ESP_RST_BROWNOUT: return "Brownout";
    default: return "Normal";
  }
}

bool syncTime(bool forceReconfig) {
  if (WiFi.status() != WL_CONNECTED) return false;
  lastNtpSyncAttemptMs = millis();
  if (!sntpConfigured || forceReconfig) {
    sntp_set_time_sync_notification_cb(sntpTimeAvailableCallback);
    configTzTime(ianaToPosixTz(tzIanaBuf), ntpServerBuf,
                 ntpServer2Buf[0] ? ntpServer2Buf : "time.google.com",
                 "time.nist.gov");
    sntpConfigured = true;
  } else {
    sntp_restart();
  }
  return true;
}

// ============================================================================
// 12. SD_MMC SUBSYSTEM, ACTIVE PLAYBACK LOCKS & RANGE STREAMING RESPONSE
// ============================================================================

// Register a playback/stream handle so uploads/deletes/renames cannot touch an active file
int8_t acquirePlaybackSlot(const char *path) {
  if (!streamSlotMutex) return -1;
  int8_t slotIdx = -1;
  if (xSemaphoreTake(streamSlotMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
    uint8_t cnt = 0;
    for (uint8_t i = 0; i < MAX_CONCURRENT_SD_STREAMS; i++) {
      if (!activeStreams[i].inUse && slotIdx < 0) {
        slotIdx = (int8_t)i;
      } else if (activeStreams[i].inUse) {
        cnt++;
      }
    }
    if (slotIdx >= 0) {
      activeStreams[slotIdx].inUse = true;
      strncpy(activeStreams[slotIdx].path, path, sizeof(activeStreams[slotIdx].path) - 1);
      activeStreams[slotIdx].path[sizeof(activeStreams[slotIdx].path) - 1] = '\0';
      activeStreams[slotIdx].lastReadMs = millis();
      activeStreamCount = cnt + 1;
    }
    xSemaphoreGive(streamSlotMutex);
  }
  return slotIdx;
}

void releasePlaybackSlot(int8_t slotIdx) {
  if (slotIdx < 0 || slotIdx >= MAX_CONCURRENT_SD_STREAMS || !streamSlotMutex) return;
  if (xSemaphoreTake(streamSlotMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
    activeStreams[slotIdx].inUse = false;
    activeStreams[slotIdx].path[0] = '\0';
    uint8_t cnt = 0;
    for (uint8_t i = 0; i < MAX_CONCURRENT_SD_STREAMS; i++) {
      if (activeStreams[i].inUse) cnt++;
    }
    activeStreamCount = cnt;
    xSemaphoreGive(streamSlotMutex);
  }
}

// Returns true if exact path (or any file inside path prefix, for folder ops) is currently streaming
bool isPathOrPrefixStreaming(const char *targetPath, bool matchAsPrefix = false) {
  if (!targetPath || !targetPath[0] || !streamSlotMutex) return false;
  bool busy = false;
  size_t tLen = strlen(targetPath);

  if (xSemaphoreTake(streamSlotMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
    for (uint8_t i = 0; i < MAX_CONCURRENT_SD_STREAMS; i++) {
      if (!activeStreams[i].inUse) continue;
      if (strcasecmp(activeStreams[i].path, targetPath) == 0) {
        busy = true;
        break;
      }
      if (matchAsPrefix && strncasecmp(activeStreams[i].path, targetPath, tLen) == 0 && activeStreams[i].path[tLen] == '/') {
        busy = true;
        break;
      }
    }
    xSemaphoreGive(streamSlotMutex);
  }
  return busy;
}

// Reads true SD card capacity/usage by VFS path (avoids SD_MMC's hardcoded "0:" collision with FFat)
void readSdSpaceLocked(uint64_t &totalOut, uint64_t &usedOut) {
#if defined(ESP_IDF_VERSION_MAJOR) && (ESP_IDF_VERSION_MAJOR >= 5)
  uint64_t totalB = 0, freeB = 0;
  if (esp_vfs_fat_info("/sdcard", &totalB, &freeB) == ESP_OK) {
    totalOut = totalB;
    usedOut = (totalB >= freeB) ? (totalB - freeB) : 0;
    return;
  }
#else
  FATFS *fsinfo = nullptr;
  DWORD fre_clust = 0;
  const char *drv = fsIsFFat ? "1:" : "0:";
  if (f_getfree(drv, &fre_clust, &fsinfo) == FR_OK && fsinfo) {
    uint64_t totalSect = (uint64_t)(fsinfo->n_fatent - 2) * fsinfo->csize;
    uint64_t freeSect = (uint64_t)fre_clust * fsinfo->csize;
    totalOut = totalSect * 512ULL;
    usedOut = (totalSect >= freeSect) ? ((totalSect - freeSect) * 512ULL) : 0;
    return;
  }
#endif
  totalOut = SD_MMC.cardSize();
  usedOut = 0;
}

// Refresh cached SD card stats safely under sdMutex + sdStatMux
void refreshSdStats() {
  if (!sdReady || !sdMutex) return;
  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(150)) == pdTRUE) {
    uint64_t tot = 0, used = 0;
    readSdSpaceLocked(tot, used);
    updateCachedSdStats(tot, used);
    lastSdStatsRefreshMs = millis();
    xSemaphoreGive(sdMutex);
  }
}

// Ensure every parent directory of `filePath` exists (MUST hold sdMutex)
bool ensureSdParentDirsLocked(const String &filePath) {
  int pos = 1;
  while (true) {
    int nextSlash = filePath.indexOf('/', pos);
    if (nextSlash < 0) break;
    String sub = filePath.substring(0, nextSlash);
    if (!sub.isEmpty() && !SD_MMC.exists(sub.c_str())) {
      if (!SD_MMC.mkdir(sub.c_str())) return false;
    }
    pos = nextSlash + 1;
  }
  return true;
}

// Ensure full directory path exists (MUST hold sdMutex)
bool ensureSdDirLocked(const String &dirPath) {
  if (dirPath.isEmpty() || dirPath == "/") return true;
  if (SD_MMC.exists(dirPath.c_str())) return true;
  if (!ensureSdParentDirsLocked(dirPath)) return false;
  return SD_MMC.mkdir(dirPath.c_str());
}

// Recursively remove a directory inside /songs/ (MUST hold sdMutex)
bool removeSdDirRecursiveLocked(const String &dirPath) {
  File dir = SD_MMC.open(dirPath.c_str());
  if (!dir) return true;
  if (!dir.isDirectory()) {
    dir.close();
    return SD_MMC.remove(dirPath.c_str());
  }

  std::vector<String> subDirs;
  std::vector<String> files;
  for (File entry = dir.openNextFile(); entry; entry = dir.openNextFile()) {
    String name = String(entry.name());
    String full = name.startsWith("/") ? name : (dirPath + "/" + name);
    if (entry.isDirectory()) subDirs.push_back(full);
    else files.push_back(full);
    entry.close();
  }
  dir.close();

  for (const String &f : files) {
    if (!SD_MMC.remove(f.c_str())) return false;
    delay(1);  // Prevents Watchdog reset when wiping large libraries
  }
  for (const String &d : subDirs) {
    if (!removeSdDirRecursiveLocked(d)) return false;
  }
  return SD_MMC.rmdir(dirPath.c_str());
}

// Creates default empty /db/access.json (MUST hold sdMutex)
bool writeDefaultAccessJsonLocked() {
  File af = SD_MMC.open(SD_ACCESS_PATH, FILE_WRITE);
  if (!af) return false;
  af.print("{\n  \"schema\": 1,\n  \"updated\": 0,\n  \"users\": {}\n}\n");
  af.close();
  return true;
}

// Populates saved users list from flash /config.json (never exposes hashes/passwords)
void populateUsersListFromConfig(JsonArray outUsers) {
  bool addedAny = false;
  if (hubFS && fsMutex && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
    if (hubFS->exists(CONFIG_PATH)) {
      File f = hubFS->open(CONFIG_PATH, "r");
      if (f) {
        JsonDocument filter(&psramAllocator);
        filter["admin"]["users"] = true;
        JsonDocument cfgDoc(&psramAllocator);
        if (!deserializeJson(cfgDoc, f, DeserializationOption::Filter(filter)) && cfgDoc["admin"]["users"].is<JsonArrayConst>()) {
          for (JsonObjectConst u : cfgDoc["admin"]["users"].as<JsonArrayConst>()) {
            const char *uName = u["username"] | "";
            if (uName[0] == '\0') continue;
            JsonObject item = outUsers.add<JsonObject>();
            item["username"] = String(uName);
            item["role"] = isAdminRoleEntry(u) ? "admin" : "standard";
            addedAny = true;
          }
        }
        f.close();
      }
    }
    xSemaphoreGive(fsMutex);
  }
  if (!addedAny) {
    JsonObject defAdm = outUsers.add<JsonObject>();
    defAdm["username"] = UPLOAD_DEFAULT_ADMIN_USER;
    defAdm["role"] = "admin";
  }
}

void setSdFmtProgress(uint8_t state, const char *phase, const char *curFile,
                      uint32_t deleted, uint32_t total, uint8_t pct, const char *err = "") {
  if (!asyncReqMutex || xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
  sdFmtProg.state = state;
  strncpy(sdFmtProg.phase, phase ? phase : "", sizeof(sdFmtProg.phase) - 1);
  sdFmtProg.phase[sizeof(sdFmtProg.phase) - 1] = '\0';
  strncpy(sdFmtProg.currentFile, curFile ? curFile : "", sizeof(sdFmtProg.currentFile) - 1);
  sdFmtProg.currentFile[sizeof(sdFmtProg.currentFile) - 1] = '\0';
  sdFmtProg.deleted = deleted;
  sdFmtProg.total = total;
  sdFmtProg.percent = pct;
  strncpy(sdFmtProg.error, err ? err : "", sizeof(sdFmtProg.error) - 1);
  sdFmtProg.error[sizeof(sdFmtProg.error) - 1] = '\0';
  xSemaphoreGive(asyncReqMutex);
}

uint32_t countSdEntriesInDir(const String &dirPath) {
  std::vector<String> subDirs;
  uint32_t count = 0;
  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
    File dir = SD_MMC.open(dirPath.c_str());
    if (dir && dir.isDirectory()) {
      for (File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        String nm = String(e.name());
        if (nm == "." || nm == "..") {
          e.close();
          continue;
        }
        String full = nm.startsWith("/") ? nm : (dirPath + "/" + nm);
        if (e.isDirectory()) subDirs.push_back(full);
        else count++;
        e.close();
      }
      dir.close();
    } else if (dir) {
      dir.close();
    }
    xSemaphoreGive(sdMutex);
  }
  vTaskDelay(1);
  for (const String &sub : subDirs) {
    count += countSdEntriesInDir(sub);
  }
  return count;
}

bool wipeSdDirContentsRealtime(const String &dirPath, const char *phaseLabel,
                               uint32_t &deletedCount, uint32_t totalCount) {
  std::vector<String> subDirs;
  std::vector<String> files;

  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
    File dir = SD_MMC.open(dirPath.c_str());
    if (dir && dir.isDirectory()) {
      for (File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        String nm = String(e.name());
        if (nm == "." || nm == "..") {
          e.close();
          continue;
        }
        String full = nm.startsWith("/") ? nm : (dirPath + "/" + nm);
        if (e.isDirectory()) subDirs.push_back(full);
        else files.push_back(full);
        e.close();
      }
      dir.close();
    } else if (dir) {
      dir.close();
    }
    xSemaphoreGive(sdMutex);
  } else {
    return false;
  }

  for (const String &f : files) {
    uint8_t pct = (totalCount > 0) ? (uint8_t)min(95UL, (unsigned long)((deletedCount * 95ULL) / totalCount)) : 50;
    setSdFmtProgress(SDFMT_RUNNING, phaseLabel, f.c_str(), deletedCount, totalCount, pct);
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
      SD_MMC.remove(f.c_str());
      xSemaphoreGive(sdMutex);
    }
    deletedCount++;
    vTaskDelay(pdMS_TO_TICKS(2));
  }

  for (const String &d : subDirs) {
    if (!wipeSdDirContentsRealtime(d, phaseLabel, deletedCount, totalCount)) return false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
      SD_MMC.rmdir(d.c_str());
      xSemaphoreGive(sdMutex);
    }
    vTaskDelay(pdMS_TO_TICKS(2));
  }
  return true;
}

void sdFormatWorkerTask(void *param) {
  (void)param;
  oledForceRedraw = true;
  setSdFmtProgress(SDFMT_RUNNING, "Scanning /songs and /db...", "", 0, 0, 2);

  uint32_t totalFiles = countSdEntriesInDir(SD_DIR_SONGS) + countSdEntriesInDir(SD_DIR_DB);
  uint32_t deletedFiles = 0;

  setSdFmtProgress(SDFMT_RUNNING, "Deleting files in /songs...", "", 0, totalFiles, 5);
  bool ok = wipeSdDirContentsRealtime(SD_DIR_SONGS, "Deleting /songs...", deletedFiles, totalFiles);

  if (ok) {
    ok = wipeSdDirContentsRealtime(SD_DIR_DB, "Deleting /db...", deletedFiles, totalFiles);
  }

  if (ok) {
    setSdFmtProgress(SDFMT_RUNNING, "Rebuilding empty /db & /songs...", "", deletedFiles, totalFiles, 97);
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
      ensureSdDirLocked(SD_DIR_DB);
      ensureSdDirLocked(SD_DIR_DB_SONGS);
      ensureSdDirLocked(SD_DIR_DB_PL);
      ensureSdDirLocked(SD_DIR_SONGS);

      File inf = SD_MMC.open(SD_INDEX_PATH, FILE_WRITE);
      if (inf) {
        inf.print("{\n  \"schema\": 2,\n  \"nextId\": 1,\n  \"updated\": 0,\n  \"folders\": [],\n  \"playlists\": []\n}\n");
        inf.close();
      }
      File sf = SD_MMC.open(SD_SETTINGS_PATH, FILE_WRITE);
      if (sf) {
        sf.print(
          "{\n"
          "  \"deviceName\": \"MPlayer\",\n"
          "  \"mdns\": \"mplayer.local\",\n"
          "  \"wifiMode\": \"STA_AP_FALLBACK\",\n"
          "  \"requirePin\": false,\n"
          "  \"defaultRepeat\": \"all\",\n"
          "  \"spectrumEnabled\": true,\n"
          "  \"spectrumFftSize\": 256,\n"
          "  \"shardSizeLimit\": 500\n"
          "}\n");
        sf.close();
      }
      writeDefaultAccessJsonLocked();
      uint64_t tot = 0, used = 0;
      readSdSpaceLocked(tot, used);
      updateCachedSdStats(tot, used);
      lastSdStatsRefreshMs = millis();
      xSemaphoreGive(sdMutex);
    }
    setSdFmtProgress(SDFMT_DONE, "Clean complete (FAT32 preserved)", "", deletedFiles, totalFiles, 100);
    notifyStorage();
    oledPostAlert("SD CLEANED", "Files erased", "FAT32 intact", "", 3000, false);
  } else {
    setSdFmtProgress(SDFMT_FAILED, "Clean failed", "", deletedFiles, totalFiles, 0, "SD access timeout");
    oledPostAlert("SD CLEAN FAIL", "Check SD card", "", "", 4000, true);
  }

  sdFormatInProgress = false;
  vTaskDelete(nullptr);
}

// Cleans orphaned .part files left by power loss during an upload (MUST hold sdMutex)
void cleanupStalePartFilesLocked(const String &dirPath, uint8_t depth = 0) {
  if (depth > 3) return;
  File dir = SD_MMC.open(dirPath.c_str());
  if (!dir || !dir.isDirectory()) {
    if (dir) dir.close();
    return;
  }
  std::vector<String> subDirs;
  std::vector<String> staleParts;
  for (File entry = dir.openNextFile(); entry; entry = dir.openNextFile()) {
    String name = String(entry.name());
    String full = name.startsWith("/") ? name : (dirPath + "/" + name);
    if (entry.isDirectory()) {
      subDirs.push_back(full);
    } else if (full.endsWith(".part")) {
      staleParts.push_back(full);
    }
    entry.close();
  }
  dir.close();

  for (const String &p : staleParts) {
    Serial.printf("[SD] Cleaning stale temp upload: %s\n", p.c_str());
    SD_MMC.remove(p.c_str());
  }
  for (const String &d : subDirs) {
    cleanupStalePartFilesLocked(d, depth + 1);
  }
}

bool initSdCard() {
  const bool allowFormat = false;
  if (!sdMutex) return false;
  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(5000)) != pdTRUE) return false;

  SD_MMC.end();
  delay(50);
  SD_MMC.setPins(SD_MMC_CLK_PIN, SD_MMC_CMD_PIN, SD_MMC_D0_PIN);

  // Try 40 MHz High-Speed first (2x faster), fall back to 20 MHz if card prefers default speed
  bool mounted = SD_MMC.begin("/sdcard", true, allowFormat, SDMMC_FREQ_HIGHSPEED, SD_MAX_OPEN_FILES);
  if (!mounted) {
    Serial.println("[SD] 40 MHz mount failed - retrying at 20 MHz...");
    SD_MMC.end();
    delay(30);
    SD_MMC.setPins(SD_MMC_CLK_PIN, SD_MMC_CMD_PIN, SD_MMC_D0_PIN);
    mounted = SD_MMC.begin("/sdcard", true, allowFormat, SDMMC_FREQ_DEFAULT, SD_MAX_OPEN_FILES);
  }
  if (!mounted) {
    Serial.println("[SD] SD_MMC mount failed! Check card seating or pins (CLK=39, CMD=38, D0=40).");
    sdReady = false;
    xSemaphoreGive(sdMutex);
    return false;
  }

  uint8_t cardType = SD_MMC.cardType();
  if (cardType == CARD_NONE) {
    Serial.println("[SD] No SD card inserted!");
    sdReady = false;
    xSemaphoreGive(sdMutex);
    return false;
  }

  if (cardType == CARD_MMC) sdCardTypeStr = "MMC";
  else if (cardType == CARD_SD) sdCardTypeStr = "SDSC";
  else if (cardType == CARD_SDHC) sdCardTypeStr = "SDHC";
  else sdCardTypeStr = "UNKNOWN";

  sdReady = true;
  uint64_t tot = 0, used = 0;
  readSdSpaceLocked(tot, used);
  updateCachedSdStats(tot, used);
  lastSdStatsRefreshMs = millis();

  // Auto-create mandatory root directories: /db, /db/songs, /db/playlists, /songs
  ensureSdDirLocked(SD_DIR_DB);
  ensureSdDirLocked(SD_DIR_DB_SONGS);
  ensureSdDirLocked(SD_DIR_DB_PL);
  ensureSdDirLocked(SD_DIR_SONGS);

  // Create default /db/settings.json if missing (so config.html loads cleanly on first boot)
  if (!SD_MMC.exists(SD_SETTINGS_PATH)) {
    File sf = SD_MMC.open(SD_SETTINGS_PATH, FILE_WRITE);
    if (sf) {
      sf.print(
        "{\n"
        "  \"deviceName\": \"ESP MusicStation\",\n"
        "  \"mdns\": \"mplayer.local\",\n"
        "  \"wifiMode\": \"STA_AP_FALLBACK\",\n"
        "  \"requirePin\": false,\n"
        "  \"defaultRepeat\": \"all\",\n"
        "  \"spectrumEnabled\": true,\n"
        "  \"spectrumFftSize\": 256,\n"
        "  \"shardSizeLimit\": 500\n"
        "}\n");
      sf.close();
    }
  }

  // Create default empty /db/index.json if missing
  if (!SD_MMC.exists(SD_INDEX_PATH)) {
    File inf = SD_MMC.open(SD_INDEX_PATH, FILE_WRITE);
    if (inf) {
      inf.print("{\n  \"schema\": 2,\n  \"nextId\": 1,\n  \"updated\": 0,\n  \"folders\": [],\n  \"playlists\": []\n}\n");
      inf.close();
    }
  }

  // Create default empty /db/access.json if missing
  if (!SD_MMC.exists(SD_ACCESS_PATH)) {
    writeDefaultAccessJsonLocked();
  }

  // Remove any leftover .part files from interrupted uploads
  cleanupStalePartFilesLocked(SD_DIR_SONGS);
  cleanupStalePartFilesLocked(SD_DIR_DB);

  Serial.printf("[SD] Mounted %s: %.2f GB used / %.2f GB total\n",
                sdCardTypeStr,
                used / 1073741824.0,
                tot / 1073741824.0);
  xSemaphoreGive(sdMutex);
  return true;
}

class SdStreamResponse : public AsyncAbstractResponse {
private:
  int _fd = -1;
  uint8_t *_buf = nullptr;
  size_t _bufCap = 0;
  size_t _bufPos = 0;
  size_t _bufLen = 0;
  size_t _remaining = 0;
  int8_t _slotIdx = -1;
  bool _valid = false;

  void closeHandleAndUnlock() {
    if (_fd >= 0) {
      if (sdMutex && xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
        ::close(_fd);
        xSemaphoreGive(sdMutex);
      } else {
        ::close(_fd);
      }
      _fd = -1;
    }
    if (_buf) {
      heap_caps_free(_buf);
      _buf = nullptr;
      _bufCap = 0;
      _bufPos = 0;
      _bufLen = 0;
    }
    if (_slotIdx >= 0) {
      releasePlaybackSlot(_slotIdx);
      _slotIdx = -1;
    }
    _valid = false;
  }

public:
  SdStreamResponse(const String &sdPath, const String &contentType,
                   int httpCode, size_t startOffset, size_t length, size_t totalSize,
                   bool lockForPlayback) {
    _code = httpCode;
    _contentType = contentType;
    _contentLength = length;
    _sendContentLength = true;
    _chunked = false;
    _remaining = length;

    addHeader("Accept-Ranges", "bytes");
    if (httpCode == 206 && length > 0) {
      char crBuf[64];
      snprintf(crBuf, sizeof(crBuf), "bytes %u-%u/%u",
               (unsigned)startOffset,
               (unsigned)(startOffset + length - 1),
               (unsigned)totalSize);
      addHeader("Content-Range", crBuf);
    }

    if (lockForPlayback) {
      _slotIdx = acquirePlaybackSlot(sdPath.c_str());
    }

    char vfsPath[216];
    snprintf(vfsPath, sizeof(vfsPath), "/sdcard%s", sdPath.c_str());

    if (sdReady && sdMutex && xSemaphoreTake(sdMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
      _fd = ::open(vfsPath, O_RDONLY);
      if (_fd >= 0) {
        if (startOffset == 0 || ::lseek(_fd, (off_t)startOffset, SEEK_SET) == (off_t)startOffset) {
          _valid = true;
        } else {
          ::close(_fd);
          _fd = -1;
        }
      }
      xSemaphoreGive(sdMutex);
    }

    // Keep Port 80 buffer compact (8 KB -> 4 KB); AsyncTCP only pulls ~5.7 KB per ACK anyway
    if (_valid && length > 0) {
      static const size_t trySizes[] = { 8192, 4096 };
      for (size_t sz : trySizes) {
        size_t wantCap = sz;
        if (length < wantCap) wantCap = (length + 511) & ~(size_t)511;
        if (wantCap < 512) wantCap = 512;
        _buf = static_cast<uint8_t *>(
          heap_caps_aligned_alloc(32, wantCap, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
        if (_buf) {
          _bufCap = wantCap;
          break;
        }
      }
    }

    if (!_valid && _slotIdx >= 0) {
      releasePlaybackSlot(_slotIdx);
      _slotIdx = -1;
    }
  }

  ~SdStreamResponse() override {
    closeHandleAndUnlock();
  }

  bool _sourceValid() const override {
    return _valid;
  }

  size_t _fillBuffer(uint8_t *buf, size_t maxLen) override {
    if (!_valid || _remaining == 0) {
      closeHandleAndUnlock();
      return 0;
    }

    size_t totalCopied = 0;

    // 1. Serve bytes already sitting in the DMA read-ahead buffer
    if (_buf && _bufPos < _bufLen) {
      size_t avail = _bufLen - _bufPos;
      size_t toCopy = (avail < maxLen) ? avail : maxLen;
      if (toCopy > _remaining) toCopy = _remaining;
      memcpy(buf, _buf + _bufPos, toCopy);
      _bufPos += toCopy;
      _remaining -= toCopy;
      totalCopied += toCopy;
      recordDownloadBytes(toCopy);
      if (_remaining == 0) {
        closeHandleAndUnlock();
        return totalCopied;
      }
      if (totalCopied >= maxLen) {
        return totalCopied;
      }
    }

    // 2. Buffer empty and caller still has room -> refill in one sector-aligned SD read
    if (_fd < 0) {
      if (totalCopied == 0) closeHandleAndUnlock();
      return totalCopied;
    }

    if (!sdMutex || xSemaphoreTake(sdMutex, pdMS_TO_TICKS(totalCopied > 0 ? 0 : 25)) != pdTRUE) {
      return (totalCopied > 0) ? totalCopied : RESPONSE_TRY_AGAIN;
    }

    size_t spaceLeft = maxLen - totalCopied;
    size_t want = (_remaining < _bufCap) ? _remaining : _bufCap;
    if (_buf && want > 512 && want < _remaining) {
      want &= ~(size_t)511;  // Keep SD reads 512-byte sector-aligned
    }

    ssize_t bytesRead = _buf
                          ? ::read(_fd, _buf, want)
                          : ::read(_fd, buf + totalCopied, (_remaining < spaceLeft) ? _remaining : spaceLeft);
    xSemaphoreGive(sdMutex);

    if (bytesRead <= 0) {
      closeHandleAndUnlock();
      return totalCopied;
    }

    if (_slotIdx >= 0 && streamSlotMutex && xSemaphoreTake(streamSlotMutex, 0) == pdTRUE) {
      activeStreams[_slotIdx].lastReadMs = millis();
      xSemaphoreGive(streamSlotMutex);
    }

    if (_buf) {
      _bufLen = (size_t)bytesRead;
      _bufPos = 0;
      size_t toCopy = (_bufLen < spaceLeft) ? _bufLen : spaceLeft;
      if (toCopy > _remaining) toCopy = _remaining;
      memcpy(buf + totalCopied, _buf, toCopy);
      _bufPos = toCopy;
      _remaining -= toCopy;
      totalCopied += toCopy;
      recordDownloadBytes(toCopy);
    } else {
      _remaining -= (size_t)bytesRead;
      totalCopied += (size_t)bytesRead;
      recordDownloadBytes((size_t)bytesRead);
    }

    if (_remaining == 0) closeHandleAndUnlock();
    return totalCopied;
  }
};

// Parses HTTP Range header ("bytes=start-end", "bytes=start-", "bytes=-suffix")
bool parseHttpRangeHeader(const String &rangeHdr, size_t totalSize,
                          size_t &outStart, size_t &outEnd) {
  if (totalSize == 0) return false;
  String h = rangeHdr;
  h.trim();
  if (!h.startsWith("bytes=")) return false;
  h.remove(0, 6);
  int comma = h.indexOf(',');
  if (comma >= 0) h = h.substring(0, comma);
  int dash = h.indexOf('-');
  if (dash < 0) return false;

  String startStr = h.substring(0, dash);
  String endStr = h.substring(dash + 1);
  startStr.trim();
  endStr.trim();

  if (startStr.isEmpty() && endStr.isEmpty()) return false;

  if (startStr.isEmpty()) {
    // Suffix byte range: last N bytes
    size_t suffix = (size_t)strtoul(endStr.c_str(), nullptr, 10);
    if (suffix == 0) return false;
    outStart = (suffix >= totalSize) ? 0 : (totalSize - suffix);
    outEnd = totalSize - 1;
    return true;
  }

  outStart = (size_t)strtoul(startStr.c_str(), nullptr, 10);
  if (outStart >= totalSize) return false;

  if (endStr.isEmpty()) {
    outEnd = totalSize - 1;
  } else {
    outEnd = (size_t)strtoul(endStr.c_str(), nullptr, 10);
    if (outEnd >= totalSize) outEnd = totalSize - 1;
  }
  return outStart <= outEnd;
}

void serveSdFile(AsyncWebServerRequest *req, const String &sdPath) {
  if (!sdReady || sdFormatInProgress) {
    req->send(503, "application/json", "{\"ok\":false,\"error\":\"SD card not mounted\"}");
    return;
  }
  if (ESP.getFreeHeap() < MIN_FREE_HEAP_FOR_FILES) {
    req->send(503, "text/plain", "Low memory - retry shortly");
    return;
  }

  size_t totalSize = 0;
  bool exists = false;

  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
    File f = SD_MMC.open(sdPath.c_str(), FILE_READ);
    if (f && !f.isDirectory()) {
      exists = true;
      totalSize = f.size();
    }
    if (f) f.close();
    xSemaphoreGive(sdMutex);
  } else {
    req->send(503, "text/plain", "SD busy");
    return;
  }

  if (!exists) {
    req->send(404, "text/plain", "SD file not found");
    return;
  }

  String contentType = getContentTypeForSdPath(sdPath);
  bool isSongFile = sdPath.startsWith("/songs/");
  if (isSongFile) touchClientActivity(req, "Streaming");
  int httpCode = 200;
  size_t startOffset = 0;
  size_t endOffset = (totalSize > 0) ? (totalSize - 1) : 0;

  if (req->hasHeader("Range")) {
    String rangeVal = req->getHeader("Range")->value();
    if (!parseHttpRangeHeader(rangeVal, totalSize, startOffset, endOffset)) {
      AsyncWebServerResponse *r416 = req->beginResponse(416, "text/plain", "Range Not Satisfiable");
      char cr[40];
      snprintf(cr, sizeof(cr), "bytes */%u", (unsigned)totalSize);
      r416->addHeader("Content-Range", cr);
      req->send(r416);
      return;
    }
    httpCode = 206;
  }

  size_t sendLen = (totalSize == 0) ? 0 : (endOffset - startOffset + 1);

  if (totalSize == 0) {
    AsyncWebServerResponse *emptyRes = req->beginResponse(200, contentType, "");
    emptyRes->addHeader("Accept-Ranges", "bytes");
    emptyRes->addHeader("Cache-Control", isSongFile ? "public, max-age=3600" : "no-store");
    req->send(emptyRes);
    return;
  }

  SdStreamResponse *res = new (std::nothrow) SdStreamResponse(
    sdPath, contentType, httpCode, startOffset, sendLen, totalSize, isSongFile);

  if (!res || !res->_sourceValid()) {
    delete res;
    req->send(500, "text/plain", "Failed to open SD stream");
    return;
  }

  res->addHeader("Cache-Control", isSongFile ? "public, max-age=3600" : "no-store");
  if (req->client()) req->client()->setNoDelay(true);
  req->send(res);
}

// ============================================================================
// 13. NVS PERSISTENCE & RUNTIME CONFIG SYNC
// ============================================================================
void loadNetworkAndTimeFromNvs() {
  Preferences p;

  p.begin("hubnet", true);
  netCfg.dhcp = p.getBool("dhcp", true);
  netCfg.staticIp = p.getString("sip", "");
  netCfg.subnet = p.getString("mask", "255.255.255.0");
  netCfg.gateway = p.getString("gw", "192.168.0.1");
  netCfg.dns = p.getString("dns", "8.8.8.8");
  netCfg.dns2 = p.getString("dns2", "1.1.1.1");
  netCfg.apName = p.getString("apName", "Mplayer");
  netCfg.apPass = p.getString("apPass", "");
  netCfg.apTimeout = p.getInt("apTo", 180);
  netCfg.mdnsEnabled = p.getBool("mdnsEn", true);
  netCfg.mdnsHost = sanitizeMdnsHost(p.getString("mdns", "mplayer"));
  uint8_t cfgVer = p.getUChar("cfgVer", 0);
  p.end();

  // One-time migration from older firmware defaults
  if (cfgVer < 2) {
    Preferences pw;
    pw.begin("hubnet", false);
    if (netCfg.mdnsHost == "musicstation" || netCfg.mdnsHost == "mp3server") {
      netCfg.mdnsHost = "mplayer";
      pw.putString("mdns", netCfg.mdnsHost);
    }
    if (netCfg.apName == "ESP MUSIC STATION" || netCfg.apName == "MPlayer-Setup") {
      netCfg.apName = "Mplayer";
      pw.putString("apName", netCfg.apName);
    }
    pw.putUChar("cfgVer", 2);
    pw.end();
  }

  if (netCfg.apName.isEmpty()) netCfg.apName = "Mplayer";
  if (netCfg.apTimeout < 30 || netCfg.apTimeout > 600) netCfg.apTimeout = 180;

  p.begin("hubtime", true);
  String storedNtp = p.getString("ntp", "pool.ntp.org");
  String storedNtp2 = p.getString("ntp2", "time.google.com");
  String storedTz = p.getString("tzIana", "Asia/Kolkata");
  tzOffsetHours = p.getFloat("tz", 5.5f);
  lastSyncTimeStr = p.getString("lastSync", "Never");
  p.end();

  storedNtp.trim();
  storedNtp2.trim();
  storedTz.trim();
  if (storedNtp.isEmpty()) storedNtp = "pool.ntp.org";
  if (storedTz.isEmpty()) storedTz = "Asia/Kolkata";

  strncpy(ntpServerBuf, storedNtp.c_str(), sizeof(ntpServerBuf) - 1);
  ntpServerBuf[sizeof(ntpServerBuf) - 1] = '\0';
  strncpy(ntpServer2Buf, storedNtp2.c_str(), sizeof(ntpServer2Buf) - 1);
  ntpServer2Buf[sizeof(ntpServer2Buf) - 1] = '\0';
  strncpy(tzIanaBuf, storedTz.c_str(), sizeof(tzIanaBuf) - 1);
  tzIanaBuf[sizeof(tzIanaBuf) - 1] = '\0';
  gmtOffsetSec = (long)lroundf(tzOffsetHours * 3600.0f);
}

void saveNetworkToNvs() {
  Preferences p;
  p.begin("hubnet", false);
  p.putBool("dhcp", netCfg.dhcp);
  p.putString("sip", netCfg.staticIp);
  p.putString("mask", netCfg.subnet);
  p.putString("gw", netCfg.gateway);
  p.putString("dns", netCfg.dns);
  p.putString("dns2", netCfg.dns2);
  p.putString("apName", netCfg.apName);
  p.putString("apPass", netCfg.apPass);
  p.putInt("apTo", netCfg.apTimeout);
  p.putBool("mdnsEn", netCfg.mdnsEnabled);
  p.putString("mdns", netCfg.mdnsHost);
  p.end();
}

void saveTimeToNvs() {
  Preferences p;
  p.begin("hubtime", false);
  p.putString("ntp", (const char *)ntpServerBuf);
  p.putString("ntp2", (const char *)ntpServer2Buf);
  p.putString("tzIana", (const char *)tzIanaBuf);
  p.putFloat("tz", tzOffsetHours);
  p.putString("lastSync", lastSyncTimeStr);
  p.end();
}

bool getSavedWifiCredentials(String &ssid, String &pass) {
  Preferences p;
  p.begin("wfcfg", true);
  ssid = p.getString("ssid", "");
  pass = p.getString("pass", "");
  p.end();
  strncpy(savedSsidCache, ssid.c_str(), sizeof(savedSsidCache) - 1);
  savedSsidCache[sizeof(savedSsidCache) - 1] = '\0';
  return !ssid.isEmpty();
}

void saveCurrentWifiCredentials() {
  String curSsid = WiFi.SSID();
  if (curSsid.isEmpty()) return;
  Preferences p;
  p.begin("wfcfg", false);
  p.putString("ssid", curSsid);
  p.putString("pass", WiFi.psk());
  p.end();
  strncpy(savedSsidCache, curSsid.c_str(), sizeof(savedSsidCache) - 1);
  savedSsidCache[sizeof(savedSsidCache) - 1] = '\0';
}

void clearSavedWifiCredentials() {
  Preferences p;
  p.begin("wfcfg", false);
  p.remove("ssid");
  p.remove("pass");
  p.end();
  savedSsidCache[0] = '\0';
}

void loadPlayerSettingsFromSd() {
  if (!sdReady || !sdMutex) return;
  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(500)) != pdTRUE) return;

  if (SD_MMC.exists(SD_SETTINGS_PATH)) {
    File f = SD_MMC.open(SD_SETTINGS_PATH, FILE_READ);
    if (f) {
      JsonDocument doc(&psramAllocator);
      if (!deserializeJson(doc, f)) {
        if (doc["deviceName"].is<const char *>()) {
          String dn = doc["deviceName"].as<const char *>();
          dn.trim();
          if (!dn.isEmpty()) playerCfg.deviceName = dn;
        }
        if (doc["requirePin"].is<bool>()) {
          playerCfg.requirePin = false;
        }
        if (doc["pin"].is<const char *>()) {
          String pn = doc["pin"].as<const char *>();
          if (!pn.isEmpty()) playerCfg.pin = pn;
        }
      }
      f.close();
    }
  }
  xSemaphoreGive(sdMutex);
}

bool syncRuntimeFromConfigFile(const char *path) {
  if (!hubFS) return false;
  File f = hubFS->open(path, "r");
  if (!f) return false;

  JsonDocument filter(&psramAllocator);
  filter["deviceName"] = true;
  filter["requirePin"] = true;
  filter["network"] = true;
  filter["admin"]["ntpServer"] = true;
  filter["admin"]["ntpServer2"] = true;
  filter["admin"]["timeZone"] = true;
  filter["admin"]["policy"] = true;

  JsonDocument doc(&psramAllocator);
  DeserializationError err = deserializeJson(doc, f, DeserializationOption::Filter(filter));
  f.close();
  if (err) return false;

  bool ipChanged = false;
  bool mdnsChanged = false;
  bool timeChanged = false;

  if (doc["deviceName"].is<const char *>()) {
    String dn = doc["deviceName"].as<const char *>();
    dn.trim();
    if (!dn.isEmpty()) playerCfg.deviceName = dn;
  }
  if (doc["requirePin"].is<bool>()) {
    playerCfg.requirePin = false;
  }

  if (doc["network"].is<JsonObject>()) {
    JsonObject net = doc["network"].as<JsonObject>();
    bool newDhcp = strcmp(net["ipMode"] | "dhcp", "static") != 0;
    String newSip = String(net["staticIp"] | "");
    String newMask = String(net["subnet"] | "255.255.255.0");
    String newGw = String(net["gateway"] | "192.168.0.1");
    String newDns1 = String(net["dns1"] | "8.8.8.8");
    String newDns2 = String(net["dns2"] | "1.1.1.1");
    String newApName = String(net["apSsid"] | "Mplayer");
    String newApPass = String(net["apPassword"] | "");
    int newApTo = net["apTimeout"] | netCfg.apTimeout;
    bool newMdnsEn = net["mdnsEnabled"].is<bool>() ? net["mdnsEnabled"].as<bool>() : true;
    String newMdns = sanitizeMdnsHost(String(net["mdns"] | "mplayer.local"));

    newSip.trim();
    newMask.trim();
    newGw.trim();
    newDns1.trim();
    newDns2.trim();
    newApName.trim();
    if (newApName.isEmpty()) newApName = "Mplayer";
    if (newApTo < 30 || newApTo > 600) newApTo = 180;

    if (newDhcp != netCfg.dhcp || (!newDhcp && (newSip != netCfg.staticIp || newMask != netCfg.subnet || newGw != netCfg.gateway || newDns1 != netCfg.dns || newDns2 != netCfg.dns2))) {
      ipChanged = true;
    }
    if (newMdnsEn != netCfg.mdnsEnabled || newMdns != netCfg.mdnsHost) {
      mdnsChanged = true;
    }

    netCfg.dhcp = newDhcp;
    netCfg.staticIp = newSip;
    netCfg.subnet = newMask;
    netCfg.gateway = newGw;
    netCfg.dns = newDns1;
    netCfg.dns2 = newDns2;
    netCfg.apName = newApName;
    netCfg.apPass = newApPass;
    netCfg.apTimeout = newApTo;
    netCfg.mdnsEnabled = newMdnsEn;
    netCfg.mdnsHost = newMdns;
    saveNetworkToNvs();
  }

  if (doc["admin"].is<JsonObject>()) {
    JsonObject adm = doc["admin"].as<JsonObject>();
    String newNtp1 = String(adm["ntpServer"] | (const char *)ntpServerBuf);
    String newNtp2 = String(adm["ntpServer2"] | (const char *)ntpServer2Buf);
    String newTz = String(adm["timeZone"] | (const char *)tzIanaBuf);
    newNtp1.trim();
    newNtp2.trim();
    newTz.trim();
    if (newNtp1.isEmpty()) newNtp1 = "pool.ntp.org";
    if (newTz.isEmpty()) newTz = "Asia/Kolkata";

    if (strcmp(ntpServerBuf, newNtp1.c_str()) != 0 || strcmp(ntpServer2Buf, newNtp2.c_str()) != 0 || strcmp(tzIanaBuf, newTz.c_str()) != 0) {
      strncpy(ntpServerBuf, newNtp1.c_str(), sizeof(ntpServerBuf) - 1);
      ntpServerBuf[sizeof(ntpServerBuf) - 1] = '\0';
      strncpy(ntpServer2Buf, newNtp2.c_str(), sizeof(ntpServer2Buf) - 1);
      ntpServer2Buf[sizeof(ntpServer2Buf) - 1] = '\0';
      strncpy(tzIanaBuf, newTz.c_str(), sizeof(tzIanaBuf) - 1);
      tzIanaBuf[sizeof(tzIanaBuf) - 1] = '\0';
      saveTimeToNvs();
      timeChanged = true;
    }

    if (adm["policy"].is<JsonObject>()) {
      JsonObject pol = adm["policy"].as<JsonObject>();
      authPolicy.requireLoginPlayer = pol["requireLoginPlayer"] | false;
      authPolicy.requireLoginConfig = pol["requireLoginConfig"] | false;
      authPolicy.playerTimeoutMin = pol["playerSessionTimeoutMin"] | 60;
      authPolicy.configTimeoutMin = pol["configSessionTimeoutMin"] | 60;
      const char *vp = pol["userVerificationPlayer"] | "standard";
      const char *vc = pol["userVerificationConfig"] | "admin";
      authPolicy.playerRequireAdmin = (strcasecmp(vp, "admin") == 0);
      authPolicy.configRequireAdmin = (strcasecmp(vc, "admin") == 0);
      authPolicy.maxAttempts = (uint8_t)(pol["maxLoginAttempts"] | 5);
      authPolicy.lockoutMin = (uint16_t)(pol["lockoutMin"] | 10);
    }
  }

  if (mdnsChanged) pendingMdnsRefresh = true;
  if (timeChanged) pendingNtpResync = true;
  if (ipChanged) {
    pendingIpReapply = true;
    ipReapplyAt = millis() + 900;
  }
  return true;
}

// ============================================================================
// 14. WIFI, STATIC IP, mDNS & WIFIMANAGER AP PORTAL
// ============================================================================
bool applyStationIpConfig() {
  WiFi.mode(WIFI_STA);
  esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT40);
  WiFi.setHostname(netCfg.mdnsHost.c_str());

  if (!netCfg.dhcp) {
    IPAddress ip, gw, mask, dns1, dns2;
    if (ip.fromString(netCfg.staticIp) && gw.fromString(netCfg.gateway) && mask.fromString(netCfg.subnet) && dns1.fromString(netCfg.dns)) {
      if (dns2.fromString(netCfg.dns2)) WiFi.config(ip, gw, mask, dns1, dns2);
      else WiFi.config(ip, gw, mask, dns1);
      return true;
    }
    Serial.println("[WIFI] Static IP invalid - falling back to DHCP");
    oledPostAlert("WIFI WARNING", "Static IP invalid!", "Fallback to DHCP", "", 4000, true);
  }

  IPAddress zero(0, 0, 0, 0);
  WiFi.config(zero, zero, zero, zero);
  return true;
}

void startOrRefreshMdns() {
  if (mdnsMutex && xSemaphoreTake(mdnsMutex, pdMS_TO_TICKS(1000)) != pdTRUE) return;
  if (mdnsRunning) {
    MDNS.end();
    mdnsRunning = false;
  }
  if (netCfg.mdnsEnabled && WiFi.status() == WL_CONNECTED) {
    if (MDNS.begin(netCfg.mdnsHost.c_str())) {
      MDNS.setInstanceName(playerCfg.deviceName);
      MDNS.addService("http", "tcp", 80);
      mdnsRunning = true;
      Serial.printf("[MDNS] Active: http://%s.local\n", netCfg.mdnsHost.c_str());
    } else {
      Serial.println("[MDNS] Failed to start");
    }
  }
  if (mdnsMutex) xSemaphoreGive(mdnsMutex);
}

bool runWifiConfigPortal(bool forgetBeforeStart = false, bool restartOnSuccess = true) {
  portalActive = true;
  Serial.println("[WIFI] Launching Configuration Portal...");

  if (webServerRunning) {
    ws.closeAll();
    server.end();
    stopTurboServer();
    webServerRunning = false;
  }
  if (mdnsMutex && xSemaphoreTake(mdnsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
    if (mdnsRunning) {
      MDNS.end();
      mdnsRunning = false;
    }
    xSemaphoreGive(mdnsMutex);
  }

  if (forgetBeforeStart) {
    clearSavedWifiCredentials();
    WiFi.disconnect(true, true);
  } else {
    WiFi.disconnect(false, false);
  }
  delay(200);
  WiFi.softAPdisconnect(true);
  delay(100);
  WiFi.mode(WIFI_AP_STA);
  delay(100);

  WiFiManager wm;
  wm.setConfigPortalTimeout(netCfg.apTimeout);
  wm.setConnectTimeout(15);
  wm.setBreakAfterConfig(true);

  startApLedBlink();
  oledShowApMode();

  bool connected = false;
  if (netCfg.apPass.length() >= 8 && netCfg.apPass.length() <= 63) {
    connected = wm.startConfigPortal(netCfg.apName.c_str(), netCfg.apPass.c_str());
  } else {
    connected = wm.startConfigPortal(netCfg.apName.c_str());
  }

  stopApLedBlink();

  if (connected && WiFi.status() == WL_CONNECTED) {
    Serial.printf("[WIFI] Connected via Portal: %s (%s)\n",
                  WiFi.SSID().c_str(), WiFi.localIP().toString().c_str());
    WiFi.setSleep(false);
    saveCurrentWifiCredentials();
    notifyStorage();
    if (restartOnSuccess) {
      serviceNotifyStorage();
      delay(95);
      serviceNotifyStorage();
      delay(300);
      ESP.restart();
    }
    portalActive = false;
    return true;
  }

  Serial.println("[WIFI] Portal closed/timed out - restarting for fresh setup");
  oledPostAlert("AP PORTAL CLOSED", "Restarting ESP32", "Fresh boot...", "", 0, true);
  WiFi.softAPdisconnect(true);
  delay(400);
  ESP.restart();
  return false;
}

bool connectToSavedWiFi() {
  String ssid, pass;
  if (!getSavedWifiCredentials(ssid, pass)) {
    Serial.println("[WIFI] No saved credentials - opening AP Portal");
    return runWifiConfigPortal(false, true);
  }

  Serial.printf("[WIFI] Connecting to %s...\n", ssid.c_str());
  applyStationIpConfig();
  WiFi.setAutoReconnect(true);
  WiFi.setSleep(false);
  WiFi.begin(ssid.c_str(), pass.c_str());
  oledShowBoot(("WiFi:" + ssid.substring(0, 14)).c_str(), 70);

  for (int i = 0; i < WIFI_BOOT_MAX_ATTEMPTS; i++) {
    if (WiFi.status() == WL_CONNECTED) {
      esp_wifi_set_ps(WIFI_PS_NONE);
      Serial.printf("[WIFI] Connected! IP: %s  GW: %s\n",
                    WiFi.localIP().toString().c_str(),
                    WiFi.gatewayIP().toString().c_str());
      oledShowBoot(("IP:" + WiFi.localIP().toString()).c_str(), 82);
      WiFi.setSleep(false);
      return true;
    }
    delay(500);
  }

  Serial.println("[WIFI] Router not ready yet - continuing in background");
  return false;
}

// ============================================================================
// 15. UNIFIED ENCRYPTED AUTH, SESSIONS, POLICY & 5s+10s HARDWARE BOOT FORGET
// ============================================================================
bool secureEquals(const char *a, const char *b) {
  if (!a || !b) return false;
  size_t la = strlen(a), lb = strlen(b);
  size_t maxLen = (la > lb) ? la : lb;
  uint8_t diff = (uint8_t)(la ^ lb);
  for (size_t i = 0; i < maxLen; i++) {
    uint8_t ca = (i < la) ? (uint8_t)a[i] : 0;
    uint8_t cb = (i < lb) ? (uint8_t)b[i] : 0;
    diff |= (uint8_t)(ca ^ cb);
  }
  return diff == 0;
}

void sha256HexLower(const char *input, char outHex[65]) {
  uint8_t hash[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, reinterpret_cast<const uint8_t *>(input), strlen(input));
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
  static const char HEX_CHARS[] = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    outHex[i * 2] = HEX_CHARS[(hash[i] >> 4) & 0x0F];
    outHex[i * 2 + 1] = HEX_CHARS[hash[i] & 0x0F];
  }
  outHex[64] = '\0';
}

void generateRandomHex(char *outBuf, size_t byteLen) {
  uint8_t raw[32];
  if (byteLen > sizeof(raw)) byteLen = sizeof(raw);
  esp_fill_random(raw, byteLen);
  static const char HEX_CHARS[] = "0123456789abcdef";
  for (size_t i = 0; i < byteLen; i++) {
    outBuf[i * 2] = HEX_CHARS[(raw[i] >> 4) & 0x0F];
    outBuf[i * 2 + 1] = HEX_CHARS[raw[i] & 0x0F];
  }
  outBuf[byteLen * 2] = '\0';
}

void hubHashS256(const String &username, const String &password, char outBuf[70]) {
  String cleanUser = username;
  cleanUser.trim();
  cleanUser.toLowerCase();
  String raw = cleanUser + ":" + password + ":" + HUB_AUTH_SALT;
  char hex[65];
  sha256HexLower(raw.c_str(), hex);
  snprintf(outBuf, 70, "s256:%s", hex);
}

void hubHashCredential(const String &username, const String &password, char outBuf[21]) {
  String cleanUser = username;
  cleanUser.trim();
  String raw = cleanUser + ":" + password + ":" + HUB_AUTH_SALT;

  uint32_t h1 = 0xdeadbeefUL ^ (uint32_t)raw.length();
  uint32_t h2 = 0x41c6ce57UL ^ (uint32_t)raw.length();
  for (size_t i = 0; i < raw.length(); i++) {
    uint32_t ch = (uint8_t)raw[i];
    h1 = (h1 ^ ch) * 2654435761UL;
    h2 = (h2 ^ ch) * 1597334677UL;
  }
  h1 = ((h1 ^ (h1 >> 16)) * 2246822507UL) ^ ((h2 ^ (h2 >> 13)) * 3266489909UL);
  h2 = ((h2 ^ (h2 >> 16)) * 2246822507UL) ^ ((h1 ^ (h1 >> 13)) * 3266489909UL);
  snprintf(outBuf, 21, "sha:%08lx%08lx", (unsigned long)h2, (unsigned long)h1);
}

bool isAdminRoleEntry(JsonObjectConst u) {
  if (u["isAdmin"].is<bool>() && u["isAdmin"].as<bool>()) return true;
  if (u["role"].is<const char *>()) {
    String r = u["role"].as<const char *>();
    r.trim();
    r.toLowerCase();
    return (r == "admin" || r == "superadmin" || r == "administrator");
  }
  return false;
}

void resetAuthPolicyToDefaults() {
  authPolicy = AuthPolicyConfig{};
}

void clearAllAuthSessionsLocked() {
  for (uint8_t i = 0; i < MAX_AUTH_SESSIONS; i++) {
    authSessions[i].active = false;
    memset(authSessions[i].token, 0, sizeof(authSessions[i].token));
  }
  for (uint8_t i = 0; i < MAX_VERIFY_TOKENS; i++) {
    adminVerifyTokens[i].active = false;
    memset(adminVerifyTokens[i].token, 0, sizeof(adminVerifyTokens[i].token));
  }
}

bool isAuthLockedNow(uint32_t &remainingSecOut, bool &permanentOut) {
  remainingSecOut = 0;
  permanentOut = false;
  if (!asyncReqMutex) return false;
  bool locked = false;
  if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(150)) == pdTRUE) {
    if (authLockedPermanent) {
      locked = true;
      permanentOut = true;
    } else if (authLockUntilMs != 0) {
      unsigned long now = millis();
      int32_t diff = (int32_t)(authLockUntilMs - now);
      if (diff > 0) {
        locked = true;
        remainingSecOut = (uint32_t)((diff + 999) / 1000);
      } else {
        authLockUntilMs = 0;
        authFailedAttempts = 0;
        oledForceRedraw = true;
      }
    }
    xSemaphoreGive(asyncReqMutex);
  }
  return locked;
}

bool issueAuthNonce(char outNonce[33]) {
  if (!asyncReqMutex || xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) != pdTRUE) return false;
  unsigned long now = millis();
  int slot = -1;
  int oldest = 0;
  for (uint8_t i = 0; i < MAX_AUTH_NONCES; i++) {
    if (authNonces[i].active && (int32_t)(now - authNonces[i].expiresAtMs) >= 0) {
      authNonces[i].active = false;
    }
    if (!authNonces[i].active && slot < 0) slot = i;
    if (authNonces[i].expiresAtMs < authNonces[oldest].expiresAtMs) oldest = i;
  }
  if (slot < 0) slot = oldest;

  generateRandomHex(authNonces[slot].nonce, 16);
  authNonces[slot].active = true;
  authNonces[slot].expiresAtMs = now + 60000UL;
  strncpy(outNonce, authNonces[slot].nonce, 33);
  xSemaphoreGive(asyncReqMutex);
  return true;
}

bool consumeAuthNonce(const char *nonce) {
  if (!nonce || strlen(nonce) != 32 || !asyncReqMutex) return false;
  bool ok = false;
  if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
    unsigned long now = millis();
    for (uint8_t i = 0; i < MAX_AUTH_NONCES; i++) {
      if (!authNonces[i].active) continue;
      if ((int32_t)(now - authNonces[i].expiresAtMs) >= 0) {
        authNonces[i].active = false;
        continue;
      }
      if (secureEquals(authNonces[i].nonce, nonce)) {
        authNonces[i].active = false;
        memset(authNonces[i].nonce, 0, sizeof(authNonces[i].nonce));
        ok = true;
        break;
      }
    }
    xSemaphoreGive(asyncReqMutex);
  }
  return ok;
}

// Verifies single-use SHA-256 challenge proof against /config.json users (never holds asyncReqMutex)
bool verifyUserChallengeProof(const String &user, const char *nonce,
                              const char *proofHex, const char *proofLegacyHex,
                              bool &outIsAdmin, String &outCanonicalUser) {
  outIsAdmin = false;
  outCanonicalUser = "";
  String cleanUser = user;
  cleanUser.trim();
  if (cleanUser.isEmpty() || !nonce || !nonce[0]) return false;

  auto checkStoredCred = [&](const char *storedUser, const char *storedHash, const char *storedPlain) -> bool {
    if (!storedUser || !storedUser[0]) return false;
    if (strcasecmp(storedUser, cleanUser.c_str()) != 0) return false;

    String canonicalLower = String(storedUser);
    canonicalLower.trim();
    canonicalLower.toLowerCase();

    if (storedHash && strncmp(storedHash, "s256:", 5) == 0) {
      if (!proofHex || strlen(proofHex) != 64) return false;
      String msg = String(nonce) + ":" + canonicalLower + ":" + String(storedHash);
      char expected[65];
      sha256HexLower(msg.c_str(), expected);
      return secureEquals(expected, proofHex);
    }
    if (storedHash && strncmp(storedHash, "sha:", 4) == 0) {
      if (!proofLegacyHex || strlen(proofLegacyHex) != 64) return false;
      String msg = String(nonce) + ":" + String(storedUser) + ":" + String(storedHash);
      char expected[65];
      sha256HexLower(msg.c_str(), expected);
      return secureEquals(expected, proofLegacyHex);
    }
    if (storedPlain && storedPlain[0]) {
      if (!proofHex || strlen(proofHex) != 64) return false;
      char s256Buf[70];
      hubHashS256(String(storedUser), String(storedPlain), s256Buf);
      String msg = String(nonce) + ":" + canonicalLower + ":" + String(s256Buf);
      char expected[65];
      sha256HexLower(msg.c_str(), expected);
      return secureEquals(expected, proofHex);
    }
    return false;
  };

  bool anyAdminInConfig = false;
  bool matched = false;

  if (hubFS && fsMutex && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
    if (hubFS->exists(CONFIG_PATH)) {
      File f = hubFS->open(CONFIG_PATH, "r");
      if (f) {
        JsonDocument doc(&psramAllocator);
        if (!deserializeJson(doc, f)) {
          auto scanArr = [&](JsonArrayConst arr) {
            for (JsonVariantConst item : arr) {
              if (!item.is<JsonObjectConst>()) continue;
              JsonObjectConst u = item.as<JsonObjectConst>();
              const char *uName = u["username"] | (u["user"] | (u["name"] | ""));
              const char *uHash = u["passHash"] | "";
              const char *uPass = u["password"] | (u["pass"] | (u["pin"] | ""));
              if (uName[0] != '\0' && (uHash[0] != '\0' || uPass[0] != '\0')) {
                bool isAdm = isAdminRoleEntry(u);
                if (isAdm) anyAdminInConfig = true;
                if (!matched && checkStoredCred(uName, uHash, uPass)) {
                  matched = true;
                  outIsAdmin = isAdm;
                  outCanonicalUser = String(uName);
                }
              }
            }
          };
          if (doc["admin"]["users"].is<JsonArrayConst>()) scanArr(doc["admin"]["users"].as<JsonArrayConst>());
          if (doc["users"].is<JsonArrayConst>()) scanArr(doc["users"].as<JsonArrayConst>());
        }
        f.close();
      }
    }
    xSemaphoreGive(fsMutex);
  }

  // Fallback default Admin (esp / 456456) whenever no valid Admin exists in /config.json
  if (!anyAdminInConfig && !matched) {
    char defHash[70];
    hubHashS256(UPLOAD_DEFAULT_ADMIN_USER, UPLOAD_DEFAULT_ADMIN_PASS, defHash);
    if (checkStoredCred(UPLOAD_DEFAULT_ADMIN_USER, defHash, nullptr)) {
      matched = true;
      outIsAdmin = true;
      outCanonicalUser = String(UPLOAD_DEFAULT_ADMIN_USER);
    }
  }
  return matched;
}

unsigned long getScopeTtlMs(AuthScope scope) {
  if (scope == SCOPE_PLAYER) {
    return (authPolicy.playerTimeoutMin == 0) ? 0UL : ((unsigned long)authPolicy.playerTimeoutMin * 60000UL);
  }
  if (scope == SCOPE_CONFIG) {
    return (authPolicy.configTimeoutMin == 0) ? 0UL : ((unsigned long)authPolicy.configTimeoutMin * 60000UL);
  }
  // SCOPE_UPLOAD always has a finite timeout (follows config timeout or 15 min if config is Never)
  return (authPolicy.configTimeoutMin > 0) ? ((unsigned long)authPolicy.configTimeoutMin * 60000UL) : UPLOAD_SESSION_TTL_MS;
}

bool createAuthSession(AuthScope scope, const String &username, bool isAdmin, char outToken[65]) {
  if (!asyncReqMutex || xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(250)) != pdTRUE) return false;
  unsigned long now = millis();
  int slot = -1;
  int oldest = 0;
  for (uint8_t i = 0; i < MAX_AUTH_SESSIONS; i++) {
    if (authSessions[i].active) {
      unsigned long ttl = getScopeTtlMs(authSessions[i].scope);
      if (ttl > 0 && (now - authSessions[i].lastSeenMs) > ttl) {
        authSessions[i].active = false;
      }
    }
    if (!authSessions[i].active && slot < 0) slot = i;
    if (authSessions[i].lastSeenMs < authSessions[oldest].lastSeenMs) oldest = i;
  }
  if (slot < 0) slot = oldest;

  generateRandomHex(authSessions[slot].token, 32);
  authSessions[slot].active = true;
  authSessions[slot].scope = scope;
  authSessions[slot].isAdmin = isAdmin;
  strncpy(authSessions[slot].username, username.c_str(), sizeof(authSessions[slot].username) - 1);
  authSessions[slot].username[sizeof(authSessions[slot].username) - 1] = '\0';
  authSessions[slot].lastSeenMs = now;
  strncpy(outToken, authSessions[slot].token, 65);
  xSemaphoreGive(asyncReqMutex);
  return true;
}

bool createAdminVerifyToken(const String &username, char outToken[65]) {
  if (!asyncReqMutex || xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(250)) != pdTRUE) return false;
  unsigned long now = millis();
  int slot = -1;
  int oldest = 0;
  for (uint8_t i = 0; i < MAX_VERIFY_TOKENS; i++) {
    if (adminVerifyTokens[i].active && (int32_t)(now - adminVerifyTokens[i].expiresAtMs) >= 0) {
      adminVerifyTokens[i].active = false;
    }
    if (!adminVerifyTokens[i].active && slot < 0) slot = i;
    if (adminVerifyTokens[i].lastUsedMs < adminVerifyTokens[oldest].lastUsedMs) oldest = i;
  }
  if (slot < 0) slot = oldest;

  generateRandomHex(adminVerifyTokens[slot].token, 32);
  adminVerifyTokens[slot].active = true;
  strncpy(adminVerifyTokens[slot].username, username.c_str(), sizeof(adminVerifyTokens[slot].username) - 1);
  adminVerifyTokens[slot].username[sizeof(adminVerifyTokens[slot].username) - 1] = '\0';
  adminVerifyTokens[slot].lastUsedMs = now;
  adminVerifyTokens[slot].expiresAtMs = now + 120000UL;  // 120s initial window (slides 90s during batch)
  strncpy(outToken, adminVerifyTokens[slot].token, 65);
  xSemaphoreGive(asyncReqMutex);
  return true;
}

bool isAdminVerifyTokenValid(const char *tok, bool consumeOneShot, String *outUser = nullptr) {
  if (!tok || strlen(tok) != 64 || !asyncReqMutex) return false;
  bool ok = false;
  if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
    unsigned long now = millis();
    for (uint8_t i = 0; i < MAX_VERIFY_TOKENS; i++) {
      if (!adminVerifyTokens[i].active) continue;
      if ((int32_t)(now - adminVerifyTokens[i].expiresAtMs) >= 0) {
        adminVerifyTokens[i].active = false;
        continue;
      }
      if (secureEquals(adminVerifyTokens[i].token, tok)) {
        ok = true;
        if (outUser) *outUser = String(adminVerifyTokens[i].username);
        if (consumeOneShot) {
          adminVerifyTokens[i].active = false;
          memset(adminVerifyTokens[i].token, 0, sizeof(adminVerifyTokens[i].token));
        } else {
          adminVerifyTokens[i].lastUsedMs = now;
          adminVerifyTokens[i].expiresAtMs = now + 90000UL;
        }
        break;
      }
    }
    xSemaphoreGive(asyncReqMutex);
  }
  return ok;
}

bool isAdminVerifyAuthorized(AsyncWebServerRequest *req, bool consumeOneShot = true, String *outUser = nullptr) {
  if (!req || !req->hasHeader("X-Admin-Verify-Token")) return false;
  String tok = req->getHeader("X-Admin-Verify-Token")->value();
  tok.trim();
  return isAdminVerifyTokenValid(tok.c_str(), consumeOneShot, outUser);
}

String extractCookieToken(AsyncWebServerRequest *req, const char *cookieName) {
  if (!req || !req->hasHeader("Cookie")) return "";
  String cookie = req->getHeader("Cookie")->value();
  String prefix = String(cookieName) + "=";
  int pos = 0;
  while (pos < (int)cookie.length()) {
    int semi = cookie.indexOf(';', pos);
    String part = (semi >= 0) ? cookie.substring(pos, semi) : cookie.substring(pos);
    part.trim();
    if (part.startsWith(prefix)) {
      return part.substring(prefix.length());
    }
    if (semi < 0) break;
    pos = semi + 1;
  }
  return "";
}

String extractSessionTokenFromReq(AsyncWebServerRequest *req, AuthScope scope) {
  if (!req) return "";
  if (req->hasHeader("X-Auth-Token")) {
    String t = req->getHeader("X-Auth-Token")->value();
    t.trim();
    if (t.length() == 64) return t;
  }
  if (scope == SCOPE_UPLOAD && req->hasHeader("X-Upload-Token")) {
    String t = req->getHeader("X-Upload-Token")->value();
    t.trim();
    if (t.length() == 64) return t;
  }
  if (scope == SCOPE_CONFIG) return extractCookieToken(req, "mp_cfg_tok");
  if (scope == SCOPE_PLAYER) return extractCookieToken(req, "mp_ply_tok");
  return "";
}

bool checkSessionForScope(AsyncWebServerRequest *req, AuthScope scope,
                          String *outUser = nullptr, bool *outIsAdmin = nullptr) {
  String tok = extractSessionTokenFromReq(req, scope);
  if (tok.length() != 64 || !asyncReqMutex) return false;

  bool ok = false;
  if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
    unsigned long now = millis();
    unsigned long ttl = getScopeTtlMs(scope);
    for (uint8_t i = 0; i < MAX_AUTH_SESSIONS; i++) {
      if (!authSessions[i].active || authSessions[i].scope != scope) continue;
      if (ttl > 0 && (now - authSessions[i].lastSeenMs) > ttl) {
        authSessions[i].active = false;
        memset(authSessions[i].token, 0, sizeof(authSessions[i].token));
        continue;
      }
      if (secureEquals(authSessions[i].token, tok.c_str())) {
        bool roleAllowed = true;
        if (scope == SCOPE_UPLOAD && !authSessions[i].isAdmin) roleAllowed = false;
        if (scope == SCOPE_CONFIG && authPolicy.configRequireAdmin && !authSessions[i].isAdmin) roleAllowed = false;
        if (scope == SCOPE_PLAYER && authPolicy.playerRequireAdmin && !authSessions[i].isAdmin) roleAllowed = false;
        if (roleAllowed) {
          authSessions[i].lastSeenMs = now;
          if (outUser) *outUser = String(authSessions[i].username);
          if (outIsAdmin) *outIsAdmin = authSessions[i].isAdmin;
          ok = true;
        }
        break;
      }
    }
    xSemaphoreGive(asyncReqMutex);
  }
  return ok;
}

bool isConfigAccessAuthorized(AsyncWebServerRequest *req) {
  if (!authPolicy.requireLoginConfig) return true;
  return checkSessionForScope(req, SCOPE_CONFIG);
}

bool isUploadRequestAuthorized(AsyncWebServerRequest *req) {
  return checkSessionForScope(req, SCOPE_UPLOAD);
}

bool isSdApiPinAuthorized(AsyncWebServerRequest *req) {
  return isAdminVerifyAuthorized(req, false);
}

void recordFailedAuthAttemptLocked() {
  if (authPolicy.maxAttempts == 0) return;  // Unlimited attempts
  if (authFailedAttempts < authPolicy.maxAttempts) authFailedAttempts++;
  if (authFailedAttempts >= authPolicy.maxAttempts) {
    if (authPolicy.lockoutMin == 0) {
      authLockedPermanent = true;  // 0 = Locked until fresh ESP restart
      authLockUntilMs = 0;
    } else {
      authLockedPermanent = false;
      authLockUntilMs = millis() + (unsigned long)authPolicy.lockoutMin * 60000UL;
      if (authLockUntilMs == 0) authLockUntilMs = 1;
    }
    oledForceRedraw = true;
  }
}

bool resetAllUsersToDefaultAdmin() {
  if (!hubFS || !fsMutex) return false;
  bool saved = false;

  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
    JsonDocument doc(&psramAllocator);
    if (hubFS->exists(CONFIG_PATH)) {
      File rf = hubFS->open(CONFIG_PATH, "r");
      if (rf) {
        DeserializationError err = deserializeJson(doc, rf);
        rf.close();
        if (err || !doc.is<JsonObject>()) {
          doc.clear();
          doc.to<JsonObject>();
        }
      }
    } else {
      doc.to<JsonObject>();
    }

    doc.remove("users");
    if (doc["auth"].is<JsonObject>()) doc["auth"].remove("users");
    if (doc["admin"].is<JsonObject>()) {
      doc["admin"].remove("users");
      doc["admin"].remove("username");
      doc["admin"].remove("password");
    }

    char defaultHash[70];
    hubHashS256(UPLOAD_DEFAULT_ADMIN_USER, UPLOAD_DEFAULT_ADMIN_PASS, defaultHash);

    JsonArray users = doc["admin"]["users"].to<JsonArray>();
    JsonObject defAdmin = users.add<JsonObject>();
    defAdmin["id"] = "u_default";
    defAdmin["username"] = UPLOAD_DEFAULT_ADMIN_USER;
    defAdmin["passHash"] = (const char *)defaultHash;
    defAdmin["role"] = "admin";
    defAdmin["createdAt"] = (uint32_t)time(nullptr);

    if (hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
    File wf = hubFS->open(CONFIG_TMP_PATH, "w");
    if (wf) {
      size_t written = serializeJson(doc, wf);
      wf.flush();
      wf.close();
      if (written > 0) {
        if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
        saved = hubFS->rename(CONFIG_TMP_PATH, CONFIG_PATH);
      }
      if (!saved && hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
    }
    clearPsramCacheLocked();
    xSemaphoreGive(fsMutex);
  }

  if (saved && asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(300)) == pdTRUE) {
    authFailedAttempts = 0;
    authLockedPermanent = false;
    authLockUntilMs = 0;
    clearAllAuthSessionsLocked();
    snprintf(bootIdStr, sizeof(bootIdStr), "%08lX", (unsigned long)esp_random());
    oledForceRedraw = true;
    xSemaphoreGive(asyncReqMutex);
  }
  return saved;
}

void serviceUploadForgetButton() {
  if (ufState != UF_WAIT_PRESS && ufState != UF_HOLDING) return;
  unsigned long now = millis();
  bool pressed = (digitalRead(BOOT_BUTTON) == LOW);

  if (ufState == UF_WAIT_PRESS) {
    if (pressed) {
      ufState = UF_HOLDING;
      ufHoldStartMs = now;
      ufReleaseSinceMs = 0;
      setBuiltinLed(true, 40, 24, 0);
    } else if ((int32_t)(now - ufWindowDeadlineMs) >= 0) {
      ufState = UF_TIMEOUT;
      strncpy(ufStatusMsg, "Timed out: BOOT button was not pressed within 5 seconds.", sizeof(ufStatusMsg) - 1);
      ufStatusMsg[sizeof(ufStatusMsg) - 1] = '\0';
      oledPostAlert("RESET TIMEOUT", "BOOT not pressed", "within 5 seconds", "", 4000, false);
      setBuiltinLed(false);
    }
    return;
  }

  if (ufState == UF_HOLDING) {
    if (!pressed) {
      if (ufReleaseSinceMs == 0) ufReleaseSinceMs = now;
      if (now - ufReleaseSinceMs >= UPLOAD_FORGET_DEBOUNCE_MS) {
        ufState = UF_RELEASED_EARLY;
        strncpy(ufStatusMsg, "Cancelled: BOOT button was released before 10 seconds.", sizeof(ufStatusMsg) - 1);
        ufStatusMsg[sizeof(ufStatusMsg) - 1] = '\0';
        oledPostAlert("RESET CANCELLED", "BOOT released", "before 10 seconds", "", 4000, false);
        setBuiltinLed(false);
        return;
      }
    } else {
      ufReleaseSinceMs = 0;
    }

    if (now - ufHoldStartMs >= UPLOAD_FORGET_HOLD_MS) {
      setBuiltinLed(false);
      if (ufResetUsersOnDone) {
        if (resetAllUsersToDefaultAdmin()) {
          ufState = UF_DONE;
          strncpy(ufStatusMsg, "All users erased. Default admin esp / 456456 created.", sizeof(ufStatusMsg) - 1);
          ufStatusMsg[sizeof(ufStatusMsg) - 1] = '\0';
          notifyStorage();
          oledPostAlert("RESET COMPLETE", "Default: esp/456456", "", "", 5000, false);
        } else {
          ufState = UF_RELEASED_EARLY;
          strncpy(ufStatusMsg, "Flash write error while resetting users.", sizeof(ufStatusMsg) - 1);
          ufStatusMsg[sizeof(ufStatusMsg) - 1] = '\0';
        }
      } else {
        ufState = UF_DONE;
        strncpy(ufStatusMsg, "BOOT button verified. Proceeding with reset...", sizeof(ufStatusMsg) - 1);
        ufStatusMsg[sizeof(ufStatusMsg) - 1] = '\0';
        notifyStorage();
        oledPostAlert("RESET VERIFIED", "BOOT Confirmed OK", "", "", 4000, false);
      }
    }
  }
}

// ============================================================================
// 16. STREAMING UPLOADS: SD CARD (.part -> ATOMIC RENAME) & FLASH STORAGE
// ============================================================================

// --- SD Card Raw Streaming Upload: POST /api/upload?path=... ---
static bool writeAllPosix(int fd, const uint8_t *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t w = ::write(fd, buf + off, len - off);
    if (w <= 0) return false;
    off += (size_t)w;
  }
  return true;
}

// Persistent buffer initialization (allocated once -> zero DMA heap fragmentation & zero UAF)
void initFastSdUploadBuffers() {
  if (!sdUploadSession.wakeSem) sdUploadSession.wakeSem = xSemaphoreCreateBinary();
  if (!sdUploadSession.doneSem) sdUploadSession.doneSem = xSemaphoreCreateBinary();

  if (!sdUploadSession.ringBuf && hasPsram) {
    sdUploadSession.ringBuf = static_cast<uint8_t *>(
      heap_caps_malloc(SD_UP_RING_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  }
  if (!sdUploadSession.dmaBuf) {
    sdUploadSession.dmaBuf = static_cast<uint8_t *>(
      heap_caps_aligned_alloc(32, SD_UP_DMA_CHUNK, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
  }
}

void sdUploadWriterTask(void *param) {
  (void)param;
  int fd = -1;

  if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
    ::unlink(sdUploadSession.vfsTmpPath);
    fd = ::open(sdUploadSession.vfsTmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    xSemaphoreGive(sdMutex);
  }

  if (fd < 0) {
    sdUploadSession.failed = true;
    sdUploadSession.errorCode = 500;
    strncpy(sdUploadSession.errorMsg, "Failed to open .part file (POSIX)", sizeof(sdUploadSession.errorMsg) - 1);
    sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
  }

  while (fd >= 0 && !sdUploadSession.failed && !sdUploadSession.aborted) {
    size_t avail = 0;
    portENTER_CRITICAL(&sdUploadSession.ringMux);
    avail = sdUploadSession.used;
    portEXIT_CRITICAL(&sdUploadSession.ringMux);

    bool isFinishing = sdUploadSession.finished;

    // Wait for a full 32 KB block unless upload has finished
    if (avail < SD_UP_DMA_CHUNK && !(isFinishing && avail > 0)) {
      if (isFinishing) break;
      xSemaphoreTake(sdUploadSession.wakeSem, pdMS_TO_TICKS(10));
      continue;
    }

    size_t toPull = (avail > SD_UP_DMA_CHUNK) ? SD_UP_DMA_CHUNK : avail;
    // Keep SD writes 512-byte sector-aligned until the final tail bytes
    if (!isFinishing && toPull >= 512) {
      toPull &= ~(size_t)511;
    }

    size_t t = 0;
    portENTER_CRITICAL(&sdUploadSession.ringMux);
    t = sdUploadSession.tail;
    portEXIT_CRITICAL(&sdUploadSession.ringMux);

    size_t firstPart = SD_UP_RING_SIZE - t;
    if (firstPart >= toPull) {
      memcpy(sdUploadSession.dmaBuf, sdUploadSession.ringBuf + t, toPull);
    } else {
      memcpy(sdUploadSession.dmaBuf, sdUploadSession.ringBuf + t, firstPart);
      memcpy(sdUploadSession.dmaBuf + firstPart, sdUploadSession.ringBuf, toPull - firstPart);
    }

    portENTER_CRITICAL(&sdUploadSession.ringMux);
    sdUploadSession.tail = (t + toPull) & (SD_UP_RING_SIZE - 1);
    sdUploadSession.used -= toPull;
    portEXIT_CRITICAL(&sdUploadSession.ringMux);

    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
      bool ok = writeAllPosix(fd, sdUploadSession.dmaBuf, toPull);
      xSemaphoreGive(sdMutex);
      if (!ok) {
        sdUploadSession.failed = true;
        sdUploadSession.errorCode = 507;
        strncpy(sdUploadSession.errorMsg, "SD write failed (full or removed)", sizeof(sdUploadSession.errorMsg) - 1);
        sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
        break;
      }
      sdUploadSession.bytesWritten += toPull;
      recordUploadBytes(toPull);
    } else {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 503;
      strncpy(sdUploadSession.errorMsg, "SD mutex timeout during write", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      break;
    }
  }

  // Always acquire sdMutex before closing/unlinking on FATFS
  if (fd >= 0) {
    if (sdMutex && xSemaphoreTake(sdMutex, portMAX_DELAY) == pdTRUE) {
      ::close(fd);
      if (sdUploadSession.aborted || sdUploadSession.failed) {
        ::unlink(sdUploadSession.vfsTmpPath);
      }
      xSemaphoreGive(sdMutex);
    } else {
      ::close(fd);
    }
  }

  if (sdUploadSession.doneSem) xSemaphoreGive(sdUploadSession.doneSem);
  vTaskDelete(nullptr);
}

// Non-blocking disconnect handler: signals writer to stop; loop() finishes cleanup
void abortSdUploadIfOwner(AsyncWebServerRequest *req) {
  bool shouldWake = false;
  portENTER_CRITICAL(&sdUploadSession.ringMux);
  if (sdUploadSession.active && sdUploadSession.owner == req) {
    sdUploadSession.aborted = true;
    sdUploadSession.owner = nullptr;
    sdUploadSession.cleanupPending = true;
    shouldWake = sdUploadSession.taskStarted;
  }
  portEXIT_CRITICAL(&sdUploadSession.ringMux);

  if (shouldWake && sdUploadSession.wakeSem) {
    xSemaphoreGive(sdUploadSession.wakeSem);
  }
}

// Runs in loop() to cleanly finish aborted/timed-out SD upload sessions without blocking AsyncTCP
void serviceSdUploadCleanup() {
  if (!sdUploadSession.cleanupPending) return;

  if (sdUploadSession.taskStarted) {
    if (!sdUploadSession.doneSem || xSemaphoreTake(sdUploadSession.doneSem, 0) != pdTRUE) {
      return;  // Writer task is still exiting on Core 1; retry next loop tick
    }
    sdUploadSession.taskStarted = false;
  }

  if (sdUploadSession.tmpPath[0] != '\0' && sdMutex && xSemaphoreTake(sdMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
    if (SD_MMC.exists(sdUploadSession.tmpPath)) {
      SD_MMC.remove(sdUploadSession.tmpPath);
    }
    xSemaphoreGive(sdMutex);
  }

  Serial.printf("[SD-UP] Aborted & cleaned: %s\n", sdUploadSession.tmpPath);

  portENTER_CRITICAL(&sdUploadSession.ringMux);
  sdUploadSession.cleanupPending = false;
  sdUploadSession.active = false;
  sdUploadSession.owner = nullptr;
  portEXIT_CRITICAL(&sdUploadSession.ringMux);

  clearOledUploadProgress();
}

void handleSdRawUploadBody(AsyncWebServerRequest *req, uint8_t *data, size_t len,
                           size_t index, size_t total) {
  if (index == 0) {
    bool acquired = false;
    portENTER_CRITICAL(&sdUploadSession.ringMux);
    if (!sdUploadSession.active && !sdUploadSession.cleanupPending) {
      sdUploadSession.active = true;
      sdUploadSession.owner = req;
      sdUploadSession.head = 0;
      sdUploadSession.tail = 0;
      sdUploadSession.used = 0;
      sdUploadSession.finished = false;
      sdUploadSession.aborted = false;
      sdUploadSession.failed = false;
      sdUploadSession.taskStarted = false;
      sdUploadSession.cleanupPending = false;
      acquired = true;
    }
    portEXIT_CRITICAL(&sdUploadSession.ringMux);

    if (!acquired) return;
    initFastSdUploadBuffers();

    sdUploadSession.errorCode = 200;
    sdUploadSession.errorMsg[0] = '\0';
    sdUploadSession.finalPath[0] = '\0';
    sdUploadSession.tmpPath[0] = '\0';
    sdUploadSession.vfsTmpPath[0] = '\0';
    sdUploadSession.expectedTotal = total;
    sdUploadSession.bytesReceived = 0;
    sdUploadSession.bytesWritten = 0;

    if (sdUploadSession.wakeSem) xSemaphoreTake(sdUploadSession.wakeSem, 0);
    if (sdUploadSession.doneSem) xSemaphoreTake(sdUploadSession.doneSem, 0);

    if (req->client()) req->client()->setNoDelay(true);
    req->onDisconnect([req]() {
      abortSdUploadIfOwner(req);
    });

    if (!sdUploadSession.ringBuf || !sdUploadSession.dmaBuf) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 503;
      strncpy(sdUploadSession.errorMsg, "Upload buffers unavailable (enable OPI PSRAM)", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }
    if (!isConfigAccessAuthorized(req)) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 401;
      strncpy(sdUploadSession.errorMsg, "Login required", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }
    if (!isAdminVerifyAuthorized(req, false)) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 403;
      strncpy(sdUploadSession.errorMsg, "Admin verification required", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }
    if (!sdReady || sdFormatInProgress) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 503;
      strncpy(sdUploadSession.errorMsg, "SD card not mounted", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }
    if (!req->hasParam("path")) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 400;
      strncpy(sdUploadSession.errorMsg, "Missing ?path= parameter", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }

    String cleanPath = sanitizeSdPath(req->getParam("path")->value(), false);
    if (cleanPath.isEmpty()) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 400;
      strncpy(sdUploadSession.errorMsg, "Invalid SD path (must be inside songs/ or db/)", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }
    if (isPathOrPrefixStreaming(cleanPath.c_str(), false)) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 409;
      strncpy(sdUploadSession.errorMsg, "File is currently being played", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }

    uint64_t sdTot = 0, sdUsed = 0;
    readCachedSdStats(sdTot, sdUsed);
    uint64_t freeB = (sdTot > sdUsed) ? (sdTot - sdUsed) : 0;
    if (sdTot > 0 && total > 0 && freeB < ((uint64_t)total + 65536ULL)) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 507;
      strncpy(sdUploadSession.errorMsg, "Insufficient SD card space", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }

    bool parentOk = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      parentOk = ensureSdParentDirsLocked(cleanPath);
      xSemaphoreGive(sdMutex);
    }
    if (!parentOk) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 500;
      strncpy(sdUploadSession.errorMsg, "Failed to create parent folder on SD", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }

    strncpy(sdUploadSession.finalPath, cleanPath.c_str(), sizeof(sdUploadSession.finalPath) - 1);
    sdUploadSession.finalPath[sizeof(sdUploadSession.finalPath) - 1] = '\0';
    snprintf(sdUploadSession.tmpPath, sizeof(sdUploadSession.tmpPath), "%s.part", sdUploadSession.finalPath);
    snprintf(sdUploadSession.vfsTmpPath, sizeof(sdUploadSession.vfsTmpPath), "/sdcard%s", sdUploadSession.tmpPath);

    // Run SD writer on Core 1 so Wi-Fi/LwIP on Core 0 runs at full speed
    BaseType_t ok = xTaskCreatePinnedToCore(
      sdUploadWriterTask, "sdWriter", 6144, nullptr, 2, nullptr, 1);
    if (ok != pdPASS) {
      sdUploadSession.failed = true;
      sdUploadSession.errorCode = 500;
      strncpy(sdUploadSession.errorMsg, "Failed to start SD writer task", sizeof(sdUploadSession.errorMsg) - 1);
      sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
      return;
    }

    sdUploadSession.taskStarted = true;
    if (!oledUpload.batchManaged && strncmp(sdUploadSession.finalPath, "/songs/", 7) == 0) {
      updateOledUploadProgress(sdUploadSession.finalPath, 1, 1, 0, total, 0, total, false);
    }
  }

  if (len == 0 || !sdUploadSession.active || sdUploadSession.owner != req || sdUploadSession.failed || sdUploadSession.aborted) {
    return;
  }

  // Copy incoming TCP chunk into 512 KB PSRAM ring buffer (returns immediately)
  size_t off = 0;
  unsigned long stallStart = millis();
  while (off < len && !sdUploadSession.failed && !sdUploadSession.aborted) {
    size_t freeSpace = 0;
    size_t h = 0;
    portENTER_CRITICAL(&sdUploadSession.ringMux);
    freeSpace = SD_UP_RING_SIZE - sdUploadSession.used;
    h = sdUploadSession.head;
    portEXIT_CRITICAL(&sdUploadSession.ringMux);

    if (freeSpace == 0) {
      if (millis() - stallStart > 8000UL) {
        sdUploadSession.failed = true;
        sdUploadSession.errorCode = 504;
        strncpy(sdUploadSession.errorMsg, "SD write stalled", sizeof(sdUploadSession.errorMsg) - 1);
        sdUploadSession.errorMsg[sizeof(sdUploadSession.errorMsg) - 1] = '\0';
        break;
      }
      vTaskDelay(1);
      continue;
    }

    size_t chunk = (len - off < freeSpace) ? (len - off) : freeSpace;
    size_t firstPart = SD_UP_RING_SIZE - h;
    if (firstPart >= chunk) {
      memcpy(sdUploadSession.ringBuf + h, data + off, chunk);
    } else {
      memcpy(sdUploadSession.ringBuf + h, data + off, firstPart);
      memcpy(sdUploadSession.ringBuf, data + off + firstPart, chunk - firstPart);
    }

    portENTER_CRITICAL(&sdUploadSession.ringMux);
    sdUploadSession.head = (h + chunk) & (SD_UP_RING_SIZE - 1);
    sdUploadSession.used += chunk;
    bool shouldWake = (sdUploadSession.used >= SD_UP_DMA_CHUNK);
    portEXIT_CRITICAL(&sdUploadSession.ringMux);

    if (shouldWake && sdUploadSession.wakeSem) {
      xSemaphoreGive(sdUploadSession.wakeSem);
    }
    off += chunk;
    sdUploadSession.bytesReceived += chunk;
  }

  if (!oledUpload.batchManaged && strncmp(sdUploadSession.finalPath, "/songs/", 7) == 0) {
    static unsigned long lastUpOledTick = 0;
    unsigned long nowTick = millis();
    if (nowTick - lastUpOledTick >= 250UL) {
      lastUpOledTick = nowTick;
      updateOledUploadProgress(sdUploadSession.finalPath, 1, 1,
                               sdUploadSession.bytesReceived, sdUploadSession.expectedTotal,
                               sdUploadSession.bytesReceived, sdUploadSession.expectedTotal, false);
    }
  }
}

void finalizeSdRawUpload(AsyncWebServerRequest *req) {
  bool isOwner = false;
  portENTER_CRITICAL(&sdUploadSession.ringMux);
  if (sdUploadSession.active && sdUploadSession.owner == req) {
    sdUploadSession.owner = nullptr;  // Claim ownership so onDisconnect cannot race
    sdUploadSession.finished = true;
    isOwner = true;
  }
  portEXIT_CRITICAL(&sdUploadSession.ringMux);

  if (!isOwner) {
    req->send(503, "application/json", "{\"ok\":false,\"error\":\"Another SD upload in progress\"}");
    return;
  }

  bool writerExited = true;
  if (sdUploadSession.taskStarted) {
    if (sdUploadSession.wakeSem) xSemaphoreGive(sdUploadSession.wakeSem);
    if (sdUploadSession.doneSem && xSemaphoreTake(sdUploadSession.doneSem, pdMS_TO_TICKS(10000)) == pdTRUE) {
      sdUploadSession.taskStarted = false;
    } else {
      writerExited = false;
    }
  }

  // If writer task did not exit in time, hand cleanup to loop() — never release session early
  if (!writerExited) {
    sdUploadSession.aborted = true;
    sdUploadSession.cleanupPending = true;
    if (sdUploadSession.wakeSem) xSemaphoreGive(sdUploadSession.wakeSem);
    clearOledUploadProgress();
    req->send(504, "application/json", "{\"ok\":false,\"error\":\"SD write timed out\"}");
    return;
  }

  bool ok = !sdUploadSession.failed && !sdUploadSession.aborted;
  int errCode = sdUploadSession.errorCode;
  String errMsg = sdUploadSession.errorMsg;
  String finalPath = sdUploadSession.finalPath;
  String tmpPath = sdUploadSession.tmpPath;
  size_t bytes = sdUploadSession.bytesWritten;

  if (ok && sdUploadSession.expectedTotal > 0 && bytes != sdUploadSession.expectedTotal) {
    ok = false;
    errCode = 400;
    errMsg = "Incomplete upload received";
  }

  if (ok && isPathOrPrefixStreaming(finalPath.c_str(), false)) {
    ok = false;
    errCode = 409;
    errMsg = "File is currently being played";
  }

  if (ok && xSemaphoreTake(sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
    size_t oldSz = 0;
    if (SD_MMC.exists(finalPath.c_str())) {
      File oldF = SD_MMC.open(finalPath.c_str(), FILE_READ);
      if (oldF) {
        oldSz = oldF.size();
        oldF.close();
      }
      if (!SD_MMC.remove(finalPath.c_str())) {
        ok = false;
        errCode = 500;
        errMsg = "Could not replace existing file on SD";
      }
    }
    if (ok && !SD_MMC.rename(tmpPath.c_str(), finalPath.c_str())) {
      ok = false;
      errCode = 500;
      errMsg = "Failed to finalize .part file rename";
    }
    if (ok) {
      portENTER_CRITICAL(&sdStatMux);
      if (sdUsedBytesCached >= oldSz) sdUsedBytesCached -= oldSz;
      sdUsedBytesCached += bytes;
      if (sdTotalBytesCached > 0 && sdUsedBytesCached > sdTotalBytesCached) {
        sdUsedBytesCached = sdTotalBytesCached;
      }
      portEXIT_CRITICAL(&sdStatMux);
    }
    xSemaphoreGive(sdMutex);
  }

  if (!ok && !tmpPath.isEmpty() && xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
    if (SD_MMC.exists(tmpPath.c_str())) SD_MMC.remove(tmpPath.c_str());
    xSemaphoreGive(sdMutex);
  }

  portENTER_CRITICAL(&sdUploadSession.ringMux);
  sdUploadSession.active = false;
  sdUploadSession.owner = nullptr;
  portEXIT_CRITICAL(&sdUploadSession.ringMux);

  JsonDocument out(&psramAllocator);
  out["ok"] = ok;
  if (ok) {
    Serial.printf("[SD-UP] OK -> %s (%u B)\n", finalPath.c_str(), (unsigned)bytes);
    if (finalPath == SD_SETTINGS_PATH) {
      loadPlayerSettingsFromSd();
    }
    notifyStorage();
    if (!oledUpload.batchManaged && finalPath.startsWith("/songs/")) {
      clearOledUploadProgress();
      oledPostAlert("UPLOAD COMPLETE", "Saved to SD card",
                    String(finalPath.substring(finalPath.lastIndexOf('/') + 1)).substring(0, 21).c_str(),
                    "", 2500, false);
    }
    out["path"] = finalPath;
    out["bytes"] = (uint32_t)bytes;
  } else {
    Serial.printf("[SD-UP] FAIL (%d) %s -> %s\n", errCode, finalPath.c_str(), errMsg.c_str());
    clearOledUploadProgress();
    oledPostAlert("! UPLOAD FAILED !",
                  errMsg.substring(0, 21).c_str(),
                  String(finalPath.substring(finalPath.lastIndexOf('/') + 1)).substring(0, 21).c_str(),
                  "", 4000, true);
    out["error"] = errMsg.isEmpty() ? "SD upload failed" : errMsg;
  }

  AsyncResponseStream *res = req->beginResponseStream("application/json");
  res->setCode(ok ? 200 : (errCode >= 400 ? errCode : 500));
  res->addHeader("Cache-Control", "no-store");
  serializeJson(out, *res);
  req->send(res);
}

// --- Flash Multipart Upload (/api/fs/upload) ---
void abortFsFileUploadIfOwner(AsyncWebServerRequest *req) {
  if (!fsMutex) return;
  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
    if (fsUploadSession.active && fsUploadSession.owner == req) {
      if (fsUploadSession.file) fsUploadSession.file.close();
      fsUploadSession.active = false;
      fsUploadSession.owner = nullptr;
    }
    xSemaphoreGive(fsMutex);
  }
}

void handleFsFileUploadChunk(AsyncWebServerRequest *req, const String &filename,
                             size_t index, uint8_t *data, size_t len, bool final) {
  if (!fsMutex) return;

  if (index == 0) {
    if (!isUploadRequestAuthorized(req)) return;
    if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) != pdTRUE) return;
    if (fsUploadSession.active) {
      xSemaphoreGive(fsMutex);
      return;
    }

    fsUploadSession.active = true;
    fsUploadSession.owner = req;
    fsUploadSession.bytesWritten = 0;
    fsUploadSession.ok = false;
    fsUploadSession.path[0] = '\0';
    fsUploadSession.errorMsg[0] = '\0';

    req->onDisconnect([req]() {
      abortFsFileUploadIfOwner(req);
    });

    String cleanPath = sanitizeFlashUploadPath(filename);
    if (!hubFS) {
      strncpy(fsUploadSession.errorMsg, "Flash FS not mounted", sizeof(fsUploadSession.errorMsg) - 1);
      fsUploadSession.errorMsg[sizeof(fsUploadSession.errorMsg) - 1] = '\0';
    } else if (cleanPath.isEmpty()) {
      strncpy(fsUploadSession.errorMsg, "Invalid filename", sizeof(fsUploadSession.errorMsg) - 1);
      fsUploadSession.errorMsg[sizeof(fsUploadSession.errorMsg) - 1] = '\0';
    } else {
      strncpy(fsUploadSession.path, cleanPath.c_str(), sizeof(fsUploadSession.path) - 1);
      fsUploadSession.path[sizeof(fsUploadSession.path) - 1] = '\0';
      if (hubFS->exists(fsUploadSession.path)) hubFS->remove(fsUploadSession.path);
      fsUploadSession.file = hubFS->open(fsUploadSession.path, "w");
      if (!fsUploadSession.file) {
        strncpy(fsUploadSession.errorMsg, "Failed to create file in flash", sizeof(fsUploadSession.errorMsg) - 1);
        fsUploadSession.errorMsg[sizeof(fsUploadSession.errorMsg) - 1] = '\0';
      } else {
        fsUploadSession.ok = true;
      }
    }
    xSemaphoreGive(fsMutex);
  }

  if (len > 0) {
    if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      if (fsUploadSession.active && fsUploadSession.owner == req && fsUploadSession.ok && fsUploadSession.file) {
        size_t written = fsUploadSession.file.write(data, len);
        fsUploadSession.bytesWritten += written;
        if (written > 0) recordUploadBytes(written);
        if (written != len) {
          fsUploadSession.ok = false;
          strncpy(fsUploadSession.errorMsg, "Flash write failed (storage full)", sizeof(fsUploadSession.errorMsg) - 1);
          fsUploadSession.errorMsg[sizeof(fsUploadSession.errorMsg) - 1] = '\0';
        }
      }
      xSemaphoreGive(fsMutex);
    }
  }

  if (final) {
    if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      if (fsUploadSession.active && fsUploadSession.owner == req) {
        if (fsUploadSession.file) {
          fsUploadSession.file.flush();
          fsUploadSession.file.close();
        }
        clearPsramCacheLocked();
        Serial.printf("[FLASH-UP] %s -> %s (%u B)\n",
                      fsUploadSession.ok ? "OK" : "FAIL",
                      fsUploadSession.path,
                      (unsigned)fsUploadSession.bytesWritten);
      }
      xSemaphoreGive(fsMutex);
    }
  }
}

// --- Flash Streaming Upload (/api/config) ---
void abortFlashStreamIfOwner(AsyncWebServerRequest *req) {
  if (!fsMutex) return;
  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
    if (flashUploadSession.active && flashUploadSession.owner == req) {
      if (flashUploadSession.file) flashUploadSession.file.close();
      if (hubFS && flashUploadSession.tmpPath && hubFS->exists(flashUploadSession.tmpPath)) {
        hubFS->remove(flashUploadSession.tmpPath);
      }
      flashUploadSession.active = false;
      flashUploadSession.owner = nullptr;
    }
    xSemaphoreGive(fsMutex);
  }
}

void handleFlashStreamBody(AsyncWebServerRequest *req, uint8_t *data, size_t len,
                           size_t index, size_t total) {
  if (!fsMutex) return;
  if (index == 0) {
    if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(500)) != pdTRUE) return;
    if (flashUploadSession.active) {
      xSemaphoreGive(fsMutex);
      return;
    }

    flashUploadSession.active = true;
    flashUploadSession.owner = req;
    flashUploadSession.tmpPath = CONFIG_TMP_PATH;
    flashUploadSession.finalPath = CONFIG_PATH;
    flashUploadSession.maxBytes = MAX_CONFIG_BYTES;
    flashUploadSession.bytesWritten = 0;
    flashUploadSession.failed = false;
    flashUploadSession.errorCode = 200;
    flashUploadSession.errorMsg[0] = '\0';
    flashUploadSession.firstNonWs = 0;
    flashUploadSession.lastNonWs = 0;

    req->onDisconnect([req]() {
      abortFlashStreamIfOwner(req);
    });

    if (!hubFS) {
      flashUploadSession.failed = true;
      flashUploadSession.errorCode = 500;
      strncpy(flashUploadSession.errorMsg, "Flash FS not mounted", sizeof(flashUploadSession.errorMsg) - 1);
      flashUploadSession.errorMsg[sizeof(flashUploadSession.errorMsg) - 1] = '\0';
    } else if (total == 0 || total > MAX_CONFIG_BYTES) {
      flashUploadSession.failed = true;
      flashUploadSession.errorCode = 413;
      strncpy(flashUploadSession.errorMsg, "Payload exceeds limit", sizeof(flashUploadSession.errorMsg) - 1);
      flashUploadSession.errorMsg[sizeof(flashUploadSession.errorMsg) - 1] = '\0';
    } else {
      if (hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
      flashUploadSession.file = hubFS->open(CONFIG_TMP_PATH, "w");
      if (!flashUploadSession.file) {
        flashUploadSession.failed = true;
        flashUploadSession.errorCode = 500;
        strncpy(flashUploadSession.errorMsg, "Failed to open flash file", sizeof(flashUploadSession.errorMsg) - 1);
        flashUploadSession.errorMsg[sizeof(flashUploadSession.errorMsg) - 1] = '\0';
      }
    }
    xSemaphoreGive(fsMutex);
  }

  if (len == 0) return;

  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(500)) != pdTRUE) return;
  if (flashUploadSession.active && flashUploadSession.owner == req && !flashUploadSession.failed) {
    if (flashUploadSession.bytesWritten + len > flashUploadSession.maxBytes) {
      flashUploadSession.failed = true;
      flashUploadSession.errorCode = 413;
      strncpy(flashUploadSession.errorMsg, "Payload exceeds limit", sizeof(flashUploadSession.errorMsg) - 1);
      flashUploadSession.errorMsg[sizeof(flashUploadSession.errorMsg) - 1] = '\0';
    } else {
      for (size_t i = 0; i < len; i++) {
        char c = (char)data[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
          if (flashUploadSession.firstNonWs == 0) flashUploadSession.firstNonWs = c;
          flashUploadSession.lastNonWs = c;
        }
      }
      size_t written = flashUploadSession.file.write(data, len);
      flashUploadSession.bytesWritten += written;
      if (written > 0) recordUploadBytes(written);
      if (written != len) {
        flashUploadSession.failed = true;
        flashUploadSession.errorCode = 507;
        strncpy(flashUploadSession.errorMsg, "Flash storage full", sizeof(flashUploadSession.errorMsg) - 1);
        flashUploadSession.errorMsg[sizeof(flashUploadSession.errorMsg) - 1] = '\0';
      }
    }
  }
  xSemaphoreGive(fsMutex);
}

void finalizeFlashStreamUpload(AsyncWebServerRequest *req) {
  if (!fsMutex || !hubFS) {
    req->send(500, "application/json", "{\"ok\":false,\"error\":\"Storage unavailable\"}");
    return;
  }
  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1500)) != pdTRUE) {
    req->send(503, "application/json", "{\"ok\":false,\"error\":\"Storage busy\"}");
    return;
  }
  if (!flashUploadSession.active || flashUploadSession.owner != req) {
    xSemaphoreGive(fsMutex);
    req->send(503, "application/json", "{\"ok\":false,\"error\":\"Another save in progress\"}");
    return;
  }

  if (flashUploadSession.file) {
    flashUploadSession.file.flush();
    flashUploadSession.file.close();
  }

  bool ok = !flashUploadSession.failed && flashUploadSession.bytesWritten > 0;
  int errCode = flashUploadSession.errorCode;
  String errMsg = flashUploadSession.errorMsg;
  bool needAdminVerifyFlag = false;
  bool grantConfigSession = false;
  String verifiedAdminName = UPLOAD_DEFAULT_ADMIN_USER;

  if (ok && !isConfigAccessAuthorized(req)) {
    ok = false;
    errCode = 401;
    errMsg = "Login required";
  }
  if (ok && !(flashUploadSession.firstNonWs == '{' && flashUploadSession.lastNonWs == '}')) {
    ok = false;
    errCode = 400;
    errMsg = "Malformed JSON payload";
  }

  if (ok) {
    JsonDocument oldDoc(&psramAllocator);
    JsonDocument newDoc(&psramAllocator);

    if (hubFS->exists(CONFIG_PATH)) {
      File of = hubFS->open(CONFIG_PATH, "r");
      if (of) {
        deserializeJson(oldDoc, of);
        of.close();
      }
    }

    File nf = hubFS->open(CONFIG_TMP_PATH, "r");
    DeserializationError derr = nf ? deserializeJson(newDoc, nf) : DeserializationError::EmptyInput;
    if (nf) nf.close();

    if (derr || !newDoc.is<JsonObject>()) {
      ok = false;
      errCode = 400;
      errMsg = "Invalid configuration JSON";
    } else {
      bool isImport = req->hasHeader("X-Import-Backup") && req->getHeader("X-Import-Backup")->value() == "1";

      // 1. Preserve existing users/policy if omitted on normal saves (prevents wipe/auth bypass)
      bool hasOldUsers = oldDoc["admin"]["users"].is<JsonArray>();
      JsonArray oldUsers = hasOldUsers ? oldDoc["admin"]["users"].as<JsonArray>() : JsonArray();

      if (!isImport) {
        if (hasOldUsers && !newDoc["admin"]["users"].is<JsonArray>()) {
          newDoc["admin"]["users"].set(oldUsers);
        }
        if (oldDoc["admin"]["policy"].is<JsonObject>() && !newDoc["admin"]["policy"].is<JsonObject>()) {
          newDoc["admin"]["policy"].set(oldDoc["admin"]["policy"].as<JsonObjectConst>());
        }
      }

      // Reconcile users: preserve existing passHash, hash any new plaintext password, never store plaintext
      if (newDoc["admin"]["users"].is<JsonArray>()) {
        JsonArray newUsers = newDoc["admin"]["users"].as<JsonArray>();
        int adminCount = 0;

        for (JsonObject nu : newUsers) {
          String uname = String(nu["username"] | "");
          uname.trim();
          if (uname.isEmpty()) continue;
          nu["username"] = uname;

          String role = String(nu["role"] | "standard");
          role.trim();
          role.toLowerCase();
          if (role != "admin") role = "standard";
          nu["role"] = role;
          if (role == "admin") adminCount++;

          const char *inHash = nu["passHash"] | "";
          const char *inPass = nu["password"] | "";

          if (inPass[0] != '\0') {
            char hBuf[70];
            hubHashS256(uname, String(inPass), hBuf);
            nu["passHash"] = (const char *)hBuf;
          } else if (inHash[0] == '\0') {
            // Copy stored passHash from old config (or default esp/456456 if first save)
            bool copied = false;
            if (hasOldUsers) {
              for (JsonObject ou : oldUsers) {
                if (strcasecmp(ou["username"] | "", uname.c_str()) == 0) {
                  const char *oh = ou["passHash"] | "";
                  if (oh[0] != '\0') {
                    nu["passHash"] = oh;
                    copied = true;
                  }
                  break;
                }
              }
            }
            if (!copied && strcasecmp(uname.c_str(), UPLOAD_DEFAULT_ADMIN_USER) == 0) {
              char defH[70];
              hubHashS256(UPLOAD_DEFAULT_ADMIN_USER, UPLOAD_DEFAULT_ADMIN_PASS, defH);
              nu["passHash"] = (const char *)defH;
            }
          }
          nu.remove("password");
        }

        if (adminCount < 1) {
          ok = false;
          errCode = 400;
          errMsg = "At least one Admin account is required";
        }
      }

      // 2. Semantic diff for Users, Verification/Login Policy, or Import Backup (key-order safe)
      if (ok) {
        bool usersChanged = false;
        bool hasNewUsers = newDoc["admin"]["users"].is<JsonArray>();
        if (hasNewUsers) {
          JsonArray newUsers = newDoc["admin"]["users"].as<JsonArray>();
          if (!hasOldUsers) {
            if (newUsers.size() != 1 || strcasecmp(newUsers[0]["username"] | "", UPLOAD_DEFAULT_ADMIN_USER) != 0 || !isAdminRoleEntry(newUsers[0])) {
              usersChanged = true;
            }
          } else if (oldUsers.size() != newUsers.size()) {
            usersChanged = true;
          } else {
            for (size_t i = 0; i < newUsers.size(); i++) {
              JsonObject ou = oldUsers[i];
              JsonObject nu = newUsers[i];
              if (strcasecmp(ou["username"] | "", nu["username"] | "") != 0 || isAdminRoleEntry(ou) != isAdminRoleEntry(nu) || strcmp(ou["passHash"] | "", nu["passHash"] | "") != 0) {
                usersChanged = true;
                break;
              }
            }
          }
        } else if (hasOldUsers) {
          usersChanged = true;
        }

        bool policyChanged = false;
        if (newDoc["admin"]["policy"].is<JsonObject>()) {
          JsonObject np = newDoc["admin"]["policy"].as<JsonObject>();
          bool oldReqP = oldDoc["admin"]["policy"]["requireLoginPlayer"] | false;
          bool oldReqC = oldDoc["admin"]["policy"]["requireLoginConfig"] | false;
          uint32_t oldToP = oldDoc["admin"]["policy"]["playerSessionTimeoutMin"] | 60;
          uint32_t oldToC = oldDoc["admin"]["policy"]["configSessionTimeoutMin"] | 60;
          const char *oldVp = oldDoc["admin"]["policy"]["userVerificationPlayer"] | "standard";
          const char *oldVc = oldDoc["admin"]["policy"]["userVerificationConfig"] | "admin";
          uint8_t oldMax = (uint8_t)(oldDoc["admin"]["policy"]["maxLoginAttempts"] | 5);
          uint16_t oldLock = (uint16_t)(oldDoc["admin"]["policy"]["lockoutMin"] | 10);

          if ((np["requireLoginPlayer"] | false) != oldReqP || (np["requireLoginConfig"] | false) != oldReqC || (uint32_t)(np["playerSessionTimeoutMin"] | 60) != oldToP || (uint32_t)(np["configSessionTimeoutMin"] | 60) != oldToC || strcasecmp(np["userVerificationPlayer"] | "standard", oldVp) != 0 || strcasecmp(np["userVerificationConfig"] | "admin", oldVc) != 0 || (uint8_t)(np["maxLoginAttempts"] | 5) != oldMax || (uint16_t)(np["lockoutMin"] | 10) != oldLock) {
            policyChanged = true;
          }
        } else if (oldDoc["admin"]["policy"].is<JsonObject>()) {
          policyChanged = true;
        }

        if (isImport || usersChanged || policyChanged) {
          // Keep token valid during backup import so SD folders/playlists/access can be restored right after;
          // config.html revokes it via /api/auth/verify-end when finished.
          if (!isAdminVerifyAuthorized(req, !isImport, &verifiedAdminName)) {
            ok = false;
            errCode = 403;
            errMsg = "Admin verification required";
            needAdminVerifyFlag = true;
          } else {
            bool newReqCfg = newDoc["admin"]["policy"]["requireLoginConfig"] | false;
            if (newReqCfg && !checkSessionForScope(req, SCOPE_CONFIG)) {
              grantConfigSession = true;
            }
          }
        }
      }

      // 3. Write sanitized/merged JSON to CONFIG_TMP_PATH, commit atomically, THEN sync runtime
      if (ok) {
        File wf = hubFS->open(CONFIG_TMP_PATH, "w");
        if (!wf) {
          ok = false;
          errCode = 500;
          errMsg = "Failed to finalize flash config";
        } else {
          size_t n = serializeJson(newDoc, wf);
          wf.flush();
          wf.close();
          if (n == 0) {
            ok = false;
            errCode = 500;
            errMsg = "Failed to write flash config";
          } else {
            if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
            if (!hubFS->rename(CONFIG_TMP_PATH, CONFIG_PATH)) {
              ok = false;
              errCode = 500;
              errMsg = "Atomic file commit failed";
            } else {
              syncRuntimeFromConfigFile(CONFIG_PATH);
            }
          }
        }
      }
    }
  }

  if (!ok && hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);

  flashUploadSession.active = false;
  flashUploadSession.owner = nullptr;
  xSemaphoreGive(fsMutex);

  if (!ok) {
    JsonDocument d(&psramAllocator);
    d["ok"] = false;
    d["error"] = errMsg.isEmpty() ? "Save failed" : errMsg;
    if (needAdminVerifyFlag) d["needAdminVerify"] = true;
    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->setCode(errCode >= 400 ? errCode : 500);
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
    return;
  }

  notifyStorage();
  AsyncWebServerResponse *res = req->beginResponse(200, "application/json", "{\"ok\":true}");
  res->addHeader("Cache-Control", "no-store");
  if (grantConfigSession) {
    char cfgTok[65];
    if (createAuthSession(SCOPE_CONFIG, verifiedAdminName, true, cfgTok)) {
      String ck = String("mp_cfg_tok=") + cfgTok + "; Path=/; SameSite=Lax";
      res->addHeader("Set-Cookie", ck);
    }
  }
  req->send(res);
}

// Small JSON body collector (uses malloc/free consistently with ESPAsyncWebServer::_tempObject)
void freeSmallJsonBody(AsyncWebServerRequest *req) {
  if (req && req->_tempObject) {
    free(req->_tempObject);
    req->_tempObject = nullptr;
  }
}

void handleSmallJsonBody(AsyncWebServerRequest *req, uint8_t *data, size_t len,
                         size_t index, size_t total) {
  if (index == 0) {
    SmallJsonBody *buf = static_cast<SmallJsonBody *>(malloc(sizeof(SmallJsonBody)));
    if (buf) {
      buf->len = 0;
      buf->overflow = (total > MAX_SMALL_JSON_BYTES);
      buf->data[0] = '\0';
    }
    req->_tempObject = buf;
    req->onDisconnect([req]() {
      freeSmallJsonBody(req);
    });
  }
  SmallJsonBody *buf = static_cast<SmallJsonBody *>(req->_tempObject);
  if (!buf || buf->overflow) return;
  if (buf->len + len > MAX_SMALL_JSON_BYTES) {
    buf->overflow = true;
    return;
  }
  memcpy(buf->data + buf->len, data, len);
  buf->len += len;
  buf->data[buf->len] = '\0';
}

// Always consumes & frees req->_tempObject cleanly
bool parseAndFreeSmallJson(AsyncWebServerRequest *req, JsonDocument &doc) {
  SmallJsonBody *buf = static_cast<SmallJsonBody *>(req->_tempObject);
  req->_tempObject = nullptr;
  if (!buf) return false;
  bool ok = (!buf->overflow && buf->len > 0 && !deserializeJson(doc, buf->data));
  free(buf);
  return ok;
}

// ============================================================================
// 17. PSRAM-CACHED STATIC WEB FILE SERVING (SPIFFS / FFat)
// ============================================================================
bool getOrLoadPsramAssetSlot(const char *path, int &outSlot, size_t &outLen,
                             bool &outIsGzip, uint32_t &outGen) {
  if (!hasPsram || !hubFS || !fsMutex) return false;
  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(500)) != pdTRUE) return false;

  for (size_t i = 0; i < MAX_PSRAM_CACHE_ENTRIES; i++) {
    if (psramCache[i].valid && strcmp(psramCache[i].path, path) == 0) {
      outSlot = (int)i;
      outLen = psramCache[i].len;
      outIsGzip = psramCache[i].isGzip;
      outGen = psramCacheGen;
      xSemaphoreGive(fsMutex);
      return true;
    }
  }

  int freeSlot = -1;
  for (size_t i = 0; i < MAX_PSRAM_CACHE_ENTRIES; i++) {
    if (!psramCache[i].valid) {
      freeSlot = (int)i;
      break;
    }
  }
  if (freeSlot < 0) {
    xSemaphoreGive(fsMutex);
    return false;
  }

  char gzPath[56];
  snprintf(gzPath, sizeof(gzPath), "%s.gz", path);

  const char *actualPath = nullptr;
  bool isGz = false;
  if (hubFS->exists(gzPath)) {
    actualPath = gzPath;
    isGz = true;
  } else if (hubFS->exists(path)) {
    actualPath = path;
    isGz = false;
  } else {
    xSemaphoreGive(fsMutex);
    return false;
  }

  File f = hubFS->open(actualPath, "r");
  if (!f) {
    xSemaphoreGive(fsMutex);
    return false;
  }

  size_t sz = f.size();
  if (sz == 0 || sz > MAX_PSRAM_CACHE_FILE_BYTES || ESP.getFreePsram() < (sz + 262144UL)) {
    f.close();
    xSemaphoreGive(fsMutex);
    return false;
  }

  uint8_t *buf = static_cast<uint8_t *>(heap_caps_malloc(sz, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  if (!buf) {
    f.close();
    xSemaphoreGive(fsMutex);
    return false;
  }

  size_t readBytes = f.read(buf, sz);
  f.close();
  if (readBytes != sz) {
    free(buf);
    xSemaphoreGive(fsMutex);
    return false;
  }

  strncpy(psramCache[freeSlot].path, path, sizeof(psramCache[freeSlot].path) - 1);
  psramCache[freeSlot].path[sizeof(psramCache[freeSlot].path) - 1] = '\0';
  psramCache[freeSlot].data = buf;
  psramCache[freeSlot].len = sz;
  psramCache[freeSlot].isGzip = isGz;
  psramCache[freeSlot].valid = true;
  psramCacheTotalBytes += sz;

  outSlot = freeSlot;
  outLen = sz;
  outIsGzip = isGz;
  outGen = psramCacheGen;
  xSemaphoreGive(fsMutex);

  Serial.printf("[PSRAM] Cached %s (%u B, gzip=%d)\n", actualPath, (unsigned)sz, isGz ? 1 : 0);
  return true;
}

void sendWebFile(AsyncWebServerRequest *req, const char *path,
                 const char *contentType, bool cacheStatic = false) {
  if (!hubFS) {
    req->send(500, "text/plain", "Flash filesystem not mounted");
    return;
  }
  if (ESP.getFreeHeap() < MIN_FREE_HEAP_FOR_FILES) {
    req->send(503, "text/plain", "Low memory - retry shortly");
    return;
  }

  // Fast path: serve from 8 MB OPI PSRAM cache (generation-guarded against UAF)
  if (hasPsram) {
    int slot = -1;
    size_t len = 0;
    bool isGzip = false;
    uint32_t gen = 0;
    if (getOrLoadPsramAssetSlot(path, slot, len, isGzip, gen)) {
      AsyncWebServerResponse *res = req->beginChunkedResponse(
        contentType,
        [slot, len, gen](uint8_t *buffer, size_t maxLen, size_t index) -> size_t {
          if (index >= len) return 0;
          if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(20)) != pdTRUE) return RESPONSE_TRY_AGAIN;
          if (gen != psramCacheGen || !psramCache[slot].valid || !psramCache[slot].data) {
            xSemaphoreGive(fsMutex);
            return 0;  // Cache invalidated mid-stream — abort safely
          }
          size_t toCopy = len - index;
          if (toCopy > maxLen) toCopy = maxLen;
          memcpy(buffer, psramCache[slot].data + index, toCopy);
          xSemaphoreGive(fsMutex);
          recordDownloadBytes(toCopy);
          return toCopy;
        });
      if (isGzip) res->addHeader("Content-Encoding", "gzip");
      res->addHeader("Cache-Control", cacheStatic ? "public, max-age=86400" : "no-store");
      req->send(res);
      return;
    }
  }

  // Fallback: direct from flash (guarded by fsMutex during open)
  char gzPath[56];
  snprintf(gzPath, sizeof(gzPath), "%s.gz", path);

  AsyncWebServerResponse *flashRes = nullptr;
  if (fsMutex && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
    if (hubFS->exists(gzPath) || hubFS->exists(path)) {
      flashRes = req->beginResponse(*hubFS, String(path), contentType, false);
    }
    xSemaphoreGive(fsMutex);
  } else {
    req->send(503, "text/plain", "Flash storage busy");
    return;
  }

  if (flashRes) {
    flashRes->addHeader("Cache-Control", cacheStatic ? "public, max-age=86400" : "no-store");
    req->send(flashRes);
    return;
  }

  // Auto-open built-in /upload page when player.html.gz hasn't been uploaded yet
  if (strcmp(path, "/player.html") == 0) {
    Serial.println("[HTTP] /player.html(.gz) missing -> redirecting to /upload");
    req->redirect("/upload");
    return;
  }

  req->send(404, "text/plain", "UI asset not found in flash (open /upload to add data/ files)");
}

void sendStoredFlashJson(AsyncWebServerRequest *req, const char *path, const char *emptyFallback) {
  if (!hubFS || !fsMutex) {
    req->send(500, "application/json", "{\"error\":\"Flash FS not mounted\"}");
    return;
  }
  if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) != pdTRUE) {
    req->send(503, "application/json", "{\"error\":\"Flash storage busy\"}");
    return;
  }

  bool found = hubFS->exists(path);
  if (!found) {
    xSemaphoreGive(fsMutex);
    AsyncWebServerResponse *res = req->beginResponse(200, "application/json", emptyFallback);
    res->addHeader("Cache-Control", "no-store");
    req->send(res);
    return;
  }

  File f = hubFS->open(path, "r");
  if (!f) {
    xSemaphoreGive(fsMutex);
    AsyncWebServerResponse *res = req->beginResponse(200, "application/json", emptyFallback);
    res->addHeader("Cache-Control", "no-store");
    req->send(res);
    return;
  }

  AsyncResponseStream *res = req->beginResponseStream("application/json");
  res->addHeader("Cache-Control", "no-store");
  uint8_t buf[512];
  while (f.available()) {
    size_t n = f.read(buf, sizeof(buf));
    if (n == 0) break;
    res->write(buf, n);
  }
  f.close();
  xSemaphoreGive(fsMutex);
  req->send(res);
}

// ============================================================================
// 18. WEBSOCKET LIVE TELEMETRY (CLIENTS, SPEEDS, RAM, PSRAM, SD USAGE)
// ============================================================================
void onWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
               AwsEventType type, void *arg, uint8_t *data, size_t len) {
  (void)srv;
  (void)arg;
  (void)data;
  (void)len;
  if (type == WS_EVT_CONNECT) {
    Serial.printf("[WS] Client #%u connected (%s) | Total: %u\n",
                  (unsigned)client->id(),
                  client->remoteIP().toString().c_str(),
                  (unsigned)ws.count());
    oledForceRedraw = true;
  } else if (type == WS_EVT_DISCONNECT) {
    Serial.printf("[WS] Client #%u disconnected | Total: %u\n",
                  (unsigned)client->id(),
                  (unsigned)ws.count());
    oledForceRedraw = true;
  }
}

void buildTelemetryJson(JsonDocument &d) {
  bool connected = (WiFi.status() == WL_CONNECTED);
  uint32_t totalHeap, usedHeap, minFreeHeap, psramTotal, psramUsed;
  readCachedMemory(totalHeap, usedHeap, minFreeHeap, psramTotal, psramUsed);
  uint64_t sdTot = 0, sdUsed = 0;
  readCachedSdStats(sdTot, sdUsed);

  int rssi = connected ? WiFi.RSSI() : -100;
  int sigPct = !connected ? 0 : (rssi <= -100 ? 0 : (rssi >= -50 ? 100 : 2 * (rssi + 100)));

  // Network & System (exact keys expected by config.html)
  d["wifiConnected"] = connected;
  d["wifiOk"] = connected;
  d["ssid"] = connected ? WiFi.SSID() : "Not Connected";
  d["ip"] = connected ? WiFi.localIP().toString() : "0.0.0.0";
  d["mac"] = WiFi.macAddress();
  d["rssi"] = rssi;
  d["signalPct"] = sigPct;
  d["mdns"] = netCfg.mdnsHost + ".local";
  d["mdnsEnabled"] = netCfg.mdnsEnabled;
  d["apSsid"] = netCfg.apName;
  d["apIp"] = "192.168.4.1";
  d["apTimeout"] = netCfg.apTimeout;
  d["wifiMode"] = "STA_AP_FALLBACK";
  d["ipMode"] = netCfg.dhcp ? "dhcp" : "static";

  // CPU, Uptime & Hardware Info
  d["cpuTemp"] = roundf(temperatureRead() * 10.0f) / 10.0f;
  d["cpuFreqMhz"] = ESP.getCpuFreqMHz();
  d["uptime"] = (uint32_t)(esp_timer_get_time() / 1000000ULL);  // MUST be numeric seconds!
  d["uptimeSec"] = (uint32_t)(esp_timer_get_time() / 1000000ULL);
  d["resetReason"] = getResetReasonStr();
  d["epoch"] = (uint32_t)time(nullptr);
  d["chip"] = ESP.getChipModel();
  d["firmware"] = "MPlayer v2.0";
  char flashStr[16];
  snprintf(flashStr, sizeof(flashStr), "%lu MB", (unsigned long)(ESP.getFlashChipSize() / 1048576UL));
  d["flashSize"] = flashStr;
  d["sdk"] = ESP.getSdkVersion();

  // Throughput
  d["downloadKbps"] = roundf((currentDownloadBps / 1024.0f) * 10.0f) / 10.0f;
  d["uploadKbps"] = roundf((currentUploadBps / 1024.0f) * 10.0f) / 10.0f;

  // Memory & Storage in BYTES (config.html runs fmtBytes() on these)
  d["ramUsed"] = usedHeap;
  d["ramTotal"] = totalHeap;
  d["ramMinFree"] = minFreeHeap;
  d["psramUsed"] = psramUsed;
  d["psramTotal"] = psramTotal;
  d["spiffsUsed"] = fsUsedBytes();
  d["spiffsTotal"] = fsTotalBytes();
  d["sdMounted"] = sdReady;
  d["sdOk"] = sdReady;
  d["sdType"] = sdCardTypeStr;
  d["sdUsed"] = sdUsed;
  d["sdTotal"] = sdTot;

  // Connected Clients Table (expires entries idle > 180s)
  JsonArray cArr = d["clients"].to<JsonArray>();
  unsigned long now = millis();
  if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
    for (int i = 0; i < MAX_TRACKED_CLIENTS; i++) {
      if (!trackedClients[i].active) continue;
      if (now - trackedClients[i].lastSeenMs > 180000UL) {
        trackedClients[i].active = false;
        continue;
      }
      JsonObject c = cArr.add<JsonObject>();
      c["ip"] = trackedClients[i].ip;
      c["agent"] = trackedClients[i].agent;
      c["activity"] = trackedClients[i].activity;
      c["durationSec"] = (uint32_t)((now - trackedClients[i].firstSeenMs) / 1000UL);
    }
    xSemaphoreGive(asyncReqMutex);
  }
}

void serviceWebSocketTelemetry() {
  if (sdUploadSession.active || turboUploadActive || activeStreamCount > 0) return;
  unsigned long now = millis();
  if (now - lastWsBroadcastMs < 1000UL) return;
  lastWsBroadcastMs = now;

  ws.cleanupClients();
  if (ws.count() == 0 || portalActive) return;

  JsonDocument d(&psramAllocator);
  d["type"] = "telemetry";
  d["wsClients"] = (uint32_t)ws.count();
  d["activeStreams"] = (uint8_t)activeStreamCount;
  d["uploadBps"] = (uint32_t)currentUploadBps;
  d["downloadBps"] = (uint32_t)currentDownloadBps;
  d["uploadKbps"] = roundf((currentUploadBps / 1024.0f) * 10.0f) / 10.0f;
  d["downloadKbps"] = roundf((currentDownloadBps / 1024.0f) * 10.0f) / 10.0f;
  uint32_t heapTot, heapUsed, heapMin, psrTot, psrUsed;
  readCachedMemory(heapTot, heapUsed, heapMin, psrTot, psrUsed);
  (void)heapMin;
  uint64_t sdTot = 0, sdUsed = 0;
  readCachedSdStats(sdTot, sdUsed);

  d["ramUsedKb"] = heapUsed / 1024;
  d["ramTotalKb"] = heapTot / 1024;
  d["psramUsedKb"] = psrUsed / 1024;
  d["psramTotalKb"] = psrTot / 1024;
  d["sdOk"] = sdReady;
  d["sdUsedMb"] = roundf((sdUsed / 1048576.0f) * 10.0f) / 10.0f;
  d["sdTotalMb"] = roundf((sdTot / 1048576.0f) * 10.0f) / 10.0f;
  d["rssi"] = (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : 0;
  d["cpuTemp"] = roundf(temperatureRead() * 10.0f) / 10.0f;

  char outBuf[512];
  size_t n = serializeJson(d, outBuf, sizeof(outBuf));
  if (n > 0 && n < sizeof(outBuf)) {
    ws.textAll(outBuf, n);
  }
}

// ============================================================================
// 19. WEB SERVER ROUTES (REGISTERED ONCE — SAFE RELAUNCH ON RECONNECT)
// ============================================================================
void setupWebServer() {
  static bool routesRegistered = false;
  if (routesRegistered) {
    if (!webServerRunning) {
      server.begin();
      webServerRunning = true;
      Serial.println("[SERVER] Web server relaunched");
    }
    return;
  }
  routesRegistered = true;

  ws.onEvent(onWsEvent);
  server.addHandler(&ws);

  // CORS headers (supports GET, POST, DELETE, OPTIONS + X-Pin + Range)
  DefaultHeaders::Instance().addHeader("Access-Control-Allow-Origin", "*");
  DefaultHeaders::Instance().addHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  DefaultHeaders::Instance().addHeader("Access-Control-Allow-Headers",
                                       "Content-Type, Range, X-Pin, X-API-Key, X-Session-Token, X-Upload-Token, X-Auth-Token, X-Admin-Verify-Token, X-Import-Backup");
  DefaultHeaders::Instance().addHeader("Access-Control-Expose-Headers", "Content-Range, Accept-Ranges, Content-Length");

  // --- Health Check & Client Heartbeat ---
  server.on("/ping", ASYNC_GET, [](AsyncWebServerRequest *req) {
    String act = "";
    if (req->hasParam("act")) {
      act = req->getParam("act")->value();
      act.trim();
      if (act.length() > 19) act = act.substring(0, 19);
    }
    touchClientActivity(req, act.c_str());
    AsyncWebServerResponse *res = req->beginResponse(200, "text/plain", "pong");
    res->addHeader("Cache-Control", "no-store");
    req->send(res);
  });

  // ==========================================================================
  // A. BUILT-IN /upload FLASH FILE MANAGER & AUTH ROUTES
  // ==========================================================================
  server.on("/upload", ASYNC_GET, [](AsyncWebServerRequest *req) {
    size_t totalLen = sizeof(UPLOAD_HTML) - 1;
    AsyncWebServerResponse *res = req->beginChunkedResponse(
      "text/html",
      [totalLen](uint8_t *buffer, size_t maxLen, size_t index) -> size_t {
        if (index >= totalLen) return 0;
        size_t toCopy = totalLen - index;
        if (toCopy > maxLen) toCopy = maxLen;
        memcpy_P(buffer, UPLOAD_HTML + index, toCopy);
        return toCopy;
      });
    res->addHeader("Cache-Control", "no-store");
    req->send(res);
  });

  // ==========================================================================
  // UNIFIED AUTH, VERIFICATION, LOCKOUT & HARDWARE BOOT FORGET ROUTES
  // ==========================================================================
  server.on("/api/auth/status", ASYNC_GET, [](AsyncWebServerRequest *req) {
    String scopeStr = req->hasParam("scope") ? req->getParam("scope")->value() : "config";
    scopeStr.toLowerCase();
    AuthScope scope = (scopeStr == "player")   ? SCOPE_PLAYER
                      : (scopeStr == "upload") ? SCOPE_UPLOAD
                                               : SCOPE_CONFIG;

    bool reqLogin = (scope == SCOPE_UPLOAD)   ? true
                    : (scope == SCOPE_PLAYER) ? authPolicy.requireLoginPlayer
                                              : authPolicy.requireLoginConfig;
    bool reqAdmin = (scope == SCOPE_UPLOAD)   ? true
                    : (scope == SCOPE_PLAYER) ? authPolicy.playerRequireAdmin
                                              : authPolicy.configRequireAdmin;
    uint32_t timeoutMin = (scope == SCOPE_PLAYER) ? authPolicy.playerTimeoutMin
                                                  : authPolicy.configTimeoutMin;

    String authedUser;
    bool authedAdmin = false;
    bool authed = checkSessionForScope(req, scope, &authedUser, &authedAdmin);

    uint32_t lockRemSec = 0;
    bool permLock = false;
    bool locked = isAuthLockedNow(lockRemSec, permLock);

    JsonDocument d(&psramAllocator);
    d["requireLogin"] = reqLogin;
    d["requireLoginPlayer"] = authPolicy.requireLoginPlayer;
    d["requireLoginConfig"] = authPolicy.requireLoginConfig;
    d["requiredRole"] = reqAdmin ? "admin" : "standard";
    d["timeoutMin"] = timeoutMin;
    d["authenticated"] = authed;
    d["username"] = authed ? authedUser : "";
    d["role"] = authed ? (authedAdmin ? "admin" : "standard") : "";
    d["locked"] = locked;
    d["permanentLock"] = permLock;
    d["lockRemainingSec"] = lockRemSec;
    d["maxAttempts"] = authPolicy.maxAttempts;
    d["lockoutMin"] = authPolicy.lockoutMin;
    if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(150)) == pdTRUE) {
      d["failedAttempts"] = authFailedAttempts;
      d["remainingAttempts"] = (authPolicy.maxAttempts == 0)
                                 ? 99
                                 : ((authFailedAttempts >= authPolicy.maxAttempts) ? 0 : (authPolicy.maxAttempts - authFailedAttempts));
      xSemaphoreGive(asyncReqMutex);
    }

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
  });

  server.on("/api/auth/challenge", ASYNC_GET, [](AsyncWebServerRequest *req) {
    uint32_t lockRemSec = 0;
    bool permLock = false;
    bool locked = isAuthLockedNow(lockRemSec, permLock);

    JsonDocument d(&psramAllocator);
    d["locked"] = locked;
    d["permanentLock"] = permLock;
    d["lockRemainingSec"] = lockRemSec;
    d["maxAttempts"] = authPolicy.maxAttempts;
    d["lockoutMin"] = authPolicy.lockoutMin;

    if (!locked) {
      char nonce[33];
      if (issueAuthNonce(nonce)) {
        d["ok"] = true;
        d["nonce"] = (const char *)nonce;
      } else {
        d["ok"] = false;
        d["error"] = "Server busy";
      }
    } else {
      d["ok"] = false;
      d["error"] = permLock ? "Device locked. Fresh restart required." : "Device temporarily locked.";
    }

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
  });

  server.on(
    "/api/auth/login", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      JsonDocument in(&psramAllocator);
      if (!parseAndFreeSmallJson(req, in)) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid request\"}");
        return;
      }

      uint32_t lockRemSec = 0;
      bool permLock = false;
      if (isAuthLockedNow(lockRemSec, permLock)) {
        JsonDocument out(&psramAllocator);
        out["ok"] = false;
        out["locked"] = true;
        out["permanentLock"] = permLock;
        out["lockRemainingSec"] = lockRemSec;
        out["error"] = permLock ? "Maximum attempts reached. Fresh ESP restart required."
                                : "Too many failed attempts. Please wait for lockout timer.";
        AsyncResponseStream *res = req->beginResponseStream("application/json");
        res->setCode(423);
        res->addHeader("Cache-Control", "no-store");
        serializeJson(out, *res);
        req->send(res);
        return;
      }

      String user = String(in["username"] | "");
      String nonce = String(in["nonce"] | "");
      String proof = String(in["proof"] | "");
      String proofLegacy = String(in["proofLegacy"] | "");
      String scopeStr = String(in["scope"] | "config");
      user.trim();
      scopeStr.toLowerCase();

      AuthScope scope = (scopeStr == "player")   ? SCOPE_PLAYER
                        : (scopeStr == "upload") ? SCOPE_UPLOAD
                                                 : SCOPE_CONFIG;

      if (!consumeAuthNonce(nonce.c_str())) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Challenge expired. Please retry.\"}");
        return;
      }

      bool isAdmin = false;
      String canonicalUser;
      bool credOk = verifyUserChallengeProof(user, nonce.c_str(), proof.c_str(), proofLegacy.c_str(), isAdmin, canonicalUser);

      bool needAdmin = (scope == SCOPE_UPLOAD)   ? true
                       : (scope == SCOPE_PLAYER) ? authPolicy.playerRequireAdmin
                                                 : authPolicy.configRequireAdmin;

      JsonDocument out(&psramAllocator);
      int httpCode = 401;
      String setCookieHeader = "";

      if (credOk && (!needAdmin || isAdmin)) {
        if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
          authFailedAttempts = 0;
          authLockedPermanent = false;
          authLockUntilMs = 0;
          xSemaphoreGive(asyncReqMutex);
        }
        char tok[65];
        if (createAuthSession(scope, canonicalUser, isAdmin, tok)) {
          out["ok"] = true;
          out["token"] = (const char *)tok;
          out["username"] = canonicalUser;
          out["role"] = isAdmin ? "admin" : "standard";
          out["timeoutMin"] = (scope == SCOPE_PLAYER) ? authPolicy.playerTimeoutMin : authPolicy.configTimeoutMin;
          httpCode = 200;
          if (scope == SCOPE_CONFIG) {
            setCookieHeader = String("mp_cfg_tok=") + tok + "; Path=/; SameSite=Lax";
          } else if (scope == SCOPE_PLAYER) {
            setCookieHeader = String("mp_ply_tok=") + tok + "; Path=/; SameSite=Lax";
          }
        } else {
          out["ok"] = false;
          out["error"] = "Session creation failed";
          httpCode = 500;
        }
      } else {
        bool roleDenied = (credOk && needAdmin && !isAdmin);
        if (!roleDenied && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
          recordFailedAuthAttemptLocked();
          xSemaphoreGive(asyncReqMutex);
        }
        bool nowLocked = isAuthLockedNow(lockRemSec, permLock);
        uint8_t rem = 0;
        if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(150)) == pdTRUE) {
          rem = (authPolicy.maxAttempts == 0) ? 99
                                              : ((authFailedAttempts >= authPolicy.maxAttempts) ? 0 : (authPolicy.maxAttempts - authFailedAttempts));
          xSemaphoreGive(asyncReqMutex);
        }
        if (!nowLocked && !roleDenied) {
          char l2[22];
          if (authPolicy.maxAttempts == 0) {
            snprintf(l2, sizeof(l2), "Invalid credentials");
          } else {
            snprintf(l2, sizeof(l2), "Left: %u attempts", (unsigned)rem);
          }
          oledPostAlert("! LOGIN FAILED !", user.substring(0, 21).c_str(), l2, "", 2500, true);
        }
        out["ok"] = false;
        out["locked"] = nowLocked;
        out["permanentLock"] = permLock;
        out["lockRemainingSec"] = lockRemSec;
        out["maxAttempts"] = authPolicy.maxAttempts;
        out["remainingAttempts"] = rem;
        out["error"] = roleDenied
                         ? "Admin account required"
                         : (nowLocked ? (permLock ? "Maximum attempts reached. Fresh ESP restart required."
                                                  : "Account locked due to failed attempts.")
                                      : "Invalid username or password");
        httpCode = nowLocked ? 423 : (roleDenied ? 403 : 401);
      }

      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->setCode(httpCode);
      res->addHeader("Cache-Control", "no-store");
      if (!setCookieHeader.isEmpty()) res->addHeader("Set-Cookie", setCookieHeader);
      serializeJson(out, *res);
      req->send(res);
    },
    nullptr, handleSmallJsonBody);

  server.on(
    "/api/auth/verify", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      JsonDocument in(&psramAllocator);
      if (!parseAndFreeSmallJson(req, in)) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid request\"}");
        return;
      }

      uint32_t lockRemSec = 0;
      bool permLock = false;
      if (isAuthLockedNow(lockRemSec, permLock)) {
        JsonDocument out(&psramAllocator);
        out["ok"] = false;
        out["locked"] = true;
        out["permanentLock"] = permLock;
        out["lockRemainingSec"] = lockRemSec;
        out["error"] = permLock ? "Maximum attempts reached. Fresh ESP restart required."
                                : "Locked due to failed attempts.";
        AsyncResponseStream *res = req->beginResponseStream("application/json");
        res->setCode(423);
        res->addHeader("Cache-Control", "no-store");
        serializeJson(out, *res);
        req->send(res);
        return;
      }

      String user = String(in["username"] | "");
      String nonce = String(in["nonce"] | "");
      String proof = String(in["proof"] | "");
      String proofLegacy = String(in["proofLegacy"] | "");
      user.trim();
      const bool needAdmin = true;  // Verify tokens unlock admin endpoints; always require admin role

      if (!consumeAuthNonce(nonce.c_str())) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Challenge expired. Please retry.\"}");
        return;
      }

      bool isAdmin = false;
      String canonicalUser;
      bool credOk = verifyUserChallengeProof(user, nonce.c_str(), proof.c_str(), proofLegacy.c_str(), isAdmin, canonicalUser);

      JsonDocument out(&psramAllocator);
      int httpCode = 401;

      if (credOk && (!needAdmin || isAdmin)) {
        if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
          authFailedAttempts = 0;
          authLockedPermanent = false;
          authLockUntilMs = 0;
          xSemaphoreGive(asyncReqMutex);
        }
        char vTok[65];
        if (createAdminVerifyToken(canonicalUser, vTok)) {
          out["ok"] = true;
          out["verifyToken"] = (const char *)vTok;
          out["username"] = canonicalUser;
          out["role"] = isAdmin ? "admin" : "standard";
          httpCode = 200;
        } else {
          out["ok"] = false;
          out["error"] = "Token error";
          httpCode = 500;
        }
      } else {
        bool roleDenied = (credOk && needAdmin && !isAdmin);
        if (!roleDenied && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
          recordFailedAuthAttemptLocked();
          xSemaphoreGive(asyncReqMutex);
        }
        bool nowLocked = isAuthLockedNow(lockRemSec, permLock);
        uint8_t rem = 0;
        if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(150)) == pdTRUE) {
          rem = (authPolicy.maxAttempts == 0) ? 99
                                              : ((authFailedAttempts >= authPolicy.maxAttempts) ? 0 : (authPolicy.maxAttempts - authFailedAttempts));
          xSemaphoreGive(asyncReqMutex);
        }
        out["ok"] = false;
        out["locked"] = nowLocked;
        out["permanentLock"] = permLock;
        out["lockRemainingSec"] = lockRemSec;
        out["maxAttempts"] = authPolicy.maxAttempts;
        out["remainingAttempts"] = rem;
        out["error"] = roleDenied
                         ? "Admin verification required"
                         : (nowLocked ? (permLock ? "Maximum attempts reached. Fresh ESP restart required."
                                                  : "Locked due to failed attempts.")
                                      : "Invalid username or password");
        httpCode = nowLocked ? 423 : (roleDenied ? 403 : 401);
      }

      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->setCode(httpCode);
      res->addHeader("Cache-Control", "no-store");
      serializeJson(out, *res);
      req->send(res);
    },
    nullptr, handleSmallJsonBody);

  server.on("/api/auth/verify-end", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (req->hasHeader("X-Admin-Verify-Token")) {
      String tok = req->getHeader("X-Admin-Verify-Token")->value();
      isAdminVerifyTokenValid(tok.c_str(), true);  // consume & revoke
    }
    req->send(200, "application/json", "{\"ok\":true}");
  });

  server.on("/api/auth/logout", ASYNC_POST, [](AsyncWebServerRequest *req) {
    String scopeStr = req->hasParam("scope") ? req->getParam("scope")->value() : "";
    scopeStr.toLowerCase();
    String tokHdr = req->hasHeader("X-Auth-Token") ? req->getHeader("X-Auth-Token")->value() : "";
    String cfgCk = extractCookieToken(req, "mp_cfg_tok");
    String plyCk = extractCookieToken(req, "mp_ply_tok");

    if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
      for (uint8_t i = 0; i < MAX_AUTH_SESSIONS; i++) {
        if (!authSessions[i].active) continue;
        bool match = (!tokHdr.isEmpty() && secureEquals(authSessions[i].token, tokHdr.c_str())) || ((scopeStr.isEmpty() || scopeStr == "config") && !cfgCk.isEmpty() && secureEquals(authSessions[i].token, cfgCk.c_str())) || ((scopeStr.isEmpty() || scopeStr == "player") && !plyCk.isEmpty() && secureEquals(authSessions[i].token, plyCk.c_str()));
        if (match) {
          authSessions[i].active = false;
          memset(authSessions[i].token, 0, sizeof(authSessions[i].token));
        }
      }
      xSemaphoreGive(asyncReqMutex);
    }

    AsyncWebServerResponse *res = req->beginResponse(200, "application/json", "{\"ok\":true}");
    res->addHeader("Cache-Control", "no-store");
    if (scopeStr.isEmpty() || scopeStr == "config") {
      res->addHeader("Set-Cookie", "mp_cfg_tok=; Path=/; Max-Age=0; SameSite=Lax");
    }
    if (scopeStr.isEmpty() || scopeStr == "player") {
      res->addHeader("Set-Cookie", "mp_ply_tok=; Path=/; Max-Age=0; SameSite=Lax");
    }
    req->send(res);
  });

  auto handleForgetStart = [](AsyncWebServerRequest *req) {
    if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) != pdTRUE) {
      req->send(503, "application/json", "{\"ok\":false,\"error\":\"Busy\"}");
      return;
    }
    bool confirmOnly = req->hasParam("mode") && req->getParam("mode")->value() == "confirm";
    ufResetUsersOnDone = !confirmOnly;
    ufState = UF_WAIT_PRESS;
    ufWindowDeadlineMs = millis() + UPLOAD_FORGET_PRESS_WINDOW_MS;
    ufHoldStartMs = 0;
    ufReleaseSinceMs = 0;
    ufStatusMsg[0] = '\0';
    xSemaphoreGive(asyncReqMutex);
    req->send(200, "application/json", "{\"ok\":true,\"pressWindowMs\":5000,\"holdMs\":10000}");
  };

  auto handleForgetStatus = [](AsyncWebServerRequest *req) {
    JsonDocument d(&psramAllocator);
    unsigned long now = millis();
    if (xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
      switch (ufState) {
        case UF_WAIT_PRESS:
          d["state"] = "wait_press";
          d["remainingMs"] = ((int32_t)(ufWindowDeadlineMs - now) > 0) ? (uint32_t)(ufWindowDeadlineMs - now) : 0;
          break;
        case UF_HOLDING:
          d["state"] = "holding";
          d["heldMs"] = (uint32_t)(now - ufHoldStartMs);
          break;
        case UF_DONE:
          d["state"] = "done";
          d["message"] = (const char *)ufStatusMsg;
          break;
        case UF_TIMEOUT:
          d["state"] = "timeout";
          d["message"] = (const char *)ufStatusMsg;
          break;
        case UF_RELEASED_EARLY:
          d["state"] = "released_early";
          d["message"] = (const char *)ufStatusMsg;
          break;
        default:
          d["state"] = "idle";
          break;
      }
      xSemaphoreGive(asyncReqMutex);
    }
    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
  };

  server.on("/api/auth/forget/start", ASYNC_POST, handleForgetStart);
  server.on("/api/auth/forget/status", ASYNC_GET, handleForgetStatus);
  server.on("/api/upload-auth/forget/start", ASYNC_POST, handleForgetStart);
  server.on("/api/upload-auth/forget/status", ASYNC_GET, handleForgetStatus);

  server.on("/api/fs/reboot", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isUploadRequestAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Unauthorized\"}");
      return;
    }
    req->send(200, "application/json", "{\"ok\":true,\"msg\":\"Restarting...\"}");
    restartPending = true;
    oledPostAlert("REBOOTING", "Restart requested", "Please wait...", "", 0, true);
    restartAt = millis() + 600;
  });

  server.on("/api/fs/list", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (!isUploadRequestAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Unauthorized\"}");
      return;
    }
    JsonDocument doc(&psramAllocator);
    uint64_t totalB = fsTotalBytes();
    uint64_t usedB = fsUsedBytes();
    doc["board"] = HUB_BOARD_NAME;
    doc["fsType"] = fsTypeName;
    doc["usedBytes"] = usedB;
    doc["totalBytes"] = totalB;
    doc["freeBytes"] = (totalB > usedB) ? (totalB - usedB) : 0;
    doc["psramOk"] = hasPsram;
    doc["psramTotalBytes"] = hasPsram ? ESP.getPsramSize() : 0;
    doc["sdOk"] = sdReady;

    JsonArray arr = doc["files"].to<JsonArray>();
    if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      File root = hubFS->open("/");
      if (root) {
        for (File f = root.openNextFile(); f; f = root.openNextFile()) {
          if (f.isDirectory()) {
            f.close();
            continue;
          }
          String name = String(f.name());
          if (!name.startsWith("/")) name = String("/") + name;
          JsonObject item = arr.add<JsonObject>();
          item["name"] = name;
          item["size"] = (uint32_t)f.size();
          f.close();
        }
        root.close();
      }
      xSemaphoreGive(fsMutex);
    }

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(doc, *res);
    req->send(res);
  });

  server.on(
    "/api/fs/upload", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      if (!isUploadRequestAuthorized(req)) {
        req->send(401, "application/json", "{\"ok\":false,\"error\":\"Unauthorized\"}");
        return;
      }
      bool ok = false;
      size_t bytes = 0;
      String path, err;

      if (fsMutex && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
        if (fsUploadSession.active && fsUploadSession.owner == req) {
          if (fsUploadSession.file) {
            fsUploadSession.file.flush();
            fsUploadSession.file.close();
          }
          ok = fsUploadSession.ok;
          bytes = fsUploadSession.bytesWritten;
          path = fsUploadSession.path;
          err = fsUploadSession.errorMsg;
          fsUploadSession.active = false;
          fsUploadSession.owner = nullptr;
        } else {
          err = "No file received or uploader busy";
        }
        xSemaphoreGive(fsMutex);
      } else {
        err = "Storage busy";
      }

      JsonDocument out(&psramAllocator);
      out["ok"] = ok;
      if (ok) {
        out["path"] = path;
        out["bytes"] = (uint32_t)bytes;
        notifyStorage();
      } else {
        out["error"] = err.isEmpty() ? "Upload failed" : err;
      }

      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->setCode(ok ? 200 : 500);
      res->addHeader("Cache-Control", "no-store");
      serializeJson(out, *res);
      req->send(res);
    },
    handleFsFileUploadChunk);

  server.on("/api/fs/delete", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isUploadRequestAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Unauthorized\"}");
      return;
    }
    if (!hubFS || !req->hasParam("path")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Missing path\"}");
      return;
    }
    String p = sanitizeFlashUploadPath(req->getParam("path")->value());
    if (p.isEmpty()) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid path\"}");
      return;
    }

    bool removed = false;
    if (xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      if (hubFS->exists(p.c_str())) removed = hubFS->remove(p.c_str());
      clearPsramCacheLocked();
      xSemaphoreGive(fsMutex);
    }
    if (removed) {
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true}");
    } else {
      req->send(404, "application/json", "{\"ok\":false,\"error\":\"File not found\"}");
    }
  });

  // ==========================================================================
  // B. HOSTED MUSICSTATION WEB UI ASSETS (SPIFFS / FFat + PSRAM CACHE)
  // ==========================================================================
  server.on("/", ASYNC_GET, [](AsyncWebServerRequest *req) {
    touchClientActivity(req, "Player UI");
    sendWebFile(req, "/player.html", "text/html", false);
  });
  server.on("/player.html", ASYNC_GET, [](AsyncWebServerRequest *req) {
    touchClientActivity(req, "Player UI");
    sendWebFile(req, "/player.html", "text/html", false);
  });
  server.on("/config.html", ASYNC_GET, [](AsyncWebServerRequest *req) {
    touchClientActivity(req, "Config UI");
    sendWebFile(req, "/config.html", "text/html", false);
  });
  server.on("/sdCard.html", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (authPolicy.requireLoginConfig && !checkSessionForScope(req, SCOPE_CONFIG)) {
      AsyncWebServerResponse *res = req->beginResponse(302, "text/plain", "Login required");
      res->addHeader("Location", "/config.html?next=/sdCard.html");
      res->addHeader("Cache-Control", "no-store");
      req->send(res);
      return;
    }
    touchClientActivity(req, "SD Manager");
    sendWebFile(req, "/sdCard.html", "text/html", false);
  });
  server.on("/songUpload.html", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (authPolicy.requireLoginConfig && !checkSessionForScope(req, SCOPE_CONFIG)) {
      AsyncWebServerResponse *res = req->beginResponse(302, "text/plain", "Login required");
      res->addHeader("Location", "/config.html?next=/songUpload.html");
      res->addHeader("Cache-Control", "no-store");
      req->send(res);
      return;
    }
    touchClientActivity(req, "Uploader");
    sendWebFile(req, "/songUpload.html", "text/html", false);
  });

  // SVG Icons & Web Manifest (Cached 24h)
  server.on("/player.svg", ASYNC_GET, [](AsyncWebServerRequest *req) {
    sendWebFile(req, "/player.svg", "image/svg+xml", true);
  });
  server.on("/config.svg", ASYNC_GET, [](AsyncWebServerRequest *req) {
    sendWebFile(req, "/config.svg", "image/svg+xml", true);
  });
  server.on("/upload.svg", ASYNC_GET, [](AsyncWebServerRequest *req) {
    sendWebFile(req, "/upload.svg", "image/svg+xml", true);
  });
  server.on("/sdCard.svg", ASYNC_GET, [](AsyncWebServerRequest *req) {
    sendWebFile(req, "/sdCard.svg", "image/svg+xml", true);
  });
  server.on("/manifest.webmanifest", ASYNC_GET, [](AsyncWebServerRequest *req) {
    sendWebFile(req, "/manifest.webmanifest", "application/manifest+json", true);
  });

  // ==========================================================================
  // C. SD CARD MUSIC & DB REST API (Used by sdCard.html, songUpload.html, config.html)
  // ==========================================================================

  // GET /api/ls — Scans /songs/*, /db/songs/*.json, /db/playlists/pl_*.json
  server.on("/api/ls", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!sdReady) {
      req->send(503, "application/json", "{\"ok\":false,\"error\":\"SD card not mounted\"}");
      return;
    }

    JsonDocument doc(&psramAllocator);
    JsonObject foldersObj = doc["folders"].to<JsonObject>();
    JsonArray existingSongJsons = doc["existingSongJsons"].to<JsonArray>();
    JsonArray existingPlaylists = doc["existingPlaylists"].to<JsonArray>();

    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(3000)) != pdTRUE) {
      req->send(503, "application/json", "{\"ok\":false,\"error\":\"SD card busy\"}");
      return;
    }

    ensureSdDirLocked(SD_DIR_SONGS);
    ensureSdDirLocked(SD_DIR_DB_SONGS);
    ensureSdDirLocked(SD_DIR_DB_PL);

    // 1. Scan /songs/<folder>/*.mp3
    File songsRoot = SD_MMC.open(SD_DIR_SONGS);
    if (songsRoot && songsRoot.isDirectory()) {
      std::vector<String> folderNames;
      for (File f = songsRoot.openNextFile(); f; f = songsRoot.openNextFile()) {
        if (f.isDirectory()) {
          String nm = String(f.name());
          int sl = nm.lastIndexOf('/');
          if (sl >= 0) nm = nm.substring(sl + 1);
          if (!nm.isEmpty() && !nm.startsWith(".")) folderNames.push_back(nm);
        }
        f.close();
      }
      songsRoot.close();
      std::sort(folderNames.begin(), folderNames.end());

      for (const String &fid : folderNames) {
        JsonArray mp3Arr = foldersObj[fid].to<JsonArray>();
        String subPath = String(SD_DIR_SONGS) + "/" + fid;
        File subDir = SD_MMC.open(subPath.c_str());
        if (subDir && subDir.isDirectory()) {
          std::vector<String> mp3s;
          for (File mf = subDir.openNextFile(); mf; mf = subDir.openNextFile()) {
            if (!mf.isDirectory()) {
              String mName = String(mf.name());
              int sl = mName.lastIndexOf('/');
              if (sl >= 0) mName = mName.substring(sl + 1);
              String lower = mName;
              lower.toLowerCase();
              if (lower.endsWith(".mp3") && !mName.startsWith(".")) {
                mp3s.push_back(mName);
              }
            }
            mf.close();
          }
          subDir.close();
          std::sort(mp3s.begin(), mp3s.end());
          for (const String &m : mp3s) mp3Arr.add(m);
        }
      }
    } else if (songsRoot) {
      songsRoot.close();
    }

    // 2. Scan /db/songs/*.json
    File dbSongsDir = SD_MMC.open(SD_DIR_DB_SONGS);
    if (dbSongsDir && dbSongsDir.isDirectory()) {
      for (File jf = dbSongsDir.openNextFile(); jf; jf = dbSongsDir.openNextFile()) {
        if (!jf.isDirectory()) {
          String jName = String(jf.name());
          int sl = jName.lastIndexOf('/');
          if (sl >= 0) jName = jName.substring(sl + 1);
          String lower = jName;
          lower.toLowerCase();
          if (lower.endsWith(".json")) existingSongJsons.add(jName);
        }
        jf.close();
      }
      dbSongsDir.close();
    } else if (dbSongsDir) {
      dbSongsDir.close();
    }

    // 3. Scan /db/playlists/pl_*.json
    File dbPlDir = SD_MMC.open(SD_DIR_DB_PL);
    if (dbPlDir && dbPlDir.isDirectory()) {
      for (File pf = dbPlDir.openNextFile(); pf; pf = dbPlDir.openNextFile()) {
        if (!pf.isDirectory()) {
          String pName = String(pf.name());
          int sl = pName.lastIndexOf('/');
          if (sl >= 0) pName = pName.substring(sl + 1);
          String lower = pName;
          lower.toLowerCase();
          if (lower.startsWith("pl_") && lower.endsWith(".json")) existingPlaylists.add(pName);
        }
        pf.close();
      }
      dbPlDir.close();
    } else if (dbPlDir) {
      dbPlDir.close();
    }

    xSemaphoreGive(sdMutex);

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(doc, *res);
    req->send(res);
  });

  // POST /api/upload?path=songs/... or db/... (Raw body streaming -> .part -> atomic rename)
  server.on(
    "/api/upload", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      finalizeSdRawUpload(req);
    },
    nullptr,
    handleSdRawUploadBody);

  // POST /api/oled/upload-progress — Drives dual-bar Upload UI (Port 80 & Port 81 Turbo)
  server.on(
    "/api/oled/upload-progress", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      if (!isConfigAccessAuthorized(req)) {
        freeSmallJsonBody(req);
        req->send(401, "application/json", "{\"ok\":false}");
        return;
      }
      JsonDocument in(&psramAllocator);
      if (!parseAndFreeSmallJson(req, in)) {
        req->send(400, "application/json", "{\"ok\":false}");
        return;
      }

      const char *state = in["state"] | "progress";
      if (strcmp(state, "done") == 0) {
        clearOledUploadProgress();
        uint16_t okCnt = in["uploaded"] | 0;
        uint16_t failCnt = in["failed"] | 0;
        char l1[22], l2[22];
        snprintf(l1, sizeof(l1), "Uploaded: %u files", (unsigned)okCnt);
        snprintf(l2, sizeof(l2), failCnt > 0 ? "Failed: %u" : "All saved to SD", (unsigned)failCnt);
        oledPostAlert(failCnt > 0 ? "UPLOAD FINISHED" : "UPLOAD COMPLETE", l1, l2, "", 3500, failCnt > 0);
      } else if (strcmp(state, "error") == 0) {
        clearOledUploadProgress();
        oledPostAlert("! UPLOAD ERROR !", in["error"] | "Transfer stopped", "", "", 4000, true);
      } else if (strcmp(state, "cancel") == 0) {
        clearOledUploadProgress();
      } else {
        updateOledUploadProgress(
          in["name"] | "",
          in["index"] | 1,
          in["totalFiles"] | 1,
          in["songDone"] | 0ULL,
          in["songTotal"] | 0ULL,
          in["batchDone"] | 0ULL,
          in["batchTotal"] | 0ULL,
          true);
      }
      req->send(200, "application/json", "{\"ok\":true}");
    },
    nullptr, handleSmallJsonBody);

  // POST /api/mkdir?path=songs/<folder>
  server.on("/api/mkdir", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, false)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (!sdReady || !req->hasParam("path")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"SD unavailable or missing path\"}");
      return;
    }
    String dirPath = sanitizeSdPath(req->getParam("path")->value(), true);
    if (dirPath.isEmpty()) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid directory path\"}");
      return;
    }

    bool ok = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      ok = ensureSdDirLocked(dirPath);
      xSemaphoreGive(sdMutex);
    }
    if (ok) {
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true}");
    } else {
      Serial.printf("[SD] mkdir failed: path=%s sdReady=%d\n", dirPath.c_str(), sdReady ? 1 : 0);
      req->send(500, "application/json", "{\"ok\":false,\"error\":\"Failed to create folder\"}");
    }
  });

  // POST /api/rename?from=...&to=...
  server.on("/api/rename", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, false)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (!sdReady || !req->hasParam("from") || !req->hasParam("to")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Missing from/to params\"}");
      return;
    }
    String fromPath = sanitizeSdPath(req->getParam("from")->value(), false);
    String toPath = sanitizeSdPath(req->getParam("to")->value(), false);
    if (fromPath.isEmpty() || toPath.isEmpty()) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid rename paths\"}");
      return;
    }
    if (isPathOrPrefixStreaming(fromPath.c_str(), true) || isPathOrPrefixStreaming(toPath.c_str(), true)) {
      req->send(409, "application/json", "{\"ok\":false,\"error\":\"Target is currently being played\"}");
      return;
    }

    bool ok = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      ensureSdParentDirsLocked(toPath);
      ok = SD_MMC.rename(fromPath.c_str(), toPath.c_str());
      xSemaphoreGive(sdMutex);
    }
    if (ok) {
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true}");
    } else {
      req->send(500, "application/json", "{\"ok\":false,\"error\":\"SD rename failed\"}");
    }
  });

  // DELETE /api/file?path=...
  server.on("/api/file", ASYNC_DELETE, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, false)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (!sdReady || !req->hasParam("path")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"SD unavailable or missing path\"}");
      return;
    }
    String p = sanitizeSdPath(req->getParam("path")->value(), false);
    if (p.isEmpty()) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid file path\"}");
      return;
    }
    if (isPathOrPrefixStreaming(p.c_str(), false)) {
      req->send(409, "application/json", "{\"ok\":false,\"error\":\"Cannot delete a file currently being played\"}");
      return;
    }

    bool ok = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      if (!SD_MMC.exists(p.c_str())) {
        ok = true;  // Idempotent for staged batch saves
      } else {
        ok = SD_MMC.remove(p.c_str());
      }
      if (ok) {
        uint64_t tot = 0, used = 0;
        readSdSpaceLocked(tot, used);
        updateCachedSdStats(tot, used);
      }
      xSemaphoreGive(sdMutex);
    }
    if (ok) {
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true}");
    } else {
      req->send(500, "application/json", "{\"ok\":false,\"error\":\"Failed to delete SD file\"}");
    }
  });

  // DELETE /api/folder?path=songs/<folder>
  server.on("/api/folder", ASYNC_DELETE, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, false)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (!sdReady || !req->hasParam("path")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"SD unavailable or missing path\"}");
      return;
    }
    String p = sanitizeSdPath(req->getParam("path")->value(), false);
    if (p.isEmpty() || !p.startsWith("/songs/")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Only subfolders inside songs/ can be deleted\"}");
      return;
    }
    if (isPathOrPrefixStreaming(p.c_str(), true)) {
      req->send(409, "application/json", "{\"ok\":false,\"error\":\"A song in this folder is currently being played\"}");
      return;
    }

    bool ok = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
      ok = !SD_MMC.exists(p.c_str()) || removeSdDirRecursiveLocked(p);
      if (ok) {
        uint64_t tot = 0, used = 0;
        readSdSpaceLocked(tot, used);
        updateCachedSdStats(tot, used);
      }
      xSemaphoreGive(sdMutex);
    }
    if (ok) {
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true}");
    } else {
      req->send(500, "application/json", "{\"ok\":false,\"error\":\"Failed to delete folder\"}");
    }
  });

  // GET /api/access/me — Returns effective permissions for logged-in Player user
  server.on("/api/access/me", ASYNC_GET, [](AsyncWebServerRequest *req) {
    JsonDocument out(&psramAllocator);

    if (!authPolicy.requireLoginPlayer) {
      out["ok"] = true;
      out["loginRequired"] = false;
      out["fullAccess"] = true;
      out["username"] = "";
      out["role"] = "";
      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->addHeader("Cache-Control", "no-store");
      serializeJson(out, *res);
      req->send(res);
      return;
    }

    String authedUser;
    bool authedAdmin = false;
    if (!checkSessionForScope(req, SCOPE_PLAYER, &authedUser, &authedAdmin)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }

    out["ok"] = true;
    out["loginRequired"] = true;
    out["username"] = authedUser;
    out["role"] = authedAdmin ? "admin" : "standard";

    String keyLower = authedUser;
    keyLower.trim();
    keyLower.toLowerCase();

    bool hasRule = false;
    JsonDocument accessDoc(&psramAllocator);
    if (sdReady && xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      if (SD_MMC.exists(SD_ACCESS_PATH)) {
        File af = SD_MMC.open(SD_ACCESS_PATH, FILE_READ);
        if (af) {
          if (!deserializeJson(accessDoc, af) && accessDoc["users"].is<JsonObject>()) {
            JsonObject usersObj = accessDoc["users"].as<JsonObject>();
            for (JsonPair kv : usersObj) {
              if (strcasecmp(kv.key().c_str(), keyLower.c_str()) == 0 && kv.value().is<JsonObject>()) {
                JsonObject rule = kv.value().as<JsonObject>();
                out["fullAccess"] = false;
                JsonArray fArr = out["folders"].to<JsonArray>();
                if (rule["folders"].is<JsonArray>()) {
                  for (JsonVariant v : rule["folders"].as<JsonArray>()) {
                    if (v.is<const char *>()) fArr.add(v.as<const char *>());
                  }
                }
                JsonArray pArr = out["playlists"].to<JsonArray>();
                if (rule["playlists"].is<JsonArray>()) {
                  for (JsonVariant v : rule["playlists"].as<JsonArray>()) {
                    if (v.is<const char *>()) pArr.add(v.as<const char *>());
                  }
                }
                hasRule = true;
                break;
              }
            }
          }
          af.close();
        }
      }
      xSemaphoreGive(sdMutex);
    }

    if (!hasRule) {
      out["fullAccess"] = authedAdmin;
      if (!authedAdmin) {
        out["folders"].to<JsonArray>();
        out["playlists"].to<JsonArray>();
      }
    }

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(out, *res);
    req->send(res);
  });

  // GET /api/access — Returns all saved users + /db/access.json rules (for sdCard.html)
  server.on("/api/access", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!sdReady) {
      req->send(503, "application/json", "{\"ok\":false,\"error\":\"SD card not mounted\"}");
      return;
    }

    JsonDocument out(&psramAllocator);
    out["ok"] = true;

    // 1. Read saved users from Flash /config.json (releases fsMutex before touching SD)
    JsonArray usersList = out["usersList"].to<JsonArray>();
    populateUsersListFromConfig(usersList);

    // 2. Read /db/access.json from SD card (auto-creates if missing)
    JsonDocument accessDoc(&psramAllocator);
    bool loadedAccess = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      ensureSdDirLocked(SD_DIR_DB);
      if (!SD_MMC.exists(SD_ACCESS_PATH)) {
        writeDefaultAccessJsonLocked();
      }
      File af = SD_MMC.open(SD_ACCESS_PATH, FILE_READ);
      if (af) {
        loadedAccess = (!deserializeJson(accessDoc, af) && accessDoc.is<JsonObject>());
        af.close();
      }
      xSemaphoreGive(sdMutex);
    }

    if (loadedAccess && accessDoc["users"].is<JsonObject>()) {
      out["access"].set(accessDoc.as<JsonObjectConst>());
    } else {
      JsonObject acc = out["access"].to<JsonObject>();
      acc["schema"] = 1;
      acc["updated"] = 0;
      acc["users"].to<JsonObject>();
    }

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(out, *res);
    req->send(res);
  });

  // ==========================================================================
  // D. SYSTEM, NETWORK, CONFIG, TIME & RESET ROUTES
  // ==========================================================================
  server.on("/api/status", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    touchClientActivity(req, "Config UI");
    JsonDocument d(&psramAllocator);
    buildTelemetryJson(d);
    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
  });

  // Admin-verified full backup export (includes passHash, never plaintext)
  server.on("/api/config/export", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    sendStoredFlashJson(req, CONFIG_PATH, "{}");
  });

  server.on("/api/config", ASYNC_GET, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    JsonDocument d(&psramAllocator);
    bool loaded = false;
    if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      if (hubFS->exists(CONFIG_PATH)) {
        File f = hubFS->open(CONFIG_PATH, "r");
        if (f) {
          loaded = (!deserializeJson(d, f) && d.is<JsonObject>());
          f.close();
        }
      }
      xSemaphoreGive(fsMutex);
    }

    if (!loaded) {
      d.clear();
      d["deviceName"] = playerCfg.deviceName;
      d["mdns"] = netCfg.mdnsHost + ".local";
      JsonObject net = d["network"].to<JsonObject>();
      net["apSsid"] = netCfg.apName;
      net["apPassword"] = netCfg.apPass;
      net["ipMode"] = netCfg.dhcp ? "dhcp" : "static";
      net["staticIp"] = netCfg.staticIp;
      net["subnet"] = netCfg.subnet;
      net["gateway"] = netCfg.gateway;
      net["dns1"] = netCfg.dns;
      net["dns2"] = netCfg.dns2;
      net["mdnsEnabled"] = netCfg.mdnsEnabled;
      net["mdns"] = netCfg.mdnsHost + ".local";
    }

    // Never expose passHash or plaintext passwords on normal GET /api/config
    if (d["admin"]["users"].is<JsonArray>()) {
      for (JsonObject u : d["admin"]["users"].as<JsonArray>()) {
        u.remove("passHash");
        u.remove("password");
        u.remove("pass");
        u.remove("pin");
      }
    } else {
      JsonArray users = d["admin"]["users"].to<JsonArray>();
      JsonObject defAdm = users.add<JsonObject>();
      defAdm["id"] = "u_default";
      defAdm["username"] = UPLOAD_DEFAULT_ADMIN_USER;
      defAdm["role"] = "admin";
    }

    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
  });

  server.on(
    "/api/config", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      finalizeFlashStreamUpload(req);
    },
    nullptr, handleFlashStreamBody);

  server.on(
    "/api/time/sync", ASYNC_POST, [](AsyncWebServerRequest *req) {
      if (!isConfigAccessAuthorized(req)) {
        freeSmallJsonBody(req);
        req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
        return;
      }
      bool reconfig = false;
      JsonDocument doc(&psramAllocator);
      if (parseAndFreeSmallJson(req, doc)) {
        String srv1 = String(doc["ntpServer"] | (const char *)ntpServerBuf);
        String srv2 = String(doc["ntpServer2"] | (const char *)ntpServer2Buf);
        String tz = String(doc["timeZone"] | (const char *)tzIanaBuf);
        srv1.trim();
        srv2.trim();
        tz.trim();
        if (!srv1.isEmpty()) {
          strncpy(ntpServerBuf, srv1.c_str(), sizeof(ntpServerBuf) - 1);
          ntpServerBuf[sizeof(ntpServerBuf) - 1] = '\0';
          reconfig = true;
        }
        if (!srv2.isEmpty()) {
          strncpy(ntpServer2Buf, srv2.c_str(), sizeof(ntpServer2Buf) - 1);
          ntpServer2Buf[sizeof(ntpServer2Buf) - 1] = '\0';
          reconfig = true;
        }
        if (!tz.isEmpty()) {
          strncpy(tzIanaBuf, tz.c_str(), sizeof(tzIanaBuf) - 1);
          tzIanaBuf[sizeof(tzIanaBuf) - 1] = '\0';
          reconfig = true;
        }
        saveTimeToNvs();

        // Instant fallback seed from browser if NTP hasn't synced yet
        uint32_t browserEpoch = doc["browserEpoch"] | 0;
        if (!timeSynced && browserEpoch > 1577836800UL) {
          struct timeval tv = { (time_t)browserEpoch, 0 };
          settimeofday(&tv, nullptr);
        }
      }

      bool started = syncTime(reconfig);
      JsonDocument out(&psramAllocator);
      out["ok"] = started;
      out["synced"] = timeSynced;
      out["epoch"] = (uint32_t)time(nullptr);
      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->addHeader("Cache-Control", "no-store");
      serializeJson(out, *res);
      req->send(res);
    },
    nullptr, handleSmallJsonBody);

  server.on(
    "/api/users", ASYNC_POST, [](AsyncWebServerRequest *req) {
      if (!isConfigAccessAuthorized(req)) {
        freeSmallJsonBody(req);
        req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
        return;
      }
      if (!isAdminVerifyAuthorized(req, true)) {
        freeSmallJsonBody(req);
        req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
        return;
      }
      JsonDocument in(&psramAllocator);
      if (!parseAndFreeSmallJson(req, in)) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid JSON\"}");
        return;
      }
      String uname = String(in["username"] | "");
      String pass = String(in["password"] | "");
      String role = String(in["role"] | "standard");
      uname.trim();
      if (uname.length() < 3 || uname.length() > 24 || pass.length() < 4) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid username or password\"}");
        return;
      }

      bool ok = false;
      if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
        JsonDocument doc(&psramAllocator);
        if (hubFS->exists(CONFIG_PATH)) {
          File rf = hubFS->open(CONFIG_PATH, "r");
          if (rf) {
            deserializeJson(doc, rf);
            rf.close();
          }
        }
        if (!doc.is<JsonObject>()) doc.to<JsonObject>();
        JsonArray users = doc["admin"]["users"].is<JsonArray>()
                            ? doc["admin"]["users"].as<JsonArray>()
                            : doc["admin"]["users"].to<JsonArray>();

        char hashBuf[70];
        hubHashS256(uname, pass, hashBuf);

        bool updated = false;
        for (JsonObject u : users) {
          if (strcasecmp(u["username"] | "", uname.c_str()) == 0) {
            u["role"] = role;
            u["passHash"] = (const char *)hashBuf;
            u.remove("password");
            updated = true;
            break;
          }
        }
        if (!updated) {
          JsonObject u = users.add<JsonObject>();
          u["id"] = String("u_") + String(millis());
          u["username"] = uname;
          u["role"] = role;
          u["passHash"] = (const char *)hashBuf;
          u["createdAt"] = (uint32_t)time(nullptr);
        }

        File wf = hubFS->open(CONFIG_TMP_PATH, "w");
        if (wf) {
          size_t n = serializeJson(doc, wf);
          wf.flush();
          wf.close();
          if (n > 0) {
            if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
            ok = hubFS->rename(CONFIG_TMP_PATH, CONFIG_PATH);
          }
          if (!ok && hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
        }
        xSemaphoreGive(fsMutex);
      }
      req->send(ok ? 200 : 500, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    },
    nullptr, handleSmallJsonBody);

  server.on("/api/users", ASYNC_DELETE, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (!req->hasParam("username")) {
      req->send(400, "application/json", "{\"ok\":false,\"error\":\"Missing username\"}");
      return;
    }
    String target = req->getParam("username")->value();
    target.trim();

    bool ok = false;
    int code = 404;
    if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      JsonDocument doc(&psramAllocator);
      if (hubFS->exists(CONFIG_PATH)) {
        File rf = hubFS->open(CONFIG_PATH, "r");
        if (rf) {
          deserializeJson(doc, rf);
          rf.close();
        }
      }
      if (doc["admin"]["users"].is<JsonArray>()) {
        JsonArray users = doc["admin"]["users"].as<JsonArray>();
        int adminCount = 0;
        int matchIdx = -1;
        bool targetIsAdmin = false;
        for (size_t i = 0; i < users.size(); i++) {
          JsonObject u = users[i];
          bool isAdm = isAdminRoleEntry(u);
          if (isAdm) adminCount++;
          if (strcasecmp(u["username"] | "", target.c_str()) == 0) {
            matchIdx = (int)i;
            targetIsAdmin = isAdm;
          }
        }
        if (matchIdx >= 0 && !(targetIsAdmin && adminCount <= 1)) {
          users.remove(matchIdx);
          File wf = hubFS->open(CONFIG_TMP_PATH, "w");
          if (wf) {
            size_t n = serializeJson(doc, wf);
            wf.flush();
            wf.close();
            if (n > 0) {
              if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
              ok = hubFS->rename(CONFIG_TMP_PATH, CONFIG_PATH);
              code = ok ? 200 : 500;
            }
          }
        } else if (matchIdx >= 0) {
          code = 400;  // Cannot delete last admin
        }
      }
      xSemaphoreGive(fsMutex);
    }
    req->send(code, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
  });

  server.on(
    "/api/wifi/portal", ASYNC_POST,
    [](AsyncWebServerRequest *req) {
      if (!isConfigAccessAuthorized(req)) {
        freeSmallJsonBody(req);
        req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
        return;
      }
      if (!isAdminVerifyAuthorized(req, true)) {
        freeSmallJsonBody(req);
        req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
        return;
      }
      bool forget = false;
      JsonDocument doc(&psramAllocator);
      if (parseAndFreeSmallJson(req, doc)) {
        forget = doc["forget"] | false;
        String apN = String(doc["apName"] | netCfg.apName.c_str());
        apN.trim();
        if (!apN.isEmpty()) netCfg.apName = apN;
        if (doc["apPass"].is<const char *>()) netCfg.apPass = String(doc["apPass"].as<const char *>());
        int to = doc["apTimeout"] | netCfg.apTimeout;
        if (to >= 30 && to <= 600) netCfg.apTimeout = to;
        saveNetworkToNvs();
      }

      JsonDocument out(&psramAllocator);
      out["ok"] = true;
      out["apName"] = netCfg.apName;
      out["apPass"] = (netCfg.apPass.length() >= 8) ? netCfg.apPass : "";
      out["apIp"] = "192.168.4.1";
      out["apTimeout"] = netCfg.apTimeout;
      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->addHeader("Cache-Control", "no-store");
      serializeJson(out, *res);
      req->send(res);

      portalForgetWifi = forget;
      portalStartAt = millis() + 650;
      portalPending = true;
    },
    nullptr, handleSmallJsonBody);

  server.on(
    "/api/wifi/connect", ASYNC_POST, [](AsyncWebServerRequest *req) {
      if (!isConfigAccessAuthorized(req)) {
        freeSmallJsonBody(req);
        req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
        return;
      }
      if (!isAdminVerifyAuthorized(req, true)) {
        freeSmallJsonBody(req);
        req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
        return;
      }
      JsonDocument doc(&psramAllocator);
      if (!parseAndFreeSmallJson(req, doc)) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid JSON\"}");
        return;
      }
      String ssid = String(doc["ssid"] | "");
      String pass = String(doc["password"] | "");
      ssid.trim();
      if (ssid.isEmpty() || ssid.length() > 32 || pass.length() > 64) {
        req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid SSID or password\"}");
        return;
      }

      Preferences p;
      p.begin("wfcfg", false);
      p.putString("ssid", ssid);
      p.putString("pass", pass);
      p.end();

      strncpy(savedSsidCache, ssid.c_str(), sizeof(savedSsidCache) - 1);
      savedSsidCache[sizeof(savedSsidCache) - 1] = '\0';

      // Auto-restart after saving WiFi credentials so IP, mDNS & servers start fresh
      oledPostAlert("WIFI UPDATED", ssid.substring(0, 21).c_str(), "Auto-restarting", "for fresh setup...", 0, true);
      restartPending = true;
      restartAt = millis() + 700;

      req->send(200, "application/json", "{\"ok\":true,\"rebooting\":true}");
    },
    nullptr, handleSmallJsonBody);

  server.on(
    "/api/wifi/forget", ASYNC_POST, [](AsyncWebServerRequest *req) {
      if (!isConfigAccessAuthorized(req)) {
        freeSmallJsonBody(req);
        req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
        return;
      }
      if (!isAdminVerifyAuthorized(req, true)) {
        freeSmallJsonBody(req);
        req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
        return;
      }
      freeSmallJsonBody(req);
      clearSavedWifiCredentials();

      JsonDocument out(&psramAllocator);
      out["ok"] = true;
      out["apName"] = netCfg.apName;
      out["apPass"] = (netCfg.apPass.length() >= 8) ? netCfg.apPass : "";
      out["apIp"] = "192.168.4.1";
      out["apTimeout"] = netCfg.apTimeout;
      AsyncResponseStream *res = req->beginResponseStream("application/json");
      res->addHeader("Cache-Control", "no-store");
      serializeJson(out, *res);
      req->send(res);

      pendingWifiForget = true;
      wifiForgetAt = millis() + 650;
    },
    nullptr, handleSmallJsonBody);

  server.on("/api/reboot", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    uint32_t lr = 0;
    bool pl = false;
    if (isAuthLockedNow(lr, pl)) {
      req->send(423, "application/json", "{\"ok\":false,\"error\":\"Locked - physical restart required\"}");
      return;
    }
    req->send(200, "application/json", "{\"ok\":true,\"msg\":\"Restarting...\"}");
    restartPending = true;
    oledPostAlert("REBOOTING", "Restart requested", "Please wait...", "", 0, true);
    restartAt = millis() + 600;
  });

  server.on("/api/reset", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    uint32_t lr = 0;
    bool pl = false;
    if (isAuthLockedNow(lr, pl)) {
      req->send(423, "application/json", "{\"ok\":false,\"error\":\"Locked - wait for timer or restart ESP32\"}");
      return;
    }
    String mode = req->hasParam("mode") ? req->getParam("mode")->value() : "settings";
    mode.trim();
    mode.toLowerCase();

    if (mode == "settings") {
      resetAuthPolicyToDefaults();
      if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
        clearAllAuthSessionsLocked();
        xSemaphoreGive(asyncReqMutex);
      }
      bool wasStatic = !netCfg.dhcp;
      Preferences p;
      p.begin("hubnet", false);
      p.clear();
      p.end();
      p.begin("hubtime", false);
      p.clear();
      p.end();
      timeSynced = false;
      loadNetworkAndTimeFromNvs();
      pendingMdnsRefresh = true;
      pendingNtpResync = true;
      if (wasStatic) {
        pendingIpReapply = true;
        ipReapplyAt = millis() + 1500;
      }
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true,\"mode\":\"settings\"}");
      return;
    }

    if (mode == "factory") {
      // Clears flash config + WiFi NVS ONLY (never deletes your music library on SD card!)
      if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
        if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
        if (hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
        xSemaphoreGive(fsMutex);
      }
      resetAuthPolicyToDefaults();
      if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
        clearAllAuthSessionsLocked();
        xSemaphoreGive(asyncReqMutex);
      }
      Preferences p;
      p.begin("hubnet", false);
      p.clear();
      p.end();
      p.begin("hubtime", false);
      p.clear();
      p.end();
      clearSavedWifiCredentials();
      timeSynced = false;
      loadNetworkAndTimeFromNvs();
      notifyStorage();
      req->send(200, "application/json", "{\"ok\":true,\"mode\":\"factory\",\"rebooting\":true}");
      factoryWifiWipePending = true;
      oledPostAlert("!! FACTORY RESET !!", "Cleared settings", "SD music kept safe", "Rebooting now", 0, true);
      restartPending = true;
      restartAt = millis() + 800;
      return;
    }

    req->send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid reset mode\"}");
  });

  // Format SD (safe folder wipe for mounted cards; new/exFAT cards must use Admin /upload)
  server.on("/api/sd/format", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (sdFormatInProgress || pendingSdFormat) {
      req->send(409, "application/json", "{\"ok\":false,\"error\":\"SD cleanup already in progress\"}");
      return;
    }
    if (!sdReady) {
      req->send(503, "application/json", "{\"ok\":false,\"error\":\"SD card not mounted\"}");
      return;
    }
    if (activeStreamCount > 0 || sdUploadSession.active || sdUploadSession.cleanupPending || turboUploadActive) {
      req->send(409, "application/json", "{\"ok\":false,\"error\":\"Stop playback and uploads first\"}");
      return;
    }
    sdFormatInProgress = true;
    setSdFmtProgress(SDFMT_RUNNING, "Starting cleanup...", "", 0, 0, 1);
    pendingSdFormat = true;
    req->send(200, "application/json", "{\"ok\":true}");
  });

  server.on("/api/sd/format-status", ASYNC_GET, [](AsyncWebServerRequest *req) {
    JsonDocument d(&psramAllocator);
    d["inProgress"] = (bool)sdFormatInProgress;
    if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
      const char *st = (sdFmtProg.state == SDFMT_RUNNING)  ? "running"
                       : (sdFmtProg.state == SDFMT_DONE)   ? "done"
                       : (sdFmtProg.state == SDFMT_FAILED) ? "failed"
                                                           : "idle";
      d["state"] = st;
      d["phase"] = (const char *)sdFmtProg.phase;
      d["currentFile"] = (const char *)sdFmtProg.currentFile;
      d["deleted"] = sdFmtProg.deleted;
      d["total"] = sdFmtProg.total;
      d["percent"] = sdFmtProg.percent;
      d["error"] = (const char *)sdFmtProg.error;
      xSemaphoreGive(asyncReqMutex);
    }
    AsyncResponseStream *res = req->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    serializeJson(d, *res);
    req->send(res);
  });

  // Restart Device (config.html calls /api/system/restart)
  server.on("/api/system/restart", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    uint32_t lr = 0;
    bool pl = false;
    if (isAuthLockedNow(lr, pl)) {
      req->send(423, "application/json", "{\"ok\":false,\"error\":\"Locked - physical restart required\"}");
      return;
    }
    req->send(200, "application/json", "{\"ok\":true}");
    oledPostAlert("REBOOTING", "Restart requested", "Please wait...", "", 0, true);
    restartPending = true;
    restartAt = millis() + 600;
  });

  // Reset Settings (keeps SD songs & WiFi credentials)
  server.on("/api/system/reset-settings", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
      xSemaphoreGive(fsMutex);
    }
    resetAuthPolicyToDefaults();
    if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
      clearAllAuthSessionsLocked();
      xSemaphoreGive(asyncReqMutex);
    }
    bool wasStatic = !netCfg.dhcp;
    Preferences p;
    p.begin("hubnet", false);
    p.clear();
    p.end();
    p.begin("hubtime", false);
    p.clear();
    p.end();
    loadNetworkAndTimeFromNvs();
    pendingMdnsRefresh = true;
    pendingNtpResync = true;
    if (wasStatic) {
      pendingIpReapply = true;
      ipReapplyAt = millis() + 1200;
    }
    notifyStorage();
    req->send(200, "application/json", "{\"ok\":true}");
  });

  // Reset Data (clears /db/songs/*.json, /db/playlists/*.json, resets /db/index.json; keeps MP3s)
  server.on("/api/system/reset-data", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (!sdReady) {
      req->send(503, "application/json", "{\"ok\":false,\"error\":\"SD not mounted\"}");
      return;
    }
    bool ok = false;
    if (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
      removeSdDirRecursiveLocked(SD_DIR_DB_SONGS);
      removeSdDirRecursiveLocked(SD_DIR_DB_PL);
      ensureSdDirLocked(SD_DIR_DB_SONGS);
      ensureSdDirLocked(SD_DIR_DB_PL);
      File inf = SD_MMC.open(SD_INDEX_PATH, FILE_WRITE);
      if (inf) {
        inf.print("{\n  \"schema\": 2,\n  \"nextId\": 1,\n  \"updated\": 0,\n  \"folders\": [],\n  \"playlists\": []\n}\n");
        inf.close();
        ok = true;
      }
      writeDefaultAccessJsonLocked();
      uint64_t tot = 0, used = 0;
      readSdSpaceLocked(tot, used);
      updateCachedSdStats(tot, used);
      xSemaphoreGive(sdMutex);
    }
    notifyStorage();
    req->send(ok ? 200 : 500, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
  });

  // Factory Reset (clears config, users, WiFi NVS, reboots into AP mode; keeps SD songs safe)
  server.on("/api/system/factory-reset", ASYNC_POST, [](AsyncWebServerRequest *req) {
    if (!isConfigAccessAuthorized(req)) {
      req->send(401, "application/json", "{\"ok\":false,\"error\":\"Login required\",\"sessionExpired\":true}");
      return;
    }
    if (!isAdminVerifyAuthorized(req, true)) {
      req->send(403, "application/json", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
      return;
    }
    if (hubFS && xSemaphoreTake(fsMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      if (hubFS->exists(CONFIG_PATH)) hubFS->remove(CONFIG_PATH);
      if (hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
      xSemaphoreGive(fsMutex);
    }
    resetAuthPolicyToDefaults();
    if (asyncReqMutex && xSemaphoreTake(asyncReqMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
      clearAllAuthSessionsLocked();
      xSemaphoreGive(asyncReqMutex);
    }
    Preferences p;
    p.begin("hubnet", false);
    p.clear();
    p.end();
    p.begin("hubtime", false);
    p.clear();
    p.end();
    clearSavedWifiCredentials();
    loadNetworkAndTimeFromNvs();
    notifyStorage();
    req->send(200, "application/json", "{\"ok\":true,\"rebooting\":true}");
    factoryWifiWipePending = true;
    oledPostAlert("!! FACTORY RESET !!", "Settings cleared", "SD music kept safe", "Rebooting...", 0, true);
    restartPending = true;
    restartAt = millis() + 800;
  });

  // ==========================================================================
  // E. SD CARD DYNAMIC FILE SERVING (/songs/* & /db/*) + CORS PREFLIGHT
  // ==========================================================================
  server.onNotFound([](AsyncWebServerRequest *req) {
    if (req->method() == ASYNC_OPTIONS) {
      req->send(204);
      return;
    }

    if (req->method() == ASYNC_GET) {
      String url = req->url();
      if (url.startsWith("/songs/") || url.startsWith("/db/")) {
        String cleanSd = sanitizeSdPath(url, false);
        if (!cleanSd.isEmpty()) {
          serveSdFile(req, cleanSd);
          return;
        }
      }
    }

    if (req->url().startsWith("/api/")) {
      req->send(404, "application/json", "{\"ok\":false,\"error\":\"API route not found\"}");
      return;
    }
    req->send(404, "text/plain", "Not found");
  });

  server.begin();
  TurboHooks th{};
  th.sdMutex = &sdMutex;
  th.sdReady = &sdReady;
  th.sdFormatInProgress = &sdFormatInProgress;
  th.hasPsram = &hasPsram;
  th.sdTotalBytes = &sdTotalBytesCached;
  th.sdUsedBytes = &sdUsedBytesCached;
  th.checkPin = [](const char *verifyTok) -> bool {
    return isAdminVerifyTokenValid(verifyTok, false);
  };
  th.sanitizeSdPath = [](const char *raw, char *out, size_t outSz) -> bool {
    String s = sanitizeSdPath(String(raw), false);
    if (s.isEmpty() || s.length() >= outSz) return false;
    memcpy(out, s.c_str(), s.length() + 1);
    return true;
  };
  th.isStreaming = isPathOrPrefixStreaming;
  th.acquireSlot = acquirePlaybackSlot;
  th.releaseSlot = releasePlaybackSlot;
  th.ensureParentDirsLocked = [](const char *p) -> bool {
    return ensureSdParentDirsLocked(String(p));
  };
  th.parseRange = [](const char *h, size_t tot, size_t &s, size_t &e) -> bool {
    return parseHttpRangeHeader(String(h), tot, s, e);
  };
  th.onSettingsSaved = loadPlayerSettingsFromSd;
  th.notifyStorage = notifyStorage;
  th.recordUpload = recordUploadBytes;
  th.recordDownload = recordDownloadBytes;
  startTurboServer(th, 81);
  webServerRunning = true;
  Serial.println("[SERVER] Web server listening on port 80 (WS: /ws | Flash Uploader: /upload)");
}

// ============================================================================
// 20. SETUP
// ============================================================================
void setup() {
  std::set_new_handler(oomNewHandler);
  setCpuFrequencyMhz(240);

  fsMutex = xSemaphoreCreateMutex();
  sdMutex = xSemaphoreCreateMutex();
  streamSlotMutex = xSemaphoreCreateMutex();
  asyncReqMutex = xSemaphoreCreateMutex();
  mdnsMutex = xSemaphoreCreateMutex();

  pinMode(UPLOAD_LED_PIN, OUTPUT);
  pinMode(DOWNLOAD_LED_PIN, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(BOOT_BUTTON, INPUT_PULLUP);
  digitalWrite(UPLOAD_LED_PIN, LOW);
  digitalWrite(DOWNLOAD_LED_PIN, LOW);
  digitalWrite(BUZZER_PIN, LOW);
  setBuiltinLed(false);

  snprintf(bootIdStr, sizeof(bootIdStr), "%08lX", (unsigned long)esp_random());

  Serial.begin(115200);
#if defined(ARDUINO_USB_CDC_ON_BOOT) && ARDUINO_USB_CDC_ON_BOOT
  unsigned long serialWaitStart = millis();
  while (!Serial && (millis() - serialWaitStart < 1500)) delay(10);
#endif

  hasPsram = psramFound() && (ESP.getPsramSize() > 0);
  initFastSdUploadBuffers();  // Allocate persistent PSRAM + DMA upload buffers once

  Serial.println("\n==========================================");
  Serial.printf("  ESP MusicStation Starting (%s)\n", HUB_BOARD_NAME);
  Serial.printf("  Chip: %s @ %lu MHz | Flash: %lu MB\n",
                ESP.getChipModel(),
                (unsigned long)ESP.getCpuFreqMHz(),
                (unsigned long)(ESP.getFlashChipSize() / (1024UL * 1024UL)));
  Serial.printf("  Boot ID: %s | Internal Heap: %lu B\n",
                bootIdStr, (unsigned long)ESP.getFreeHeap());
  if (hasPsram) {
    Serial.printf("  PSRAM: ACTIVE (%lu KB free / %lu KB total)\n",
                  (unsigned long)(ESP.getFreePsram() / 1024UL),
                  (unsigned long)(ESP.getPsramSize() / 1024UL));
  } else {
    Serial.println("  PSRAM: Disabled (Enable OPI PSRAM in Tools!)");
  }
  Serial.println("==========================================");

  initI2cDisplayBus();
  oledShowBoot(hasPsram ? "PSRAM: 8MB Active" : "PSRAM: Off", 15);

  beepShort(1);
  delay(800);

  // 1. Mount Flash Storage (SPIFFS / FFat) for gzipped web UI files
  if (!initFlashStorage()) {
    Serial.println("[ERROR] Flash storage mount failed!");
    oledShowBoot("FLASH MOUNT FAIL!", 30);
  } else {
    if (hubFS->exists(CONFIG_TMP_PATH)) hubFS->remove(CONFIG_TMP_PATH);
    Serial.printf("[OK] %s mounted (%llu / %llu KB used)\n",
                  fsTypeName,
                  (unsigned long long)(fsUsedBytes() / 1024ULL),
                  (unsigned long long)(fsTotalBytes() / 1024ULL));
    oledShowBoot((String("Flash: ") + fsTypeName + " OK").c_str(), 32);
  }

  // 2. Mount Built-in SD_MMC Card & Auto-Create /db/ and /songs/
  if (initSdCard()) {
    uint64_t sdTot = 0, sdUsed = 0;
    readCachedSdStats(sdTot, sdUsed);
    char sdBuf[22];
    snprintf(sdBuf, sizeof(sdBuf), "SD OK: %.1fGB", sdTot / 1073741824.0f);
    oledShowBoot(sdBuf, 48);
  } else {
    oledShowBoot("SD CARD MISSING!", 48);
  }

  // 3. Load NVS Network/Time, SD fallback, then Flash /config.json (highest priority)
  loadNetworkAndTimeFromNvs();
  loadPlayerSettingsFromSd();
  syncRuntimeFromConfigFile(CONFIG_PATH);
  oledShowBoot("Config Loaded", 58);

  // Hold BOOT at startup to reset Static IP to DHCP & open AP Portal
  if (digitalRead(BOOT_BUTTON) == LOW) {
    oledShowBoot("BOOT Held -> AP", 62);
    beepShort(2);
    netCfg.dhcp = true;
    saveNetworkToNvs();
    runWifiConfigPortal(false, true);
  }

  // Event-driven WiFi notifications
  WiFi.onEvent([](WiFiEvent_t event, WiFiEventInfo_t info) {
    (void)info;
    if (event == ARDUINO_EVENT_WIFI_STA_GOT_IP) {
      wifiGotIpFlag = true;
      wifiDisconnectedFlag = false;
    } else if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
      wifiDisconnectedFlag = true;
    }
  });

  // 4. Connect WiFi & Launch Web Server
  connectToSavedWiFi();
  setupWebServer();
  oledShowBoot("Web Server: Port 80", 88);
  lastWifiRetryMs = millis();

  if (WiFi.status() == WL_CONNECTED) {
    WiFi.setSleep(false);
    startOrRefreshMdns();
    oledShowBoot(("mDNS:" + netCfg.mdnsHost).c_str(), 94);
    syncTime(true);
    oledShowBoot("MusicStation Ready!", 100);
    delay(900);
    wifiGotIpFlag = false;
  } else {
    oledShowBoot("WiFi Pending...", 100);
    delay(500);
  }

  oledForceRedraw = true;
  Serial.printf("[READY] http://%s  |  http://%s.local  |  Flash Uploader: /upload\n",
                WiFi.localIP().toString().c_str(),
                netCfg.mdnsHost.c_str());
}

// ============================================================================
// 21. MAIN LOOP (NON-BLOCKING & SELF-HEALING)
// ============================================================================
void loop() {
  unsigned long now = millis();

  // 1. WiFi IP Acquired / Restored
  if (wifiGotIpFlag) {
    wifiGotIpFlag = false;
    WiFi.setSleep(false);
    esp_wifi_set_ps(WIFI_PS_NONE);
    Serial.printf("[WIFI] IP Ready: %s\n", WiFi.localIP().toString().c_str());
    oledPostAlert("WIFI CONNECTED", WiFi.SSID().c_str(), WiFi.localIP().toString().c_str(), "Server & mDNS OK", 3000, false);
    setupWebServer();
    startOrRefreshMdns();
    syncTime(false);
  }

  // 2. Apply Updated Static IP / DHCP
  if (pendingIpReapply && (int32_t)(now - ipReapplyAt) >= 0) {
    pendingIpReapply = false;
    String ssid, pass;
    if (getSavedWifiCredentials(ssid, pass)) {
      oledPostAlert("NETWORK UPDATE", "Applying new IP...", "Reconnecting WiFi", "", 4000, false);
      WiFi.disconnect(false, false);
      delay(100);
      applyStationIpConfig();
      WiFi.begin(ssid.c_str(), pass.c_str());
    }
  }

  // 3. Background WiFi Auto-Reconnect
  if (!portalPending && !restartPending && WiFi.status() != WL_CONNECTED && (now - lastWifiRetryMs >= WIFI_RETRY_INTERVAL_MS)) {
    lastWifiRetryMs = now;
    String ssid, pass;
    if (getSavedWifiCredentials(ssid, pass)) {
      Serial.println("[WIFI] Reconnecting in background...");
      applyStationIpConfig();
      WiFi.disconnect(false, false);
      WiFi.begin(ssid.c_str(), pass.c_str());
    }
  }

  // 4. mDNS & NTP Background Sync
  if (pendingMdnsRefresh) {
    pendingMdnsRefresh = false;
    startOrRefreshMdns();
  }
  if (pendingNtpResync) {
    pendingNtpResync = false;
    syncTime(true);
  }
  if (syncTimestampPending) {
    syncTimestampPending = false;
    updateLastSyncTimestamp();
  }
  if (WiFi.status() == WL_CONNECTED) {
    unsigned long syncInterval = timeSynced ? NTP_PERIODIC_SYNC_MS : NTP_RETRY_UNSYNCED_MS;
    if (now - lastNtpSyncAttemptMs >= syncInterval) {
      syncTime(false);
    }
  }

  // 5. Hardware Feedback, Dynamic LEDs, BOOT Forget, SD Upload Cleanup, WS & OLED
  serviceNotifyStorage();
  serviceTrafficAndLeds();
  serviceUploadForgetButton();
  serviceSdUploadCleanup();
  sampleMemoryStats();
  serviceWebSocketTelemetry();
  serviceOledDisplay();

  // Deferred WiFi Connect (from POST /api/wifi/connect)
  if (pendingWifiConnect && (int32_t)(now - wifiConnectAt) >= 0) {
    pendingWifiConnect = false;
    oledPostAlert("CONNECTING WIFI", pendingWifiSsid, "Please wait...", "", 4000, false);
    WiFi.disconnect(false, false);
    delay(100);
    applyStationIpConfig();
    WiFi.begin(pendingWifiSsid, pendingWifiPass);
    memset(pendingWifiPass, 0, sizeof(pendingWifiPass));  // scrub password from RAM
  }

  // Deferred WiFi Forget -> launch AP portal (from POST /api/wifi/forget)
  if (pendingWifiForget && (int32_t)(now - wifiForgetAt) >= 0) {
    pendingWifiForget = false;
    runWifiConfigPortal(true, true);
  }

  // Safe Folder Wipe for Already-Mounted Card (from config.html /api/sd/format)
  if (pendingSdFormat && activeStreamCount == 0 && !sdUploadSession.active && !sdUploadSession.cleanupPending && !turboUploadActive) {
    pendingSdFormat = false;
    if (xTaskCreatePinnedToCore(sdFormatWorkerTask, "sdFmtTask", 10240, nullptr, 1, nullptr, 1) != pdPASS) {
      setSdFmtProgress(SDFMT_FAILED, "Failed to start task", "", 0, 0, 0, "Low memory");
      sdFormatInProgress = false;
    }
  }

  // 6. Launch WiFiManager AP Portal safely after HTTP response flushes
  if (portalPending && (int32_t)(now - portalStartAt) >= 0) {
    portalPending = false;
    runWifiConfigPortal(portalForgetWifi, true);
  }

  // 7. Sustained Critical Low-Heap Self-Recovery
  if (ESP.getFreeHeap() < CRITICAL_LOW_HEAP_BYTES) {
    if (lowHeapSinceMs == 0) lowHeapSinceMs = now;
    if (!restartPending && (now - lowHeapSinceMs >= 5000UL)) {
      Serial.println("[MEM] Sustained critical low heap - restarting cleanly");
      char heapBuf[22];
      snprintf(heapBuf, sizeof(heapBuf), "Heap: %lu B", (unsigned long)ESP.getFreeHeap());
      oledPostAlert("!! LOW MEMORY !!", heapBuf, "Critical threshold", "Auto-restarting...", 0, true);
      restartPending = true;
      restartAt = now + 200;
    }
  } else {
    lowHeapSinceMs = 0;
  }

  // 8. Deferred Clean Reboot
  if (restartPending && (int32_t)(now - restartAt) >= 0) {
    restartPending = false;
    ws.closeAll();
    if (webServerRunning) server.end();
    stopTurboServer();
    if (mdnsRunning) MDNS.end();
    if (factoryWifiWipePending) {
      factoryWifiWipePending = false;
      WiFi.disconnect(true, true);
      delay(150);
    }
    delay(50);
    ESP.restart();
  }

  delay(1);
}