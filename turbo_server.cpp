#include "turbo_server.h"

#include <esp_http_server.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <esp_vfs_fat.h>
#include <esp_idf_version.h>
#include <ff.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

volatile bool turboUploadActive = false;

static httpd_handle_t gTurboServer = nullptr;
static TurboHooks gHooks = {};

extern void touchClientFromTurbo(const char *rawIp, const char *uaStr, const char *activity, bool isForwarded);

static void notifyTurboClient(httpd_req_t *req, const char *activity) {
  int fd = httpd_req_to_sockfd(req);
  if (fd < 0) return;

  char ipStr[48] = "";
  struct sockaddr_storage addr;
  socklen_t addrLen = sizeof(addr);
  if (getpeername(fd, (struct sockaddr *)&addr, &addrLen) == 0) {
    if (addr.ss_family == AF_INET) {
      struct sockaddr_in *s4 = (struct sockaddr_in *)&addr;
      inet_ntop(AF_INET, &s4->sin_addr, ipStr, sizeof(ipStr));
    } else if (addr.ss_family == AF_INET6) {
      struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&addr;
      inet_ntop(AF_INET6, &s6->sin6_addr, ipStr, sizeof(ipStr));
      // Strip IPv4-mapped IPv6 prefix "::ffff:" so IP matches Port 80
      if (strncasecmp(ipStr, "::ffff:", 7) == 0) {
        memmove(ipStr, ipStr + 7, strlen(ipStr + 7) + 1);
      }
    }
  }
  if (!ipStr[0]) return;

  bool isForwarded = false;
  char fwd[48] = "";
  if (httpd_req_get_hdr_value_str(req, "X-Forwarded-For", fwd, sizeof(fwd)) == ESP_OK && fwd[0]) {
    char *comma = strchr(fwd, ',');
    if (comma) *comma = '\0';
    strncpy(ipStr, fwd, sizeof(ipStr) - 1);
    ipStr[sizeof(ipStr) - 1] = '\0';
    isForwarded = true;
  } else if (httpd_req_get_hdr_value_str(req, "X-Real-IP", fwd, sizeof(fwd)) == ESP_OK && fwd[0]) {
    strncpy(ipStr, fwd, sizeof(ipStr) - 1);
    ipStr[sizeof(ipStr) - 1] = '\0';
    isForwarded = true;
  }

  char ua[128] = "";
  httpd_req_get_hdr_value_str(req, "User-Agent", ua, sizeof(ua));
  touchClientFromTurbo(ipStr, ua, activity, isForwarded);
}

// Persistent buffers (allocated once on server start)
static constexpr size_t TURBO_RING_SIZE = 1024 * 1024;  // 1 MB PSRAM ring buffer (power of 2)
static constexpr size_t TURBO_DMA_CHUNK = 32768;        // 32 KB aligned internal DMA SD buffer
static constexpr size_t TURBO_RX_CHUNK = 16384;         // 16 KB TCP receive chunk

static uint8_t *gRingBuf = nullptr;
static uint8_t *gRxBuf = nullptr;
static uint8_t *gWriteDmaBuf = nullptr;  // Shared 32 KB DMA buffer (upload, download & bench)

struct TurboWriteJob {
  portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
  volatile size_t head = 0;
  volatile size_t tail = 0;
  volatile size_t used = 0;
  volatile bool finished = false;
  volatile bool aborted = false;
  volatile bool failed = false;
  volatile size_t bytesWritten = 0;
  size_t expectedTotal = 0;
  char vfsTmpPath[216] = "";
  char errMsg[80] = "";
  int errCode = 200;
  SemaphoreHandle_t wakeSem = nullptr;
  SemaphoreHandle_t doneSem = nullptr;
};
static TurboWriteJob gJob;

static void allocTurboBuffers(bool forUpload) {
  if (!gJob.wakeSem) gJob.wakeSem = xSemaphoreCreateBinary();
  if (!gJob.doneSem) gJob.doneSem = xSemaphoreCreateBinary();

  if (!gWriteDmaBuf) {
    gWriteDmaBuf = static_cast<uint8_t *>(
      heap_caps_aligned_alloc(32, TURBO_DMA_CHUNK, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
  }
  if (forUpload) {
    if (!gRingBuf && gHooks.hasPsram && *gHooks.hasPsram) {
      gRingBuf = static_cast<uint8_t *>(
        heap_caps_malloc(TURBO_RING_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    }
    if (!gRxBuf) {
      gRxBuf = static_cast<uint8_t *>(
        heap_caps_malloc(TURBO_RX_CHUNK, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    }
  }
}

static void freeTurboBuffers() {
  if (gRingBuf) {
    heap_caps_free(gRingBuf);
    gRingBuf = nullptr;
  }
  if (gRxBuf) {
    heap_caps_free(gRxBuf);
    gRxBuf = nullptr;
  }
  if (gWriteDmaBuf) {
    heap_caps_free(gWriteDmaBuf);
    gWriteDmaBuf = nullptr;
  }
}

static esp_timer_handle_t gIdleFreeTimer = nullptr;
static volatile int64_t gLastTurboActivityUs = 0;
static constexpr uint64_t TURBO_IDLE_FREE_US = 5000000ULL;  // Free buffers 5s after idle

static void turboIdleFreeWork(void *arg) {
  (void)arg;
  if (turboUploadActive) return;
  if ((esp_timer_get_time() - gLastTurboActivityUs) >= (int64_t)(TURBO_IDLE_FREE_US - 250000ULL)) {
    freeTurboBuffers();
  }
}

static void turboIdleTimerCb(void *arg) {
  (void)arg;
  if (gTurboServer) {
    httpd_queue_work(gTurboServer, turboIdleFreeWork, nullptr);
  }
}

static void cancelIdleBufferFree() {
  gLastTurboActivityUs = esp_timer_get_time();
  if (gIdleFreeTimer) {
    esp_timer_stop(gIdleFreeTimer);
  }
}

static void scheduleIdleBufferFree() {
  gLastTurboActivityUs = esp_timer_get_time();
  if (gIdleFreeTimer) {
    esp_timer_stop(gIdleFreeTimer);
    esp_timer_start_once(gIdleFreeTimer, TURBO_IDLE_FREE_US);
  }
}

static void addCorsHeaders(httpd_req_t *req) {
  httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
  httpd_resp_set_hdr(req, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  httpd_resp_set_hdr(req, "Access-Control-Allow-Headers",
                     "Content-Type, Range, X-Pin, X-API-Key, X-Session-Token, X-Upload-Token, X-Auth-Token, X-Admin-Verify-Token");
  httpd_resp_set_hdr(req, "Access-Control-Expose-Headers", "Content-Range, Accept-Ranges, Content-Length");
}

static void tuneSocket(httpd_req_t *req) {
  int fd = httpd_req_to_sockfd(req);
  if (fd >= 0) {
    int yes = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
  }
}

static bool writeAllPosix(int fd, const uint8_t *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t w = ::write(fd, buf + off, len - off);
    if (w <= 0) return false;
    off += (size_t)w;
  }
  return true;
}

static bool sendAllHttpd(httpd_req_t *req, const char *buf, size_t len) {
  size_t off = 0;
  int timeouts = 0;
  while (off < len) {
    int sent = httpd_send(req, buf + off, len - off);
    if (sent == HTTPD_SOCK_ERR_TIMEOUT) {
      if (++timeouts > 2) return false;
      continue;
    }
    if (sent <= 0) return false;
    timeouts = 0;
    off += (size_t)sent;
  }
  return true;
}

static const char *getMimeForPath(const char *path) {
  const char *dot = strrchr(path, '.');
  if (!dot) return "application/octet-stream";
  if (strcasecmp(dot, ".mp3") == 0) return "audio/mpeg";
  if (strcasecmp(dot, ".json") == 0) return "application/json";
  if (strcasecmp(dot, ".wav") == 0) return "audio/wav";
  if (strcasecmp(dot, ".ogg") == 0) return "audio/ogg";
  if (strcasecmp(dot, ".flac") == 0) return "audio/flac";
  if (strcasecmp(dot, ".m4a") == 0) return "audio/mp4";
  if (strcasecmp(dot, ".jpg") == 0 || strcasecmp(dot, ".jpeg") == 0) return "image/jpeg";
  if (strcasecmp(dot, ".png") == 0) return "image/png";
  return "application/octet-stream";
}

static esp_err_t sendJsonStatus(httpd_req_t *req, const char *status, const char *json) {
  addCorsHeaders(req);
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");
  httpd_resp_set_type(req, "application/json");
  httpd_resp_set_status(req, status);
  return httpd_resp_send(req, json, HTTPD_RESP_USE_STRLEN);
}

// ============================================================================
// CORE 1 SD WRITER TASK (Drains 1 MB PSRAM ring -> 32 KB DMA POSIX writes)
// ============================================================================
static void turboSdWriterTask(void *param) {
  (void)param;
  int fd = -1;

  if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
    ::unlink(gJob.vfsTmpPath);
    bool preallocOk = false;
#if defined(ESP_IDF_VERSION) && (ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 3, 0))
    if (gJob.expectedTotal > 0) {
      preallocOk = (esp_vfs_fat_create_contiguous_file("/sdcard", gJob.vfsTmpPath, gJob.expectedTotal, true) == ESP_OK);
    }
#endif
    fd = ::open(gJob.vfsTmpPath, O_WRONLY | O_CREAT | (preallocOk ? 0 : O_TRUNC), 0666);
    xSemaphoreGive(*gHooks.sdMutex);
  }

  if (fd < 0) {
    gJob.failed = true;
    gJob.errCode = 500;
    strncpy(gJob.errMsg, "Failed to open .part file", sizeof(gJob.errMsg) - 1);
  }

  while (fd >= 0 && !gJob.failed && !gJob.aborted) {
    size_t avail = 0;
    portENTER_CRITICAL(&gJob.mux);
    avail = gJob.used;
    portEXIT_CRITICAL(&gJob.mux);

    bool finishing = gJob.finished;
    if (avail < TURBO_DMA_CHUNK && !(finishing && avail > 0)) {
      if (finishing) break;
      xSemaphoreTake(gJob.wakeSem, pdMS_TO_TICKS(10));
      continue;
    }

    size_t toPull = (avail > TURBO_DMA_CHUNK) ? TURBO_DMA_CHUNK : avail;
    if (!finishing && toPull >= 512) {
      toPull &= ~(size_t)511;  // Keep SD writes 512-byte sector-aligned
    }

    size_t t = 0;
    portENTER_CRITICAL(&gJob.mux);
    t = gJob.tail;
    portEXIT_CRITICAL(&gJob.mux);

    size_t firstPart = TURBO_RING_SIZE - t;
    if (firstPart >= toPull) {
      memcpy(gWriteDmaBuf, gRingBuf + t, toPull);
    } else {
      memcpy(gWriteDmaBuf, gRingBuf + t, firstPart);
      memcpy(gWriteDmaBuf + firstPart, gRingBuf, toPull - firstPart);
    }

    portENTER_CRITICAL(&gJob.mux);
    gJob.tail = (t + toPull) & (TURBO_RING_SIZE - 1);
    gJob.used -= toPull;
    portEXIT_CRITICAL(&gJob.mux);

    if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
      bool ok = writeAllPosix(fd, gWriteDmaBuf, toPull);
      xSemaphoreGive(*gHooks.sdMutex);
      if (!ok) {
        gJob.failed = true;
        gJob.errCode = 507;
        strncpy(gJob.errMsg, "SD write failed (full or removed)", sizeof(gJob.errMsg) - 1);
        break;
      }
      gJob.bytesWritten += toPull;
      if (gHooks.recordUpload) gHooks.recordUpload(toPull);
    } else {
      gJob.failed = true;
      gJob.errCode = 503;
      strncpy(gJob.errMsg, "SD busy during write", sizeof(gJob.errMsg) - 1);
      break;
    }
  }

  if (fd >= 0) {
    if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
      ::close(fd);
      if (gJob.aborted || gJob.failed) ::unlink(gJob.vfsTmpPath);
      xSemaphoreGive(*gHooks.sdMutex);
    } else {
      ::close(fd);
    }
  }

  if (gJob.doneSem) xSemaphoreGive(gJob.doneSem);
  vTaskDelete(nullptr);
}

// ============================================================================
// OPTIONS /* — CORS PREFLIGHT (Cached 24h by browser)
// ============================================================================
static esp_err_t handleTurboOptions(httpd_req_t *req) {
  addCorsHeaders(req);
  httpd_resp_set_hdr(req, "Access-Control-Max-Age", "86400");
  httpd_resp_set_status(req, "204 No Content");
  return httpd_resp_send(req, nullptr, 0);
}

// ============================================================================
// POST /api/upload?path=... — HIGH-SPEED BSD SOCKET UPLOAD
// ============================================================================
static esp_err_t handleTurboUpload(httpd_req_t *req) {
  tuneSocket(req);
  notifyTurboClient(req, "Uploading");

  // 1. Check Admin Verification Token (passed through checkPin hook)
  char tokBuf[72] = "";
  httpd_req_get_hdr_value_str(req, "X-Admin-Verify-Token", tokBuf, sizeof(tokBuf));
  if (gHooks.checkPin && !gHooks.checkPin(tokBuf)) {
    return sendJsonStatus(req, "403 Forbidden", "{\"ok\":false,\"error\":\"Admin verification required\",\"needAdminVerify\":true}");
  }

  if (!*gHooks.sdReady || *gHooks.sdFormatInProgress) {
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"SD card not mounted\"}");
  }

  // 2. Parse ?path=
  char query[256] = "";
  char rawPath[220] = "";
  if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK || httpd_query_key_value(query, "path", rawPath, sizeof(rawPath)) != ESP_OK) {
    return sendJsonStatus(req, "400 Bad Request", "{\"ok\":false,\"error\":\"Missing ?path= parameter\"}");
  }

  char cleanPath[192] = "";
  if (!gHooks.sanitizeSdPath(rawPath, cleanPath, sizeof(cleanPath))) {
    return sendJsonStatus(req, "400 Bad Request", "{\"ok\":false,\"error\":\"Invalid SD path\"}");
  }

  if (gHooks.isStreaming && gHooks.isStreaming(cleanPath, false)) {
    return sendJsonStatus(req, "409 Conflict", "{\"ok\":false,\"error\":\"File is currently being played\"}");
  }

  size_t total = req->content_len;
  uint64_t freeB = (*gHooks.sdTotalBytes > *gHooks.sdUsedBytes) ? (*gHooks.sdTotalBytes - *gHooks.sdUsedBytes) : 0;
  if (*gHooks.sdTotalBytes > 0 && total > 0 && freeB < ((uint64_t)total + 65536ULL)) {
    return sendJsonStatus(req, "507 Insufficient Storage", "{\"ok\":false,\"error\":\"Insufficient SD space\"}");
  }

  // Ensure parent directory exists
  bool parentOk = false;
  if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
    parentOk = gHooks.ensureParentDirsLocked(cleanPath);
    xSemaphoreGive(*gHooks.sdMutex);
  }
  if (!parentOk) {
    return sendJsonStatus(req, "500 Internal Server Error", "{\"ok\":false,\"error\":\"Failed to create parent folder\"}");
  }

  char vfsFinalPath[216];
  char vfsTmpPath[224];
  snprintf(vfsFinalPath, sizeof(vfsFinalPath), "/sdcard%s", cleanPath);
  snprintf(vfsTmpPath, sizeof(vfsTmpPath), "/sdcard%s.part", cleanPath);

  cancelIdleBufferFree();
  allocTurboBuffers(true);
  if (!gRxBuf || !gWriteDmaBuf) {
    freeTurboBuffers();
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"Upload buffers unavailable\"}");
  }

  turboUploadActive = true;
  int64_t tStartUs = esp_timer_get_time();
  bool ok = true;
  int errCode = 200;
  char errMsg[80] = "";
  size_t writtenBytes = 0;

  // Fast path for small files (<= 64 KB JSON/metadata): direct write without spawning a task
  if (total <= 65536 || !gRingBuf) {
    int fd = -1;
    if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
      ::unlink(vfsTmpPath);
      fd = ::open(vfsTmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0666);
      xSemaphoreGive(*gHooks.sdMutex);
    }
    if (fd < 0) {
      ok = false;
      errCode = 500;
      strncpy(errMsg, "Failed to open .part file", sizeof(errMsg) - 1);
    } else {
      size_t rem = total;
      size_t bufUsed = 0;
      while (rem > 0 && ok) {
        size_t want = (rem < (TURBO_DMA_CHUNK - bufUsed)) ? rem : (TURBO_DMA_CHUNK - bufUsed);
        int r = httpd_req_recv(req, (char *)(gWriteDmaBuf + bufUsed), want);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) {
          ok = false;
          errCode = 400;
          strncpy(errMsg, "Upload connection dropped", sizeof(errMsg) - 1);
          break;
        }
        bufUsed += (size_t)r;
        rem -= (size_t)r;
        if (bufUsed >= TURBO_DMA_CHUNK || rem == 0) {
          if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(3000)) == pdTRUE) {
            bool wOk = writeAllPosix(fd, gWriteDmaBuf, bufUsed);
            xSemaphoreGive(*gHooks.sdMutex);
            if (!wOk) {
              ok = false;
              errCode = 507;
              strncpy(errMsg, "SD write failed", sizeof(errMsg) - 1);
            } else {
              writtenBytes += bufUsed;
              if (gHooks.recordUpload) gHooks.recordUpload(bufUsed);
            }
          } else {
            ok = false;
            errCode = 503;
            strncpy(errMsg, "SD busy", sizeof(errMsg) - 1);
          }
          bufUsed = 0;
        }
      }
      if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
        ::close(fd);
        if (!ok) ::unlink(vfsTmpPath);
        xSemaphoreGive(*gHooks.sdMutex);
      } else {
        ::close(fd);
      }
    }
  } else {
    // High-speed dual-core pipeline for MP3 files (> 64 KB)
    gJob.head = 0;
    gJob.tail = 0;
    gJob.used = 0;
    gJob.finished = false;
    gJob.aborted = false;
    gJob.failed = false;
    gJob.bytesWritten = 0;
    gJob.expectedTotal = total;
    gJob.errCode = 200;
    gJob.errMsg[0] = '\0';
    strncpy(gJob.vfsTmpPath, vfsTmpPath, sizeof(gJob.vfsTmpPath) - 1);

    xSemaphoreTake(gJob.wakeSem, 0);
    xSemaphoreTake(gJob.doneSem, 0);

    BaseType_t started = xTaskCreatePinnedToCore(
      turboSdWriterTask, "turboSdWr", 6144, nullptr, 3, nullptr, 1);
    if (started != pdPASS) {
      ok = false;
      errCode = 500;
      strncpy(errMsg, "Failed to start SD writer", sizeof(errMsg) - 1);
    } else {
      size_t rem = total;
      while (rem > 0 && !gJob.failed) {
        size_t want = (rem < TURBO_RX_CHUNK) ? rem : TURBO_RX_CHUNK;
        int r = httpd_req_recv(req, (char *)gRxBuf, want);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) {
          gJob.aborted = true;
          ok = false;
          errCode = 400;
          strncpy(errMsg, "Client disconnected mid-upload", sizeof(errMsg) - 1);
          break;
        }

        // Push received TCP bytes into 1 MB PSRAM ring buffer
        size_t off = 0;
        unsigned long stallStart = millis();
        while (off < (size_t)r && !gJob.failed && !gJob.aborted) {
          size_t freeSpace = 0;
          size_t h = 0;
          portENTER_CRITICAL(&gJob.mux);
          freeSpace = TURBO_RING_SIZE - gJob.used;
          h = gJob.head;
          portEXIT_CRITICAL(&gJob.mux);

          if (freeSpace == 0) {
            if (millis() - stallStart > 8000UL) {
              gJob.aborted = true;
              ok = false;
              errCode = 504;
              strncpy(errMsg, "SD write stalled", sizeof(errMsg) - 1);
              break;
            }
            vTaskDelay(1);
            continue;
          }

          size_t chunk = ((size_t)r - off < freeSpace) ? ((size_t)r - off) : freeSpace;
          size_t firstPart = TURBO_RING_SIZE - h;
          if (firstPart >= chunk) {
            memcpy(gRingBuf + h, gRxBuf + off, chunk);
          } else {
            memcpy(gRingBuf + h, gRxBuf + off, firstPart);
            memcpy(gRingBuf, gRxBuf + off + firstPart, chunk - firstPart);
          }

          portENTER_CRITICAL(&gJob.mux);
          gJob.head = (h + chunk) & (TURBO_RING_SIZE - 1);
          gJob.used += chunk;
          bool wake = (gJob.used >= TURBO_DMA_CHUNK);
          portEXIT_CRITICAL(&gJob.mux);

          if (wake) xSemaphoreGive(gJob.wakeSem);
          off += chunk;
        }
        rem -= (size_t)r;
      }

      gJob.finished = true;
      xSemaphoreGive(gJob.wakeSem);
      xSemaphoreTake(gJob.doneSem, pdMS_TO_TICKS(15000));

      if (ok && gJob.failed) {
        ok = false;
        errCode = gJob.errCode;
        strncpy(errMsg, gJob.errMsg, sizeof(errMsg) - 1);
      }
      writtenBytes = gJob.bytesWritten;
    }
  }

  // Atomic commit: replace existing file -> rename .part to final
  if (ok && writtenBytes != total) {
    ok = false;
    errCode = 400;
    strncpy(errMsg, "Incomplete upload received", sizeof(errMsg) - 1);
  }

  if (ok && xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(2000)) == pdTRUE) {
    struct stat st;
    size_t oldSz = 0;
    if (::stat(vfsFinalPath, &st) == 0) {
      oldSz = (size_t)st.st_size;
      if (::unlink(vfsFinalPath) != 0) {
        ok = false;
        errCode = 500;
        strncpy(errMsg, "Could not replace existing file", sizeof(errMsg) - 1);
      }
    }
    if (ok && ::rename(vfsTmpPath, vfsFinalPath) != 0) {
      ok = false;
      errCode = 500;
      strncpy(errMsg, "Failed to finalize .part rename", sizeof(errMsg) - 1);
    }
    if (ok) {
      if (*gHooks.sdUsedBytes >= oldSz) *gHooks.sdUsedBytes -= oldSz;
      *gHooks.sdUsedBytes += writtenBytes;
      if (*gHooks.sdTotalBytes > 0 && *gHooks.sdUsedBytes > *gHooks.sdTotalBytes) {
        *gHooks.sdUsedBytes = *gHooks.sdTotalBytes;
      }
    }
    xSemaphoreGive(*gHooks.sdMutex);
  }

  if (!ok && xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
    ::unlink(vfsTmpPath);
    xSemaphoreGive(*gHooks.sdMutex);
  }

  turboUploadActive = false;
  scheduleIdleBufferFree();

  if (ok) {
    double secs = (esp_timer_get_time() - tStartUs) / 1000000.0;
    double kbps = (secs > 0.001) ? (writtenBytes / 1024.0 / secs) : 0.0;
    Serial.printf("[TURBO-UP] OK -> %s (%u B in %.2fs = %.0f KB/s)\n",
                  cleanPath, (unsigned)writtenBytes, secs, kbps);
    if (strcmp(cleanPath, "/db/settings.json") == 0 && gHooks.onSettingsSaved) {
      gHooks.onSettingsSaved();
    }
    if (gHooks.notifyStorage) gHooks.notifyStorage();

    char resp[320];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"path\":\"%s\",\"bytes\":%u,\"kbps\":%.1f}",
             cleanPath, (unsigned)writtenBytes, kbps);
    return sendJsonStatus(req, "200 OK", resp);
  }

  Serial.printf("[TURBO-UP] FAIL (%d) %s -> %s\n", errCode, cleanPath, errMsg);
  char resp[192];
  snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"%s\"}", errMsg[0] ? errMsg : "Upload failed");
  const char *stStr = (errCode == 400)   ? "400 Bad Request"
                      : (errCode == 409) ? "409 Conflict"
                      : (errCode == 503) ? "503 Service Unavailable"
                      : (errCode == 507) ? "507 Insufficient Storage"
                                         : "500 Internal Server Error";
  return sendJsonStatus(req, stStr, resp);
}

// ============================================================================
// GET /songs/* & /db/* — HIGH-SPEED BSD SOCKET DOWNLOAD / RANGE STREAMING
// ============================================================================
static esp_err_t handleTurboDownload(httpd_req_t *req) {
  tuneSocket(req);

  if (!*gHooks.sdReady || *gHooks.sdFormatInProgress) {
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"SD not mounted\"}");
  }

  char cleanPath[192] = "";
  if (!gHooks.sanitizeSdPath(req->uri, cleanPath, sizeof(cleanPath))) {
    return sendJsonStatus(req, "400 Bad Request", "{\"ok\":false,\"error\":\"Invalid path\"}");
  }

  char vfsPath[216];
  snprintf(vfsPath, sizeof(vfsPath), "/sdcard%s", cleanPath);

  int fd = -1;
  size_t totalSize = 0;
  if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
    struct stat st;
    if (::stat(vfsPath, &st) == 0 && !S_ISDIR(st.st_mode)) {
      totalSize = (size_t)st.st_size;
      fd = ::open(vfsPath, O_RDONLY);
    }
    xSemaphoreGive(*gHooks.sdMutex);
  } else {
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"SD busy\"}");
  }

  if (fd < 0) {
    addCorsHeaders(req);
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "File not found");
    return ESP_OK;
  }

  bool isSong = (strncmp(cleanPath, "/songs/", 7) == 0);
  notifyTurboClient(req, isSong ? "Streaming" : "Library");
  int8_t slotIdx = (isSong && gHooks.acquireSlot) ? gHooks.acquireSlot(cleanPath) : -1;

  int httpCode = 200;
  size_t startOff = 0;
  size_t endOff = (totalSize > 0) ? (totalSize - 1) : 0;

  char rangeHdr[96] = "";
  if (httpd_req_get_hdr_value_str(req, "Range", rangeHdr, sizeof(rangeHdr)) == ESP_OK && rangeHdr[0]) {
    if (!gHooks.parseRange(rangeHdr, totalSize, startOff, endOff)) {
      if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        ::close(fd);
        xSemaphoreGive(*gHooks.sdMutex);
      } else {
        ::close(fd);
      }
      if (slotIdx >= 0 && gHooks.releaseSlot) gHooks.releaseSlot(slotIdx);
      addCorsHeaders(req);
      httpd_resp_set_status(req, "416 Range Not Satisfiable");
      return httpd_resp_send(req, "Range Not Satisfiable", HTTPD_RESP_USE_STRLEN);
    }
    httpCode = 206;
  }

  if (startOff > 0) {
    if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
      ::lseek(fd, (off_t)startOff, SEEK_SET);
      xSemaphoreGive(*gHooks.sdMutex);
    }
  }

  // Cap ONLY open-ended streaming ranges ("bytes=start-") so explicit bounded
  // ranges (like ID3 cover art fetches "bytes=65536-450000") are NEVER truncated.
  if (httpCode == 206 && isSong) {
    const char *dash = strchr(rangeHdr, '-');
    bool isOpenEnded = (dash != nullptr);
    if (dash) {
      const char *p = dash + 1;
      while (*p == ' ' || *p == '\t') p++;
      if (*p >= '0' && *p <= '9') isOpenEnded = false;
    }
    if (isOpenEnded) {
      // 1 MB on track start (covers embedded art + initial audio in 1 request), 512 KB after
      const size_t maxChunk = (startOff == 0) ? 1048576UL : 524288UL;
      if (endOff >= startOff && (endOff - startOff + 1) > maxChunk) {
        endOff = startOff + maxChunk - 1;
      }
    }
  }
  size_t sendLen = (totalSize == 0) ? 0 : (endOff - startOff + 1);
  const char *mime = getMimeForPath(cleanPath);

  char hdr[512];
  int hdrLen = 0;
  if (httpCode == 206) {
    hdrLen = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 206 Partial Content\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %u\r\n"
                      "Accept-Ranges: bytes\r\n"
                      "Content-Range: bytes %u-%u/%u\r\n"
                      "Access-Control-Allow-Origin: *\r\n"
                      "Access-Control-Expose-Headers: Content-Range, Accept-Ranges, Content-Length\r\n"
                      "Cache-Control: %s\r\n"
                      "Connection: keep-alive\r\n\r\n",
                      mime, (unsigned)sendLen, (unsigned)startOff, (unsigned)endOff, (unsigned)totalSize,
                      isSong ? "public, max-age=3600" : "no-store");
  } else {
    hdrLen = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %u\r\n"
                      "Accept-Ranges: bytes\r\n"
                      "Access-Control-Allow-Origin: *\r\n"
                      "Access-Control-Expose-Headers: Content-Range, Accept-Ranges, Content-Length\r\n"
                      "Cache-Control: %s\r\n"
                      "Connection: keep-alive\r\n\r\n",
                      mime, (unsigned)sendLen,
                      isSong ? "public, max-age=3600" : "no-store");
  }

  cancelIdleBufferFree();
  allocTurboBuffers(false);
  if (!gWriteDmaBuf) {
    if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
      ::close(fd);
      xSemaphoreGive(*gHooks.sdMutex);
    } else {
      ::close(fd);
    }
    if (slotIdx >= 0 && gHooks.releaseSlot) gHooks.releaseSlot(slotIdx);
    freeTurboBuffers();
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"Low memory\"}");
  }

  bool ok = sendAllHttpd(req, hdr, (size_t)hdrLen);
  size_t rem = sendLen;

  while (ok && rem > 0) {
    size_t want = (rem < TURBO_DMA_CHUNK) ? rem : TURBO_DMA_CHUNK;
    ssize_t n = -1;
    if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(1500)) == pdTRUE) {
      n = ::read(fd, gWriteDmaBuf, want);
      xSemaphoreGive(*gHooks.sdMutex);
    }
    if (n <= 0) {
      ok = false;
      break;
    }
    if (!sendAllHttpd(req, (const char *)gWriteDmaBuf, (size_t)n)) {
      ok = false;
      break;
    }
    rem -= (size_t)n;
    if (gHooks.recordDownload) gHooks.recordDownload((size_t)n);
  }

  if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(1000)) == pdTRUE) {
    ::close(fd);
    xSemaphoreGive(*gHooks.sdMutex);
  } else {
    ::close(fd);
  }
  if (slotIdx >= 0 && gHooks.releaseSlot) gHooks.releaseSlot(slotIdx);
  scheduleIdleBufferFree();

  return ok ? ESP_OK : ESP_FAIL;
}

// ============================================================================
// GET /api/bench — RAW 2 MB SD CARD SPEED TEST (Shows physical SD limit)
// ============================================================================
static double benchWriteFile(const char *path, uint8_t *buf, size_t chunkSz,
                             size_t totalBytes, bool prealloc) {
  ::unlink(path);
#if defined(ESP_IDF_VERSION) && (ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 3, 0))
  if (prealloc) {
    // Pre-allocate contiguous FAT32 clusters before writing
    esp_vfs_fat_create_contiguous_file("/sdcard", path, totalBytes, true);
  }
#else
  (void)prealloc;
#endif
  int64_t t0 = esp_timer_get_time();
  int fd = ::open(path, O_WRONLY | O_CREAT | (prealloc ? 0 : O_TRUNC), 0666);
  if (fd < 0) return 0.0;
  for (size_t off = 0; off < totalBytes; off += chunkSz) {
    size_t n = (totalBytes - off < chunkSz) ? (totalBytes - off) : chunkSz;
    if (!writeAllPosix(fd, buf, n)) break;
  }
  ::close(fd);
  double sec = (esp_timer_get_time() - t0) / 1000000.0;
  return (sec > 0.001) ? (totalBytes / 1024.0 / sec) : 0.0;
}

static esp_err_t handleTurboBench(httpd_req_t *req) {
  if (!*gHooks.sdReady) {
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"SD not ready\"}");
  }
  cancelIdleBufferFree();
  allocTurboBuffers(false);
  if (!gWriteDmaBuf) {
    return sendJsonStatus(req, "503 Service Unavailable", "{\"ok\":false,\"error\":\"Low memory\"}");
  }

  const char *testPath = "/sdcard/db/_bench.tmp";
  const size_t totalBytes = 4UL * 1024UL * 1024UL;  // 4 MB sustained test

  uint32_t clusterBytes = 0;
  double w32 = 0, w64 = 0, w128 = 0, wPre32 = 0, r32 = 0;

  // Allocate temporary 128 KB internal DMA buffer for chunk comparison
  uint8_t *bigBuf = static_cast<uint8_t *>(
    heap_caps_aligned_alloc(32, 131072, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
  if (bigBuf) memset(bigBuf, 0xA5, 131072);
  memset(gWriteDmaBuf, 0xA5, TURBO_DMA_CHUNK);

  if (xSemaphoreTake(*gHooks.sdMutex, pdMS_TO_TICKS(5000)) == pdTRUE) {
    // 1. Check FAT32 cluster size (drive "1:" because FFat uses "0:")
    FATFS *fs = nullptr;
    DWORD freClust = 0;
    if (f_getfree("1:", &freClust, &fs) == FR_OK && fs) {
      clusterBytes = (uint32_t)fs->csize * 512UL;
    }

    // 2. Write tests: 32 KB, 64 KB, 128 KB, and pre-allocated 32 KB
    w32 = benchWriteFile(testPath, gWriteDmaBuf, 32768, totalBytes, false);
    if (bigBuf) {
      w64 = benchWriteFile(testPath, bigBuf, 65536, totalBytes, false);
      w128 = benchWriteFile(testPath, bigBuf, 131072, totalBytes, false);
    }
    wPre32 = benchWriteFile(testPath, gWriteDmaBuf, 32768, totalBytes, true);

    // 3. Read test (32 KB chunks)
    int64_t t1 = esp_timer_get_time();
    int fd = ::open(testPath, O_RDONLY);
    if (fd >= 0) {
      for (size_t off = 0; off < totalBytes; off += TURBO_DMA_CHUNK) {
        if (::read(fd, gWriteDmaBuf, TURBO_DMA_CHUNK) <= 0) break;
      }
      ::close(fd);
      double rSec = (esp_timer_get_time() - t1) / 1000000.0;
      r32 = (rSec > 0.001) ? (totalBytes / 1024.0 / rSec) : 0.0;
    }

    ::unlink(testPath);
    xSemaphoreGive(*gHooks.sdMutex);
  }

  if (bigBuf) heap_caps_free(bigBuf);
  freeTurboBuffers();

  char resp[280];
  snprintf(resp, sizeof(resp),
           "{\"ok\":true,\"clusterBytes\":%u,\"write32K\":%.1f,\"write64K\":%.1f,"
           "\"write128K\":%.1f,\"writePrealloc32K\":%.1f,\"read32K\":%.1f}",
           (unsigned)clusterBytes, w32, w64, w128, wPre32, r32);
  return sendJsonStatus(req, "200 OK", resp);
}

// ============================================================================
// SERVER START / STOP
// ============================================================================
bool startTurboServer(const TurboHooks &hooks, uint16_t port) {
  gHooks = hooks;
  if (gTurboServer) return true;

  httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
  cfg.server_port = port;
  cfg.ctrl_port = 32769;
  cfg.max_open_sockets = 6;
  cfg.max_uri_handlers = 8;
  cfg.stack_size = 8192;
  cfg.task_priority = 5;
  cfg.core_id = 0;  // Pin TCP RX/TX next to Wi-Fi/LwIP on Core 0
  cfg.lru_purge_enable = true;
  cfg.recv_wait_timeout = 15;
  cfg.send_wait_timeout = 5;
  cfg.uri_match_fn = httpd_uri_match_wildcard;

  if (httpd_start(&gTurboServer, &cfg) != ESP_OK) {
    Serial.println("[TURBO] Failed to start Port 81 server!");
    gTurboServer = nullptr;
    return false;
  }

  static const httpd_uri_t optUri = { "/*", HTTP_OPTIONS, handleTurboOptions, nullptr };
  static const httpd_uri_t upUri = { "/api/upload", HTTP_POST, handleTurboUpload, nullptr };
  static const httpd_uri_t songUri = { "/songs/*", HTTP_GET, handleTurboDownload, nullptr };
  static const httpd_uri_t dbUri = { "/db/*", HTTP_GET, handleTurboDownload, nullptr };
  static const httpd_uri_t bnchUri = { "/api/bench", HTTP_GET, handleTurboBench, nullptr };

  httpd_register_uri_handler(gTurboServer, &optUri);
  httpd_register_uri_handler(gTurboServer, &upUri);
  httpd_register_uri_handler(gTurboServer, &songUri);
  httpd_register_uri_handler(gTurboServer, &dbUri);
  httpd_register_uri_handler(gTurboServer, &bnchUri);

  if (!gIdleFreeTimer) {
    esp_timer_create_args_t tArgs = {};
    tArgs.callback = turboIdleTimerCb;
    tArgs.name = "turboIdleFree";
    esp_timer_create(&tArgs, &gIdleFreeTimer);
  }

  Serial.printf("[TURBO] High-speed server listening on port %u (/api/upload, /songs/*, /api/bench)\n", port);
  return true;
}

void stopTurboServer() {
  if (gIdleFreeTimer) {
    esp_timer_stop(gIdleFreeTimer);
    esp_timer_delete(gIdleFreeTimer);
    gIdleFreeTimer = nullptr;
  }
  if (gTurboServer) {
    httpd_stop(gTurboServer);
    gTurboServer = nullptr;
  }
  freeTurboBuffers();
}
