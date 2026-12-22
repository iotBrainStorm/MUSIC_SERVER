#pragma once
#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

struct TurboHooks {
  SemaphoreHandle_t *sdMutex;
  bool *sdReady;
  volatile bool *sdFormatInProgress;
  bool *hasPsram;
  uint64_t *sdTotalBytes;
  uint64_t *sdUsedBytes;

  bool (*checkPin)(const char *pin);
  bool (*sanitizeSdPath)(const char *raw, char *out, size_t outSz);
  bool (*isStreaming)(const char *path, bool matchPrefix);
  int8_t (*acquireSlot)(const char *path);
  void (*releaseSlot)(int8_t slot);
  bool (*ensureParentDirsLocked)(const char *path);
  bool (*parseRange)(const char *hdr, size_t total, size_t &outStart, size_t &outEnd);
  void (*onSettingsSaved)();
  void (*notifyStorage)();
  void (*recordUpload)(size_t n);
  void (*recordDownload)(size_t n);
};

extern volatile bool turboUploadActive;

bool startTurboServer(const TurboHooks &hooks, uint16_t port = 81);
void stopTurboServer();
