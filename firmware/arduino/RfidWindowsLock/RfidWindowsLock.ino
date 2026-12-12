/*
 * ============================================================================
 *  RFID Windows Lock - ESP32 (30-Pin) + RC522 (MFRC522)
 *  Arduino IDE Sketch (.ino)
 * ============================================================================
 *
 *  WIRING DIAGRAM (ESP32 30-Pin DevKit v1  <--->  MFRC522 / RC522 Module)
 *  --------------------------------------------------------------------------
 *  RC522 Pin     | ESP32 (30-Pin) Pin | Notes
 *  --------------|--------------------|--------------------------------------
 *  SDA  (SS)     | GPIO 5  (D5)       | SPI Chip Select (Slave Select)
 *  SCK           | GPIO 18 (D18)      | SPI Clock (VSPI SCK)
 *  MOSI          | GPIO 23 (D23)      | SPI Master Out Slave In (VSPI MOSI)
 *  MISO          | GPIO 19 (D19)      | SPI Master In Slave Out (VSPI MISO)
 *  IRQ           | (Not Connected)    | Leave floating / unconnected
 *  GND           | GND                | Common Ground
 *  RST           | GPIO 22 (D22)      | Reset pin
 *  3.3V          | 3V3                | *** 3.3V ONLY! NEVER CONNECT TO 5V ***
 *
 *  OPTIONAL FEEDBACK & CONTROLS:
 *  - Built-in LED : GPIO 2  (Onboard blue LED on 30-pin ESP32)
 *  - Buzzer (+)   : GPIO 4  (D4) -> Buzzer (- ) to GND (optional)
 *  - Factory Reset: Hold onboard BOOT button (GPIO 0) for 5 seconds
 *
 *  ARDUINO IDE SETUP:
 *  1. Board Manager: Install "esp32" by Espressif Systems.
 *  2. Select Board : "DOIT ESP32 DEVKIT V1" (or "ESP32 Dev Module").
 *  3. Library Mgr  : Install "MFRC522" by GithubCommunity (v1.4.11+).
 *  4. Upload Speed : 115200 or 921600 | Serial Monitor: 115200 baud.
 * ============================================================================
 */

#include <SPI.h>
#include <MFRC522.h>
#include <Preferences.h>
#include <mbedtls/md.h>

#ifndef FW_VERSION
#define FW_VERSION "1.0.0"
#endif

// ============================================================================
// Pin Configuration (ESP32 30-Pin DevKit v1)
// ============================================================================
static constexpr uint8_t PIN_RC522_SS  = 5;   // RC522 SDA (SS) -> GPIO 5
static constexpr uint8_t PIN_RC522_RST = 22;  // RC522 RST      -> GPIO 22
// Hardware VSPI pins used automatically by SPI.begin():
//   SCK  = GPIO 18
//   MISO = GPIO 19
//   MOSI = GPIO 23

static constexpr uint8_t PIN_LED       = 2;   // Onboard blue LED
static constexpr uint8_t PIN_BUZZER    = 4;   // Optional buzzer (+ on GPIO 4, - on GND)
static constexpr uint8_t PIN_BOOT_BTN  = 0;   // Onboard BOOT button (active LOW)

// ============================================================================
// Security & Timing Constants
// ============================================================================
static constexpr size_t   MAX_CARDS             = 16;
static constexpr size_t   SECRET_LEN            = 32;
static constexpr size_t   HASH_LEN              = 32;
static constexpr uint32_t CARD_COOLDOWN_MS      = 2500;
static constexpr uint32_t ENROLL_WINDOW_MS      = 15000;
static constexpr uint32_t CHALLENGE_TIMEOUT_MS  = 5000;
static constexpr uint32_t FACTORY_RESET_HOLD_MS = 5000;

MFRC522 mfrc522(PIN_RC522_SS, PIN_RC522_RST);
Preferences prefs;

// State
static bool     g_provisioned = false;
static uint8_t  g_secret[SECRET_LEN] = {0};
static uint8_t  g_cardHashes[MAX_CARDS][HASH_LEN];
static size_t   g_cardCount = 0;

static bool     g_enrollMode = false;
static uint32_t g_enrollStartMs = 0;

static bool     g_awaitingChallenge = false;
static uint32_t g_challengeReqMs = 0;
static uint8_t  g_pendingUidHash[HASH_LEN] = {0};
static char     g_pendingUidHex[HASH_LEN * 2 + 1] = {0};

static uint32_t g_lastCardScanMs = 0;
static uint32_t g_bootPressStartMs = 0;
static String   g_serialBuf;

// ============================================================================
// Utility Helpers
// ============================================================================
static void bytesToHex(const uint8_t* in, size_t len, char* out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static bool hexToBytes(const char* hex, uint8_t* out, size_t outLen) {
    if (!hex || strlen(hex) != outLen * 2) return false;
    for (size_t i = 0; i < outLen; ++i) {
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int h = nibble(hi), l = nibble(lo);
        if (h < 0 || l < 0) return false;
        out[i] = static_cast<uint8_t>((h << 4) | l);
    }
    return true;
}

static void sha256(const uint8_t* data, size_t len, uint8_t out[HASH_LEN]) {
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md(info, data, len, out);
}

static void hmacSha256(const uint8_t* key, size_t keyLen,
                       const uint8_t* msg, size_t msgLen,
                       uint8_t out[HASH_LEN]) {
    // RFC 2104 HMAC-SHA256 using mbedtls_md (compatible with all ESP32 core versions)
    static constexpr size_t BLOCK_SIZE = 64;
    uint8_t k0[BLOCK_SIZE] = {0};
    if (keyLen > BLOCK_SIZE) {
        sha256(key, keyLen, k0);
    } else {
        memcpy(k0, key, keyLen);
    }

    uint8_t ipad[BLOCK_SIZE];
    uint8_t opad[BLOCK_SIZE];
    for (size_t i = 0; i < BLOCK_SIZE; ++i) {
        ipad[i] = k0[i] ^ 0x36;
        opad[i] = k0[i] ^ 0x5c;
    }

    uint8_t inner[HASH_LEN];
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, info, 0);

    mbedtls_md_starts(&ctx);
    mbedtls_md_update(&ctx, ipad, BLOCK_SIZE);
    mbedtls_md_update(&ctx, msg, msgLen);
    mbedtls_md_finish(&ctx, inner);

    mbedtls_md_starts(&ctx);
    mbedtls_md_update(&ctx, opad, BLOCK_SIZE);
    mbedtls_md_update(&ctx, inner, HASH_LEN);
    mbedtls_md_finish(&ctx, out);

    mbedtls_md_free(&ctx);
}

static void feedbackSuccess() {
    digitalWrite(PIN_LED, HIGH);
    digitalWrite(PIN_BUZZER, HIGH);
    delay(80);
    digitalWrite(PIN_BUZZER, LOW);
    digitalWrite(PIN_LED, LOW);
}

static void feedbackDenied() {
    for (int i = 0; i < 3; ++i) {
        digitalWrite(PIN_LED, HIGH);
        digitalWrite(PIN_BUZZER, HIGH);
        delay(60);
        digitalWrite(PIN_LED, LOW);
        digitalWrite(PIN_BUZZER, LOW);
        delay(60);
    }
}

static void feedbackEnroll() {
    for (int i = 0; i < 2; ++i) {
        digitalWrite(PIN_LED, HIGH);
        digitalWrite(PIN_BUZZER, HIGH);
        delay(120);
        digitalWrite(PIN_LED, LOW);
        digitalWrite(PIN_BUZZER, LOW);
        delay(80);
    }
}

// ============================================================================
// NVS Storage
// ============================================================================
static void loadConfig() {
    prefs.begin("rfidlock", true);
    g_provisioned = prefs.getBool("prov", false);
    if (g_provisioned) {
        size_t readLen = prefs.getBytes("secret", g_secret, SECRET_LEN);
        if (readLen != SECRET_LEN) {
            g_provisioned = false;
        }
    }
    g_cardCount = prefs.getUInt("count", 0);
    if (g_cardCount > MAX_CARDS) g_cardCount = MAX_CARDS;
    for (size_t i = 0; i < g_cardCount; ++i) {
        char key[16];
        snprintf(key, sizeof(key), "card_%u", static_cast<unsigned>(i));
        prefs.getBytes(key, g_cardHashes[i], HASH_LEN);
    }
    prefs.end();
}

static bool saveSecret(const uint8_t secret[SECRET_LEN]) {
    prefs.begin("rfidlock", false);
    size_t written = prefs.putBytes("secret", secret, SECRET_LEN);
    bool ok = (written == SECRET_LEN) && prefs.putBool("prov", true);
    prefs.end();
    if (ok) {
        memcpy(g_secret, secret, SECRET_LEN);
        g_provisioned = true;
    }
    return ok;
}

static int findCardIndex(const uint8_t hash[HASH_LEN]) {
    for (size_t i = 0; i < g_cardCount; ++i) {
        if (memcmp(g_cardHashes[i], hash, HASH_LEN) == 0) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

static bool addCardHash(const uint8_t hash[HASH_LEN]) {
    if (findCardIndex(hash) >= 0) return true; // Already enrolled
    if (g_cardCount >= MAX_CARDS) return false;

    memcpy(g_cardHashes[g_cardCount], hash, HASH_LEN);
    char key[16];
    snprintf(key, sizeof(key), "card_%u", static_cast<unsigned>(g_cardCount));

    prefs.begin("rfidlock", false);
    prefs.putBytes(key, hash, HASH_LEN);
    g_cardCount++;
    prefs.putUInt("count", static_cast<unsigned>(g_cardCount));
    prefs.end();
    return true;
}

static bool removeCardHash(const uint8_t hash[HASH_LEN]) {
    int idx = findCardIndex(hash);
    if (idx < 0) return false;

    prefs.begin("rfidlock", false);
    for (size_t i = static_cast<size_t>(idx); i + 1 < g_cardCount; ++i) {
        memcpy(g_cardHashes[i], g_cardHashes[i + 1], HASH_LEN);
        char key[16];
        snprintf(key, sizeof(key), "card_%u", static_cast<unsigned>(i));
        prefs.putBytes(key, g_cardHashes[i], HASH_LEN);
    }
    g_cardCount--;
    char lastKey[16];
    snprintf(lastKey, sizeof(lastKey), "card_%u", static_cast<unsigned>(g_cardCount));
    prefs.remove(lastKey);
    prefs.putUInt("count", static_cast<unsigned>(g_cardCount));
    prefs.end();
    return true;
}

static void factoryReset() {
    prefs.begin("rfidlock", false);
    prefs.clear();
    prefs.end();
    memset(g_secret, 0, sizeof(g_secret));
    memset(g_cardHashes, 0, sizeof(g_cardHashes));
    g_cardCount = 0;
    g_provisioned = false;
    g_enrollMode = false;
    g_awaitingChallenge = false;

    Serial.println("EVENT FACTORY_RESET");
    for (int i = 0; i < 6; ++i) {
        digitalWrite(PIN_LED, HIGH);
        delay(80);
        digitalWrite(PIN_LED, LOW);
        delay(80);
    }
}

// ============================================================================
// Serial Protocol Handler
// ============================================================================
static void handleSerialLine(String& line) {
    line.trim();
    if (line.isEmpty()) return;

    if (line == "PING") {
        uint64_t chipId = ESP.getEfuseMac();
        Serial.printf("PONG {\"device\":\"ESP32-RFID-LOCK\",\"fw\":\"%s\",\"id\":\"%012llx\",\"provisioned\":%s,\"cards\":%u}\n",
                      FW_VERSION,
                      static_cast<unsigned long long>(chipId),
                      g_provisioned ? "true" : "false",
                      static_cast<unsigned>(g_cardCount));
        return;
    }

    if (line.startsWith("PROVISION ")) {
        if (g_provisioned) {
            Serial.println("ERR ALREADY_PROVISIONED");
            return;
        }
        String hexSecret = line.substring(10);
        hexSecret.trim();
        uint8_t newSecret[SECRET_LEN];
        if (!hexToBytes(hexSecret.c_str(), newSecret, SECRET_LEN)) {
            Serial.println("ERR INVALID_SECRET");
            return;
        }
        if (saveSecret(newSecret)) {
            Serial.println("OK PROVISIONED");
            feedbackSuccess();
        } else {
            Serial.println("ERR NVS_WRITE_FAILED");
        }
        return;
    }

    if (line == "ENROLL_CARD") {
        g_enrollMode = true;
        g_enrollStartMs = millis();
        Serial.println("OK ENROLL_MODE");
        return;
    }

    if (line == "CANCEL_ENROLL") {
        g_enrollMode = false;
        Serial.println("OK ENROLL_CANCELLED");
        return;
    }

    if (line == "LIST_CARDS") {
        Serial.printf("CARDS %u", static_cast<unsigned>(g_cardCount));
        char hex[HASH_LEN * 2 + 1];
        for (size_t i = 0; i < g_cardCount; ++i) {
            bytesToHex(g_cardHashes[i], HASH_LEN, hex);
            Serial.printf(" %s", hex);
        }
        Serial.println();
        return;
    }

    if (line.startsWith("REMOVE_CARD ")) {
        String hexHash = line.substring(12);
        hexHash.trim();
        uint8_t target[HASH_LEN];
        if (!hexToBytes(hexHash.c_str(), target, HASH_LEN)) {
            Serial.println("ERR INVALID_HASH");
            return;
        }
        if (removeCardHash(target)) {
            Serial.println("OK CARD_REMOVED");
        } else {
            Serial.println("ERR CARD_NOT_FOUND");
        }
        return;
    }

    if (line.startsWith("CHALLENGE ")) {
        if (!g_awaitingChallenge || !g_provisioned) {
            Serial.println("ERR NO_PENDING_SCAN");
            return;
        }
        String hexNonce = line.substring(10);
        hexNonce.trim();
        uint8_t nonce[32];
        if (!hexToBytes(hexNonce.c_str(), nonce, sizeof(nonce))) {
            g_awaitingChallenge = false;
            Serial.println("ERR INVALID_NONCE");
            return;
        }

        // Compute HMAC-SHA256(g_secret, nonce || pendingUidHash)
        uint8_t msg[64];
        memcpy(msg, nonce, 32);
        memcpy(msg + 32, g_pendingUidHash, HASH_LEN);

        uint8_t mac[HASH_LEN];
        hmacSha256(g_secret, SECRET_LEN, msg, sizeof(msg), mac);

        char macHex[HASH_LEN * 2 + 1];
        bytesToHex(mac, HASH_LEN, macHex);

        g_awaitingChallenge = false;
        Serial.printf("AUTH %s %s\n", g_pendingUidHex, macHex);
        return;
    }

    if (line.startsWith("OK ")) {
        feedbackSuccess();
        return;
    }

    if (line.startsWith("ERR ")) {
        feedbackDenied();
        return;
    }

    Serial.println("ERR UNKNOWN_CMD");
}

// ============================================================================
// Setup & Loop
// ============================================================================
void setup() {
    pinMode(PIN_LED, OUTPUT);
    pinMode(PIN_BUZZER, OUTPUT);
    pinMode(PIN_BOOT_BTN, INPUT_PULLUP);
    digitalWrite(PIN_LED, LOW);
    digitalWrite(PIN_BUZZER, LOW);

    Serial.begin(115200);
    while (!Serial && millis() < 1500) {
        delay(10);
    }

    SPI.begin(); // SCK=18, MISO=19, MOSI=23
    mfrc522.PCD_Init();
    delay(50);

    loadConfig();

    byte version = mfrc522.PCD_ReadRegister(MFRC522::VersionReg);
    Serial.printf("BOOT {\"device\":\"ESP32-RFID-LOCK\",\"fw\":\"%s\",\"rc522_ver\":\"0x%02x\",\"provisioned\":%s}\n",
                  FW_VERSION, version, g_provisioned ? "true" : "false");
}

void loop() {
    uint32_t now = millis();

    // 1. Check BOOT button for 5s factory reset
    if (digitalRead(PIN_BOOT_BTN) == LOW) {
        if (g_bootPressStartMs == 0) {
            g_bootPressStartMs = now;
        } else if (now - g_bootPressStartMs >= FACTORY_RESET_HOLD_MS) {
            factoryReset();
            g_bootPressStartMs = 0;
            while (digitalRead(PIN_BOOT_BTN) == LOW) {
                delay(20);
            }
        }
    } else {
        g_bootPressStartMs = 0;
    }

    // 2. Read incoming serial commands
    while (Serial.available() > 0) {
        char c = static_cast<char>(Serial.read());
        if (c == '\n') {
            handleSerialLine(g_serialBuf);
            g_serialBuf = "";
        } else if (c != '\r') {
            if (g_serialBuf.length() < 512) {
                g_serialBuf += c;
            }
        }
    }

    // 3. Timeouts
    if (g_enrollMode && (now - g_enrollStartMs >= ENROLL_WINDOW_MS)) {
        g_enrollMode = false;
        Serial.println("EVENT ENROLL_TIMEOUT");
    }
    if (g_awaitingChallenge && (now - g_challengeReqMs >= CHALLENGE_TIMEOUT_MS)) {
        g_awaitingChallenge = false;
        Serial.println("EVENT CHALLENGE_TIMEOUT");
    }

    // 4. Poll RC522 for cards
    if (now - g_lastCardScanMs < CARD_COOLDOWN_MS) {
        return;
    }
    if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) {
        return;
    }

    g_lastCardScanMs = now;

    // Hash raw UID with SHA-256 so raw UID is never transmitted in plaintext
    uint8_t uidHash[HASH_LEN];
    sha256(mfrc522.uid.uidByte, mfrc522.uid.size, uidHash);

    // Halt PICC & stop crypto
    mfrc522.PICC_HaltA();
    mfrc522.PCD_StopCrypto1();

    char uidHex[HASH_LEN * 2 + 1];
    bytesToHex(uidHash, HASH_LEN, uidHex);

    if (g_enrollMode) {
        g_enrollMode = false;
        if (addCardHash(uidHash)) {
            Serial.printf("ENROLLED %s\n", uidHex);
            feedbackEnroll();
        } else {
            Serial.println("ERR CARD_STORE_FULL");
            feedbackDenied();
        }
        return;
    }

    if (!g_provisioned) {
        Serial.printf("EVENT NOT_PROVISIONED %s\n", uidHex);
        feedbackDenied();
        return;
    }

    if (findCardIndex(uidHash) < 0) {
        Serial.printf("CARD_DENIED %s\n", uidHex);
        feedbackDenied();
        return;
    }

    // Valid card: initiate challenge-response with Windows Service
    memcpy(g_pendingUidHash, uidHash, HASH_LEN);
    memcpy(g_pendingUidHex, uidHex, sizeof(uidHex));
    g_awaitingChallenge = true;
    g_challengeReqMs = now;
    Serial.printf("SCAN_REQ %s\n", uidHex);
}
