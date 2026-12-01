/********************************************************
*   Filipe Ihancis Teixeira (filipeihancist@gmail.com)
*   Criptografia segura utilizando aceleração hardware
*   mbedTLS (fork ESP-IDF) seguro sem frag heap
********************************************************/

#include "ESPEncrypt.h"


ESPEncrypt::ESPEncrypt() {
    mbedtls_gcm_init(&gcmCtx);
    gcmInit = true;
    keyDirty = true;
}

ESPEncrypt::ESPEncrypt(const String &AES_KEY_HEX) 
{
    mbedtls_gcm_init(&gcmCtx);
    gcmInit = true;
    keyDirty = true;

    if(!this->setAesKeyHex(AES_KEY_HEX)) {
        Serial.println("[ERROR] INVALID AES KEY");
        // Caso chave seja inválida, inicia com 0s
        memset(privateCipherKey, 0x00, KEY_LEN);
    }
}

ESPEncrypt::~ESPEncrypt() {
     // Destrutor da classe
    if (gcmInit) {
        mbedtls_gcm_free(&gcmCtx);
        gcmInit = false;
    }
}

Preferences prefs;                  // Contador persistente

// Inicia uma chave AES aleatória (NAO USAR ESSA/apenas por padrão)
uint8_t ESPEncrypt::privateCipherKey[KEY_LEN] = {
    0x31,0x32,0x33,0x34,
    0x35,0x36,0x37,0x38,
    0x39,0x30,0x61,0x62,
    0x63,0x64,0x65,0x66
};

// Inicialização de variáveis
// Inicia o vetor NONCE (IV)
uint8_t ESPEncrypt::nonce[NONCE_LEN];
bool ESPEncrypt::bootCounterLoaded = false;
uint32_t ESPEncrypt::bootCounter = 0;
uint32_t ESPEncrypt::sessionCounter = 0;


bool ESPEncrypt::ensureKeyLoaded()
{
    if (!gcmInit) {
        mbedtls_gcm_init(&gcmCtx);  // utiliza o mesmo contexto
        gcmInit = true;
        keyDirty = true;
    }

    if (keyDirty) {
        // Carrega a chave no acelerador AES
        // gera tabela GHASH apenas UMA vez por chave
        int ret = mbedtls_gcm_setkey(
            &gcmCtx,
            MBEDTLS_CIPHER_ID_AES,
            privateCipherKey,
            KEY_BITS
        );

        if (ret != ENCRYPT_SUCCESS) {
            Serial.println("[AES-ERROR] setkey falhou");
            return false;
        }
        keyDirty = false;
    }
    return true;
}


void ESPEncrypt::setAesKeyAscii(const String &key)
{
    // Armazena x0 na chave privada interna AES
    memset(privateCipherKey, 0x00, KEY_LEN);

    // Obtém tamanho da chave privada inserida pelo usuário
    int len = key.length();

    // Caso tamanho seja inconsistente, considera tamanho máximo definida
    if (len > KEY_LEN)  len = KEY_LEN;

    // Realiza cópia do conteúdo da chave inserida na variável interna
    memcpy(privateCipherKey, key.c_str(), len);

    keyDirty = true;
}


bool ESPEncrypt::setAesKeyHex(const String &hexKey)
{
    memset(privateCipherKey, 0x00, KEY_LEN);

    int hexLen = hexKey.length();
    if (hexLen % 2 != 0) {
        Serial.println("[ERROR] INVALID AES KEY");
        return false;
    }

    int byteLen = hexLen / 2;

    // Evita buffer overflow garantindo compatibilidade com KEY_LEN configurado
    if (byteLen != KEY_LEN) {
        Serial.println("[ERROR] AES KEY LENGTH MISMATCH");
        return false;
    }

    for (int i = 0; i < byteLen; i++)
    {
        auto hexToNibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };

        int highVal = hexToNibble(hexKey[2 * i]);
        int lowVal  = hexToNibble(hexKey[2 * i + 1]);
        if (highVal < 0 || lowVal < 0)
            return false;

        privateCipherKey[i] = (uint8_t)((highVal << 4) | lowVal);
    }

    keyDirty = true;
    return true;
}


void ESPEncrypt::printHex(const char* label, const uint8_t* data, size_t len)
{
    #if CRYPTO_DEBUG
        Serial.print(label);
        Serial.print(" [");
        for (size_t i = 0; i < len; i++) {
            if (data[i] < 0x10) Serial.print("0");
            Serial.print(data[i], HEX);
        }
        Serial.println("]");
    #endif
}


void ESPEncrypt::printNonce()
{
    // Realiza leitura do buffer interno Nonce (IV)
    for (size_t i = 0; i < NONCE_LEN; i++) {
        if (nonce[i] < 0x10) Serial.print("0");
        Serial.print(nonce[i], HEX);
    }
}


void ESPEncrypt::initBootCounter()
{   
    //grava na Flash (NVS) apenas 1 vez por boot
    if (!bootCounterLoaded) {
        prefs.begin("crypto", false);
        bootCounter = prefs.getUInt("boot_ctr", 0) + 1;
        prefs.putUInt("boot_ctr", bootCounter);
        prefs.end();
        sessionCounter = 0;
        bootCounterLoaded = true;
    }
}


uint32_t ESPEncrypt::getCounter()
{
    initBootCounter();
    return sessionCounter++;
}


void ESPEncrypt::generateNonce()
{
    // Estrutura de 12 bytes sem colisão
    initBootCounter();
    uint32_t msgCtr = sessionCounter++;
    uint32_t rnd    = esp_random(); // Usa TRNG em hardware do ESP32

    // Proteção
    if (msgCtr == 0xFFFFFFFF) {
        bootCounterLoaded = false;
        initBootCounter();
    }

    memcpy(&nonce[0], &bootCounter, 4);
    memcpy(&nonce[4], &msgCtr, 4);
    memcpy(&nonce[8], &rnd, 4);
}


inline uint32_t ESPEncrypt::readCpuCycles()
{
    #if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
        return esp_cpu_get_cycle_count();
    #else
        return ESP.getCycleCount();
    #endif
}

void ESPEncrypt::setMaxOutputSize(size_t maxBytes)
{
    this->maxOutputSize = maxBytes;
}

size_t ESPEncrypt::estimateOutputSize(size_t plainLen, bool isBase64) const
{
    size_t binLen = plainLen + NONCE_LEN + TAG_LEN;
    if (!isBase64) {
        return binLen;
    }
    return ((binLen + 2) / 3) * 4;
}

bool ESPEncrypt::fitsInLimit(size_t plainLen, bool isBase64) const
{
    if (maxOutputSize == 0) return true;
    return estimateOutputSize(plainLen, isBase64) <= maxOutputSize;
}

int ESPEncrypt::encrypt(const uint8_t *plainText, size_t len, uint8_t *output, size_t *out_len)
{
    if (!ensureKeyLoaded()) {
        return -1;
    }

    // Garante leitura única da NVS fora da janela de medição de latência do AES-GCM
    initBootCounter();

    uint32_t heapBefore = esp_get_free_heap_size();

    int64_t  tStart = esp_timer_get_time(); // inicio medicao (heap)
    uint32_t cStart = readCpuCycles();

    this->generateNonce();
    memcpy(output, nonce, NONCE_LEN);

    #if ESPENCRYPT_USE_LEGACY_GCM
        int ret = mbedtls_gcm_crypt_and_tag(
            &gcmCtx,
            MBEDTLS_GCM_ENCRYPT,
            len,
            nonce,
            NONCE_LEN,
            nullptr,
            0,
            plainText,
            output + NONCE_LEN,
            TAG_LEN,
            output + NONCE_LEN + len);
    #else
        size_t outBytes = 0;
        psa_status_t st = psa_aead_encrypt(
            psaKeyId,
            PSA_ALG_GCM,
            nonce,
            NONCE_LEN,
            nullptr,
            0,
            plainText,
            len,
            output + NONCE_LEN,
            len + TAG_LEN,
            &outBytes);
        int ret = (st == PSA_SUCCESS) ? 0 : -1;
    #endif

    uint32_t cEnd = readCpuCycles();
    int64_t  tEnd = esp_timer_get_time(); // fim medicao

    if (ret != ENCRYPT_SUCCESS) {
        Serial.println("[AES-ERROR] crypt_and_tag falhou");
        return -1;
    }

    // A Tag já foi gravada diretamente em (output + NONCE_LEN + len)
    *out_len = NONCE_LEN + len + TAG_LEN;

    uint32_t heapAfter    = esp_get_free_heap_size();
    uint32_t minFreeHeap  = esp_get_minimum_free_heap_size();
    uint32_t largestBlock = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);

    // Atualiza métricas da última criptografia
    lastStatus.valid            = true;
    lastStatus.isStringPipeline = false;
    lastStatus.inputBytes       = len;
    lastStatus.outputBytes      = *out_len;
    lastStatus.cryptoLatencyUs  = (uint32_t)(tEnd - tStart);
    lastStatus.cryptoCycles     = (uint32_t)(cEnd - cStart);
    lastStatus.throughputKBs    = (lastStatus.cryptoLatencyUs > 0)
                                    ? ((float)len * 1000000.0f) / (1024.0f * (float)lastStatus.cryptoLatencyUs)
                                    : 0.0f;

    lastStatus.totalLatencyUs   = lastStatus.cryptoLatencyUs;
    lastStatus.totalCycles      = lastStatus.cryptoCycles;

    lastStatus.heapBefore       = heapBefore;
    lastStatus.heapAtPeak       = heapAfter;
    lastStatus.heapPeakDelta    = (int32_t)heapBefore - (int32_t)heapAfter;
    lastStatus.heapAfter        = heapAfter;
    lastStatus.heapAfterDelta   = lastStatus.heapPeakDelta;
    lastStatus.minFreeHeap      = minFreeHeap;
    lastStatus.largestFreeBlock = largestBlock;
    lastStatus.fragmentationPct = (heapAfter > 0)
                                    ? (100.0f * (1.0f - ((float)largestBlock / (float)heapAfter)))
                                    : 0.0f;

    #if CRYPTO_DEBUG
        Serial.println("=== AES GCM ENCRYPT (ESP32 HW-ACCEL) ===");
        printHex("PLAINTEXT", plainText, len);
        printHex("NONCE", nonce, NONCE_LEN);
        printHex("CIPHERTEXT", output + NONCE_LEN, len);
        printHex("TAG", output + NONCE_LEN + len, TAG_LEN);
    #endif

    return ENCRYPT_SUCCESS;
}


String ESPEncrypt::encryptString(const String &plainText)
{   
    lastError = ENC_OK;

    if (!fitsInLimit(plainText.length(), true))
    {
        lastError = ENC_ERR_PAYLOAD_TOO_LARGE;
        Serial.printf("[AES-ERROR] Saida estimada (%u B) excede limite configurado (%u B)\n",
                    (unsigned)estimateOutputSize(plainText.length(), true),
                    (unsigned)maxOutputSize);
        return "";
    }

    // Prepara chave e bootCounter antes da medição do pipeline
    if (!ensureKeyLoaded()) {
        return "";
    }
    initBootCounter();

    uint32_t strHeapBefore = esp_get_free_heap_size();
    int64_t  strTStart     = esp_timer_get_time();
    uint32_t strCStart     = readCpuCycles();

    size_t len      = plainText.length();
    size_t enc_max  = len + NONCE_LEN + TAG_LEN;
    size_t b64_size = ((enc_max + 2) / 3) * 4 + 1;

    uint8_t *encrypted = (uint8_t*) malloc(enc_max);
    uint8_t *base64Out = (uint8_t*) malloc(b64_size);

    if (!encrypted || !base64Out) {
        Serial.println("[AES-ERROR] malloc falhou");
        free(encrypted);
        free(base64Out);
        return "";
    }

    size_t enc_len = 0;
    size_t b64_len = 0;

    if (encrypt((const uint8_t*)plainText.c_str(), len, encrypted, &enc_len) != ENCRYPT_SUCCESS) {
        Serial.println("[AES-ERROR] Falha encrypt()");
        free(encrypted);
        free(base64Out);
        return "";
    }

    int ret = mbedtls_base64_encode(base64Out, b64_size, &b64_len, encrypted, enc_len);
    if (ret != ENCRYPT_SUCCESS) {
        Serial.println("[AES-ERROR] base64 encode falhou");
        free(encrypted);
        free(base64Out);
        return "";
    }

    base64Out[b64_len] = '\0';
    String result((const char*)base64Out);

    // Captura o pico real de consumo de RAM (encrypted + base64Out + result alocados)
    uint32_t heapAtPeak = esp_get_free_heap_size();

    free(encrypted);
    free(base64Out);

    // leituras para status de memoria
    uint32_t strCEnd      = readCpuCycles();
    int64_t  strTEnd      = esp_timer_get_time();
    uint32_t strHeapAfter = esp_get_free_heap_size();
    uint32_t minFreeHeap  = esp_get_minimum_free_heap_size();
    uint32_t largestBlock = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);

    // Complementa a struct com as métricas completas do pipeline (frag etc)
    lastStatus.isStringPipeline = true;
    lastStatus.outputBytes      = b64_len;
    lastStatus.totalLatencyUs   = (uint32_t)(strTEnd - strTStart);
    lastStatus.totalCycles      = (uint32_t)(strCEnd - strCStart);
    lastStatus.heapBefore       = strHeapBefore;
    lastStatus.heapAtPeak       = heapAtPeak;
    lastStatus.heapPeakDelta    = (int32_t)strHeapBefore - (int32_t)heapAtPeak;
    lastStatus.heapAfter        = strHeapAfter;
    lastStatus.heapAfterDelta   = (int32_t)strHeapBefore - (int32_t)strHeapAfter;
    lastStatus.minFreeHeap      = minFreeHeap;
    lastStatus.largestFreeBlock = largestBlock;
    lastStatus.fragmentationPct = (strHeapAfter > 0)
                                    ? (100.0f * (1.0f - ((float)largestBlock / (float)strHeapAfter)))
                                    : 0.0f;

    #if CRYPTO_DEBUG
        Serial.println("=== INPUT STRING ===");
        Serial.println(plainText);
        Serial.println("BASE64:");
        Serial.println(result);
    #endif

    return result;
}


String ESPEncrypt::decryptString(const String &cipherText)
{
    if (!ensureKeyLoaded()) {
        return "";
    }

    size_t input_len = cipherText.length();
    size_t decoded_max = (input_len * 3) / 4 + 4;

    uint8_t *decoded = (uint8_t*) malloc(decoded_max);
    if (!decoded) {
        Serial.println("[AES-ERROR] malloc decoded falhou");
        return "";
    }

    size_t decoded_len = 0;

    #if CRYPTO_DEBUG
        Serial.println("=== DECRYPT INPUT (BASE64) ===");
        Serial.println(cipherText);
    #endif

    int ret = mbedtls_base64_decode(
        decoded,
        decoded_max,
        &decoded_len,
        (const uint8_t*)cipherText.c_str(),
        input_len
    );

    if (ret != ENCRYPT_SUCCESS || decoded_len < NONCE_LEN + TAG_LEN) {
        free(decoded);
        Serial.println("[AES-ERROR] base64 decode ou tamanho invalido");
        return "";
    }

    uint8_t *nonce_ptr  = decoded;
    uint8_t *cipher_ptr = decoded + NONCE_LEN;
    size_t cipher_len   = decoded_len - NONCE_LEN - TAG_LEN;
    uint8_t *tag_ptr    = decoded + NONCE_LEN + cipher_len;

    // +1 byte para o terminador nulo '\0'
    uint8_t *output = (uint8_t*) malloc(cipher_len + 1);
    if (!output) {
        free(decoded);
        Serial.println("[AES-ERROR] malloc output falhou");
        return "";
    }

    #if CRYPTO_DEBUG
        printHex("NONCE", nonce_ptr, NONCE_LEN);
        printHex("CIPHERTEXT", cipher_ptr, cipher_len);
        printHex("TAG", tag_ptr, TAG_LEN);
    #endif

    // Decifra E verifica a autenticidade da Tag em tempo constante!
    // Se a Tag não bater, retorna MBEDTLS_ERR_GCM_AUTH_FAILED e limpa output automaticamente.
    ret = mbedtls_gcm_auth_decrypt(
        &gcmCtx,
        cipher_len,
        nonce_ptr,
        NONCE_LEN,
        NULL,       // AAD
        0,
        tag_ptr,
        TAG_LEN,
        cipher_ptr,
        output
    );

    if (ret != ENCRYPT_SUCCESS) {
        free(decoded);
        free(output);
        #if CRYPTO_DEBUG
            Serial.println("AUTH FAIL");
        #endif
        return "AUTH_FAIL";
    }

    output[cipher_len] = '\0';

    #if CRYPTO_DEBUG
        printHex("PLAINTEXT", output, cipher_len);
    #endif

    String result((const char*)output);

    free(decoded);
    free(output);
    return result;
}


bool ESPEncrypt::validation(const String &plainText, const String &cipherText)
{   
    // Verifica se uma plaintext contém mesmo conteúdo de uma string criptografada
    return plainText.equals(this->decryptString(cipherText));
}


bool ESPEncrypt::isHardAccel()
{
    #if defined(CONFIG_MBEDTLS_HARDWARE_AES) || defined(MBEDTLS_AES_ALT) || defined(MBEDTLS_GCM_ALT)
        return true;
    #else
        return false;
    #endif
}


void ESPEncrypt::printConfig()
{
    Serial.println("\nESPEncrypt v1.1: Filipe Ihancis");
    #if defined(CONFIG_MBEDTLS_HARDWARE_AES)
        Serial.println("CONFIG_MBEDTLS_HARDWARE_AES : ATIVO (Hardware)\n");
    #else
        Serial.println("CONFIG_MBEDTLS_HARDWARE_AES : INATIVO (Software-CPU)\n");
    #endif
    #if defined(MBEDTLS_AES_ALT)
        Serial.println("MBEDTLS_AES_ALT             : ATIVO (Driver HW AES)\n");
    #else
        Serial.println("MBEDTLS_AES_ALT             : INATIVO\n");
    #endif
    #if defined(MBEDTLS_GCM_ALT)
        Serial.println("MBEDTLS_GCM_ALT             : ATIVO (Driver HW GCM/GHASH)\n");
    #else
        Serial.println("MBEDTLS_GCM_ALT             : INATIVO (AES HW + GHASH SW)\n");
    #endif
}

void ESPEncrypt::getStatus() const
{
    if (!lastStatus.valid) {
        Serial.println("\n[ESPEncrypt] Nenhuma criptografia executada ainda.");
        return;
    }

    char val[32];
    auto printRow = [&](const char* label, const char* value) {
        Serial.printf("| %-23s | %-26s |\n", label, value);
    };

    Serial.println("\n------------------------------------------------------");
    Serial.println(" ESPENCRYPT: STATUS ULTIMA CIFRAGEM");
    Serial.println("--------------------------------------------------------");

    snprintf(val, sizeof(val), "AES-%d-GCM (%s)", KEY_BITS, isHardAccel() ? "HW Accel" : "SW");
    printRow("Motor Criptografico", val);

    printRow("Pipeline", lastStatus.isStringPipeline ? "encryptString (GCM+B64)" : "encrypt (Binario)");

    snprintf(val, sizeof(val), "%u B -> %u B", (unsigned)lastStatus.inputBytes, (unsigned)lastStatus.outputBytes);
    printRow("Payload (In -> Out)", val);

    Serial.println("-------------------------------------------------------");
    Serial.println("  DESEMPENHO (CPU/TEMPO)    VALOR                      ");
    Serial.println("-------------------------------------------------------");

    snprintf(val, sizeof(val), "%lu us (%.3f ms)",
             (unsigned long)lastStatus.cryptoLatencyUs,
             lastStatus.cryptoLatencyUs / 1000.0f);
    printRow("Latencia AES-GCM", val);

    snprintf(val, sizeof(val), "%lu (@%luMHz)",
             (unsigned long)lastStatus.cryptoCycles,
             (unsigned long)getCpuFrequencyMhz());
    printRow("Ciclos CPU (AES-GCM)", val);

    snprintf(val, sizeof(val), "%.2f KB/s", lastStatus.throughputKBs);
    printRow("Throughput AES-GCM", val);

    if (lastStatus.isStringPipeline) {
        snprintf(val, sizeof(val), "%lu us (%.3f ms)",
                 (unsigned long)lastStatus.totalLatencyUs,
                 lastStatus.totalLatencyUs / 1000.0f);
        printRow("Latencia Total (+B64)", val);

        snprintf(val, sizeof(val), "%lu ciclos", (unsigned long)lastStatus.totalCycles);
        printRow("Ciclos CPU (Total)", val);
    }

    Serial.println("+------------------------------------------------------");
    Serial.println("  MEMORIA RAM (HEAP)        VALOR                      ");
    Serial.println("+------------------------------------------------------");

    snprintf(val, sizeof(val), "%lu B", (unsigned long)lastStatus.heapBefore);
    printRow("Heap Livre (Antes)", val);

    snprintf(val, sizeof(val), "%lu B (%+ld B)",
             (unsigned long)lastStatus.heapAtPeak,
             (long)(-lastStatus.heapPeakDelta));
    printRow("Heap Livre (Pico)", val);

    snprintf(val, sizeof(val), "%lu B (%+ld B)",
             (unsigned long)lastStatus.heapAfter,
             (long)(-lastStatus.heapAfterDelta));
    printRow("Heap Livre (Depois)", val);

    snprintf(val, sizeof(val), "%lu B", (unsigned long)lastStatus.minFreeHeap);
    printRow("Menor Heap Historico", val);

    snprintf(val, sizeof(val), "%lu B", (unsigned long)lastStatus.largestFreeBlock);
    printRow("Maior Bloco Contiguo", val);

    snprintf(val, sizeof(val), "%.2f %%", lastStatus.fragmentationPct);
    printRow("Fragmentacao do Heap", val);

    Serial.println("--------------------------------------------------------");
}