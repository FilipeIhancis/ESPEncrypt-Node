/********************************************************
*   Filipe Ihancis Teixeira (filipeihancist@gmail.com)
*   Criptografia segura utilizando aceleração hardware
*   mbedTLS (fork ESP-IDF) seguro sem frag heap
********************************************************/

#ifndef ESPEncrypt_H
#define ESPEncrypt_H

#include <Arduino.h>
#include <string.h>
#if __has_include("mbedtls/gcm.h")
  #define ESPENCRYPT_USE_LEGACY_GCM 1
  #include "mbedtls/gcm.h"
#else
  #define ESPENCRYPT_USE_LEGACY_GCM 0
  #include "psa/crypto.h"
#endif
#include "mbedtls/base64.h"
#include "sdkconfig.h"
#include <Preferences.h>
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
    #include "esp_cpu.h"
#endif

// Definições globais
#define KEY_LEN             16          // Bytes da chave AES
#define NONCE_LEN           12          // Bytes do NONCE (IV)
#define TAG_LEN             16          // Bytes da Tag Auth.
#define MAX_DATA            256         // QTD Máxima Bytes AES
#define KEY_BITS            128         // QTD de bits da Chave GCM
#define CRYPTO_DEBUG        0           // Ativa ou não debug interno da biblioteca
#define ENCRYPT_SUCCESS     0           // Padrão de flag sucesso da espressif
extern Preferences          prefs;      // Contador persistente ESP32


enum EncryptError {
    ENC_OK = 0,
    ENC_ERR_KEY_INVALID,
    ENC_ERR_PAYLOAD_TOO_LARGE,
    ENC_ERR_MALLOC_FAILED,
    ENC_ERR_CRYPTO_FAILED,
    ENC_ERR_BASE64_FAILED
};

struct CryptoStatus
{
    bool     valid            = false;
    bool     isStringPipeline = false;
    size_t   inputBytes       = 0;
    size_t   outputBytes      = 0;

    // Desempenho do núcleo AES-GCM
    uint32_t cryptoLatencyUs  = 0;
    uint32_t cryptoCycles     = 0;
    float    throughputKBs    = 0.0f;

    // Desempenho total
    uint32_t totalLatencyUs   = 0;
    uint32_t totalCycles      = 0;

    // Memória RAM (Heap) e fragmentação
    uint32_t heapBefore       = 0;
    uint32_t heapAtPeak       = 0;
    int32_t  heapPeakDelta    = 0;
    uint32_t heapAfter        = 0;
    int32_t  heapAfterDelta   = 0;
    uint32_t minFreeHeap      = 0;
    uint32_t largestFreeBlock = 0;
    float    fragmentationPct = 0.0f;
};


/*********************************************************************************
 *  @class Classe que implementa criptografia AES-GCM 128 bits
 *  @author Filipe Ihancis (filipeihancist@gmail.com)
 *********************************************************************************/
class ESPEncrypt 
{
public:
    /** @brief Construtor */
    ESPEncrypt();

    /**
     *  @brief Construtor
     *  @param AES_KEY_HEX String que contém chave AES em hexadecimal
     */
    ESPEncrypt(const String &AES_KEY_HEX);
    
    /** Destructor */
    ~ESPEncrypt();

    /**
     *  @brief Realiza a criptografia de uma string com a chave privada
     *  @param plainText Texto a ser criptografado
     *  @return Plaintext criptografado utilizando algoritmo AES-GCM-128bits
     */
    String encryptString(const String &plainText);

    /**
     *  @brief Realiza decodificação de uma string utilizando a chave AES
     *  @param cipherText texto a ser decodificado (cipher text)
     *  @return cipherText decodificado em formato plaintext
     */
    String decryptString(const String &cipherText);

    /**
     *  @brief Insere a chave criptográfica AES (adaptado para strings com conteúdo em formato ASCII)
     *  @param key String chave criptográfica AES
     *  @warning Caso o ASCII seja inválido, completa com 0s
     */
    void setAesKeyAscii(const String &key);

    /**
     *  @brief Insere a chave criptográfica AES (adaptado para strings com conteúdo em formato hexadecimal)
     *  @param hexKey String chave criptográfica AES
     *  @return True se a chave for inserida corretamente
     */
    bool setAesKeyHex(const String &hexKey);

    /**
     *  @brief Verifica se uma mensagem codificada tem o mesmo conteúdo de um texto (plaintext)
     *  @param plainText Texto simples
     *  @param cipherText Texto codificado a ser comparado
     *  @return True se o conteúdo da mensagem criptografada for igual ao texto simples, falso se for diferente
     */
    bool validation(const String &plainText, const String &cipherText);

    /**
     *  @brief Exibe no monitor serial o conteúdo (hexadecimal) armazenado em um vetor uint8_t
     *  @param label Nome do conteúdo (label)
     *  @param data Vetor a ser lido e exibido
     *  @param len Tamanho do vetor (geralmente padrão e definido na primeira seção deste arquivo)
     */
    void printHex(const char* label, const uint8_t* data, size_t len);

    /**
     *  @brief Exibe no monitor serial o conteúdo (hexadecimal) do nonce (IV) atual
     */
    void printNonce();

    /**
     * @brief apenas verifica se há utilização de aceleração em hardware
     * OBS: checar o doc. datasheet seção 14 ESP32
     */
    static bool isHardAccel();

    /**
     *  @brief printa configuração base 
     */
    static void printConfig();

    /**
     *  @brief imprime na Serial a tabela de métricas da última criptografia
     */
    void getStatus() const;

    /**
     * @brief leitura de status em formato CSV
     */
    CryptoStatus getLastStatus() const { return lastStatus; }

    /**
     *  @brief
     */
    void setMaxOutputSize(size_t maxBytes); // 0 = sem limite (padrao)

    /**
     *  @brief 
     */
    size_t estimateOutputSize(size_t plainLen, bool isBase64 = true) const;

    /**
     *  @brief 
     */
    bool fitsInLimit(size_t plainLen, bool isBase64 = true) const;

    /**
     * @brief
     */
    EncryptError getLastError() const { return lastError; }

protected:

    static uint8_t  privateCipherKey[KEY_LEN];      // Variável que armazena a chave privada
    static uint8_t  nonce[NONCE_LEN];               // Variávek que armazena Nonce/IV único
    static bool     bootCounterLoaded;              //
    static uint32_t bootCounter;                    //
    static uint32_t sessionCounter;                 //

    // flags
    bool gcmInit    = true;                         //
    bool keyDirty   = true;                         //

    mbedtls_gcm_context gcmCtx;                     // Contexto aes-gcm reutilizável
    CryptoStatus lastStatus;                        //
  
    size_t maxOutputSize    = 0;                    //
    EncryptError lastError  = ENC_OK;               //
    
    /**
     *  @brief dps escrevo
     */
    bool ensureKeyLoaded();

    /**
     *  @brief Inicia contador apenas no boot para evitar reinicializacao constatne
     */
    static void initBootCounter();

    /**
     * @brief realiza leitura de ciclos CPU para calculos de status
     */
    static inline uint32_t readCpuCycles();

    /**
     *  @brief Gera um NONCE (IV) baseado no contador persistente e números aleatórios
     */
    void generateNonce();

    /**
     *  @brief Obtém o contador atual (persistente)
     *  @return Contador atual (pref)
     */
    uint32_t getCounter();

    /**
     *  @brief Realiza a criptografia de dados 
     *  @param plainText Plaintext em hex
     *  @param len Tamanho do plaintext em hex
     *  @param output Vetor de saída
     *  @param out_len Tamanho da saída 
     *  @return
     */
    int encrypt(const uint8_t *plainText, size_t len, uint8_t *output, size_t *out_len);
};


#endif