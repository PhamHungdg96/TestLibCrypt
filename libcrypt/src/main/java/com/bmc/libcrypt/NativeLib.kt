package com.bmc.libcrypt

object NativeLib {
    const val BMC_PROTOCOL_PKLEN = 32
    const val BMC_PROTOCOL_SKLEN = 64
    const val BMC_PROTOCOL_CURVE25519_KEYLEN = 32
    const val BMC_PROTOCOL_SIGLEN = 64

    const val BMC_PROTOCOL_KEY_LEN = 32
    const val BMC_PROTOCOL_HMAC_KEY_LEN = 32
    const val BMC_PROTOCOL_NONCE_LEN = 16
    const val BMC_PROTOCOL_CHAIN_KEY_LEN = 32
    const val BMC_PROTOCOL_MESSAGE_KEY_LEN = 32

    // ML-KEM-768 (FIPS 203)
    const val BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN = 1184
    const val BMC_PROTOCOL_MLKEM768_SECRET_KEY_LEN = 2400
    const val BMC_PROTOCOL_MLKEM768_CIPHERTEXT_LEN = 1088
    const val BMC_PROTOCOL_MLKEM768_SHARED_SECRET_LEN = 32

    const val AES_MODE_ECB = 0;
    const val AES_MODE_CBC = 1;
    const val AES_MODE_CTR = 2;
    const val AES_MODE_GCM = 3;


    init {
        //System.loadLibrary("bmc_crypt") // load libbmc_crypt.so
        System.loadLibrary("libnative") // libnative
    }
    external fun BmcCryptInit():Int

    external fun BmcProtocolGenerateEd25519Keypair(sk: ByteArray, pk: ByteArray): Int
    external fun BmcProtocolConvertEd25519ToX25519(curve25519_sk: ByteArray, curve25519_pk: ByteArray, ed25519_sk: ByteArray, ed25519_pk: ByteArray): Int
    external fun BmcProtocolGenerateX25519Keypair(sk: ByteArray, pk: ByteArray): Int
    external fun BmcProtocolCalculateSecret(secret_shared: ByteArray, sk: ByteArray, pk: ByteArray): Int
    external fun BmcProtocolKemKeypair(pk: ByteArray, sk: ByteArray): Int
    external fun BmcProtocolKemEnc(ct: ByteArray, ss: ByteArray, pk: ByteArray): Int
    external fun BmcProtocolKemDec(ss: ByteArray, ct: ByteArray, sk: ByteArray): Int
    external fun BmcProtocolSign(sign: ByteArray, m: ByteArray, sk: ByteArray):Int
    external fun BmcProtocolVerify(sign: ByteArray, m: ByteArray, pk: ByteArray):Int
    external fun BmcProtocolDeriveSessionKeys(shared_secret: ByteArray, ephemeral_pk: ByteArray, x_pk_peer: ByteArray, root_key: ByteArray, send_chain_key: ByteArray, recv_chain_key: ByteArray):Int
    external fun BmcProtocolDeriveSessionKeysEx(shared_secret: ByteArray, size_shared_secret: Int, ephemeral_pk: ByteArray, x_pk_peer: ByteArray, root_key: ByteArray, send_chain_key: ByteArray, recv_chain_key: ByteArray):Int
    
    external fun BmcProtocolDeriveMessageKeys(chain_key: ByteArray, message_key: ByteArray, next_chain_key: ByteArray, mac_key: ByteArray, iv: ByteArray):Int


    external fun BmcProtocolHmacSha256Init(key: ByteArray, keylen: Int): Long
    external fun BmcProtocolHmacSha256Update(stateHandle: Long, input: ByteArray): Int
    external fun BmcProtocolHmacSha256Finish(stateHandle: Long, out: ByteArray): Int
    external fun BmcProtocolHmacSha256Cleanup(stateHandle: Long):Int

    external fun BmcProtocolEncrypt(message: ByteArray, message_key: ByteArray, iv: ByteArray, mac_key: ByteArray):ByteArray?
    external fun BmcProtocolDecrypt(ciphertext: ByteArray, message_key: ByteArray, iv: ByteArray, mac_key: ByteArray):ByteArray?

    external fun BmcProtocolDeriveMessageKeysEX(chain_key: ByteArray, salt: ByteArray, message_key: ByteArray, next_chain_key: ByteArray?, mac_key: ByteArray?, iv: ByteArray): Int
    external fun BmcProtocolEncryptAead(plaintext: ByteArray, aad: ByteArray?, key: ByteArray, nonce: ByteArray): ByteArray?
    external fun BmcProtocolDecryptAead(ciphertext: ByteArray, aad: ByteArray?, key: ByteArray, nonce: ByteArray): ByteArray?
    external fun BmcProtocolRand(buffer: ByteArray)
    
    external fun CryptoCoreAesInit(key: ByteArray, mode: Int, enc: Int, iv_nonce: ByteArray?): Long
    external fun CryptoCoreAesUpdate(ctxHandle: Long, output: ByteArray, input: ByteArray): Int
    external fun CryptoCoreAesFinish(ctxHandle: Long, output: ByteArray): Int
    external fun CryptoCoreAesCleanup(ctxHandle: Long): Int

}