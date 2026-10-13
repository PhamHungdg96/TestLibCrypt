//
// Created by PAM on 9/4/2025.
//
#include <jni.h>
#include <bmc_crypt/core.h>
#include <bmc_crypt/utils.h>
#include <bmc_crypt/crypto_core_aes.h>
#include <bmc_crypt/crypto_bmc_protocol.h>

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcCryptInit(JNIEnv* env, jclass clazz) {
    return (jint) bmc_crypt_init(); // gọi vào libexternal.so
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolDeriveSessionKeys(JNIEnv* env, jclass clazz, jbyteArray shared_secret, jbyteArray ephemeral_pk, jbyteArray x_pk_peer, jbyteArray root_key, jbyteArray send_chain_key, jbyteArray recv_chain_key) {
    jbyte *shared_secret_ptr = (*env)->GetByteArrayElements(env, shared_secret, NULL);
    jbyte *ephemeral_pk_ptr = (*env)->GetByteArrayElements(env, ephemeral_pk, NULL);
    jbyte *x_pk_peer_ptr = (*env)->GetByteArrayElements(env, x_pk_peer, NULL);
    jbyte *root_key_ptr = (*env)->GetByteArrayElements(env, root_key, NULL);
    jbyte *send_chain_key_ptr = (*env)->GetByteArrayElements(env, send_chain_key, NULL);
    jbyte *recv_chain_key_ptr = (*env)->GetByteArrayElements(env, recv_chain_key, NULL);
    int ret = (jint) bmc_protocol_derive_session_keys(shared_secret_ptr, ephemeral_pk_ptr, x_pk_peer_ptr, root_key_ptr, send_chain_key_ptr, recv_chain_key_ptr);
    (*env)->ReleaseByteArrayElements(env, shared_secret, shared_secret_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ephemeral_pk, ephemeral_pk_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, x_pk_peer, x_pk_peer_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, root_key, root_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, send_chain_key, send_chain_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, recv_chain_key, recv_chain_key_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolDeriveSessionKeysEx(JNIEnv* env, jclass clazz, jbyteArray shared_secret, jint size_shared_secret, jbyteArray ephemeral_pk, jbyteArray x_pk_peer, jbyteArray root_key, jbyteArray send_chain_key, jbyteArray recv_chain_key) {
    jbyte *shared_secret_ptr = (*env)->GetByteArrayElements(env, shared_secret, NULL);
    jbyte *ephemeral_pk_ptr = (*env)->GetByteArrayElements(env, ephemeral_pk, NULL);
    jbyte *x_pk_peer_ptr = (*env)->GetByteArrayElements(env, x_pk_peer, NULL);
    jbyte *root_key_ptr = (*env)->GetByteArrayElements(env, root_key, NULL);
    jbyte *send_chain_key_ptr = (*env)->GetByteArrayElements(env, send_chain_key, NULL);
    jbyte *recv_chain_key_ptr = (*env)->GetByteArrayElements(env, recv_chain_key, NULL);
    int ret = (jint) bmc_protocol_derive_session_keys_ex(shared_secret_ptr, (int)size_shared_secret, ephemeral_pk_ptr, x_pk_peer_ptr, root_key_ptr, send_chain_key_ptr, recv_chain_key_ptr);
    (*env)->ReleaseByteArrayElements(env, shared_secret, shared_secret_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ephemeral_pk, ephemeral_pk_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, x_pk_peer, x_pk_peer_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, root_key, root_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, send_chain_key, send_chain_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, recv_chain_key, recv_chain_key_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolDeriveMessageKeysEX(JNIEnv* env, jclass clazz, jbyteArray chain_key, jbyteArray salt, jbyteArray message_key, jbyteArray next_chain_key, jbyteArray mac_key, jbyteArray iv) {
    jbyte *chain_key_ptr = (*env)->GetByteArrayElements(env, chain_key, NULL);
    jbyte *salt_ptr = (*env)->GetByteArrayElements(env, salt, NULL);
    jsize salt_len = (*env)->GetArrayLength(env, salt);
    jbyte *message_key_ptr = (*env)->GetByteArrayElements(env, message_key, NULL);
    
    // next_chain_key và mac_key có thể NULL
    jbyte *next_chain_key_ptr = NULL;
    jbyte *mac_key_ptr = NULL;
    
    if (next_chain_key != NULL) {
        next_chain_key_ptr = (*env)->GetByteArrayElements(env, next_chain_key, NULL);
    }
    if (mac_key != NULL) {
        mac_key_ptr = (*env)->GetByteArrayElements(env, mac_key, NULL);
    }
    
    jbyte *iv_ptr = (*env)->GetByteArrayElements(env, iv, NULL);
    
    int ret = (jint) bmc_protocol_derive_message_keys_ex(
        (const unsigned char*)chain_key_ptr,
        (const unsigned char*)salt_ptr, 
        (size_t)salt_len,
        (unsigned char*)message_key_ptr,
        (unsigned char*)next_chain_key_ptr,
        (unsigned char*)mac_key_ptr,
        (unsigned char*)iv_ptr
    );
    
    (*env)->ReleaseByteArrayElements(env, chain_key, chain_key_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, salt, salt_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, message_key, message_key_ptr, 0);
    
    if (next_chain_key != NULL) {
        (*env)->ReleaseByteArrayElements(env, next_chain_key, next_chain_key_ptr, 0);
    }
    if (mac_key != NULL) {
        (*env)->ReleaseByteArrayElements(env, mac_key, mac_key_ptr, 0);
    }
    
    (*env)->ReleaseByteArrayElements(env, iv, iv_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolDeriveMessageKeys(JNIEnv* env, jclass clazz, jbyteArray chain_key, jbyteArray message_key, jbyteArray next_chain_key, jbyteArray mac_key, jbyteArray iv) {
    jbyte *chain_key_ptr = (*env)->GetByteArrayElements(env, chain_key, NULL);
    jbyte *message_key_ptr = (*env)->GetByteArrayElements(env, message_key, NULL);
    jbyte *next_chain_key_ptr = (*env)->GetByteArrayElements(env, next_chain_key, NULL);
    jbyte *mac_key_ptr = (*env)->GetByteArrayElements(env, mac_key, NULL);
    jbyte *iv_ptr = (*env)->GetByteArrayElements(env, iv, NULL);
    int ret = (jint) bmc_protocol_derive_message_keys(chain_key_ptr, message_key_ptr, next_chain_key_ptr, mac_key_ptr, iv_ptr);
    (*env)->ReleaseByteArrayElements(env, chain_key, chain_key_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, message_key, message_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, next_chain_key, next_chain_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, mac_key, mac_key_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, iv, iv_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolConvertEd25519ToX25519(JNIEnv* env, jclass clazz, jbyteArray curve25519_sk, jbyteArray curve25519_pk, jbyteArray ed25519_sk, jbyteArray ed25519_pk) {
    jbyte *curve25519_sk_ptr = (*env)->GetByteArrayElements(env, curve25519_sk, NULL);
    jbyte *curve25519_pk_ptr = (*env)->GetByteArrayElements(env, curve25519_pk, NULL);
    jbyte *ed25519_sk_ptr = (*env)->GetByteArrayElements(env, ed25519_sk, NULL);
    jbyte *ed25519_pk_ptr = (*env)->GetByteArrayElements(env, ed25519_pk, NULL);
    int ret = (jint) bmc_protocol_convert_ed25519_to_x25519(curve25519_sk_ptr, curve25519_pk_ptr, ed25519_sk_ptr, ed25519_pk_ptr);
    (*env)->ReleaseByteArrayElements(env, curve25519_sk, curve25519_sk_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, curve25519_pk, curve25519_pk_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, ed25519_sk, ed25519_sk_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ed25519_pk, ed25519_pk_ptr, JNI_ABORT);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolGenerateEd25519Keypair(JNIEnv* env, jclass clazz, jbyteArray ed25519_sk, jbyteArray ed25519_pk) {
    jbyte *sk_ptr = (*env)->GetByteArrayElements(env, ed25519_sk, NULL);
    jbyte *pk_ptr = (*env)->GetByteArrayElements(env, ed25519_pk, NULL);
    int ret = bmc_protocol_generate_ed25519_keypair((unsigned char *)sk_ptr,
                                                    (unsigned char *)pk_ptr);

    (*env)->ReleaseByteArrayElements(env, ed25519_sk, sk_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, ed25519_pk, pk_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolGenerateX25519Keypair(JNIEnv* env, jclass clazz, jbyteArray curve25519_sk, jbyteArray curve25519_pk) {
    jbyte *curve25519_sk_ptr = (*env)->GetByteArrayElements(env, curve25519_sk, NULL);
    jbyte *curve25519_pk_ptr = (*env)->GetByteArrayElements(env, curve25519_pk, NULL);
    int ret = bmc_protocol_generate_x25519_keypair((unsigned char *)curve25519_sk_ptr,
                                                    (unsigned char *)curve25519_pk_ptr);
    (*env)->ReleaseByteArrayElements(env, curve25519_sk, curve25519_sk_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, curve25519_pk, curve25519_pk_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolCalculateSecret(JNIEnv* env, jclass clazz, jbyteArray secret_shared, jbyteArray curve25519_sk, jbyteArray curve25519_pk) {
    jbyte *secret_shared_ptr = (*env)->GetByteArrayElements(env, secret_shared, NULL);
    jbyte *curve25519_sk_ptr = (*env)->GetByteArrayElements(env, curve25519_sk, NULL);
    jbyte *curve25519_pk_ptr = (*env)->GetByteArrayElements(env, curve25519_pk, NULL);
    int ret = bmc_protocol_caculate_secret((unsigned char *)secret_shared_ptr,
                                            (unsigned char *)curve25519_sk_ptr,
                                            (unsigned char *)curve25519_pk_ptr);
    (*env)->ReleaseByteArrayElements(env, secret_shared, secret_shared_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, curve25519_sk, curve25519_sk_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, curve25519_pk, curve25519_pk_ptr, JNI_ABORT);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolKemKeypair(JNIEnv* env, jclass clazz, jbyteArray pk, jbyteArray sk) {
    jbyte *pk_ptr = (*env)->GetByteArrayElements(env, pk, NULL);
    jbyte *sk_ptr = (*env)->GetByteArrayElements(env, sk, NULL);
    int ret = bmc_protocol_kem_keypair((uint8_t *)pk_ptr, (uint8_t *)sk_ptr);
    (*env)->ReleaseByteArrayElements(env, pk, pk_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, sk, sk_ptr, 0);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolKemEnc(JNIEnv* env, jclass clazz, jbyteArray ct, jbyteArray ss, jbyteArray pk) {
    jbyte *ct_ptr = (*env)->GetByteArrayElements(env, ct, NULL);
    jbyte *ss_ptr = (*env)->GetByteArrayElements(env, ss, NULL);
    jbyte *pk_ptr = (*env)->GetByteArrayElements(env, pk, NULL);
    int ret = bmc_protocol_kem_enc((uint8_t *)ct_ptr, (uint8_t *)ss_ptr, (const uint8_t *)pk_ptr);
    (*env)->ReleaseByteArrayElements(env, ct, ct_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, ss, ss_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, pk, pk_ptr, JNI_ABORT);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolKemDec(JNIEnv* env, jclass clazz, jbyteArray ss, jbyteArray ct, jbyteArray sk) {
    jbyte *ss_ptr = (*env)->GetByteArrayElements(env, ss, NULL);
    jbyte *ct_ptr = (*env)->GetByteArrayElements(env, ct, NULL);
    jbyte *sk_ptr = (*env)->GetByteArrayElements(env, sk, NULL);
    int ret = bmc_protocol_kem_dec((uint8_t *)ss_ptr, (const uint8_t *)ct_ptr, (const uint8_t *)sk_ptr);
    (*env)->ReleaseByteArrayElements(env, ss, ss_ptr, 0);
    (*env)->ReleaseByteArrayElements(env, ct, ct_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, sk, sk_ptr, JNI_ABORT);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolSign(JNIEnv* env, jclass clazz, jbyteArray sig, jbyteArray m, jbyteArray ed25519_sk) {
    jbyte* m_ptr = (*env)->GetByteArrayElements(env, m, NULL);
    jbyte* sk_ptr = (*env)->GetByteArrayElements(env, ed25519_sk, NULL);
    jsize m_len = (*env)->GetArrayLength(env, m);

    unsigned char sig_buf[1024];   // hoặc malloc nếu chữ ký có thể lớn
    size_t sig_len = 0;

    int ret = bmc_protocol_sign(sig_buf, &sig_len, m_ptr, m_len, sk_ptr);

    if (ret > -1) {
        // Copy ra jbyteArray sig
        jsize out_len = (*env)->GetArrayLength(env, sig);
        jsize copy_len = sig_len <= out_len ? sig_len : out_len;
        (*env)->SetByteArrayRegion(env, sig, 0, copy_len, (jbyte*)sig_buf);
    }

    (*env)->ReleaseByteArrayElements(env, m, m_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ed25519_sk, sk_ptr, JNI_ABORT);
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolVerify(JNIEnv* env, jclass clazz, jbyteArray sig, jbyteArray m, jbyteArray ed25519_pk) {
    jbyte* sig_ptr = (*env)->GetByteArrayElements(env, sig, NULL);
    jbyte* m_ptr = (*env)->GetByteArrayElements(env, m, NULL);
    jbyte* ed25519_pk_ptr = (*env)->GetByteArrayElements(env, ed25519_pk, NULL);
    jsize m_len = (*env)->GetArrayLength(env, m);
    int ret = bmc_protocol_verify(sig_ptr, m_ptr, m_len, ed25519_pk_ptr);
    (*env)->ReleaseByteArrayElements(env, sig, sig_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, m, m_ptr, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ed25519_pk, ed25519_pk_ptr, JNI_ABORT);
    return ret;
}

JNIEXPORT jlong JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolHmacSha256Init(JNIEnv *env, jclass clazz,
                                                 jbyteArray key_, jint keylen) {
    jbyte *key = (*env)->GetByteArrayElements(env, key_, NULL);

    crypto_hmacsha256_state *state = NULL;
    int ret = bmc_protocol_hmac_sha256_init(&state, (const unsigned char *)key, (size_t)keylen);

    (*env)->ReleaseByteArrayElements(env, key_, key, JNI_ABORT);

    if (ret != 0 || state == NULL) {
        return 0; // báo lỗi bằng handle = 0
    }

    return (jlong)(uintptr_t)state; // cast pointer -> jlong
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolHmacSha256Update(JNIEnv *env, jclass clazz,
                                                   jlong stateHandle,
                                                   jbyteArray in_) {
    crypto_hmacsha256_state *state = (crypto_hmacsha256_state *)(uintptr_t)stateHandle;

    jbyte *in = (*env)->GetByteArrayElements(env, in_, NULL);
    jsize inlen = (*env)->GetArrayLength(env, in_);

    int ret = bmc_protocol_hmac_sha256_update(state,
                                              (const unsigned char *)in,
                                              (unsigned long long)inlen);

    (*env)->ReleaseByteArrayElements(env, in_, in, JNI_ABORT);

    return ret;
}

// finish
JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolHmacSha256Finish(JNIEnv *env, jclass clazz,
                                                   jlong stateHandle,
                                                   jbyteArray out_) {
    crypto_hmacsha256_state *state = (crypto_hmacsha256_state *)(uintptr_t)stateHandle;

    jbyte *out = (*env)->GetByteArrayElements(env, out_, NULL);

    int ret = bmc_protocol_hmac_sha256_finish(state, (unsigned char *)out);

    (*env)->ReleaseByteArrayElements(env, out_, out, 0); // copy back kết quả

    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolHmacSha256Cleanup(JNIEnv *env, jclass clazz,
                                                   jlong stateHandle) {
    crypto_hmacsha256_state *state = (crypto_hmacsha256_state *)(uintptr_t)stateHandle;
    int ret = bmc_protocol_hmac_sha256_cleanup(state);
    return ret;
}

JNIEXPORT jbyteArray JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolEncrypt(
        JNIEnv *env, jclass clazz,
        jbyteArray plaintext, jbyteArray key, jbyteArray iv, jbyteArray macKey)
{
    jbyte *plainBytes = (*env)->GetByteArrayElements(env, plaintext, NULL);
    jsize plainLen = (*env)->GetArrayLength(env, plaintext);

    jbyte *keyBytes = (*env)->GetByteArrayElements(env, key, NULL);
    jbyte *ivBytes = (*env)->GetByteArrayElements(env, iv, NULL);
    jbyte *macBytes = (*env)->GetByteArrayElements(env, macKey, NULL);

    unsigned char *ciphertext = NULL;
    size_t ciphertext_len = 0;

    int ret = bmc_protocol_encrypt(
            &ciphertext, &ciphertext_len,
            (const unsigned char*)plainBytes, (size_t)plainLen,
            (const unsigned char*)keyBytes,
            (const unsigned char*)ivBytes,
            (const unsigned char*)macBytes
    );

    // giải phóng mảng JNI
    (*env)->ReleaseByteArrayElements(env, plaintext, plainBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, key, keyBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, iv, ivBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, macKey, macBytes, JNI_ABORT);

    if (ret != 0 || ciphertext == NULL) {
        return NULL;
    }

    // create jbyteArray returned
    jbyteArray result = (*env)->NewByteArray(env, (jsize)ciphertext_len);
    (*env)->SetByteArrayRegion(env, result, 0, (jsize)ciphertext_len, (jbyte*)ciphertext);

    bmc_free(ciphertext); // release memory

    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolDecrypt(
        JNIEnv *env, jclass clazz,
        jbyteArray ciphertext, jbyteArray key, jbyteArray iv, jbyteArray macKey)
{
    jbyte *cipherBytes = (*env)->GetByteArrayElements(env, ciphertext, NULL);
    jsize cipherLen = (*env)->GetArrayLength(env, ciphertext);

    jbyte *keyBytes = (*env)->GetByteArrayElements(env, key, NULL);
    jbyte *ivBytes = (*env)->GetByteArrayElements(env, iv, NULL);
    jbyte *macBytes = (*env)->GetByteArrayElements(env, macKey, NULL);

    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0;

    int ret = bmc_protocol_decrypt(
            &plaintext, &plaintext_len,
            (const unsigned char*)cipherBytes, (size_t)cipherLen,
            (const unsigned char*)keyBytes,
            (const unsigned char*)ivBytes,
            (const unsigned char*)macBytes
    );

    // giải phóng mảng JNI
    (*env)->ReleaseByteArrayElements(env, ciphertext, cipherBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, key, keyBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, iv, ivBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, macKey, macBytes, JNI_ABORT);

    if (ret != 0 || plaintext == NULL) {
        return NULL;
    }
    //create jbyteArray returned
    jbyteArray result = (*env)->NewByteArray(env, (jsize)plaintext_len);
    (*env)->SetByteArrayRegion(env, result, 0, (jsize)plaintext_len, (jbyte*)plaintext);

    bmc_free(plaintext); // release memory

    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolEncryptAead(
        JNIEnv *env, jclass clazz,
        jbyteArray plaintext, jbyteArray aad, jbyteArray key, jbyteArray nonce)
{
    jbyte *plainBytes = (*env)->GetByteArrayElements(env, plaintext, NULL);
    jsize plainLen = (*env)->GetArrayLength(env, plaintext);

    jbyte *aadBytes = NULL;
    jsize aadLen = 0;
    if (aad != NULL) {
        aadBytes = (*env)->GetByteArrayElements(env, aad, NULL);
        aadLen = (*env)->GetArrayLength(env, aad);
    }

    jbyte *keyBytes = (*env)->GetByteArrayElements(env, key, NULL);
    jbyte *nonceBytes = (*env)->GetByteArrayElements(env, nonce, NULL);

    unsigned char *ciphertext = NULL;
    size_t ciphertext_len = 0;

    int ret = bmc_protocol_encrypt_aead(
            &ciphertext, &ciphertext_len,
            (const unsigned char*)plainBytes, (size_t)plainLen,
            (const unsigned char*)aadBytes, (size_t)aadLen,
            (const unsigned char*)keyBytes,
            (const unsigned char*)nonceBytes
    );

    // giải phóng mảng JNI
    (*env)->ReleaseByteArrayElements(env, plaintext, plainBytes, JNI_ABORT);
    if (aad != NULL) {
        (*env)->ReleaseByteArrayElements(env, aad, aadBytes, JNI_ABORT);
    }
    (*env)->ReleaseByteArrayElements(env, key, keyBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, nonce, nonceBytes, JNI_ABORT);

    if (ret != 0 || ciphertext == NULL) {
        return NULL;
    }

    // create jbyteArray returned
    jbyteArray result = (*env)->NewByteArray(env, (jsize)ciphertext_len);
    (*env)->SetByteArrayRegion(env, result, 0, (jsize)ciphertext_len, (jbyte*)ciphertext);

    bmc_free(ciphertext); // release memory

    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolDecryptAead(
        JNIEnv *env, jclass clazz,
        jbyteArray ciphertext, jbyteArray aad, jbyteArray key, jbyteArray nonce)
{
    jbyte *cipherBytes = (*env)->GetByteArrayElements(env, ciphertext, NULL);
    jsize cipherLen = (*env)->GetArrayLength(env, ciphertext);

    jbyte *aadBytes = NULL;
    jsize aadLen = 0;
    if (aad != NULL) {
        aadBytes = (*env)->GetByteArrayElements(env, aad, NULL);
        aadLen = (*env)->GetArrayLength(env, aad);
    }

    jbyte *keyBytes = (*env)->GetByteArrayElements(env, key, NULL);
    jbyte *nonceBytes = (*env)->GetByteArrayElements(env, nonce, NULL);

    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0;

    int ret = bmc_protocol_decrypt_aead(
            &plaintext, &plaintext_len,
            (const unsigned char*)cipherBytes, (size_t)cipherLen,
            (const unsigned char*)aadBytes, (size_t)aadLen,
            (const unsigned char*)keyBytes,
            (const unsigned char*)nonceBytes
    );

    // giải phóng mảng JNI
    (*env)->ReleaseByteArrayElements(env, ciphertext, cipherBytes, JNI_ABORT);
    if (aad != NULL) {
        (*env)->ReleaseByteArrayElements(env, aad, aadBytes, JNI_ABORT);
    }
    (*env)->ReleaseByteArrayElements(env, key, keyBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, nonce, nonceBytes, JNI_ABORT);

    if (ret != 0 || plaintext == NULL) {
        return NULL;
    }

    // create jbyteArray returned
    jbyteArray result = (*env)->NewByteArray(env, (jsize)plaintext_len);
    (*env)->SetByteArrayRegion(env, result, 0, (jsize)plaintext_len, (jbyte*)plaintext);

    bmc_free(plaintext); // release memory

    return result;
}

JNIEXPORT void JNICALL
Java_com_bmc_libcrypt_NativeLib_BmcProtocolRand(JNIEnv *env, jclass clazz, jbyteArray buffer) {
    jbyte *bufferBytes = (*env)->GetByteArrayElements(env, buffer, NULL);
    jsize bufferLen = (*env)->GetArrayLength(env, buffer);
    
    bmc_protocol_rand((void *)bufferBytes, (size_t)bufferLen);
    
    (*env)->ReleaseByteArrayElements(env, buffer, bufferBytes, 0); // copy back random data
}

JNIEXPORT jlong JNICALL
Java_com_bmc_libcrypt_NativeLib_CryptoCoreAesInit(JNIEnv *env, jclass clazz, 
                                                  jbyteArray key, jint mode, 
                                                  jint enc, jbyteArray iv_nonce) {
    jbyte *keyBytes = (*env)->GetByteArrayElements(env, key, NULL);
    jsize keyLen = (*env)->GetArrayLength(env, key);
    
    jbyte *ivNonceBytes = NULL;
    jsize ivNonceLen = 0;
    if (iv_nonce != NULL) {
        ivNonceBytes = (*env)->GetByteArrayElements(env, iv_nonce, NULL);
        ivNonceLen = (*env)->GetArrayLength(env, iv_nonce);
    }
    
    crypto_core_aes_ctx *ctx = NULL;
    int ret = crypto_core_aes_init(&ctx,
                                   (const unsigned char *)keyBytes,
                                   (size_t)keyLen,
                                   (aes_mode_t)mode,
                                   (int)enc,
                                   (const unsigned char *)ivNonceBytes,
                                   (size_t)ivNonceLen);
    
    (*env)->ReleaseByteArrayElements(env, key, keyBytes, JNI_ABORT);
    if (iv_nonce != NULL) {
        (*env)->ReleaseByteArrayElements(env, iv_nonce, ivNonceBytes, JNI_ABORT);
    }
    
    if (ret != 0 || ctx == NULL) {
        return 0; // return 0 handle on error
    }
    
    return (jlong)(uintptr_t)ctx; // return context handle
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_CryptoCoreAesUpdate(JNIEnv *env, jclass clazz,
                                                    jlong ctxHandle,
                                                    jbyteArray output,
                                                    jbyteArray input) {
    crypto_core_aes_ctx *ctx = (crypto_core_aes_ctx *)(uintptr_t)ctxHandle;
    
    jbyte *inputBytes = (*env)->GetByteArrayElements(env, input, NULL);
    jsize inputLen = (*env)->GetArrayLength(env, input);
    jbyte *outputBytes = (*env)->GetByteArrayElements(env, output, NULL);
    
    int ret = crypto_core_aes_update(ctx,
                                     (unsigned char *)outputBytes,
                                     (const unsigned char *)inputBytes,
                                     (size_t)inputLen);
    
    (*env)->ReleaseByteArrayElements(env, input, inputBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, output, outputBytes, 0); // copy back output
    
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_CryptoCoreAesFinish(JNIEnv *env, jclass clazz,
                                                    jlong ctxHandle,
                                                    jbyteArray output) {
    crypto_core_aes_ctx *ctx = (crypto_core_aes_ctx *)(uintptr_t)ctxHandle;
    
    jbyte *outputBytes = (*env)->GetByteArrayElements(env, output, NULL);
    jsize outputMaxLen = (*env)->GetArrayLength(env, output);
    size_t actualOutLen = 0;
    
    int ret = crypto_core_aes_finish(ctx,
                                     (unsigned char *)outputBytes,
                                     &actualOutLen);
    
    (*env)->ReleaseByteArrayElements(env, output, outputBytes, 0); // copy back output
    
    return ret;
}

JNIEXPORT jint JNICALL
Java_com_bmc_libcrypt_NativeLib_CryptoCoreAesCleanup(JNIEnv *env, jclass clazz,
                                                     jlong ctxHandle) {
    crypto_core_aes_ctx *ctx = (crypto_core_aes_ctx *)(uintptr_t)ctxHandle;
    
    return crypto_core_aes_cleanup(ctx);
}


