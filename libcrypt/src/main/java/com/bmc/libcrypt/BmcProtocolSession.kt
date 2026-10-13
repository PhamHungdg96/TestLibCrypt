package com.bmc.libcrypt

/**
 * Per-session state: ephemeral keys, peer keys, secret shared, and message context.
 * Receives long-term key references from [BmcProtocolContext].
 *
 * A session is intended to be owned by a single thread, so plain [Boolean]
 * is sufficient for the closed flag.
 */
class BmcProtocolSession(
    val sessionId: String,
    // Long-term key references from the owning context
    private val ed25519PrivateKey: ByteArray,
    private val ed25519PublicKey: ByteArray,
    private val x25519PrivateKey: ByteArray,
    val x25519PublicKey: ByteArray,
    // Long-term ML-KEM key references from the owning context (null when ML-KEM is unsupported)
    private val mlKemPrivateKey: ByteArray? = null,
    val mlKemPublicKey: ByteArray? = null,
    val isMLKemSupported: Boolean = false,
) {
    private var _isClosed = false

    val isClosed: Boolean get() = _isClosed

    // Peer long-term key
    val ed25519PublicKeyPeer = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
    val x25519PublicKeyPeer = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
    val mlKemPublicKeyPeer = ByteArray(NativeLib.BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN)

    // Ephemeral key
    val x25519PrivateKeyEphemeral = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
    val x25519PublicKeyEphemeral = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // Secret shared
    val secretShared = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // Secret shared ML-KEM (random seed for encapsulation; overwritten on decapsulation)
    val secretSharedMlKem = ByteArray(NativeLib.BMC_PROTOCOL_MLKEM768_SHARED_SECRET_LEN)
        .also { NativeLib.BmcProtocolRand(it) }

    // Session / message context
    val messageCtx = BmcProtocolMessageCtx()

    private fun clearBytes(bytes: ByteArray) {
        bytes.fill(0)
    }

    fun close() {
        if (_isClosed) return

        clearBytes(ed25519PublicKeyPeer)
        clearBytes(x25519PublicKeyPeer)
        clearBytes(mlKemPublicKeyPeer)
        clearBytes(x25519PrivateKeyEphemeral)
        clearBytes(x25519PublicKeyEphemeral)
        clearBytes(secretShared)
        clearBytes(secretSharedMlKem)

        clearBytes(messageCtx.chainKey)
        clearBytes(messageCtx.messageKey)
        clearBytes(messageCtx.hmacKey)
        clearBytes(messageCtx.nonce)

        _isClosed = true
    }

    private fun checkNotClosed() {
        if (_isClosed) throw IllegalStateException("Session '$sessionId' is closed")
    }

    // Set peer key
    fun setPeerKey(edKeyPeer: ByteArray, xKeyPeer: ByteArray, mlKemPublicKeyPeer: ByteArray? = null): Int {
        checkNotClosed()
        require(edKeyPeer.size == NativeLib.BMC_PROTOCOL_PKLEN)
        require(xKeyPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

        edKeyPeer.copyInto(ed25519PublicKeyPeer)
        xKeyPeer.copyInto(x25519PublicKeyPeer)

        if (mlKemPublicKeyPeer != null) {
            check(isMLKemSupported) { "ML-KEM is not supported for this session" }
            require(mlKemPublicKeyPeer.size == NativeLib.BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN)
            mlKemPublicKeyPeer.copyInto(this.mlKemPublicKeyPeer)
        }
        return 0
    }

    /**
     * Decapsulate an ML-KEM ciphertext received from the peer, storing the
     * resulting shared secret in [secretSharedMlKem].
     */
    fun decKemCiphertext(ciphertext: ByteArray): Int {
        checkNotClosed()
        check(isMLKemSupported) { "ML-KEM is not supported for this session" }
        val sk = mlKemPrivateKey
            ?: throw IllegalStateException("ML-KEM private key is not initialized for this session")
        require(ciphertext.size == NativeLib.BMC_PROTOCOL_MLKEM768_CIPHERTEXT_LEN)

        val ret = NativeLib.BmcProtocolKemDec(secretSharedMlKem, ciphertext, sk)
        return if (ret != 0) -1 else 0
    }

    /**
     * Encapsulate into the peer's ML-KEM public key, returning the ciphertext.
     * On success the shared secret is stored in [secretSharedMlKem].
     */
    fun encKemCiphertext(): ByteArray {
        checkNotClosed()
        check(isMLKemSupported) { "ML-KEM is not supported for this session" }
        check(mlKemPublicKeyPeer.any { it != 0.toByte() }) {
            "ML-KEM public key of peer is not set for this session"
        }

        val ciphertext = ByteArray(NativeLib.BMC_PROTOCOL_MLKEM768_CIPHERTEXT_LEN)
        val ret = NativeLib.BmcProtocolKemEnc(ciphertext, secretSharedMlKem, mlKemPublicKeyPeer)
        if (ret != 0) throw IllegalStateException("KEM encapsulation failed: error code $ret")
        return ciphertext
    }

    /**
     * Combines the X25519 and ML-KEM shared secrets for session key derivation.
     * Returns [secretShared] directly when ML-KEM is not supported.
     */
    private fun combineSecrets(): ByteArray {
        if (!isMLKemSupported) return secretShared
        return secretShared + secretSharedMlKem
    }

    // Generate ephemeral key
    fun generateEphemeralKey(): Int {
        checkNotClosed()
        return NativeLib.BmcProtocolGenerateX25519Keypair(x25519PrivateKeyEphemeral, x25519PublicKeyEphemeral)
    }

    // Sign ephemeral public key
    fun signEphemeralPublicKey(): ByteArray {
        checkNotClosed()
        val signature = ByteArray(NativeLib.BMC_PROTOCOL_SIGLEN)
        val ret = NativeLib.BmcProtocolSign(signature, x25519PublicKeyEphemeral, ed25519PrivateKey)
        return if (ret != 0) ByteArray(0) else signature
    }

    // Verify ephemeral public key
    fun verifyEphemeralPublicKey(signature: ByteArray, xPubPeer: ByteArray): Int {
        checkNotClosed()
        require(signature.size == NativeLib.BMC_PROTOCOL_SIGLEN)
        require(xPubPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

        val ret = NativeLib.BmcProtocolVerify(signature, xPubPeer, ed25519PublicKeyPeer)
        return if (ret != 0) -1 else 0
    }

    // Calculate self secret shared
    fun calculateSelfSecretShared(): Int {
        checkNotClosed()
        val ret = NativeLib.BmcProtocolCalculateSecret(secretShared, x25519PrivateKeyEphemeral, x25519PublicKeyPeer)
        return if (ret != 0) -1 else 0
    }

    // Calculate peer secret shared
    fun calculatePeerSecretShared(xPubPeer: ByteArray): Int {
        checkNotClosed()
        require(xPubPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
        val ret = NativeLib.BmcProtocolCalculateSecret(secretShared, x25519PrivateKey, xPubPeer)
        return if (ret != 0) -1 else 0
    }

    // Derive session self key
    fun deriveSessionSelfKey(): Int {
        checkNotClosed()
        val rootKey = ByteArray(NativeLib.BMC_PROTOCOL_KEY_LEN)
        val sendChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val recvChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val secret = combineSecrets()
        try {
            val ret = NativeLib.BmcProtocolDeriveSessionKeysEx(
                secret, secret.size, x25519PublicKeyEphemeral, x25519PublicKey,
                rootKey, sendChainKey, recvChainKey
            )
            if (ret == 0) rootKey.copyInto(messageCtx.chainKey)
            return if (ret != 0) -1 else 0
        } finally {
            if (secret !== secretShared) clearBytes(secret)
            clearBytes(rootKey)
            clearBytes(sendChainKey)
            clearBytes(recvChainKey)
        }
    }

    // Derive session peer key
    fun deriveSessionPeerKey(xPubPeer: ByteArray): Int {
        checkNotClosed()
        require(xPubPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
        val rootKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val sendChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val recvChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val secret = combineSecrets()
        try {
            val ret = NativeLib.BmcProtocolDeriveSessionKeysEx(
                secret, secret.size, xPubPeer, x25519PublicKeyPeer,
                rootKey, sendChainKey, recvChainKey
            )
            if (ret == 0) rootKey.copyInto(messageCtx.chainKey)
            return if (ret != 0) -1 else 0
        } finally {
            if (secret !== secretShared) clearBytes(secret)
            clearBytes(rootKey)
            clearBytes(sendChainKey)
            clearBytes(recvChainKey)
        }
    }

    // Set chain key directly (for recovery / import scenarios)
    fun setChainKey(value: ByteArray): Int {
        checkNotClosed()
        require(value.size == NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        value.copyInto(messageCtx.chainKey)
        return 0
    }

    // Derive message key
    fun deriveMessageKey(salt: ByteArray): Int {
        checkNotClosed()
        val messageKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val iv = ByteArray(NativeLib.BMC_PROTOCOL_NONCE_LEN)
        try {
            val ret = NativeLib.BmcProtocolDeriveMessageKeysEX(
                messageCtx.chainKey, salt, messageKey, null, null, iv
            )
            if (ret == 0) {
                messageKey.copyInto(messageCtx.messageKey)
                iv.copyInto(messageCtx.nonce)
            }
            return if (ret != 0) -1 else 0
        } finally {
            clearBytes(messageKey)
            clearBytes(iv)
        }
    }

    // Encrypt message
    fun encryptMessage(message: ByteArray, aad: ByteArray): ByteArray? {
        checkNotClosed()
        require(message.isNotEmpty())
        return NativeLib.BmcProtocolEncryptAead(message, aad, messageCtx.messageKey, messageCtx.nonce)
    }

    // Decrypt message
    fun decryptMessage(ciphertext: ByteArray, aad: ByteArray): ByteArray? {
        checkNotClosed()
        require(ciphertext.isNotEmpty())
        return NativeLib.BmcProtocolDecryptAead(ciphertext, aad, messageCtx.messageKey, messageCtx.nonce)
    }
}
