package com.bmc.libcrypt

class BmcProtocolContext {
    val ed25519PrivateKey = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
    val ed25519PublicKey = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
    val x25519PrivateKey = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
    val x25519PublicKey = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // peer long term key
    val ed25519PublicKeyPeer = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
    val x25519PublicKeyPeer = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // ephemeral key
    val x25519PrivateKeyEphemeral = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
    val x25519PublicKeyEphemeral = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // secret shared
    val secretShared = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // session / message context
    val messageCtx = BmcProtocolMessageCtx()

    fun initLongTermKey(): Int {
        var ret = NativeLib.BmcProtocolGenerateEd25519Keypair(ed25519PrivateKey, ed25519PublicKey)
        if (ret != 0) return -1

        ret = NativeLib.BmcProtocolConvertEd25519ToX25519(x25519PrivateKey, x25519PublicKey, ed25519PrivateKey, ed25519PublicKey)
        if (ret != 0) return -1
        return 0
    }

    // set peer key
    fun setPeerKey(edKeyPeer: ByteArray, xKeyPeer: ByteArray): Int {
        require(edKeyPeer.size == NativeLib.BMC_PROTOCOL_PKLEN)
        require(xKeyPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

        edKeyPeer.copyInto(ed25519PublicKeyPeer)
        xKeyPeer.copyInto(x25519PublicKeyPeer)
        return 0
    }
    // generate ephemeral key
    fun generateEphemeralKey(): Int {
        return NativeLib.BmcProtocolGenerateX25519Keypair(x25519PrivateKeyEphemeral, x25519PublicKeyEphemeral)
    }

    // sign ephemeral public key
    fun signEphemeralPublicKey(): ByteArray {
        val signature = ByteArray(NativeLib.BMC_PROTOCOL_SIGLEN)
        val ret = NativeLib.BmcProtocolSign(signature, x25519PublicKeyEphemeral, ed25519PrivateKey)
        return if (ret != 0) ByteArray(0) else signature
    }

    // verify ephemeral public key
    fun verifyEphemeralPublicKey(signature: ByteArray, xPubPeer: ByteArray): Int {
        require(signature.size == NativeLib.BMC_PROTOCOL_SIGLEN)
        require(xPubPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

        val ret = NativeLib.BmcProtocolVerify(signature, xPubPeer, ed25519PublicKeyPeer)
        return if (ret != 0) -1 else 0
    }

    // calculate secret shared
    fun calculateSelfSecretShared(): Int {
        val ret = NativeLib.BmcProtocolCalculateSecret(secretShared, x25519PrivateKeyEphemeral, x25519PublicKeyPeer)
        return if (ret != 0) -1 else 0
    }

    fun calculatePeerSecretShared(xPubPeer: ByteArray): Int {
        require(xPubPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
        val ret = NativeLib.BmcProtocolCalculateSecret(secretShared, x25519PrivateKey, xPubPeer)
        return if (ret != 0) -1 else 0
    }

    // derive session keys
    fun deriveSessionSelfKey(): Int {
        val rootKey = ByteArray(NativeLib.BMC_PROTOCOL_KEY_LEN)
        val sendChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val recvChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val ret = NativeLib.BmcProtocolDeriveSessionKeys(secretShared, x25519PublicKeyEphemeral, x25519PublicKey, rootKey, sendChainKey, recvChainKey)
        if (ret == 0) rootKey.copyInto(messageCtx.chainKey)
        return if (ret != 0) -1 else 0
    }

    fun deriveSessionPeerKey(xPubPeer: ByteArray): Int {
        require(xPubPeer.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
        val rootKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val sendChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val recvChainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val ret = NativeLib.BmcProtocolDeriveSessionKeys(secretShared, xPubPeer, x25519PublicKeyPeer, rootKey, sendChainKey, recvChainKey)
        if (ret == 0) rootKey.copyInto(messageCtx.chainKey)
        return if (ret != 0) -1 else 0
    }

    fun deriveMessageKey(salt: ByteArray): Int {
        val messageKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
        val iv = ByteArray(NativeLib.BMC_PROTOCOL_NONCE_LEN)
        val ret = NativeLib.BmcProtocolDeriveMessageKeysEX(messageCtx.chainKey,salt, messageKey, null, null, iv)
        if (ret == 0) {
            messageKey.copyInto(messageCtx.messageKey)
            iv.copyInto(messageCtx.nonce)
        }
        return if (ret != 0) -1 else 0
    }

    fun encryptMessage(message: ByteArray, aad: ByteArray): ByteArray? {
        require(message.isNotEmpty())
        return NativeLib.BmcProtocolEncryptAead(message, aad, messageCtx.messageKey, messageCtx.nonce)
    }

    fun decryptMessage(ciphertext: ByteArray, aad: ByteArray): ByteArray? {
        require(ciphertext.isNotEmpty())
        return NativeLib.BmcProtocolDecryptAead(ciphertext, aad, messageCtx.messageKey, messageCtx.nonce)
    }
}