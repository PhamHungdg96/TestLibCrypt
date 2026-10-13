package com.bmc.libcrypt

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Thread-safe manager for long-term keys and multiple [BmcProtocolSession] instances.
 *
 * Uses [ConcurrentHashMap] + [AtomicBoolean] internally — safe for concurrent access
 * from multiple threads without external synchronization.
 *
 * Usage:
 * ```
 * val ctx = BmcProtocolContext()
 * ctx.initLongTermKey()
 * val session = ctx.createSession("thread-1")
 * session.setPeerKey(...)
 * // ...
 * ctx.close()
 * ```
 */
class BmcProtocolContext(val isMLKemSupported: Boolean = false) {
    // Long-term keys
    val ed25519PrivateKey = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
    val ed25519PublicKey = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
    val x25519PrivateKey = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
    val x25519PublicKey = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

    // Long-term ML-KEM (post-quantum) keys; initialized by [initLongTermKemKey] when supported.
    // Null until initialized, so the relationship between the null state and key material is
    // maintained across initialization and close.
    var mlKemPrivateKey: ByteArray? = null
        private set
    var mlKemPublicKey: ByteArray? = null
        private set

    private val _isClosed = AtomicBoolean(false)
    val isClosed: Boolean get() = _isClosed.get()

    // Thread-safe session store
    private val _sessions = ConcurrentHashMap<String, BmcProtocolSession>()

    // Protects long-term key init (one-shot operation on shared byte arrays)
    private val _initLock = Any()

    private fun clearBytes(bytes: ByteArray) {
        bytes.fill(0)
    }

    private fun checkNotClosed() {
        if (_isClosed.get()) throw IllegalStateException("BmcProtocolContext is closed")
    }

    private fun checkKeyNotInitialized() {
        val isInitialized = ed25519PublicKey.any { it != 0.toByte() } || ed25519PrivateKey.any { it != 0.toByte() }
        if (isInitialized) {
            throw IllegalStateException("Long-term keys are already initialized. Create a new context to reinitialize.")
        }
    }

    // ==================== KEY INITIALIZATION ====================

    /**
     * Generate a new random long-term Ed25519 keypair and derive the X25519 keypair.
     * Must be called once before creating sessions.
     * Thread-safe: only one thread can successfully initialize.
     */
    fun initLongTermKey(): Int {
        checkNotClosed()

        synchronized(_initLock) {
            checkKeyNotInitialized()

            var ret = NativeLib.BmcProtocolGenerateEd25519Keypair(ed25519PrivateKey, ed25519PublicKey)
            if (ret != 0) {
                clearBytes(ed25519PublicKey)
                clearBytes(ed25519PrivateKey)
                return -1
            }

            ret = NativeLib.BmcProtocolConvertEd25519ToX25519(
                x25519PrivateKey, x25519PublicKey,
                ed25519PrivateKey, ed25519PublicKey
            )
            if (ret != 0) {
                clearBytes(ed25519PublicKey)
                clearBytes(ed25519PrivateKey)
                clearBytes(x25519PublicKey)
                clearBytes(x25519PrivateKey)
                return -1
            }
            return 0
        }
    }

    /**
     * Import an existing Ed25519 keypair and derive the X25519 keypair from it.
     *
     * @param edSk Ed25519 secret key (size [NativeLib.BMC_PROTOCOL_SKLEN] = 64)
     * @param edPk Ed25519 public key (size [NativeLib.BMC_PROTOCOL_PKLEN] = 32)
     */
    fun setEd25519Key(edSk: ByteArray, edPk: ByteArray): Int {
        checkNotClosed()
        require(edSk.size == NativeLib.BMC_PROTOCOL_SKLEN) {
            "edSk must be ${NativeLib.BMC_PROTOCOL_SKLEN} bytes, got ${edSk.size}"
        }
        require(edPk.size == NativeLib.BMC_PROTOCOL_PKLEN) {
            "edPk must be ${NativeLib.BMC_PROTOCOL_PKLEN} bytes, got ${edPk.size}"
        }

        synchronized(_initLock) {
            checkKeyNotInitialized()

            edSk.copyInto(ed25519PrivateKey)
            edPk.copyInto(ed25519PublicKey)

            val ret = NativeLib.BmcProtocolConvertEd25519ToX25519(
                x25519PrivateKey, x25519PublicKey,
                ed25519PrivateKey, ed25519PublicKey
            )
            if (ret != 0) {
                clearBytes(ed25519PrivateKey)
                clearBytes(ed25519PublicKey)
                clearBytes(x25519PrivateKey)
                clearBytes(x25519PublicKey)
                return -1
            }
            return 0
        }
    }

    /**
     * Import all four long-term keys directly.
     * Use this when you already have both Ed25519 and X25519 keypairs.
     *
     * @param edSk  Ed25519 secret key (size [NativeLib.BMC_PROTOCOL_SKLEN] = 64)
     * @param edPk  Ed25519 public key (size [NativeLib.BMC_PROTOCOL_PKLEN] = 32)
     * @param xSk   X25519 secret key (size [NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN] = 32)
     * @param xPk   X25519 public key (size [NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN] = 32)
     */
    fun setKeys(edSk: ByteArray, edPk: ByteArray, xSk: ByteArray, xPk: ByteArray): Int {
        checkNotClosed()
        require(edSk.size == NativeLib.BMC_PROTOCOL_SKLEN) {
            "edSk must be ${NativeLib.BMC_PROTOCOL_SKLEN} bytes, got ${edSk.size}"
        }
        require(edPk.size == NativeLib.BMC_PROTOCOL_PKLEN) {
            "edPk must be ${NativeLib.BMC_PROTOCOL_PKLEN} bytes, got ${edPk.size}"
        }
        require(xSk.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN) {
            "xSk must be ${NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN} bytes, got ${xSk.size}"
        }
        require(xPk.size == NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN) {
            "xPk must be ${NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN} bytes, got ${xPk.size}"
        }

        synchronized(_initLock) {
            checkKeyNotInitialized()

            edSk.copyInto(ed25519PrivateKey)
            edPk.copyInto(ed25519PublicKey)
            xSk.copyInto(x25519PrivateKey)
            xPk.copyInto(x25519PublicKey)
            return 0
        }
    }

    /**
     * Import an existing ML-KEM long-term keypair.
     *
     * Only valid when this context was created with `isMLKemSupported = true`.
     * Must be called before [createSession] if post-quantum key agreement is desired.
     *
     * @param sk ML-KEM secret key (size [NativeLib.BMC_PROTOCOL_MLKEM768_SECRET_KEY_LEN] = 2400)
     * @param pk ML-KEM public key (size [NativeLib.BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN] = 1184)
     * @throws IllegalStateException if ML-KEM is unsupported or the keys are already initialized
     */
    fun setKemKeys(sk: ByteArray, pk: ByteArray): Int {
        checkNotClosed()
        check(isMLKemSupported) { "ML-KEM is not supported for this context" }
        require(sk.size == NativeLib.BMC_PROTOCOL_MLKEM768_SECRET_KEY_LEN) {
            "sk must be ${NativeLib.BMC_PROTOCOL_MLKEM768_SECRET_KEY_LEN} bytes, got ${sk.size}"
        }
        require(pk.size == NativeLib.BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN) {
            "pk must be ${NativeLib.BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN} bytes, got ${pk.size}"
        }

        synchronized(_initLock) {
            check(mlKemPrivateKey == null && mlKemPublicKey == null) {
                "ML-KEM long-term keys are already initialized. Create a new context to reinitialize."
            }

            mlKemPrivateKey = sk.copyOf()
            mlKemPublicKey = pk.copyOf()
            return 0
        }
    }

    /**
     * Generate a new random long-term ML-KEM keypair.
     *
     * Only valid when this context was created with `isMLKemSupported = true`.
     * Must be called before [createSession] if post-quantum key agreement is desired.
     *
     * @throws IllegalStateException if ML-KEM is unsupported or the keys are already initialized
     */
    fun initLongTermKemKey(): Int {
        checkNotClosed()
        check(isMLKemSupported) { "ML-KEM is not supported for this context" }

        synchronized(_initLock) {
            check(mlKemPrivateKey == null && mlKemPublicKey == null) {
                "ML-KEM long-term keys are already initialized. Create a new context to reinitialize."
            }

            val privateKey = ByteArray(NativeLib.BMC_PROTOCOL_MLKEM768_SECRET_KEY_LEN)
            val publicKey = ByteArray(NativeLib.BMC_PROTOCOL_MLKEM768_PUBLIC_KEY_LEN)
            val ret = NativeLib.BmcProtocolKemKeypair(publicKey, privateKey)
            if (ret != 0) {
                clearBytes(privateKey)
                clearBytes(publicKey)
                throw IllegalStateException("Failed to generate ML-KEM keypair: error code $ret")
            }

            mlKemPrivateKey = privateKey
            mlKemPublicKey = publicKey
            return 0
        }
    }

    

    // ==================== SESSION MANAGEMENT ====================

    /**
     * Create a new session with the given [sessionId].
     * Thread-safe: uses [ConcurrentHashMap.putIfAbsent] for atomic check-and-insert.
     *
     * @throws IllegalArgumentException if sessionId is empty
     * @throws IllegalStateException if a session with the same ID already exists
     * @throws IllegalStateException if long-term keys have not been initialized
     */
    fun createSession(sessionId: String): BmcProtocolSession {
        checkNotClosed()
        require(sessionId.isNotEmpty()) { "sessionId cannot be empty" }

        val isKeysInitialized = ed25519PublicKey.any { it != 0.toByte() } || x25519PublicKey.any { it != 0.toByte() }
        require(isKeysInitialized) { "Long-term keys not initialized. Call initLongTermKey() first." }

        val session = BmcProtocolSession(
            sessionId = sessionId,
            ed25519PrivateKey = ed25519PrivateKey,
            ed25519PublicKey = ed25519PublicKey,
            x25519PrivateKey = x25519PrivateKey,
            x25519PublicKey = x25519PublicKey,
            mlKemPrivateKey = mlKemPrivateKey,
            mlKemPublicKey = mlKemPublicKey,
            isMLKemSupported = isMLKemSupported,
        )
        val existing = _sessions.putIfAbsent(sessionId, session)
        require(existing == null) { "Session '$sessionId' already exists" }
        return session
    }

    /**
     * Get a session by ID, or null if not found.
     */
    fun getSession(sessionId: String): BmcProtocolSession? {
        return _sessions[sessionId]
    }

    /**
     * Get a session by ID, throwing if not found.
     * @throws NoSuchElementException if the session is not found
     */
    fun getSessionOrThrow(sessionId: String): BmcProtocolSession {
        return _sessions[sessionId]
            ?: throw NoSuchElementException("Session '$sessionId' not found")
    }

    /**
     * Close and remove a session by ID.
     * @throws NoSuchElementException if the session is not found
     */
    fun closeSession(sessionId: String) {
        require(sessionId.isNotEmpty()) { "sessionId cannot be empty" }
        val session = _sessions.remove(sessionId)
            ?: throw NoSuchElementException("Session '$sessionId' not found")
        session.close()
    }

    /**
     * Get all active sessions (snapshot at call time).
     */
    fun getAllSessions(): List<BmcProtocolSession> {
        return _sessions.values.toList()
    }

    /**
     * Get the number of active sessions.
     */
    fun getSessionCount(): Int {
        return _sessions.size
    }

    /**
     * Close all sessions. Idempotent if no sessions remain.
     */
    fun closeAllSessions() {
        val iter = _sessions.values.iterator()
        while (iter.hasNext()) {
            iter.next().close()
            iter.remove()
        }
    }

    /**
     * Close all sessions and clear long-term keys.
     * Thread-safe: uses [AtomicBoolean.compareAndSet] so only the first
     * caller performs cleanup. After calling this, the context should not be used.
     */
    fun close() {
        if (!_isClosed.compareAndSet(false, true)) return
        closeAllSessions()
        clearBytes(ed25519PrivateKey)
        clearBytes(ed25519PublicKey)
        clearBytes(x25519PrivateKey)
        clearBytes(x25519PublicKey)
        mlKemPrivateKey?.let { clearBytes(it) }
        mlKemPublicKey?.let { clearBytes(it) }
        mlKemPrivateKey = null
        mlKemPublicKey = null
    }
}