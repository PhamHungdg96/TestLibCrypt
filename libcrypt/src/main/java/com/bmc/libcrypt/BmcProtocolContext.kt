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
class BmcProtocolContext {
    // Long-term keys
    val ed25519PrivateKey = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
    val ed25519PublicKey = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
    val x25519PrivateKey = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)
    val x25519PublicKey = ByteArray(NativeLib.BMC_PROTOCOL_CURVE25519_KEYLEN)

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

    /**
     * Generate long-term Ed25519 keypair and convert to X25519.
     * Must be called once before creating sessions.
     * Thread-safe: only one thread can successfully initialize.
     */
    fun initLongTermKey(): Int {
        checkNotClosed()

        synchronized(_initLock) {
            // Validate keys are not already initialized
            val isInitialized = ed25519PublicKey.any { it != 0.toByte() } || ed25519PrivateKey.any { it != 0.toByte() }
            if (isInitialized) {
                throw IllegalStateException("Long-term keys are already initialized. Create a new context to reinitialize.")
            }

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
    }
}