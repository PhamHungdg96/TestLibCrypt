package com.bmc.libcrypt

class BmcProtocolMessageCtx {
    val chainKey = ByteArray(NativeLib.BMC_PROTOCOL_CHAIN_KEY_LEN)
    val messageKey = ByteArray(NativeLib.BMC_PROTOCOL_MESSAGE_KEY_LEN)
    val nonce = ByteArray(NativeLib.BMC_PROTOCOL_NONCE_LEN)
    val hmacKey = ByteArray(NativeLib.BMC_PROTOCOL_HMAC_KEY_LEN)
}