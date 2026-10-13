package com.bmc.testlibcrypt

import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.activity.ComponentActivity
import com.bmc.libcrypt.BmcProtocolContext
import com.bmc.libcrypt.NativeLib

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        NativeLib.BmcCryptInit()

        val btnGenerate = findViewById<Button>(R.id.btnGenerate)
        btnGenerate.setOnClickListener(::onGenerateClick)

        val btnGenerateKem = findViewById<Button>(R.id.btnGenerateKem)
        btnGenerateKem.setOnClickListener(::onGenerateKemClick)
    }

    fun onGenerateClick(view: View){
        val textResult = findViewById<TextView>(R.id.textResult)
        //
        val aliceCtx = BmcProtocolContext();
        val bobCtx = BmcProtocolContext();

        // Generate Ed25519 keys externally then import via setEd25519Key
        val aliceEdSk = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
        val aliceEdPk = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
        NativeLib.BmcProtocolGenerateEd25519Keypair(aliceEdSk, aliceEdPk)
        aliceCtx.setEd25519Key(aliceEdSk, aliceEdPk)
        aliceEdSk.fill(0) // clear temp

        val bobEdSk = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
        val bobEdPk = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
        NativeLib.BmcProtocolGenerateEd25519Keypair(bobEdSk, bobEdPk)
        bobCtx.setEd25519Key(bobEdSk, bobEdPk)
        bobEdSk.fill(0) // clear temp

        // Create sessions
        val alice = aliceCtx.createSession("alice");
        val bob = bobCtx.createSession("bob");

        // Alice keys
        printHexToTextView("alice ed25519 public key", aliceCtx.ed25519PublicKey, textResult)
        printHexToTextView("alice ed25519 private key", aliceCtx.ed25519PrivateKey, textResult)
        printHexToTextView("alice x25519 public key", aliceCtx.x25519PublicKey, textResult)
        printHexToTextView("alice x25519 private key", aliceCtx.x25519PrivateKey, textResult)

        // Bob keys
        printHexToTextView("bob ed25519 public key", bobCtx.ed25519PublicKey, textResult)
        printHexToTextView("bob ed25519 private key", bobCtx.ed25519PrivateKey, textResult)
        printHexToTextView("bob x25519 public key", bobCtx.x25519PublicKey, textResult)
        printHexToTextView("bob x25519 private key", bobCtx.x25519PrivateKey, textResult)

        //set peer key from server
        alice.setPeerKey(bobCtx.ed25519PublicKey, bobCtx.x25519PublicKey);
        bob.setPeerKey(aliceCtx.ed25519PublicKey, aliceCtx.x25519PublicKey);

        if(alice.generateEphemeralKey() != 0){
            printToTextView("ERROR","Alice generate ephemeral key failed", textResult);
            return;
        }
        printHexToTextView("alice ephemeral public key", alice.x25519PublicKeyEphemeral, textResult);
        printHexToTextView("alice ephemeral private key", alice.x25519PrivateKeyEphemeral, textResult);

        //sign ephemeral public key
        val signature = alice.signEphemeralPublicKey();
        printHexToTextView("alice signature", signature, textResult);
//
        //caculate self secret shared
        alice.calculateSelfSecretShared();
        printHexToTextView("alice secret shared", alice.secretShared, textResult);
        alice.deriveSessionSelfKey();
        printHexToTextView("alice session key", alice.messageCtx.chainKey, textResult);

        val add = ByteArray(32)
        NativeLib.BmcProtocolRand(add);

        alice.deriveMessageKey(add);
        printHexToTextView("alice message key", alice.messageCtx.messageKey, textResult);
        //Alice send to Bob (first message include ephemeral public key;signature;first cipher text;hmacsha256 of first cipher text)
        printToTextView("alice send text", "Hello, Bob!", textResult)
        val firstMessage = "Hello, Bob!".toByteArray(Charsets.UTF_8)
        val firstCipherText = alice.encryptMessage(firstMessage, add);
        if(firstCipherText!=null)
            printHexToTextView("alice first cipher text", firstCipherText, textResult);

//        //Bob verify ephemeral public key
        if(bob.verifyEphemeralPublicKey(signature, alice.x25519PublicKeyEphemeral) != 0){
            printToTextView("ERROR","Bob verify ephemeral public key failed", textResult);
            return;
        }
        printToTextView("SUCCESS","Bob verify ephemeral public key success", textResult);
        //caculate peer secret shared
        bob.calculatePeerSecretShared(alice.x25519PublicKeyEphemeral);
        printHexToTextView("bob secret shared", bob.secretShared, textResult);
        //derive session key
        bob.deriveSessionPeerKey(alice.x25519PublicKeyEphemeral);
        printHexToTextView("bob session key", bob.messageCtx.chainKey, textResult);
        //derive message key

        bob.deriveMessageKey(add);
        printHexToTextView("bob message key", bob.messageCtx.messageKey, textResult);
        //decrypt first message
        if(firstCipherText!=null){
            val firstPlainText = bob.decryptMessage(firstCipherText, add);
            if(firstPlainText!=null){
                var message:String = firstPlainText.toString(Charsets.UTF_8)
                printToTextView("bob first plain text", message, textResult)
            }
        }


    }

    /**
     * ML-KEM (post-quantum) Alice -> Bob demo.
     *
     * Runs the same handshake as [onGenerateClick] but with `isMLKemSupported = true`,
     * then encapsulates/decapsulates an ML-KEM shared secret and derives the session
     * key from the combined X25519 + ML-KEM secret.
     */
    fun onGenerateKemClick(view: View) {
        val textResult = findViewById<TextView>(R.id.textResult)
        textResult.text = ""

        try {
            val aliceCtx = BmcProtocolContext(isMLKemSupported = true)
            val bobCtx = BmcProtocolContext(isMLKemSupported = true)

            // Long-term Ed25519 keypairs
            val aliceEdSk = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
            val aliceEdPk = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
            NativeLib.BmcProtocolGenerateEd25519Keypair(aliceEdSk, aliceEdPk)
            aliceCtx.setEd25519Key(aliceEdSk, aliceEdPk)
            aliceEdSk.fill(0) // clear temp

            val bobEdSk = ByteArray(NativeLib.BMC_PROTOCOL_SKLEN)
            val bobEdPk = ByteArray(NativeLib.BMC_PROTOCOL_PKLEN)
            NativeLib.BmcProtocolGenerateEd25519Keypair(bobEdSk, bobEdPk)
            bobCtx.setEd25519Key(bobEdSk, bobEdPk)
            bobEdSk.fill(0) // clear temp

            // Long-term ML-KEM keypairs
            aliceCtx.initLongTermKemKey()
            bobCtx.initLongTermKemKey()
            printHexToTextView("alice ml-kem public key", aliceCtx.mlKemPublicKey!!, textResult)
            printHexToTextView("bob ml-kem public key", bobCtx.mlKemPublicKey!!, textResult)

            val alice = aliceCtx.createSession("alice")
            val bob = bobCtx.createSession("bob")

            // Exchange long-term keys (including the peer ML-KEM public key)
            alice.setPeerKey(bobCtx.ed25519PublicKey, bobCtx.x25519PublicKey, bobCtx.mlKemPublicKey)
            bob.setPeerKey(aliceCtx.ed25519PublicKey, aliceCtx.x25519PublicKey, aliceCtx.mlKemPublicKey)

            // Alice generates an ephemeral keypair and signs it
            if (alice.generateEphemeralKey() != 0) {
                printToTextView("ERROR", "Alice generate ephemeral key failed", textResult)
                return
            }
            val signature = alice.signEphemeralPublicKey()
            printHexToTextView("alice ephemeral public key", alice.x25519PublicKeyEphemeral, textResult)
            printHexToTextView("alice signature", signature, textResult)

            // Bob verifies the ephemeral public key
            if (bob.verifyEphemeralPublicKey(signature, alice.x25519PublicKeyEphemeral) != 0) {
                printToTextView("ERROR", "Bob verify ephemeral public key failed", textResult)
                return
            }

            // X25519 shared secret
            alice.calculateSelfSecretShared()
            bob.calculatePeerSecretShared(alice.x25519PublicKeyEphemeral)
            printHexToTextView("alice x25519 secret shared", alice.secretShared, textResult)
            printHexToTextView("bob x25519 secret shared", bob.secretShared, textResult)

            // ML-KEM encapsulation (Alice) / decapsulation (Bob)
            val kemCiphertext = alice.encKemCiphertext()
            printHexToTextView("kem ciphertext", kemCiphertext, textResult)
            bob.decKemCiphertext(kemCiphertext)
            printHexToTextView("alice ml-kem secret shared", alice.secretSharedMlKem, textResult)
            printHexToTextView("bob ml-kem secret shared", bob.secretSharedMlKem, textResult)

            // Derive session keys from the combined X25519 + ML-KEM secrets
            alice.deriveSessionSelfKey()
            bob.deriveSessionPeerKey(alice.x25519PublicKeyEphemeral)
            printHexToTextView("alice session key", alice.messageCtx.chainKey, textResult)
            printHexToTextView("bob session key", bob.messageCtx.chainKey, textResult)
            if (!alice.messageCtx.chainKey.contentEquals(bob.messageCtx.chainKey)) {
                printToTextView("ERROR", "Session keys do not match", textResult)
                return
            }

            // Derive message keys and exchange an AEAD message
            val aad = ByteArray(32)
            NativeLib.BmcProtocolRand(aad)
            alice.deriveMessageKey(aad)
            bob.deriveMessageKey(aad)

            val plainText = "Hello, Bob! (ML-KEM)".toByteArray(Charsets.UTF_8)
            val cipherText = alice.encryptMessage(plainText, aad)
            if (cipherText == null) {
                printToTextView("ERROR", "Alice encrypt message failed", textResult)
                return
            }
            printHexToTextView("alice cipher text", cipherText, textResult)

            val decrypted = bob.decryptMessage(cipherText, aad)
            if (decrypted == null) {
                printToTextView("ERROR", "Bob decrypt message failed", textResult)
                return
            }
            printToTextView("bob plain text", decrypted.toString(Charsets.UTF_8), textResult)

            if (!plainText.contentEquals(decrypted)) {
                printToTextView("ERROR", "Decrypted text does not match original", textResult)
                return
            }
            printToTextView("SUCCESS", "ML-KEM handshake and message round trip passed", textResult)
        } catch (e: Exception) {
            printToTextView("ERROR", e.message ?: e.toString(), textResult)
        }
    }

    fun ByteArray.toHexString(): String {
        return joinToString(separator = "") { String.format("%02X", it) }
    }

    fun printToTextView(label: String, str: String, textView: TextView) {
        textView.append("$label: $str\n")
    }

    fun printHexToTextView(label: String, data: ByteArray, textView: TextView) {
        val hexString = data.toHexString()
        textView.append("$label: $hexString\n")
    }

}