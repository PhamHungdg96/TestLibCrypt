package com.bmc.testlibcrypt

import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import com.bmc.libcrypt.BmcProtocolContext
import com.bmc.libcrypt.NativeLib
import com.bmc.testlibcrypt.ui.theme.TestLibCryptTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        NativeLib.BmcCryptInit()

        val btnGenerate = findViewById<Button>(R.id.btnGenerate)
        btnGenerate.setOnClickListener(::onGenerateClick)
    }

    fun onGenerateClick(view: View){
        val textResult = findViewById<TextView>(R.id.textResult)
        //
        val alice = BmcProtocolContext();
        val bob = BmcProtocolContext();

        //init long term key and publist public key to server
        alice.initLongTermKey();
        bob.initLongTermKey();
        //in
        // Alice keys
        printHexToTextView("alice ed25519 public key", alice.ed25519PublicKey, textResult)
        printHexToTextView("alice ed25519 private key", alice.ed25519PrivateKey, textResult)
        printHexToTextView("alice x25519 public key", alice.x25519PublicKey, textResult)
        printHexToTextView("alice x25519 private key", alice.x25519PrivateKey, textResult)

        // Bob keys
        printHexToTextView("bob ed25519 public key", bob.ed25519PublicKey, textResult)
        printHexToTextView("bob ed25519 private key", bob.ed25519PrivateKey, textResult)
        printHexToTextView("bob x25519 public key", bob.x25519PublicKey, textResult)
        printHexToTextView("bob x25519 private key", bob.x25519PrivateKey, textResult)

        //set peer key from server
        alice.setPeerKey(bob.ed25519PublicKey, bob.x25519PublicKey);
        bob.setPeerKey(alice.ed25519PublicKey, alice.x25519PublicKey);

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