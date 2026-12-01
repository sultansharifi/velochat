package org.velochat.velochat

import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.lifecycle.lifecycleScope
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.launch

/**
 * Passkeys through Android Credential Manager. The WebAuthn options JSON from
 * the server goes in unchanged and the authenticator's JSON answer comes back
 * unchanged; the Rust core sends it to the server, which verifies it.
 *
 * FlutterFragmentActivity is required by local_auth (screen lock).
 */
class MainActivity : FlutterFragmentActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val manager = CredentialManager.create(this)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "org.velochat/passkey")
            .setMethodCallHandler { call, result ->
                val json = call.arguments as? String
                if (json == null) {
                    result.error("bad_args", "options JSON expected", null)
                    return@setMethodCallHandler
                }
                lifecycleScope.launch {
                    try {
                        when (call.method) {
                            "create" -> {
                                val r = manager.createCredential(
                                    this@MainActivity,
                                    CreatePublicKeyCredentialRequest(json),
                                ) as CreatePublicKeyCredentialResponse
                                result.success(r.registrationResponseJson)
                            }
                            "get" -> {
                                val r = manager.getCredential(
                                    this@MainActivity,
                                    GetCredentialRequest(listOf(GetPublicKeyCredentialOption(json))),
                                )
                                val c = r.credential as? PublicKeyCredential
                                if (c == null) {
                                    result.error("passkey", "not a passkey", null)
                                } else {
                                    result.success(c.authenticationResponseJson)
                                }
                            }
                            else -> result.notImplemented()
                        }
                    } catch (e: CreateCredentialCancellationException) {
                        result.error("cancelled", "cancelled", null)
                    } catch (e: GetCredentialCancellationException) {
                        result.error("cancelled", "cancelled", null)
                    } catch (e: Exception) {
                        // Type only: messages can contain account details.
                        result.error("passkey", e.javaClass.simpleName, null)
                    }
                }
            }
    }
}
