package com.example.auth

import android.app.Activity
import android.content.Context
import android.util.Log
import androidx.credentials.ClearCredentialStateRequest
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential.Companion.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseUser
import com.google.firebase.auth.GoogleAuthProvider
import com.google.firebase.auth.OAuthProvider
import com.google.firebase.auth.auth
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext

data class AuthenticatedUser(
    val uid: String = "",
    val email: String = "",
    val emailVerified: Boolean = false,
    val displayName: String = ""
) {
    val isSignedIn: Boolean get() = uid.isNotBlank()
}

fun FirebaseUser.toAuthenticatedUser(): AuthenticatedUser = AuthenticatedUser(
    uid = uid,
    email = email.orEmpty().trim().lowercase(),
    emailVerified = isEmailVerified,
    displayName = displayName.orEmpty().ifBlank { email.orEmpty() }
)

object AdminAccessPolicy {
    val ADMIN_EMAILS: Set<String> = setOf(
        "rkantitalukder@gmail.com",
        "sarkershraboni28@gmail.com"
    )

    fun isAuthorizedAdmin(
        email: String?,
        emailVerified: Boolean,
        hasAdminDoc: Boolean = false
    ): Boolean {
        if (hasAdminDoc) return true
        val normalized = email?.trim()?.lowercase().orEmpty()
        return emailVerified && normalized in ADMIN_EMAILS
    }

    fun isAuthorizedAdmin(user: AuthenticatedUser?, hasAdminDoc: Boolean = false): Boolean {
        if (user == null || !user.isSignedIn) return false
        return isAuthorizedAdmin(user.email, user.emailVerified, hasAdminDoc)
    }
}

fun FirebaseAuth.authStateFlow(): Flow<AuthenticatedUser?> = callbackFlow {
    val listener = FirebaseAuth.AuthStateListener { auth ->
        trySend(auth.currentUser?.toAuthenticatedUser())
    }
    trySend(currentUser?.toAuthenticatedUser())
    addAuthStateListener(listener)
    awaitClose { removeAuthStateListener(listener) }
}

object GoogleAuthManager {
    private const val TAG = "Auth"

    private tailrec fun Context.findActivity(): Activity? = when (this) {
        is Activity -> this
        is android.content.ContextWrapper -> baseContext.findActivity()
        else -> null
    }

    @android.annotation.SuppressLint("DiscouragedApi")
    private fun resolveDefaultWebClientId(context: Context): String? {
        return runCatching {
            val resId = context.resources.getIdentifier("default_web_client_id", "string", context.packageName)
            if (resId != 0) context.getString(resId).trim() else ""
        }.getOrNull()?.takeIf { it.isNotEmpty() }
    }

    fun attemptAutoSignIn(
        context: Context,
        credentialManager: CredentialManager,
        onAuthSuccess: () -> Unit,
        onUnauthenticated: () -> Unit,
        scope: CoroutineScope
    ) {
        val currentUser = runCatching { Firebase.auth.currentUser }.getOrNull()
        if (currentUser != null) {
            onAuthSuccess()
            return
        }
        val clientId = resolveDefaultWebClientId(context)
        if (clientId == null) {
            onUnauthenticated()
            return
        }
        val hostContext: Context = context.findActivity() ?: context
        val googleIdOption = GetGoogleIdOption.Builder()
            .setFilterByAuthorizedAccounts(true)
            .setServerClientId(clientId)
            .setAutoSelectEnabled(true)
            .build()
        val request = GetCredentialRequest.Builder()
            .addCredentialOption(googleIdOption)
            .build()

        scope.launch {
            val pending = runCatching { Firebase.auth.pendingAuthResult }.getOrNull()
            if (pending != null) {
                val pendingUser = runCatching { pending.await().user }.getOrNull()
                    ?: runCatching { Firebase.auth.currentUser }.getOrNull()
                if (pendingUser != null) {
                    onAuthSuccess()
                    return@launch
                }
            }
            try {
                val cred = credentialManager.getCredential(hostContext, request).credential
                if (cred is CustomCredential && cred.type == TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                    val token = GoogleIdTokenCredential.createFrom(cred.data).idToken
                    Firebase.auth.signInWithCredential(GoogleAuthProvider.getCredential(token, null)).await()
                    onAuthSuccess()
                } else {
                    onUnauthenticated()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                onUnauthenticated()
            }
        }
    }

    fun onGoogleSignInClicked(
        context: Context,
        credentialManager: CredentialManager,
        onAuthSuccess: () -> Unit,
        onAuthError: (String) -> Unit,
        scope: CoroutineScope,
        onAuthCancelled: () -> Unit = {}
    ) {
        val clientId = resolveDefaultWebClientId(context)
        if (clientId == null) {
            onAuthError("Google Sign-In configuration missing: default_web_client_id not found")
            return
        }
        val activity = context.findActivity()
        if (activity == null) {
            onAuthError("Activity context is required for Google Sign-In.")
            return
        }
        val signInOption = GetSignInWithGoogleOption.Builder(serverClientId = clientId).build()
        val request = GetCredentialRequest.Builder()
            .addCredentialOption(signInOption)
            .build()

        scope.launch {
            suspend fun tryGoogleIdFallback(): Boolean {
                val fallbackOption = GetGoogleIdOption.Builder()
                    .setFilterByAuthorizedAccounts(false)
                    .setServerClientId(clientId)
                    .setAutoSelectEnabled(false)
                    .build()
                val fallbackRequest = GetCredentialRequest.Builder()
                    .addCredentialOption(fallbackOption)
                    .build()
                val cred = credentialManager.getCredential(activity, fallbackRequest).credential
                return if (cred is CustomCredential && cred.type == TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                    val token = GoogleIdTokenCredential.createFrom(cred.data).idToken
                    Firebase.auth.signInWithCredential(GoogleAuthProvider.getCredential(token, null)).await()
                    true
                } else {
                    false
                }
            }

            suspend fun tryFirebaseWebGoogleFallback(): Boolean {
                val pending = runCatching { Firebase.auth.pendingAuthResult }.getOrNull()
                if (pending != null) {
                    val pendingResult = runCatching { pending.await() }.getOrNull()
                    if (pendingResult?.user != null || Firebase.auth.currentUser != null) {
                        return true
                    }
                }
                val provider = OAuthProvider.newBuilder("google.com")
                    .setScopes(listOf("email", "profile"))
                    .addCustomParameter("prompt", "select_account")
                    .build()
                val res = Firebase.auth.startActivityForSignInWithProvider(activity, provider).await()
                return res.user != null || Firebase.auth.currentUser != null
            }

            try {
                val cred = credentialManager.getCredential(activity, request).credential
                if (cred is CustomCredential && cred.type == TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                    val token = GoogleIdTokenCredential.createFrom(cred.data).idToken
                    Firebase.auth.signInWithCredential(GoogleAuthProvider.getCredential(token, null)).await()
                    onAuthSuccess()
                } else {
                    onAuthError("Unexpected credential type returned by Google Sign-In.")
                }
            } catch (e: GetCredentialCancellationException) {
                Log.w(TAG, "Google Sign-In flow cancelled or dismissed: ${e.message}", e)
                val detail = e.message?.trim().orEmpty()
                val looksLikeUserCancel = detail.equals("activity is cancelled by the user.", ignoreCase = true) ||
                    detail.equals("user canceled", ignoreCase = true)
                val isPlayServicesReauthFailure = detail.contains("reauth", ignoreCase = true) ||
                    detail.contains("[16]", ignoreCase = true)
                if (!looksLikeUserCancel) {
                    if (!isPlayServicesReauthFailure) {
                        try {
                            if (tryGoogleIdFallback()) {
                                onAuthSuccess()
                                return@launch
                            }
                        } catch (e2: CancellationException) {
                            throw e2
                        } catch (fallbackErr: Exception) {
                            Log.w(TAG, "GoogleIdOption fallback failed: ${fallbackErr.message}", fallbackErr)
                        }
                    }
                    try {
                        if (tryFirebaseWebGoogleFallback()) {
                            onAuthSuccess()
                            return@launch
                        }
                    } catch (e3: CancellationException) {
                        throw e3
                    } catch (webErr: Exception) {
                        Log.w(TAG, "Web OAuth fallback failed: ${webErr.message}", webErr)
                        val webMsg = webErr.localizedMessage?.trim().orEmpty()
                        onAuthError(
                            if (webMsg.isNotEmpty()) {
                                "Google Sign-In failed ($detail / $webMsg)"
                            } else {
                                "Google Sign-In interrupted: $detail"
                            }
                        )
                        onAuthCancelled()
                        return@launch
                    }
                }
                if (detail.isNotEmpty() && !looksLikeUserCancel) {
                    onAuthError("Google Sign-In interrupted: $detail")
                } else {
                    onAuthError("Google Sign-In cancelled (${detail.ifEmpty { "dismissed" }}). Tap Sign in with Google again.")
                }
                onAuthCancelled()
            } catch (e: CancellationException) {
                throw e
            } catch (primaryError: Exception) {
                Log.w(TAG, "Primary SignInWithGoogle failed (${primaryError.javaClass.simpleName}): ${primaryError.message}; trying GoogleIdOption fallback...", primaryError)
                try {
                    if (tryGoogleIdFallback()) {
                        onAuthSuccess()
                        return@launch
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (fallbackError: Exception) {
                    Log.w(TAG, "GoogleIdOption fallback failed: ${fallbackError.message}", fallbackError)
                }
                try {
                    if (tryFirebaseWebGoogleFallback()) {
                        onAuthSuccess()
                    } else {
                        onAuthError("Google Sign-In did not return a user session.")
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (webErr: Exception) {
                    Log.e(TAG, "Google Sign-In failed", webErr)
                    onAuthError(
                        webErr.localizedMessage
                            ?: primaryError.localizedMessage
                            ?: "Sign in failed"
                    )
                }
            }
        }
    }

    fun signOut(
        credentialManager: CredentialManager,
        scope: CoroutineScope,
        onBeforeSignOut: () -> Unit = {},
        onSignOutComplete: () -> Unit = {}
    ) {
        scope.launch {
            withContext(NonCancellable) {
                runCatching { onBeforeSignOut() }
                try {
                    credentialManager.clearCredentialState(ClearCredentialStateRequest())
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to clear credential state: ${e.message}")
                } finally {
                    runCatching { Firebase.auth.signOut() }
                    onSignOutComplete()
                }
            }
        }
    }
}
