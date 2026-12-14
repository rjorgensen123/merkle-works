// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>

package io.github.rjorgensen123.merkleworks.mtc

import org.json.JSONObject

/**
 * JNI bridge to the pure-Rust MTC engine (`libmtc_android.so`).
 */
object MtcNative {
    init {
        System.loadLibrary("mtc_android")
    }

    @JvmStatic
    private external fun bootstrapAnchors(requestUtf8: ByteArray): ByteArray

    @JvmStatic
    private external fun fetchMtc(requestUtf8: ByteArray): ByteArray

    @JvmStatic
    private external fun verifyBundledSample(): ByteArray

    @JvmStatic
    private external fun getEngineInfo(): ByteArray

    fun engineInfo(): EngineInfo {
        val raw = String(getEngineInfo(), Charsets.UTF_8)
        val obj = JSONObject(raw)
        return EngineInfo(
            version = obj.optString("version", BuildConfig.VERSION_NAME),
            draft = obj.optString("draft", "draft-ietf-plants-merkle-tree-certs-09"),
            oid = obj.optString("oid", "1.3.6.1.5.5.7.6.67"),
            bootstrapAnchorsPath = obj.optString("bootstrapAnchorsPath", "/test-pki/anchors.txt"),
            bootstrapCosignerKeyPath = obj.optString(
                "bootstrapCosignerKeyPath",
                "/test-pki/cosigner-pub.der",
            ),
        )
    }

    /**
     * Calls the retired native anchor bootstrap, which always returns a result that is not
     * `ok`: trust anchors are bundled with the app at build time and are not fetched from a
     * server.
     */
    fun bootstrap(
        url: String,
        sni: String = "",
        timeoutSecs: Int = 10,
    ): BootstrapResult {
        val kv = buildString {
            appendLine("url=${url.trim()}")
            if (sni.isNotBlank()) appendLine("sni=${sni.trim()}")
            appendLine("timeout_secs=$timeoutSecs")
        }
        val responseBytes = bootstrapAnchors(kv.toByteArray(Charsets.UTF_8))
        val obj = JSONObject(String(responseBytes, Charsets.UTF_8))
        val ok = obj.optBoolean("ok", false)
        val elapsedMs = obj.optLong("elapsedMs", 0L)
        if (!ok) {
            return BootstrapResult(
                ok = false,
                elapsedMs = elapsedMs,
                error = obj.optString("error", "Anchor bootstrap failed"),
            )
        }
        return BootstrapResult(
            ok = true,
            anchors = BootstrappedAnchors(
                origin = obj.optString("origin"),
                logId = obj.optString("logId"),
                cosignerId = obj.optString("cosignerId"),
                quorum = obj.optInt("quorum", 1),
                cosignerKeyHex = obj.optString("cosignerKeyHex"),
                cosignerKeySha256 = obj.optString("cosignerKeySha256"),
            ),
            elapsedMs = elapsedMs,
        )
    }

    fun fetch(
        url: String,
        sni: String = "",
        cachedAnchors: BootstrappedAnchors? = null,
        logIdOverride: String = "",
        cosignerIdOverride: String = "",
        quorumOverride: String = "",
        inspectOnly: Boolean = false,
        forceBootstrap: Boolean = false,
        allowTestPkiBootstrap: Boolean = true,
        timeoutSecs: Int = 10,
    ): FetchResult {
        val effectiveLogId = logIdOverride.trim().ifEmpty { cachedAnchors?.logId.orEmpty() }
        val effectiveCosignerId =
            cosignerIdOverride.trim().ifEmpty { cachedAnchors?.cosignerId.orEmpty() }
        val effectiveQuorum =
            quorumOverride.trim().ifEmpty { cachedAnchors?.quorum?.toString().orEmpty() }
        val effectiveKeyHex = cachedAnchors?.cosignerKeyHex.orEmpty()

        val kv = buildString {
            appendLine("url=${url.trim()}")
            if (sni.isNotBlank()) appendLine("sni=${sni.trim()}")
            if (effectiveLogId.isNotBlank()) appendLine("log_id=$effectiveLogId")
            if (effectiveCosignerId.isNotBlank()) appendLine("cosigner_id=$effectiveCosignerId")
            if (effectiveKeyHex.isNotBlank()) appendLine("cosigner_key_hex=$effectiveKeyHex")
            if (effectiveQuorum.isNotBlank()) appendLine("quorum=$effectiveQuorum")
            if (cachedAnchors != null && !forceBootstrap) {
                appendLine("anchors_source=${cachedAnchors.origin}/test-pki/ (cached)")
            }
            appendLine("inspect_only=${if (inspectOnly) "true" else "false"}")
            appendLine("force_bootstrap=${if (forceBootstrap) "true" else "false"}")
            appendLine("allow_test_pki_bootstrap=${if (allowTestPkiBootstrap) "true" else "false"}")
            appendLine("timeout_secs=$timeoutSecs")
        }
        val responseBytes = fetchMtc(kv.toByteArray(Charsets.UTF_8))
        return parseMtcJson(String(responseBytes, Charsets.UTF_8))
    }

    fun verifySampleOffline(): FetchResult {
        val responseBytes = verifyBundledSample()
        return parseMtcJson(String(responseBytes, Charsets.UTF_8))
    }

    private fun parseMtcJson(jsonText: String): FetchResult {
        val obj = JSONObject(jsonText)
        val mtcObj = obj.optJSONObject("mtc")
        val cosigs = mutableListOf<CosignatureInfo>()
        if (mtcObj != null) {
            val arr = mtcObj.optJSONArray("cosignatures")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    cosigs.add(
                        CosignatureInfo(
                            id = item.optString("id"),
                            name = item.optString("name"),
                            sigLen = item.optInt("sigLen"),
                        ),
                    )
                }
            }
        }

        val bootstrappedObj = obj.optJSONObject("bootstrappedAnchors")
        val bootstrapped = bootstrappedObj?.let {
            BootstrappedAnchors(
                origin = it.optString("origin"),
                logId = it.optString("logId"),
                cosignerId = it.optString("cosignerId"),
                quorum = it.optInt("quorum", 1),
                cosignerKeyHex = it.optString("cosignerKeyHex"),
                cosignerKeySha256 = it.optString("cosignerKeySha256"),
            )
        }

        val mtcDetails = mtcObj?.let {
            MtcDetails(
                sigAlgOid = it.optString("sigAlgOid"),
                serialHex = it.optString("serialHex"),
                logNumber = it.optLong("logNumber"),
                index = it.optLong("index"),
                issuer = it.optString("issuer"),
                subject = it.optString("subject"),
                validity = it.optString("validity"),
                spkiAlgOid = it.optString("spkiAlgOid"),
                spkiHash = it.optString("spkiHash"),
                leafHash = it.optString("leafHash"),
                subtreeStart = it.optLong("subtreeStart"),
                subtreeEnd = it.optLong("subtreeEnd"),
                inclusionProofHashes = it.optInt("inclusionProofHashes"),
                subtreeHash = it.optString("subtreeHash"),
                cosignatures = cosigs,
            )
        }

        val isMtcCert = if (obj.has("isMtcCert")) obj.optBoolean("isMtcCert") else null

        return FetchResult(
            ok = obj.optBoolean("ok", false),
            mode = FetchMode.MTC,
            elapsedMs = obj.optLong("elapsedMs", 0L),
            isMtcCert = isMtcCert,
            leafSigAlgOid = obj.optString("leafSigAlgOid").ifEmpty { null },
            tlsVersion = obj.optString("tlsVersion").ifEmpty { null },
            cipherSuite = obj.optString("cipherSuite").ifEmpty { null },
            certChainLen = obj.optInt("certChainLen", 0),
            leafCertBytes = obj.optInt("leafCertBytes", 0),
            tlsSigScheme = obj.optString("tlsSigScheme").ifEmpty { null },
            tlsSigVerified = obj.optBoolean("tlsSigVerified", false),
            mtcVerified = obj.optBoolean("mtcVerified", false),
            inspectOnly = obj.optBoolean("inspectOnly", false),
            anchorsDesc = obj.optString("anchorsDesc").ifEmpty { null },
            verifiedCosigners = obj.optInt("verifiedCosigners", 0),
            bootstrappedAnchors = bootstrapped,
            mtc = mtcDetails,
            x509 = null,
            statusLine = obj.optString("statusLine").ifEmpty { null },
            httpStatus = obj.optInt("httpStatus", 0),
            headers = obj.optString("headers").ifEmpty { null },
            body = obj.optString("body").ifEmpty { null },
            bodyBytes = obj.optInt("bodyBytes", 0),
            bodyTruncated = obj.optBoolean("bodyTruncated", false),
            error = obj.optString("error").ifEmpty { null },
        )
    }
}
