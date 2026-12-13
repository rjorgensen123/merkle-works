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
    private external fun fetchMtc(requestUtf8: ByteArray): ByteArray

    @JvmStatic
    private external fun verifyBundledSample(): ByteArray

    @JvmStatic
    private external fun getEngineInfo(): ByteArray

    fun engineInfo(): EngineInfo {
        val raw = String(getEngineInfo(), Charsets.UTF_8)
        val obj = JSONObject(raw)
        return EngineInfo(
            version = obj.optString("version", "0.1.0"),
            draft = obj.optString("draft", "draft-ietf-plants-merkle-tree-certs-09"),
            oid = obj.optString("oid", "1.3.6.1.5.5.7.6.67"),
            defaultLogId = obj.optString("defaultLogId", "32473.100.0.1"),
            defaultCosignerId = obj.optString("defaultCosignerId", "32473.1"),
            defaultQuorum = obj.optInt("defaultQuorum", 1),
        )
    }

    fun fetch(
        url: String,
        sni: String = "",
        logId: String = "",
        cosignerId: String = "",
        cosignerKeyHex: String = "",
        quorum: String = "",
        inspectOnly: Boolean = false,
        timeoutSecs: Int = 10,
    ): FetchResult {
        val kv = buildString {
            appendLine("url=${url.trim()}")
            if (sni.isNotBlank()) appendLine("sni=${sni.trim()}")
            if (logId.isNotBlank()) appendLine("log_id=${logId.trim()}")
            if (cosignerId.isNotBlank()) appendLine("cosigner_id=${cosignerId.trim()}")
            if (cosignerKeyHex.isNotBlank()) appendLine("cosigner_key_hex=${cosignerKeyHex.trim()}")
            if (quorum.isNotBlank()) appendLine("quorum=${quorum.trim()}")
            appendLine("inspect_only=${if (inspectOnly) "true" else "false"}")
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

        return FetchResult(
            ok = obj.optBoolean("ok", false),
            mode = FetchMode.MTC,
            elapsedMs = obj.optLong("elapsedMs", 0L),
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
