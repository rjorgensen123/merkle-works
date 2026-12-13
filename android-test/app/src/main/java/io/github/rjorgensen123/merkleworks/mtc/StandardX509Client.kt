// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>

package io.github.rjorgensen123.merkleworks.mtc

import java.io.ByteArrayOutputStream
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.HttpsURLConnection

/**
 * Performs a standard Android HTTPS fetch using the platform's default X.509
 * TrustManager and CA trust store (no MTC logic, no trust bypass).
 */
object StandardX509Client {
    private const val MAX_PREVIEW_BYTES = 256 * 1024

    fun fetch(rawUrl: String, timeoutMs: Int = 10_000): FetchResult {
        val startedNs = System.nanoTime()
        val normalizedUrl = normalizeHttpsUrl(rawUrl)
        var conn: HttpsURLConnection? = null
        return try {
            val url = URL(normalizedUrl)
            val opened = url.openConnection()
            if (opened !is HttpsURLConnection) {
                return FetchResult(
                    ok = false,
                    mode = FetchMode.X509,
                    elapsedMs = elapsedMs(startedNs),
                    error = "URL must use https:// for X.509 TLS verification",
                )
            }
            conn = opened
            conn.requestMethod = "GET"
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "mtc-android-test/${BuildConfig.VERSION_NAME} (X.509)")
            conn.setRequestProperty("Accept", "*/*")

            conn.connect()

            val cipherSuite = runCatching { conn.cipherSuite }.getOrNull()
            val certs = runCatching { conn.serverCertificates }.getOrNull().orEmpty()
            val leaf = certs.firstOrNull() as? X509Certificate
            val x509Details = leaf?.let { extractX509Details(it) }

            val status = conn.responseCode
            val msg = conn.responseMessage.orEmpty()
            val statusLine = "HTTP $status${if (msg.isNotEmpty()) " $msg" else ""}"

            val headersText = conn.headerFields
                .filterKeys { it != null }
                .entries
                .joinToString("\n") { (k, v) -> "$k: ${v.joinToString(", ")}" }

            val stream = if (status in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val (bodyBytes, totalLen, truncated) = readLimited(stream, MAX_PREVIEW_BYTES)

            FetchResult(
                ok = true,
                mode = FetchMode.X509,
                elapsedMs = elapsedMs(startedNs),
                tlsVersion = "Android Platform TLS",
                cipherSuite = cipherSuite,
                certChainLen = certs.size,
                leafCertBytes = leaf?.encoded?.size ?: 0,
                x509 = x509Details,
                statusLine = statusLine,
                httpStatus = status,
                headers = headersText.ifEmpty { null },
                body = String(bodyBytes, Charsets.UTF_8),
                bodyBytes = totalLen,
                bodyTruncated = truncated,
            )
        } catch (t: Throwable) {
            FetchResult(
                ok = false,
                mode = FetchMode.X509,
                elapsedMs = elapsedMs(startedNs),
                error = formatExceptionChain(t),
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun normalizeHttpsUrl(raw: String): String {
        val trimmed = raw.trim()
        return if (trimmed.startsWith("https://", ignoreCase = true) ||
            trimmed.startsWith("http://", ignoreCase = true)
        ) {
            trimmed
        } else {
            "https://$trimmed"
        }
    }

    private fun extractX509Details(cert: X509Certificate): X509Details {
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(cert.encoded)
            .joinToString(":") { "%02x".format(it) }
        return X509Details(
            subject = cert.subjectX500Principal.name,
            issuer = cert.issuerX500Principal.name,
            serialHex = "0x${cert.serialNumber.toString(16)}",
            sigAlgName = cert.sigAlgName,
            sigAlgOid = cert.sigAlgOID,
            notBefore = fmt.format(cert.notBefore),
            notAfter = fmt.format(cert.notAfter),
            sha256Fingerprint = sha256,
        )
    }

    private fun readLimited(
        stream: java.io.InputStream?,
        maxPreview: Int,
    ): Triple<ByteArray, Int, Boolean> {
        if (stream == null) return Triple(ByteArray(0), 0, false)
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        var truncated = false
        stream.use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (out.size() < maxPreview) {
                    val toCopy = minOf(n, maxPreview - out.size())
                    out.write(buf, 0, toCopy)
                    if (toCopy < n) truncated = true
                } else {
                    truncated = true
                }
            }
        }
        return Triple(out.toByteArray(), total, truncated)
    }

    private fun formatExceptionChain(t: Throwable): String {
        val parts = mutableListOf<String>()
        var cur: Throwable? = t
        var depth = 0
        while (cur != null && depth < 6) {
            val name = cur.javaClass.simpleName
            val msg = cur.message?.trim().orEmpty()
            parts.add(if (msg.isNotEmpty()) "$name: $msg" else name)
            cur = cur.cause
            depth++
        }
        return parts.joinToString("\n↳ ")
    }

    private fun elapsedMs(startedNs: Long): Long = (System.nanoTime() - startedNs) / 1_000_000L
}
