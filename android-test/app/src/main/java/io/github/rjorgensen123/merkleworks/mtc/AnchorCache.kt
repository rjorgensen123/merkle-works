// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>

package io.github.rjorgensen123.merkleworks.mtc

import android.content.Context
import org.json.JSONObject

/**
 * App-private storage of the last URL entered. The app uses it for nothing else: its
 * functions for trust anchors are unused, since the trust anchors are bundled with the app
 * at build time.
 */
class AnchorCache(context: Context) {
    private val prefs = context.getSharedPreferences("mtc_anchor_cache", Context.MODE_PRIVATE)

    fun loadLastUrl(defaultUrl: String): String {
        return prefs.getString(KEY_LAST_URL, null)?.takeIf { it.isNotBlank() } ?: defaultUrl
    }

    fun saveLastUrl(url: String) {
        prefs.edit().putString(KEY_LAST_URL, url.trim()).apply()
    }

    fun get(origin: String): BootstrappedAnchors? {
        val raw = prefs.getString("$PREFIX_ANCHOR$origin", null) ?: return null
        return runCatching {
            val obj = JSONObject(raw)
            BootstrappedAnchors(
                origin = obj.getString("origin"),
                logId = obj.getString("logId"),
                cosignerId = obj.getString("cosignerId"),
                quorum = obj.getInt("quorum"),
                cosignerKeyHex = obj.getString("cosignerKeyHex"),
                cosignerKeySha256 = obj.getString("cosignerKeySha256"),
            )
        }.getOrNull()
    }

    fun save(anchors: BootstrappedAnchors) {
        val obj = JSONObject().apply {
            put("origin", anchors.origin)
            put("logId", anchors.logId)
            put("cosignerId", anchors.cosignerId)
            put("quorum", anchors.quorum)
            put("cosignerKeyHex", anchors.cosignerKeyHex)
            put("cosignerKeySha256", anchors.cosignerKeySha256)
        }
        prefs.edit().putString("$PREFIX_ANCHOR${anchors.origin}", obj.toString()).apply()
    }

    fun remove(origin: String) {
        prefs.edit().remove("$PREFIX_ANCHOR$origin").apply()
    }

    companion object {
        private const val KEY_LAST_URL = "last_url"
        private const val PREFIX_ANCHOR = "anchor::"

        /**
         * Normalizes a target URL or `host:port` to `https://<host>` or `https://<host>:<port>`.
         */
        fun extractOrigin(rawUrl: String): String? {
            val trimmed = rawUrl.trim()
            if (trimmed.isEmpty()) return null
            val stripped = when {
                trimmed.startsWith("https://", ignoreCase = true) -> trimmed.substring(8)
                trimmed.startsWith("http://", ignoreCase = true) -> trimmed.substring(7)
                else -> trimmed
            }
            val slashIdx = stripped.indexOf('/')
            val authority = if (slashIdx >= 0) stripped.substring(0, slashIdx) else stripped
            if (authority.isEmpty()) return null

            val (host, port) = if (authority.startsWith("[")) {
                val close = authority.indexOf(']')
                if (close < 0) return null
                val h = authority.substring(1, close)
                val rest = authority.substring(close + 1)
                val p = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() ?: return null else 443
                h to p
            } else {
                val colon = authority.lastIndexOf(':')
                if (colon > 0) {
                    val p = authority.substring(colon + 1).toIntOrNull() ?: return null
                    authority.substring(0, colon) to p
                } else {
                    authority to 443
                }
            }
            if (host.isEmpty() || port !in 1..65535) return null
            return when {
                host.contains(':') -> "https://[$host]:$port"
                port == 443 -> "https://$host"
                else -> "https://$host:$port"
            }
        }
    }
}
