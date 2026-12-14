// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>

package io.github.rjorgensen123.merkleworks.mtc

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val anchorCache = AnchorCache(applicationContext)
        val engineInfo = runCatching { MtcNative.engineInfo() }.getOrElse {
            EngineInfo(
                version = BuildConfig.VERSION_NAME,
                draft = "draft-ietf-plants-merkle-tree-certs-09",
                oid = "1.3.6.1.5.5.7.6.67",
                bootstrapAnchorsPath = "/test-pki/anchors.txt",
                bootstrapCosignerKeyPath = "/test-pki/cosigner-pub.der",
            )
        }

        setContent {
            MtcTestTheme {
                MtcTestScreen(
                    engineInfo = engineInfo,
                    anchorCache = anchorCache,
                    runAsync = { task, onDone ->
                        ioExecutor.execute {
                            val result = runCatching(task).getOrElse { err ->
                                FetchResult(
                                    ok = false,
                                    mode = FetchMode.MTC,
                                    elapsedMs = 0L,
                                    error = "${err.javaClass.simpleName}: ${err.message}",
                                )
                            }
                            mainHandler.post { onDone(result) }
                        }
                    },
                    runBootstrapAsync = { task, onDone ->
                        ioExecutor.execute {
                            val result = runCatching(task).getOrElse { err ->
                                BootstrapResult(
                                    ok = false,
                                    error = "${err.javaClass.simpleName}: ${err.message}",
                                )
                            }
                            mainHandler.post { onDone(result) }
                        }
                    },
                )
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        ioExecutor.shutdown()
    }
}

@Composable
private fun MtcTestTheme(content: @Composable () -> Unit) {
    val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
    MaterialTheme(colorScheme = colors, content = content)
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun MtcTestScreen(
    engineInfo: EngineInfo,
    anchorCache: AnchorCache,
    runAsync: (() -> FetchResult, (FetchResult) -> Unit) -> Unit,
    runBootstrapAsync: (() -> BootstrapResult, (BootstrapResult) -> Unit) -> Unit,
) {
    var mode by remember { mutableStateOf(FetchMode.AUTO) }
    var url by remember { mutableStateOf(anchorCache.loadLastUrl("https://www.cloudflare.com/")) }
    var sni by remember { mutableStateOf("") }
    var logId by remember { mutableStateOf("") }
    var cosignerId by remember { mutableStateOf("") }
    var quorum by remember { mutableStateOf("") }
    var inspectOnly by remember { mutableStateOf(false) }
    var allowServerBootstrap by remember { mutableStateOf(true) }
    var showAdvanced by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) }
    var bootstrapStatus by remember { mutableStateOf<String?>(null) }
    var bootstrapError by remember { mutableStateOf<String?>(null) }
    var cacheVersion by remember { mutableIntStateOf(0) }
    var result by remember { mutableStateOf<FetchResult?>(null) }

    val currentOrigin = remember(url) { AnchorCache.extractOrigin(url) }
    val cachedAnchors = remember(currentOrigin, cacheVersion) {
        currentOrigin?.let { anchorCache.get(it) }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "Merkle Works — MTC Test",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "${engineInfo.draft} (v${BuildConfig.VERSION_NAME})",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainer,
                ),
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Mode switch: Auto (server /test-pki/ -> MTC -> X.509) | MTC only | X.509 only
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = mode == FetchMode.AUTO,
                    onClick = { mode = FetchMode.AUTO },
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 3),
                ) {
                    Text("Auto")
                }
                SegmentedButton(
                    selected = mode == FetchMode.MTC,
                    onClick = { mode = FetchMode.MTC },
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 3),
                ) {
                    Text("MTC only")
                }
                SegmentedButton(
                    selected = mode == FetchMode.X509,
                    onClick = { mode = FetchMode.X509 },
                    shape = SegmentedButtonDefaults.itemShape(index = 2, count = 3),
                ) {
                    Text("X.509 only")
                }
            }

            Text(
                text = when (mode) {
                    FetchMode.AUTO ->
                        "1) Tries /test-pki/anchors.txt & cosigner-pub.der from the server first to verify MTC; 2) if absent, tries MTC with bundled anchors; 3) if MTC fails, falls back to standard X.509 against Android's system CAs."
                    FetchMode.MTC ->
                        "Strict MTC mode (fail-closed): tries server /test-pki/ anchors first if present, otherwise bundled anchors; never falls back to X.509."
                    FetchMode.X509 ->
                        "Verifies only a standard X.509 certificate chain against Android's system CAs (HttpsURLConnection)."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedTextField(
                value = url,
                onValueChange = {
                    url = it
                    bootstrapStatus = null
                    bootstrapError = null
                },
                label = { Text("URL / file to fetch") },
                placeholder = { Text("https://server:port/") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth(),
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                val presets = listOf(
                    "cloudflare.com" to "https://www.cloudflare.com/",
                    "mtc.test:18443" to "https://mtc.test:18443/",
                    "merkle-works" to "https://github.com/rjorgensen123/merkle-works",
                )
                presets.forEach { (label, presetUrl) ->
                    FilterChip(
                        selected = url.trim() == presetUrl,
                        onClick = {
                            url = presetUrl
                            bootstrapStatus = null
                            bootstrapError = null
                        },
                        label = { Text(label) },
                    )
                }
            }

            if (mode == FetchMode.AUTO || mode == FetchMode.MTC) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "MTC Trust Anchors",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                            )
                            TextButton(onClick = { showAdvanced = !showAdvanced }) {
                                Text(if (showAdvanced) "Hide advanced" else "Advanced")
                            }
                        }

                        if (cachedAnchors != null) {
                            Text(
                                text = "Cached from ${cachedAnchors.origin}/test-pki/",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = "log=${cachedAnchors.logId} · cosigner=${cachedAnchors.cosignerId} · quorum=${cachedAnchors.quorum}\nkey SHA-256: ${cachedAnchors.cosignerKeySha256.take(24)}…",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            Text(
                                text = if (allowServerBootstrap) {
                                    "No cached anchors for ${currentOrigin ?: "this server"}. Will try ${engineInfo.bootstrapAnchorsPath} & ${engineInfo.bootstrapCosignerKeyPath} first, then bundled anchors."
                                } else {
                                    "Server /test-pki/ fetch disabled; using bundled anchors only."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }

                        bootstrapStatus?.let { msg ->
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        bootstrapError?.let { err ->
                            Text(
                                text = err,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = {
                                    loading = true
                                    bootstrapStatus = null
                                    bootstrapError = null
                                    val targetUrl = url
                                    val sniVal = sni
                                    anchorCache.saveLastUrl(targetUrl)
                                    runBootstrapAsync(
                                        { MtcNative.bootstrap(url = targetUrl, sni = sniVal) },
                                        { bres ->
                                            loading = false
                                            if (bres.ok && bres.anchors != null) {
                                                anchorCache.save(bres.anchors)
                                                cacheVersion++
                                                bootstrapStatus =
                                                    "Fetched anchors from ${bres.anchors.origin}/test-pki/ (${bres.elapsedMs} ms)"
                                            } else {
                                                bootstrapError = bres.error ?: "Anchor fetch failed"
                                            }
                                        },
                                    )
                                },
                                enabled = !loading && currentOrigin != null,
                            ) {
                                Text(if (cachedAnchors != null) "Refresh anchors" else "Fetch test-pki")
                            }

                            if (cachedAnchors != null && currentOrigin != null) {
                                TextButton(
                                    onClick = {
                                        anchorCache.remove(currentOrigin)
                                        cacheVersion++
                                        bootstrapStatus = "Cleared cached anchors for $currentOrigin"
                                        bootstrapError = null
                                    },
                                    enabled = !loading,
                                ) {
                                    Text("Clear")
                                }
                            }
                        }
                    }
                }

                if (showAdvanced) {
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        ),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "Fetch /test-pki/ anchors from server first when available",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f),
                                )
                                Switch(
                                    checked = allowServerBootstrap,
                                    onCheckedChange = { allowServerBootstrap = it },
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "Inspect only (--inspect, no cosigner check)",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f),
                                )
                                Switch(
                                    checked = inspectOnly,
                                    onCheckedChange = { inspectOnly = it },
                                )
                            }
                            OutlinedTextField(
                                value = sni,
                                onValueChange = { sni = it },
                                label = { Text("SNI / Host override (optional)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = logId,
                                onValueChange = { logId = it },
                                label = { Text("Log ID override (optional)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = cosignerId,
                                onValueChange = { cosignerId = it },
                                label = { Text("Cosigner ID override (optional)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = quorum,
                                onValueChange = { quorum = it },
                                label = { Text("Quorum override (default from anchors.txt)") },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        loading = true
                        bootstrapStatus = null
                        bootstrapError = null
                        val activeMode = mode
                        val targetUrl = url
                        val sniVal = sni
                        val logIdVal = logId
                        val cosignerIdVal = cosignerId
                        val quorumVal = quorum
                        val inspectVal = inspectOnly
                        val serverBootstrapVal = allowServerBootstrap
                        val anchorsSnapshot = cachedAnchors
                        anchorCache.saveLastUrl(targetUrl)
                        runAsync(
                            {
                                when (activeMode) {
                                    FetchMode.X509 -> StandardX509Client.fetch(targetUrl)
                                    FetchMode.MTC -> MtcNative.fetch(
                                        url = targetUrl,
                                        sni = sniVal,
                                        cachedAnchors = anchorsSnapshot,
                                        logIdOverride = logIdVal,
                                        cosignerIdOverride = cosignerIdVal,
                                        quorumOverride = quorumVal,
                                        inspectOnly = inspectVal,
                                        allowTestPkiBootstrap = serverBootstrapVal,
                                    )
                                    FetchMode.AUTO -> {
                                        val mtcRes = MtcNative.fetch(
                                            url = targetUrl,
                                            sni = sniVal,
                                            cachedAnchors = anchorsSnapshot,
                                            logIdOverride = logIdVal,
                                            cosignerIdOverride = cosignerIdVal,
                                            quorumOverride = quorumVal,
                                            inspectOnly = inspectVal,
                                            allowTestPkiBootstrap = serverBootstrapVal,
                                        )
                                        if (!mtcRes.ok && !inspectVal) {
                                            val x509Res = StandardX509Client.fetch(targetUrl)
                                            val totalMs = mtcRes.elapsedMs + x509Res.elapsedMs
                                            val reason = if (mtcRes.isMtcCert == false) {
                                                val oidTxt = mtcRes.leafSigAlgOid ?: "unknown OID"
                                                "No /test-pki/ anchors on server and certificate is standard X.509 ($oidTxt), not MTC — fell back to Android system CAs."
                                            } else {
                                                "MTC verification did not succeed (${mtcRes.error ?: "failed"}) — fell back to standard X.509 against Android system CAs."
                                            }
                                            if (x509Res.ok) {
                                                x509Res.copy(
                                                    elapsedMs = totalMs,
                                                    isMtcCert = mtcRes.isMtcCert,
                                                    leafSigAlgOid = mtcRes.leafSigAlgOid,
                                                    fellBackToX509 = true,
                                                    fallbackReason = reason,
                                                )
                                            } else if (mtcRes.isMtcCert == true) {
                                                mtcRes.copy(
                                                    elapsedMs = totalMs,
                                                    error = "${mtcRes.error ?: "MTC verification failed"}\n\nStandard X.509 fallback also failed:\n${x509Res.error ?: "unknown error"}",
                                                )
                                            } else {
                                                x509Res.copy(
                                                    elapsedMs = totalMs,
                                                    isMtcCert = mtcRes.isMtcCert,
                                                    leafSigAlgOid = mtcRes.leafSigAlgOid,
                                                    fellBackToX509 = true,
                                                    fallbackReason = reason,
                                                )
                                            }
                                        } else {
                                            mtcRes
                                        }
                                    }
                                }
                            },
                            { res ->
                                res.bootstrappedAnchors?.let { fresh ->
                                    anchorCache.save(fresh)
                                    cacheVersion++
                                    bootstrapStatus =
                                        "Fetched anchors from ${fresh.origin}/test-pki/ and verified MTC"
                                }
                                result = res
                                loading = false
                            },
                        )
                    },
                    enabled = !loading && url.isNotBlank(),
                    modifier = Modifier.weight(1f),
                ) {
                    if (loading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text(
                        when (mode) {
                            FetchMode.AUTO -> "Fetch (Auto)"
                            FetchMode.MTC -> "Fetch with MTC"
                            FetchMode.X509 -> "Fetch with X.509"
                        },
                    )
                }

                if (mode == FetchMode.AUTO || mode == FetchMode.MTC) {
                    OutlinedButton(
                        onClick = {
                            loading = true
                            runAsync(
                                { MtcNative.verifySampleOffline() },
                                { res ->
                                    result = res
                                    loading = false
                                },
                            )
                        },
                        enabled = !loading,
                    ) {
                        Text("Offline test")
                    }
                }
            }

            result?.let { res ->
                ResultSection(res)
            }

            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Author: Roger Jørgensen (rogerj@gmail.com) · Co-Authored-By: Antigravity (agy)",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ResultSection(res: FetchResult) {
    val isDark = isSystemInDarkTheme()
    val bannerBg = when {
        res.ok && !res.inspectOnly -> if (isDark) Color(0xFF143D28) else Color(0xFFD7F5E3)
        res.ok && res.inspectOnly -> if (isDark) Color(0xFF423512) else Color(0xFFFFF0C2)
        else -> if (isDark) Color(0xFF4A1818) else Color(0xFFFFDAD6)
    }
    val bannerFg = when {
        res.ok && !res.inspectOnly -> if (isDark) Color(0xFF9BF0B8) else Color(0xFF0A4D28)
        res.ok && res.inspectOnly -> if (isDark) Color(0xFFFFE08A) else Color(0xFF5C4300)
        else -> if (isDark) Color(0xFFFFB4AB) else Color(0xFF7A1212)
    }
    val title = when {
        res.mode == FetchMode.MTC && res.mtcVerified -> "MTC VERIFIED OK"
        res.mode == FetchMode.MTC && res.inspectOnly && res.ok -> "MTC INSPECTION (NOT VERIFIED)"
        res.mode == FetchMode.MTC -> "MTC VERIFICATION FAILED"
        res.mode == FetchMode.X509 && res.fellBackToX509 && res.ok -> "X.509 VERIFIED (FALLBACK)"
        res.mode == FetchMode.X509 && res.fellBackToX509 -> "X.509 FALLBACK FAILED"
        res.mode == FetchMode.X509 && res.ok -> "STANDARD X.509 VERIFIED OK"
        else -> "STANDARD X.509 FAILED"
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = bannerBg),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = bannerFg,
            )
            val modeLabel = when {
                res.fellBackToX509 -> "Auto → Standard X.509"
                res.mode == FetchMode.MTC -> "MTC"
                else -> "Standard X.509"
            }
            val metaParts = buildList {
                add("Verified as: $modeLabel")
                add("${res.elapsedMs} ms")
                if (res.statusLine != null) add(res.statusLine)
            }
            Text(
                text = metaParts.joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
                color = bannerFg,
            )
            if (res.tlsVersion != null || res.cipherSuite != null) {
                Text(
                    text = listOfNotNull(res.tlsVersion, res.cipherSuite).joinToString(" / "),
                    style = MaterialTheme.typography.labelSmall,
                    color = bannerFg,
                )
            }
            res.fallbackReason?.let { reason ->
                Text(
                    text = reason,
                    style = MaterialTheme.typography.labelSmall,
                    color = bannerFg,
                )
            }
        }
    }

    if (res.error != null) {
        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer,
            ),
            modifier = Modifier.fillMaxWidth(),
        ) {
            SelectionContainer {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(
                        text = "Error details",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = res.error,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }
        }
    }

    // MTC Certificate Details
    if (res.mode == FetchMode.MTC && (res.mtc != null || res.anchorsDesc != null)) {
        Card(modifier = Modifier.fillMaxWidth()) {
            SelectionContainer {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "MTC certificate & cryptographic proof",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    res.anchorsDesc?.let { DetailLine("Trust Anchors", it) }
                    if (res.certChainLen > 0) {
                        DetailLine("Certificates sent", "${res.certChainLen} (${res.leafCertBytes} bytes)")
                    }
                    res.leafSigAlgOid?.let {
                        DetailLine(
                            "Leaf SigAlg OID",
                            "$it (${if (res.isMtcCert == true) "MTC" else "not MTC"})",
                        )
                    }
                    res.tlsSigScheme?.let {
                        DetailLine(
                            "TLS Handshake Sig",
                            "$it (${if (res.tlsSigVerified) "VERIFIED" else "NOT VERIFIED"})",
                        )
                    }
                    res.mtc?.let { m ->
                        DetailLine("Log / Index", "log=${m.logNumber}, entry index=${m.index}")
                        DetailLine("Serial", m.serialHex)
                        DetailLine("Subject", m.subject)
                        DetailLine("Issuer", m.issuer)
                        DetailLine("Validity", m.validity)
                        DetailLine(
                            "Subtree",
                            "[${m.subtreeStart}, ${m.subtreeEnd}) (${m.inclusionProofHashes} inclusion hashes)",
                        )
                        DetailLine("Subtree Hash", m.subtreeHash)
                        DetailLine("Leaf Hash", m.leafHash)
                        DetailLine("SPKI OID", m.spkiAlgOid)
                        DetailLine(
                            "Cosignatures",
                            "${m.cosignatures.size} in certificate · ${res.verifiedCosigners} verified",
                        )
                        m.cosignatures.forEachIndexed { idx, cs ->
                            DetailLine("  Cosigner [$idx]", "${cs.id} (${cs.name}), ${cs.sigLen} B")
                        }
                    }
                }
            }
        }
    }

    // Standard X.509 Certificate Details
    if (res.mode == FetchMode.X509 && res.x509 != null) {
        val x = res.x509
        Card(modifier = Modifier.fillMaxWidth()) {
            SelectionContainer {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = if (res.fellBackToX509) {
                            "Standard X.509 certificate (automatic fallback)"
                        } else {
                            "Standard X.509 certificate"
                        },
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    DetailLine("Chain", "${res.certChainLen} certificate(s) (leaf ${res.leafCertBytes} B)")
                    DetailLine("Subject", x.subject)
                    DetailLine("Issuer", x.issuer)
                    DetailLine("Serial", x.serialHex)
                    DetailLine("SigAlg", "${x.sigAlgName} (${x.sigAlgOid})")
                    DetailLine("Valid", "${x.notBefore} → ${x.notAfter}")
                    DetailLine("SHA-256", x.sha256Fingerprint)
                }
            }
        }
    }

    // Fetched file / HTTP response
    if (res.body != null || res.headers != null) {
        var showHeaders by remember(res) { mutableStateOf(false) }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Fetched content (${res.bodyBytes} B${if (res.bodyTruncated) ", truncated" else ""})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (res.headers != null) {
                        TextButton(onClick = { showHeaders = !showHeaders }) {
                            Text(if (showHeaders) "Hide headers" else "Headers")
                        }
                    }
                }
                if (showHeaders && res.headers != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHighest,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        SelectionContainer {
                            Text(
                                text = res.headers,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(8.dp),
                            )
                        }
                    }
                }
                if (!res.body.isNullOrEmpty()) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        SelectionContainer {
                            Text(
                                text = res.body,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DetailLine(label: String, value: String) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
}
