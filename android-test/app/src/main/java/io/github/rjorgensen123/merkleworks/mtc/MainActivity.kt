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
) {
    var mode by remember { mutableStateOf(FetchMode.AUTO) }
    var url by remember { mutableStateOf(anchorCache.loadLastUrl("https://www.cloudflare.com/")) }
    var sni by remember { mutableStateOf("") }
    var logId by remember { mutableStateOf("") }
    var cosignerId by remember { mutableStateOf("") }
    var quorum by remember { mutableStateOf("") }
    var inspectOnly by remember { mutableStateOf(false) }
    var showAdvanced by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<FetchResult?>(null) }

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
            // Mode switch: Auto (MTC -> X.509 fallback) | MTC only | X.509 only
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
                        "Checks the certificate first: uses MTC if the server sends id-alg-mtcProof, otherwise falls back automatically to standard X.509 against Android's system CAs."
                    FetchMode.MTC ->
                        "Strict MTC mode (fail-closed): requires a Merkle Tree Certificate (RFC 9162 + ML-DSA-65) and rejects standard X.509 certificates."
                    FetchMode.X509 ->
                        "Verifies only a standard X.509 certificate chain against Android's system CAs (HttpsURLConnection)."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedTextField(
                value = url,
                onValueChange = { url = it },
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
                        onClick = { url = presetUrl },
                        label = { Text(label) },
                    )
                }
            }

            if (mode == FetchMode.AUTO || mode == FetchMode.MTC) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "MTC trust anchors: bundled with the app at build time",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { showAdvanced = !showAdvanced }) {
                        Text(if (showAdvanced) "Hide advanced" else "Advanced")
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
                        val activeMode = mode
                        val targetUrl = url
                        val sniVal = sni
                        val logIdVal = logId
                        val cosignerIdVal = cosignerId
                        val quorumVal = quorum
                        val inspectVal = inspectOnly
                        anchorCache.saveLastUrl(targetUrl)
                        runAsync(
                            {
                                when (activeMode) {
                                    FetchMode.X509 -> StandardX509Client.fetch(targetUrl)
                                    FetchMode.MTC -> MtcNative.fetch(
                                        url = targetUrl,
                                        sni = sniVal,
                                        logIdOverride = logIdVal,
                                        cosignerIdOverride = cosignerIdVal,
                                        quorumOverride = quorumVal,
                                        inspectOnly = inspectVal,
                                    )
                                    FetchMode.AUTO -> {
                                        val mtcRes = MtcNative.fetch(
                                            url = targetUrl,
                                            sni = sniVal,
                                            logIdOverride = logIdVal,
                                            cosignerIdOverride = cosignerIdVal,
                                            quorumOverride = quorumVal,
                                            inspectOnly = inspectVal,
                                        )
                                        if (mtcRes.isMtcCert == false && !inspectVal) {
                                            val oidTxt = mtcRes.leafSigAlgOid ?: "unknown OID"
                                            val x509Res = StandardX509Client.fetch(targetUrl)
                                            x509Res.copy(
                                                elapsedMs = mtcRes.elapsedMs + x509Res.elapsedMs,
                                                isMtcCert = false,
                                                leafSigAlgOid = mtcRes.leafSigAlgOid,
                                                fellBackToX509 = true,
                                                fallbackReason =
                                                    "Server sent a standard X.509 certificate ($oidTxt), not an MTC (id-alg-mtcProof) — fell back to Android's system CAs.",
                                            )
                                        } else {
                                            mtcRes
                                        }
                                    }
                                }
                            },
                            { res ->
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
                            "[${m.subtreeStart}, ${m.subtreeEnd}) (${m.inclusionProofHashes} inclusion-hashes)",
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
