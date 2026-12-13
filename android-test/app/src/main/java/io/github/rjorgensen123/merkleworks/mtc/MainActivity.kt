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
    var allowDemoBootstrap by remember { mutableStateOf(true) }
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
            // Mode switch: Auto (MTC -> X.509 fallback) | Kun MTC | Kun X.509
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
                    Text("Kun MTC")
                }
                SegmentedButton(
                    selected = mode == FetchMode.X509,
                    onClick = { mode = FetchMode.X509 },
                    shape = SegmentedButtonDefaults.itemShape(index = 2, count = 3),
                ) {
                    Text("Kun X.509")
                }
            }

            Text(
                text = when (mode) {
                    FetchMode.AUTO ->
                        "Sjekker sertifikatet først: bruker MTC hvis serveren sender id-alg-mtcProof, ellers faller den automatisk tilbake til vanlig X.509 mot Androids system-CA-er."
                    FetchMode.MTC ->
                        "Streng MTC-modus (fail-closed): krever Merkle Tree Certificate (RFC 9162 + ML-DSA-65) og avviser vanlige X.509-sertifikater."
                    FetchMode.X509 ->
                        "Verifiserer kun vanlig X.509-sertifikatkjede mot Androids system-CA-er (HttpsURLConnection)."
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
                label = { Text("URL / fil som skal hentes") },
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
                                Text(if (showAdvanced) "Skjul avansert" else "Avansert")
                            }
                        }

                        if (cachedAnchors != null) {
                            Text(
                                text = "Lagret fra ${cachedAnchors.origin}/test-pki/",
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
                                text = if (allowDemoBootstrap) {
                                    "Ingen lagrede anchors for ${currentOrigin ?: "denne serveren"}. Henter kun ${engineInfo.bootstrapAnchorsPath} og ${engineInfo.bootstrapCosignerKeyPath} hvis serveren faktisk sender et MTC."
                                } else {
                                    "Ingen lagrede anchors for ${currentOrigin ?: "denne serveren"} og /test-pki/ demo-bootstrap er av."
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
                                                    "Hentet anchors fra ${bres.anchors.origin}/test-pki/ (${bres.elapsedMs} ms)"
                                            } else {
                                                bootstrapError = bres.error ?: "Kunne ikke hente anchors"
                                            }
                                        },
                                    )
                                },
                                enabled = !loading && currentOrigin != null,
                            ) {
                                Text(if (cachedAnchors != null) "Hent anchors på nytt" else "Hent test-pki")
                            }

                            if (cachedAnchors != null && currentOrigin != null) {
                                TextButton(
                                    onClick = {
                                        anchorCache.remove(currentOrigin)
                                        cacheVersion++
                                        bootstrapStatus = "Fjernet lagrede anchors for $currentOrigin"
                                        bootstrapError = null
                                    },
                                    enabled = !loading,
                                ) {
                                    Text("Tøm")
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
                                    text = "Tillat /test-pki/ demo-bootstrap hvis MTC mangler lokal anchor",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f),
                                )
                                Switch(
                                    checked = allowDemoBootstrap,
                                    onCheckedChange = { allowDemoBootstrap = it },
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "Kun inspeksjon (--inspect, ingen cosigner-sjekk)",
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
                                label = { Text("SNI / Host override (valgfritt)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = logId,
                                onValueChange = { logId = it },
                                label = { Text("Log ID override (valgfritt)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = cosignerId,
                                onValueChange = { cosignerId = it },
                                label = { Text("Cosigner ID override (valgfritt)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = quorum,
                                onValueChange = { quorum = it },
                                label = { Text("Quorum override (standard fra anchors.txt)") },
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
                        val demoBootstrapVal = allowDemoBootstrap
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
                                        allowTestPkiBootstrap = demoBootstrapVal,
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
                                            allowTestPkiBootstrap = demoBootstrapVal,
                                        )
                                        if (mtcRes.isMtcCert == false && !inspectVal) {
                                            val oidTxt = mtcRes.leafSigAlgOid ?: "ukjent OID"
                                            val x509Res = StandardX509Client.fetch(targetUrl)
                                            x509Res.copy(
                                                elapsedMs = mtcRes.elapsedMs + x509Res.elapsedMs,
                                                isMtcCert = false,
                                                leafSigAlgOid = mtcRes.leafSigAlgOid,
                                                fellBackToX509 = true,
                                                fallbackReason =
                                                    "Server sendte vanlig X.509 ($oidTxt), ikke MTC (id-alg-mtcProof) — falt tilbake til Androids system-CA-er.",
                                            )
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
                                        "Bootstrappet anchors fra ${fresh.origin}/test-pki/ etter MTC-deteksjon"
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
                            FetchMode.AUTO -> "Hent (Auto)"
                            FetchMode.MTC -> "Hent med MTC"
                            FetchMode.X509 -> "Hent med X.509"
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
        res.mode == FetchMode.MTC && res.mtcVerified -> "MTC VERIFISERT OK"
        res.mode == FetchMode.MTC && res.inspectOnly && res.ok -> "MTC INSPEKSJON (IKKE VERIFISERT)"
        res.mode == FetchMode.MTC -> "MTC VERIFISERING FEILET"
        res.mode == FetchMode.X509 && res.fellBackToX509 && res.ok -> "X.509 VERIFISERT (FALLBACK)"
        res.mode == FetchMode.X509 && res.fellBackToX509 -> "X.509 FALLBACK FEILET"
        res.mode == FetchMode.X509 && res.ok -> "VANLIG X.509 VERIFISERT OK"
        else -> "VANLIG X.509 FEILET"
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
                res.fellBackToX509 -> "Auto → Vanlig X.509"
                res.mode == FetchMode.MTC -> "MTC"
                else -> "Vanlig X.509"
            }
            val metaParts = buildList {
                add("Verifisert som: $modeLabel")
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
                        text = "Feildetaljer",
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
                        text = "MTC-sertifikat & kryptografisk bevis",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    res.anchorsDesc?.let { DetailLine("Trust Anchors", it) }
                    if (res.certChainLen > 0) {
                        DetailLine("Sertifikater sendt", "${res.certChainLen} (${res.leafCertBytes} bytes)")
                    }
                    res.leafSigAlgOid?.let {
                        DetailLine(
                            "Leaf SigAlg OID",
                            "$it (${if (res.isMtcCert == true) "MTC" else "ikke MTC"})",
                        )
                    }
                    res.tlsSigScheme?.let {
                        DetailLine(
                            "TLS Handshake Sig",
                            "$it (${if (res.tlsSigVerified) "VERIFISERT" else "IKKE VERIFISERT"})",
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
                            "Cosignaturer",
                            "${m.cosignatures.size} i sertifikat · ${res.verifiedCosigners} verifisert",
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
                            "Vanlig X.509-sertifikat (automatisk fallback)"
                        } else {
                            "Vanlig X.509-sertifikat"
                        },
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    DetailLine("Kjede", "${res.certChainLen} sertifikat(er) (leaf ${res.leafCertBytes} B)")
                    DetailLine("Subject", x.subject)
                    DetailLine("Issuer", x.issuer)
                    DetailLine("Serial", x.serialHex)
                    DetailLine("SigAlg", "${x.sigAlgName} (${x.sigAlgOid})")
                    DetailLine("Gyldig", "${x.notBefore} → ${x.notAfter}")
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
                        text = "Hentet innhold (${res.bodyBytes} B${if (res.bodyTruncated) ", avkortet" else ""})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (res.headers != null) {
                        TextButton(onClick = { showHeaders = !showHeaders }) {
                            Text(if (showHeaders) "Skjul headere" else "Headere")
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
