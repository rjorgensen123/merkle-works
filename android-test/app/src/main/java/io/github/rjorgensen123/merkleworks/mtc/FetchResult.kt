// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>

package io.github.rjorgensen123.merkleworks.mtc

enum class FetchMode {
    AUTO,
    MTC,
    X509,
}

data class EngineInfo(
    val version: String,
    val draft: String,
    val oid: String,
    val bootstrapAnchorsPath: String,
    val bootstrapCosignerKeyPath: String,
)

data class BootstrappedAnchors(
    val origin: String,
    val logId: String,
    val cosignerId: String,
    val quorum: Int,
    val cosignerKeyHex: String,
    val cosignerKeySha256: String,
)

data class BootstrapResult(
    val ok: Boolean,
    val anchors: BootstrappedAnchors? = null,
    val elapsedMs: Long = 0L,
    val error: String? = null,
)

data class CosignatureInfo(
    val id: String,
    val name: String,
    val sigLen: Int,
)

data class MtcDetails(
    val sigAlgOid: String,
    val serialHex: String,
    val logNumber: Long,
    val index: Long,
    val issuer: String,
    val subject: String,
    val validity: String,
    val spkiAlgOid: String,
    val spkiHash: String,
    val leafHash: String,
    val subtreeStart: Long,
    val subtreeEnd: Long,
    val inclusionProofHashes: Int,
    val subtreeHash: String,
    val cosignatures: List<CosignatureInfo>,
)

data class X509Details(
    val subject: String,
    val issuer: String,
    val serialHex: String,
    val sigAlgName: String,
    val sigAlgOid: String,
    val notBefore: String,
    val notAfter: String,
    val sha256Fingerprint: String,
)

data class FetchResult(
    val ok: Boolean,
    val mode: FetchMode,
    val elapsedMs: Long,
    val isMtcCert: Boolean? = null,
    val leafSigAlgOid: String? = null,
    val fellBackToX509: Boolean = false,
    val fallbackReason: String? = null,
    val tlsVersion: String? = null,
    val cipherSuite: String? = null,
    val certChainLen: Int = 0,
    val leafCertBytes: Int = 0,
    val tlsSigScheme: String? = null,
    val tlsSigVerified: Boolean = false,
    val mtcVerified: Boolean = false,
    val inspectOnly: Boolean = false,
    val anchorsDesc: String? = null,
    val verifiedCosigners: Int = 0,
    val bootstrappedAnchors: BootstrappedAnchors? = null,
    val mtc: MtcDetails? = null,
    val x509: X509Details? = null,
    val statusLine: String? = null,
    val httpStatus: Int = 0,
    val headers: String? = null,
    val body: String? = null,
    val bodyBytes: Int = 0,
    val bodyTruncated: Boolean = false,
    val error: String? = null,
)
