/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import android.hardware.security.keymint.Tag
import android.system.keystore2.Authorization
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.io.ByteArrayInputStream
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.LinkedList
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

object CertificateHack {
    data class KeyIdentifier(val alias: String, val uid: Int)

    val leafAlgorithms = ConcurrentHashMap<KeyIdentifier, String>()
    private val leafCaChains = ConcurrentHashMap<KeyIdentifier, ByteArray>()

    fun patchAuthorizations(authorizations: Array<Authorization>?, uid: Int): Array<Authorization>? {
        if (authorizations == null) return null
        val os = AndroidUtils.patchLevelOverride(uid)
        val vendor = AndroidUtils.vendorPatchLevelOverride(uid)
        val boot = AndroidUtils.bootPatchLevelOverride(uid)
        return authorizations
            .mapNotNull { auth ->
                val tag = auth.keyParameter.tag
                if (tag == Tag.ROOT_OF_TRUST) {
                    return@mapNotNull runCatching {
                        val root = ASN1Sequence.getInstance(auth.keyParameter.value.blob)
                        require(root.size() == 4)
                        Authorization().apply {
                            securityLevel = auth.securityLevel
                            keyParameter = android.hardware.security.keymint.KeyParameter().apply {
                                this.tag = tag
                                value = KeyParameterValue.blob(DERSequence(arrayOf(
                                    root.getObjectAt(0), ASN1Boolean.TRUE, ASN1Enumerated(0), root.getObjectAt(3),
                                )).encoded)
                            }
                        }
                    }.getOrDefault(auth)
                }
                val override =
                    when (tag) {
                        Tag.OS_VERSION -> AndroidUtils.osVersion
                        Tag.OS_PATCHLEVEL -> os
                        Tag.VENDOR_PATCHLEVEL -> vendor
                        Tag.BOOT_PATCHLEVEL -> boot
                        else -> return@mapNotNull auth
                    }
                if (override == null) return@mapNotNull auth // device_default: keep the real value
                if (override == AndroidUtils.DO_NOT_REPORT) return@mapNotNull null // "no": omit
                Authorization().apply {
                    securityLevel = auth.securityLevel
                    keyParameter =
                        KeyParameter().apply {
                            this.tag = tag
                            this.value = KeyParameterValue.integer(override)
                        }
                }
            }
            .toTypedArray()
    }

    fun clearLeafAlgorithms() {
        leafAlgorithms.clear()
        leafCaChains.clear()
    }

    private fun hackLeaf(certificateChain: Array<Certificate>, uid: Int): Array<Certificate> {
        val leaf =
            CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(certificateChain[0].encoded))
                as X509Certificate
        val leafHolder = X509CertificateHolder(leaf.encoded)
        val extension = leafHolder.getExtension(ATTESTATION_OID) ?: return certificateChain
        val encodables = ASN1Sequence.getInstance(extension.extnValue.octets).toArray()
        // Some Android 11 Keymasters emit softwareEnforced/teeEnforced swapped.
        val teeIndex = if (containsRootOfTrust(encodables[6])) 6 else 7
        val teeEnforced = encodables[teeIndex] as ASN1Sequence

        var rootOfTrust: ASN1Encodable? = null
        val vector = ASN1EncodableVector()
        teeEnforced.forEach {
            (it as ASN1TaggedObject).let {
                if (it.tagNo == 704) rootOfTrust = it.baseObject.toASN1Primitive() else vector.add(it)
            }
        }

        val algorithm = leaf.publicKey.algorithm
        val attestLevel = runCatching { ASN1Enumerated.getInstance(encodables[1]).value.toInt() }.getOrDefault(1)
        val keymasterLevel = runCatching { ASN1Enumerated.getInstance(encodables[3]).value.toInt() }.getOrDefault(1)
        val securityLevel = if (attestLevel == 2 || keymasterLevel == 2) 2 else 1
        val keybox =
            StrongBoxSigner.resolveKeybox(algorithm, securityLevel, KeyBoxUtils.keyboxes)?.keybox
                ?: throw UnsupportedOperationException("No keybox for algorithm: $algorithm")
        val signing = Triple(keybox.keyPair, X509CertificateHolder(keybox.certificates[0].encoded).subject, keybox.certificates)
        val certs = LinkedList(signing.third)
        val builder =
            X509v3CertificateBuilder(
                signing.second,
                leafHolder.serialNumber,
                leafHolder.notBefore,
                leafHolder.notAfter,
                leafHolder.subject,
                leafHolder.subjectPublicKeyInfo,
            )
        builder.addExtension(hackAttestExtension(rootOfTrust, vector, encodables, teeIndex, uid))
        leafHolder.extensions.extensionOIDs.forEach { oid ->
            if (oid.id != ATTESTATION_OID.id) builder.addExtension(leafHolder.getExtension(oid))
        }
        val rawDigest = leaf.sigAlgName.substringBefore("with", "").uppercase()
        val leafDigest = when (rawDigest) {
            "SHA256", "SHA384", "SHA512" -> rawDigest
            else -> "SHA256"
        }
        val keyboxSignerAlgo =
            when (signing.first.private) {
                is java.security.interfaces.ECPrivateKey -> "ECDSA"
                is java.security.interfaces.RSAPrivateKey -> "RSA"
                else ->
                    throw UnsupportedOperationException(
                        "Unsupported keybox signing key algorithm: ${signing.first.private.algorithm}"
                    )
            }
        certs.addFirst(
            JcaX509CertificateConverter()
                .getCertificate(
                    builder.build(
                        JcaContentSignerBuilder("${leafDigest}with$keyboxSignerAlgo").build(signing.first.private)
                    )
                )
        )
        return certs.toTypedArray()
    }

    fun hackCertificateChain(certificateChain: Array<Certificate>?, uid: Int): Array<Certificate> {
        if (certificateChain == null) throw UnsupportedOperationException("Certificate chain is null!")
        return try {
            hackLeaf(certificateChain, uid)
        } catch (t: Throwable) {
            Logger.e("Failed to hack certificate chain", t)
            certificateChain
        }
    }

    fun hackCACertificateChain(caList: ByteArray?, alias: String, uid: Int): ByteArray {
        if (caList == null) throw UnsupportedOperationException("CA list is null!")
        return try {
            val keyId = KeyIdentifier(alias, uid)
            val cachedCaChain = leafCaChains.remove(keyId)
            val algorithm = leafAlgorithms.remove(keyId)
            if (cachedCaChain != null) return cachedCaChain
            val resolvedAlgo = algorithm
                ?: throw UnsupportedOperationException("No algorithm found for key ($alias, $uid)")
            val keybox =
                StrongBoxSigner.resolveKeybox(resolvedAlgo, 1, KeyBoxUtils.keyboxes)?.keybox
                    ?: throw UnsupportedOperationException("Unsupported algorithm: $resolvedAlgo")
            CertificateUtils.run { keybox.certificates.toByteArray() } ?: caList
        } catch (t: Throwable) {
            Logger.e("Failed to hack CA certificate chain", t)
            caList
        }
    }

    fun hackUserCertificate(certificate: ByteArray?, alias: String, uid: Int): ByteArray {
        if (certificate == null) throw UnsupportedOperationException("Leaf certificate is null!")
        return try {
            val leaf =
                CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(certificate))
                    as X509Certificate
            if (leaf.getExtensionValue(ATTESTATION_OID.id) == null) return certificate
            val keyId = KeyIdentifier(alias, uid)
            leafAlgorithms[keyId] = leaf.publicKey.algorithm
            val hacked = hackLeaf(arrayOf(leaf), uid)
            if (hacked.size > 1) {
                CertificateUtils.run { hacked.drop(1).toByteArray() }?.let { leafCaChains[keyId] = it }
            }
            hacked[0].encoded
        } catch (t: Throwable) {
            Logger.e("Failed to hack user certificate", t)
            certificate
        }
    }

    private fun hackAttestExtension(
        originalRootOfTrust: ASN1Encodable?,
        vector: ASN1EncodableVector,
        originalEncodables: Array<ASN1Encodable>,
        teeIndex: Int,
        uid: Int,
    ): Extension {
        val verifiedBootKey = AndroidUtils.bootKey
        var verifiedBootHash: ByteArray? = null

        try {
            if (originalRootOfTrust is ASN1Sequence) {
                verifiedBootHash = CertificateUtils.getByteArrayFromAsn1(originalRootOfTrust.getObjectAt(3))
            }
        } catch (t: Throwable) {
            Logger.e("Failed to get verified boot hash from original, using generated", t)
        }

        if (verifiedBootHash == null) {
            verifiedBootHash = AndroidUtils.getBootHashFromProp()
        }

        val rootOfTrustElements =
            arrayOf(
                DEROctetString(verifiedBootKey),
                ASN1Boolean.TRUE,
                ASN1Enumerated(0),
                DEROctetString(verifiedBootHash),
            )
        val hackedRootOfTrust = DERSequence(rootOfTrustElements)

        val osPatch = AndroidUtils.patchLevelOverride(uid)
        val vendorPatch = AndroidUtils.vendorPatchLevelOverride(uid)
        val bootPatch = AndroidUtils.bootPatchLevelOverride(uid)

        val rebuilt = mutableListOf<ASN1TaggedObject>()
        for (i in 0 until vector.size()) {
            val obj = vector.get(i)
            if (obj !is ASN1TaggedObject) continue
            // 704 (root of trust) and 705 (os version) are always rebuilt. A patch level is
            // stripped only when overridden or omitted; device_default (null) keeps the
            // original, correctly-sourced value (e.g. boot from the boot image header).
            when (obj.tagNo) {
                704,
                705 -> continue
                706 -> if (osPatch != null) continue
                718 -> if (vendorPatch != null) continue
                719 -> if (bootPatch != null) continue
            }
            rebuilt.add(obj)
        }
        rebuilt.add(DERTaggedObject(true, 705, ASN1Integer(AndroidUtils.osVersion.toLong())))
        if (osPatch != null && osPatch != AndroidUtils.DO_NOT_REPORT)
            rebuilt.add(DERTaggedObject(true, 706, ASN1Integer(osPatch.toLong())))
        if (vendorPatch != null && vendorPatch != AndroidUtils.DO_NOT_REPORT)
            rebuilt.add(DERTaggedObject(true, 718, ASN1Integer(vendorPatch.toLong())))
        if (bootPatch != null && bootPatch != AndroidUtils.DO_NOT_REPORT)
            rebuilt.add(DERTaggedObject(true, 719, ASN1Integer(bootPatch.toLong())))
        rebuilt.add(DERTaggedObject(704, hackedRootOfTrust))
        rebuilt.sortBy { it.tagNo }

        val rebuiltVector = ASN1EncodableVector()
        rebuilt.forEach { rebuiltVector.add(it) }

        val hackEnforced = DERSequence(rebuiltVector)
        originalEncodables[teeIndex] = hackEnforced
        val hackedSequence = DERSequence(originalEncodables)
        val hackedSequenceOctets = DEROctetString(hackedSequence)

        return Extension(ATTESTATION_OID, false, hackedSequenceOctets)
    }

    private fun containsRootOfTrust(list: ASN1Encodable): Boolean {
        if (list !is ASN1Sequence) return false
        return list.toArray().any { it is ASN1TaggedObject && it.tagNo == 704 }
    }
}
