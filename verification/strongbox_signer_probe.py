"""Verify compat.18 keybox assessment and direct-signing routing (no intermediate CA insertion)."""
from pathlib import Path
import os
import subprocess
import time

repo = Path(os.environ.get('TSOSS_REPO_ROOT', str(Path(__file__).resolve().parents[1])))
build_out = Path(os.environ.get('TSOSS_BUILD_OUT', str(repo / 'verification' / 'out-strongbox')))
fixture = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(build_out))) / ('strongbox-signer-' + str(time.time_ns()))
fixture.mkdir(parents=True, exist_ok=True)

stub = fixture / 'Stubs.kt'
stub.write_text('''package io.github.beakthoven.TrickyStoreOSS

import java.security.KeyPair
import java.security.cert.Certificate

object CertificateGen {
    data class KeyBox(val keyPair: KeyPair, val certificates: List<Certificate>)
}
''', encoding='utf-8')

logger_stub = fixture / 'Logger.kt'
logger_stub.write_text('''package io.github.beakthoven.TrickyStoreOSS.logging

object Logger {
    fun d(msg: String) = Unit
    fun i(msg: String) = Unit
    fun w(msg: String) = Unit
    fun e(msg: String, t: Throwable? = null) = Unit
}
''', encoding='utf-8')

test = fixture / 'Main.kt'
test.write_text('''package io.github.beakthoven.TrickyStoreOSS

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

fun main() {
    val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
    val rsaGen = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
    val rootKey = ecGen.generateKeyPair()
    val past = Date(0L)
    val future = Date(4102444800000L)
    val expired = Date(1577836800000L)

    fun makeCert(
        issuerName: X500Principal,
        subjectName: X500Principal,
        signerKey: KeyPair,
        subjectKey: KeyPair,
        caPathLen: Int,
        keyUsage: Int? = KeyUsage.keyCertSign,
        rkp: Boolean = false,
        notBefore: Date = past,
        notAfter: Date = future,
    ): X509Certificate {
        val b = JcaX509v3CertificateBuilder(
            issuerName, BigInteger.valueOf(subjectName.hashCode().toLong() and 0x7fffffffL + 1L),
            notBefore, notAfter, subjectName, subjectKey.public,
        )
        if (caPathLen >= 0) b.addExtension(Extension.basicConstraints, true, BasicConstraints(caPathLen))
        if (keyUsage != null) b.addExtension(Extension.keyUsage, true, KeyUsage(keyUsage))
        if (rkp) b.addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, DEROctetString(byteArrayOf(1)))
        val sigAlg = if (signerKey.private.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
        return JcaX509CertificateConverter().getCertificate(
            b.build(JcaContentSignerBuilder(sigAlg).build(signerKey.private)),
        )
    }

    val rkpRootName = X500Principal("C=US, O=Google LLC, OU=Android, CN=Key Attestation CA1")
    val rkpRoot = makeCert(rkpRootName, rkpRootName, rootKey, rootKey, caPathLen = 3)
    val teeAkKey = ecGen.generateKeyPair()
    val teeAk = makeCert(
        rkpRootName,
        X500Principal("CN=takr55-leaf, O=TEE"),
        rootKey,
        teeAkKey,
        caPathLen = 0,
        rkp = true,
    )
    val validRkpTeeBox = CertificateGen.KeyBox(teeAkKey, listOf(teeAk, rkpRoot))

    // 1. Valid RKP TEE keybox classifies as VALID_TEE and never inserts intermediate CAs
    val p1 = StrongBoxSigner.inspectKeyBox(validRkpTeeBox)
    check(p1.tier == StrongBoxKeyBoxTier.VALID_TEE && p1.validNow && p1.chainIntact && p1.hasRkp && !p1.hasStrongBoxMarker) {
        "Unexpected TEE profile: $p1"
    }
    StrongBoxSigner.updatePrimaryPool(mapOf("EC" to listOf(validRkpTeeBox)))
    StrongBoxSigner.updateStrongBoxPool(emptyMap())
    val resolvedSb = checkNotNull(StrongBoxSigner.resolveKeybox("EC", 2, emptyMap()))
    check(resolvedSb.keybox === validRkpTeeBox && resolvedSb.keybox.certificates.size == 2) {
        "StrongBox must route directly to valid primary RKP keybox without extra intermediate CA"
    }
    println("PASS 1: RKP TEE keybox inspected as VALID_TEE and routed directly without intermediate CA insertion")

    // 2. Expired legacy factory keybox is strictly outranked by valid RKP keybox in multi-keybox pool
    val legacyFactoryRootName = X500Principal("CN=Google Factory Root, SERIALNUMBER=f92009e853b6b045")
    val legacyKey = rsaGen.generateKeyPair()
    val legacyRoot = makeCert(legacyFactoryRootName, legacyFactoryRootName, legacyKey, legacyKey, caPathLen = 2, notAfter = expired)
    val legacyCaKey = rsaGen.generateKeyPair()
    val legacyCa = makeCert(legacyFactoryRootName, X500Principal("CN=Factory Intermediate, O=TEE"), legacyKey, legacyCaKey, caPathLen = 0, notAfter = expired)
    val expiredLegacyBox = CertificateGen.KeyBox(legacyCaKey, listOf(legacyCa, legacyRoot))
    val pLegacy = StrongBoxSigner.inspectKeyBox(expiredLegacyBox)
    check(pLegacy.tier == StrongBoxKeyBoxTier.EXPIRED_LEGACY_FACTORY && !pLegacy.validNow && pLegacy.chainIntact) {
        "Unexpected expired legacy profile: $pLegacy"
    }
    // Simulate broken last-entry override bug test: expired box placed AFTER valid box
    val multiPrimary = mapOf(
        "EC" to listOf(validRkpTeeBox, expiredLegacyBox),
        "RSA" to listOf(expiredLegacyBox),
    )
    StrongBoxSigner.updatePrimaryPool(multiPrimary)
    val primarySelected = StrongBoxSigner.selectPrimaryByAlgo(multiPrimary)
    check(primarySelected["EC"] === validRkpTeeBox) { "Valid RKP EC keybox must outrank expired entry" }
    val rsaFallback = checkNotNull(StrongBoxSigner.resolveKeybox("RSA", 1, primarySelected))
    check(rsaFallback.keybox === validRkpTeeBox) { "Valid RKP keybox must beat expired RSA entry" }
    println("PASS 2: Multi-keybox selector prioritizes valid intact RKP keyboxes over expired/legacy entries")

    // 3. Native StrongBox keybox is preferred ONLY for StrongBox requests when intact and valid
    val sbAkKey = ecGen.generateKeyPair()
    val sbAk = makeCert(
        rkpRootName,
        X500Principal("CN=sb-native, O=StrongBox"),
        rootKey,
        sbAkKey,
        caPathLen = 0,
        rkp = true,
    )
    val nativeSbBox = CertificateGen.KeyBox(sbAkKey, listOf(sbAk, rkpRoot))
    val pNativeSb = StrongBoxSigner.inspectKeyBox(nativeSbBox)
    check(pNativeSb.tier == StrongBoxKeyBoxTier.NATIVE_STRONGBOX && pNativeSb.isQualifiedStrongBox) {
        "Unexpected native StrongBox profile: $pNativeSb"
    }
    // Put native StrongBox + valid TEE in same primary pool -> TEE path still picks TEE!
    val combinedPrimary = mapOf("EC" to listOf(nativeSbBox, validRkpTeeBox))
    val combinedSelected = StrongBoxSigner.selectPrimaryByAlgo(combinedPrimary)
    check(combinedSelected["EC"] === validRkpTeeBox) { "Primary TEE path must prefer non-StrongBox TEE box" }
    StrongBoxSigner.updatePrimaryPool(mapOf("EC" to listOf(validRkpTeeBox)))
    StrongBoxSigner.updateStrongBoxPool(mapOf("EC" to listOf(nativeSbBox)))
    val chosenForSb = checkNotNull(StrongBoxSigner.resolveKeybox("RSA", 2, combinedSelected))
    check(chosenForSb.keybox === nativeSbBox && chosenForSb.source == StrongBoxKeyBoxSource.MANUAL_STRONGBOX) {
        "StrongBox request must prefer dedicated native StrongBox keybox"
    }
    val chosenForTee = checkNotNull(StrongBoxSigner.resolveKeybox("EC", 1, combinedSelected))
    check(chosenForTee.keybox === validRkpTeeBox && chosenForTee.source == StrongBoxKeyBoxSource.PRIMARY) {
        "TEE request must keep primary TEE keybox"
    }
    // Expired/broken manual StrongBox box falls back cleanly to valid RKP primary box
    val expiredSb = makeCert(rkpRootName, X500Principal("CN=expired-sb, O=StrongBox"), rootKey, sbAkKey, caPathLen = 0, rkp = true, notAfter = expired)
    StrongBoxSigner.updateStrongBoxPool(mapOf("EC" to listOf(CertificateGen.KeyBox(sbAkKey, listOf(expiredSb, rkpRoot)))))
    val sbFallback = checkNotNull(StrongBoxSigner.resolveKeybox("EC", 2, mapOf("EC" to validRkpTeeBox)))
    check(sbFallback.keybox === validRkpTeeBox && sbFallback.source == StrongBoxKeyBoxSource.PRIMARY) {
        "Expired manual StrongBox box must fall back cleanly to valid RKP primary"
    }
    println("PASS 3: Native StrongBox priority, TEE separation, and expired StrongBox safe fallback verified")

    // 4. Rejections: non-CA (-1), keyUsage without keyCertSign, mismatched keypair, broken signature/issuer continuity
    check(StrongBoxSigner.inspectKeyBox(CertificateGen.KeyBox(rootKey, listOf(makeCert(rkpRootName, rkpRootName, rootKey, rootKey, caPathLen = -1)))).tier == StrongBoxKeyBoxTier.UNSUPPORTED)
    check(StrongBoxSigner.inspectKeyBox(CertificateGen.KeyBox(rootKey, listOf(makeCert(rkpRootName, rkpRootName, rootKey, rootKey, caPathLen = 1, keyUsage = KeyUsage.digitalSignature)))).tier == StrongBoxKeyBoxTier.UNSUPPORTED)
    check(StrongBoxSigner.inspectKeyBox(CertificateGen.KeyBox(ecGen.generateKeyPair(), listOf(teeAk, rkpRoot))).tier == StrongBoxKeyBoxTier.UNSUPPORTED)
    val fakeSigned = makeCert(rkpRootName, X500Principal("CN=fake, O=TEE"), ecGen.generateKeyPair(), teeAkKey, caPathLen = 0, rkp = true)
    check(StrongBoxSigner.inspectKeyBox(CertificateGen.KeyBox(teeAkKey, listOf(fakeSigned, rkpRoot))).tier == StrongBoxKeyBoxTier.UNSUPPORTED)
    println("PASS 4: non-CA, non-certSign keyUsage, mismatched keypair, and broken chain signature rejected")
}
''', encoding='utf-8')

cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
find = lambda path: next((cache / path).rglob('*.jar'))
compiler = find('org.jetbrains.kotlin/kotlin-compiler-embeddable/2.4.21')
stdlib = find('org.jetbrains.kotlin/kotlin-stdlib/2.4.21')
deps = [compiler, stdlib]
for item in ['org.jetbrains.kotlin/kotlin-script-runtime/2.4.21', 'org.jetbrains.kotlin/kotlin-reflect/1.6.10',
             'org.jetbrains/annotations', 'org.jetbrains.kotlinx/kotlinx-coroutines-core-jvm']:
    c = list((cache / item).rglob('*.jar'))
    if c:
        deps.append(c[-1])
bc = [find(f'org.bouncycastle/{a}/1.86') for a in ('bcprov-jdk18on', 'bcpkix-jdk18on', 'bcutil-jdk18on')]
java = Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/jdk-21/jdk-21.0.12.1+1/bin/java.exe')
classes = fixture / 'classes'
cp = os.pathsep.join(map(str, [stdlib, *bc]))
signer = repo / 'app/src/main/java/io/github/beakthoven/TrickyStoreOSS/StrongBoxSigner.kt'

subprocess.run([str(java), '-cp', os.pathsep.join(map(str, deps)), 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
                '-no-stdlib', '-no-reflect', '-classpath', cp, '-d', str(classes),
                str(signer), str(stub), str(logger_stub), str(test)], check=True)
subprocess.run([str(java), '-cp', os.pathsep.join(map(str, [classes, stdlib, *bc])),
                'io.github.beakthoven.TrickyStoreOSS.MainKt'], check=True)
