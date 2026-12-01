"""Verify StrongBoxSigner Scheme B (pathLen>=0 & RKP CA compatibility, O=StrongBox/CN subject, caching, and rejections)."""
from pathlib import Path
import os
import subprocess
import time

repo = Path(os.environ.get('TSOSS_REPO_ROOT', str(Path(__file__).resolve().parents[1])))
build_out = Path(os.environ.get('TSOSS_BUILD_OUT', str(repo / 'verification' / 'out-strongbox')))
fixture = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(build_out))) / ('strongbox-signer-' + str(time.time_ns()))
fixture.mkdir(parents=True, exist_ok=True)

stub = fixture / 'CertificateGen.kt'
stub.write_text('''package io.github.beakthoven.TrickyStoreOSS
import java.security.KeyPair
import java.security.cert.Certificate
object CertificateGen { data class KeyBox(val keyPair: KeyPair, val certificates: List<Certificate>) }
''', encoding='utf-8')

test = fixture / 'Main.kt'
test.write_text('''package io.github.beakthoven.TrickyStoreOSS

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

private fun hasStrongBoxText(cert: X509Certificate): Boolean =
    X500Name.getInstance(cert.subjectX500Principal.encoded).toString().contains("STRONGBOX", ignoreCase = true)

private fun hasStrongBoxOrg(cert: X509Certificate): Boolean =
    X500Name.getInstance(cert.subjectX500Principal.encoded).getRDNs(BCStyle.O).any {
        it.first.value.toString().equals("STRONGBOX", ignoreCase = true)
    }

fun main() {
    val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
    val rsaGen = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
    val rootKey = ecGen.generateKeyPair()
    val caName = X500Principal("CN=Google Factory CA, O=Google LLC")

    fun makeCert(
        issuerName: X500Principal = caName,
        subjectName: X500Principal = caName,
        signerKey: KeyPair = rootKey,
        subjectKey: KeyPair = rootKey,
        caPathLen: Int,
        keyUsage: Int? = KeyUsage.keyCertSign,
        rkp: Boolean = false,
    ): X509Certificate {
        val b = JcaX509v3CertificateBuilder(
            issuerName, BigInteger.ONE, Date(0), Date(4102444800000L), subjectName, subjectKey.public,
        )
        if (caPathLen >= 0) b.addExtension(Extension.basicConstraints, true, BasicConstraints(caPathLen))
        if (keyUsage != null) b.addExtension(Extension.keyUsage, true, KeyUsage(keyUsage))
        if (rkp) b.addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, DEROctetString(byteArrayOf(1)))
        val sigAlg = if (signerKey.private.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
        return JcaX509CertificateConverter().getCertificate(
            b.build(JcaContentSignerBuilder(sigAlg).build(signerKey.private)),
        )
    }

    // 1. Unrestricted / pathLen>=1 CA -> valid PKIX + Duck O=StrongBox + contains("StrongBox")
    val parent2 = makeCert(caPathLen = 2)
    val box2 = CertificateGen.KeyBox(rootKey, listOf(parent2))
    val signed2 = checkNotNull(StrongBoxSigner.signingKey(box2))
    val mid2 = signed2.third[0] as X509Certificate
    check(hasStrongBoxText(mid2) && hasStrongBoxOrg(mid2))
    mid2.verify(parent2.publicKey)
    check(mid2.basicConstraints == 0 && mid2.keyUsage[5])
    check(mid2.getExtensionValue(Extension.subjectKeyIdentifier.id) != null)
    check(mid2.getExtensionValue(Extension.authorityKeyIdentifier.id) != null)
    val leafKey = ecGen.generateKeyPair()
    val leaf2 = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(
            mid2.subjectX500Principal, BigInteger.TWO, Date(0), Date(4102444800000L), X500Principal("CN=Leaf"), leafKey.public,
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(signed2.first.private)),
    )
    leaf2.verify(mid2.publicKey)
    val path2 = CertificateFactory.getInstance("X.509").generateCertPath(listOf(leaf2, mid2))
    CertPathValidator.getInstance("PKIX").validate(path2, PKIXParameters(setOf(TrustAnchor(parent2, null))).apply { isRevocationEnabled = false })
    println("PASS 1: pathLen>=1 CA produces PKIX-valid StrongBox intermediate with CN+O marker")

    // 2. Same keybox reuses cached StrongBox intermediate; new keybox produces new intermediate
    val cached2 = checkNotNull(StrongBoxSigner.signingKey(box2))
    check(cached2.first === signed2.first && cached2.third[0] === mid2)
    val otherKey = ecGen.generateKeyPair()
    val otherParent = makeCert(signerKey = otherKey, subjectKey = otherKey, caPathLen = 1)
    val otherSigned = checkNotNull(StrongBoxSigner.signingKey(CertificateGen.KeyBox(otherKey, listOf(otherParent))))
    check(otherSigned.first !== signed2.first && otherSigned.third[0] !== mid2)
    println("PASS 2: StrongBoxSigner caches per-keybox intermediate and invalidates on keybox change")

    // 3. Scheme B: RKP extension + pathLen=0 CA (with parent root) retains root anchor & valid signatures
    val rkpRoot = makeCert(subjectName = X500Principal("CN=Key Attestation CA1, O=Google LLC"), caPathLen = 2)
    val rkpKey = ecGen.generateKeyPair()
    val rkpCa0 = makeCert(
        issuerName = rkpRoot.subjectX500Principal,
        subjectName = X500Principal("CN=Droid CA2, O=Google LLC"),
        signerKey = rootKey,
        subjectKey = rkpKey,
        caPathLen = 0,
        rkp = true,
    )
    val rkpSigned = checkNotNull(StrongBoxSigner.signingKey(CertificateGen.KeyBox(rkpKey, listOf(rkpCa0, rkpRoot))))
    val rkpMid = rkpSigned.third[0] as X509Certificate
    check(hasStrongBoxText(rkpMid) && hasStrongBoxOrg(rkpMid))
    check(rkpSigned.third.size == 3 && rkpSigned.third.last() === rkpRoot)
    rkpMid.verify(rkpCa0.publicKey)
    rkpCa0.verify(rkpRoot.publicKey)
    check(rkpMid.getExtensionValue(Extension.subjectKeyIdentifier.id) != null)
    check(rkpMid.getExtensionValue(Extension.authorityKeyIdentifier.id) != null)
    println("PASS 3: RKP + pathLen=0 CA produces verifiable StrongBox intermediate while keeping Google root anchor")

    // 3b. RKP + pathLen=2 CA produces StrongBox intermediate with SKI/AKI and passes full PKIX path validation
    val rkpKey2 = ecGen.generateKeyPair()
    val rkpCa2 = makeCert(
        issuerName = rkpRoot.subjectX500Principal,
        subjectName = X500Principal("CN=Droid CA2 PathLen2, O=Google LLC"),
        signerKey = rootKey,
        subjectKey = rkpKey2,
        caPathLen = 2,
        rkp = true,
    )
    val rkpSigned2 = checkNotNull(StrongBoxSigner.signingKey(CertificateGen.KeyBox(rkpKey2, listOf(rkpCa2, rkpRoot))))
    val rkpMid2 = rkpSigned2.third[0] as X509Certificate
    check(rkpMid2.basicConstraints == 0 && rkpMid2.keyUsage[5])
    check(rkpMid2.getExtensionValue(Extension.subjectKeyIdentifier.id) != null)
    check(rkpMid2.getExtensionValue(Extension.authorityKeyIdentifier.id) != null)
    val rkpLeafKey2 = ecGen.generateKeyPair()
    val nowMs = System.currentTimeMillis()
    val rkpLeaf2 = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(
            rkpMid2.subjectX500Principal,
            BigInteger.valueOf(999L),
            Date(nowMs - 60_000L),
            Date(nowMs + 86_400_000L),
            X500Principal("CN=Android Keystore Key"),
            rkpLeafKey2.public,
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(rkpSigned2.first.private)),
    )
    val cf = CertificateFactory.getInstance("X.509")
    val certPath = cf.generateCertPath(listOf(rkpLeaf2, rkpMid2, rkpCa2))
    val pkix = PKIXParameters(setOf(TrustAnchor(rkpRoot, null))).apply { isRevocationEnabled = false }
    CertPathValidator.getInstance("PKIX").validate(certPath, pkix)
    println("PASS 3b: RKP + pathLen=2 CA passes full PKIX CertPathValidator with SKI/AKI")

    // 4. RSA CA keybox also signs EC StrongBox intermediate properly
    val rsaRootKey = rsaGen.generateKeyPair()
    val rsaParent = makeCert(signerKey = rsaRootKey, subjectKey = rsaRootKey, caPathLen = 0)
    val rsaSigned = checkNotNull(StrongBoxSigner.signingKey(CertificateGen.KeyBox(rsaRootKey, listOf(rsaParent))))
    (rsaSigned.third[0] as X509Certificate).verify(rsaParent.publicKey)
    check(hasStrongBoxText(rsaSigned.third[0] as X509Certificate))
    println("PASS 4: RSA pathLen=0 CA signs StrongBox intermediate cleanly")

    // 5. Existing StrongBox intermediate is reused without stacking another; single StrongBox-named root still gets intermediate
    val existing = StrongBoxSigner.signingKey(CertificateGen.KeyBox(signed2.first, signed2.third))!!
    check(existing.first === signed2.first && existing.third.size == signed2.third.size)
    val sbNamedRoot = makeCert(subjectName = X500Principal("CN=StrongBox Root CA"), caPathLen = 1)
    val sbRootSigned = checkNotNull(StrongBoxSigner.signingKey(CertificateGen.KeyBox(rootKey, listOf(sbNamedRoot))))
    check(sbRootSigned.third.size == 2)
    println("PASS 5: existing intermediate preserved without double-nesting; single root still gains intermediate")

    // 6. Rejections: non-CA (-1), keyUsage forbids keyCertSign, mismatched keypair
    check(StrongBoxSigner.signingKey(CertificateGen.KeyBox(rootKey, listOf(makeCert(caPathLen = -1)))) == null)
    check(StrongBoxSigner.signingKey(CertificateGen.KeyBox(rootKey, listOf(makeCert(caPathLen = 1, keyUsage = KeyUsage.digitalSignature)))) == null)
    check(StrongBoxSigner.signingKey(CertificateGen.KeyBox(ecGen.generateKeyPair(), listOf(parent2))) == null)
    println("PASS 6: non-CA, non-certSign keyUsage, and mismatched keypair rejected")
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
                str(signer), str(stub), str(test)], check=True)
subprocess.run([str(java), '-cp', os.pathsep.join(map(str, [classes, stdlib, *bc])),
                'io.github.beakthoven.TrickyStoreOSS.MainKt'], check=True)
