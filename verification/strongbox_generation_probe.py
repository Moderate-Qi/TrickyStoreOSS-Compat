"""Exercise compiled production StrongBox/TEE generation and CertificateHack paths on JVM stubs."""
from pathlib import Path
import os
import subprocess
import time

base = Path(__file__).resolve().parent
build = Path(os.environ.get('TSOSS_BUILD_OUT', 'C:/1_generation_temp_50_runs/tee-ta-20261101'))
fixture = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(build))) / ('strongbox-generation-' + str(time.time_ns()))
fixture.mkdir(parents=True, exist_ok=True)
java = Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/jdk-21/jdk-21.0.12.1+1/bin')
cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
libraries = [next((cache / 'org.jetbrains.kotlin/kotlin-stdlib/2.2.10').rglob('*.jar'))]
libraries += [next((cache / f'org.bouncycastle/{a}/1.86').rglob('*.jar')) for a in ('bcprov-jdk18on', 'bcpkix-jdk18on', 'bcutil-jdk18on')]
jvm_probes_dir = Path(os.environ.get('TSOSS_JVM_PROBES_BASE', str(base)))
cp = os.pathsep.join(map(str, [
    build / 'luna-certificate-contract/core',
    jvm_probes_dir / 'jvm-probes/core',
    jvm_probes_dir / 'jvm-probes/memory-store',
    build / 'luna-certificate-contract/tests',
    build / 'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes',
    build / 'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar',
    'C:/Users/PS/Documents/Playground/XHS_Downloader_Android/android-sdk/platforms/android-37.0/android.jar',
    *libraries,
]))

test = fixture / 'StrongBoxGeneration.java'
test.write_text(r'''import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import io.github.beakthoven.TrickyStoreOSS.*;

public class StrongBoxGeneration {
    static boolean hasStrongBoxMarker(List<java.security.cert.Certificate> chain) {
        if (chain.size() < 3) return false;
        for (int i = 1; i < chain.size() - 1; i++) {
            X500Name n = X500Name.getInstance(((X509Certificate) chain.get(i)).getSubjectX500Principal().getEncoded());
            if (n.toString().toUpperCase(Locale.ROOT).contains("STRONGBOX")) return true;
        }
        return false;
    }

    static boolean hasStrongBoxOrgRdn(X509Certificate cert) {
        X500Name n = X500Name.getInstance(cert.getSubjectX500Principal().getEncoded());
        for (var rdn : n.getRDNs(BCStyle.O)) {
            if ("STRONGBOX".equalsIgnoreCase(rdn.getFirst().getValue().toString())) return true;
        }
        return false;
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        var g = KeyPairGenerator.getInstance("EC");
        g.initialize(256);
        var rootKey = g.generateKeyPair();
        var rkpKey = g.generateKeyPair();

        var rn = new X500Name("CN=Key Attestation CA1, O=Google LLC");
        var rb = new JcaX509v3CertificateBuilder(rn, BigInteger.ONE, new Date(0), new Date(4102444800000L), rn, rootKey.getPublic());
        rb.addExtension(Extension.basicConstraints, true, new BasicConstraints(2));
        rb.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        var rootCert = new JcaX509CertificateConverter().getCertificate(
            rb.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );

        // RKP + pathLen=0 intermediate CA (real-world RKP keybox shape)
        var mn = new X500Name("CN=Droid CA2, O=Google LLC");
        var mb = new JcaX509v3CertificateBuilder(rn, BigInteger.TWO, new Date(0), new Date(4102444800000L), mn, rkpKey.getPublic());
        mb.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        mb.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        mb.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, new DEROctetString(new byte[] { 1 }));
        var rkpMidCert = new JcaX509CertificateConverter().getCertificate(
            mb.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );

        KeyBoxUtils.boxes.put("EC", new CertificateGen.KeyBox(rkpKey, List.of(rkpMidCert, rootCert)));

        // 1. ! mode StrongBox generation
        var sbParams = CertificateContract.params(2, true, 4);
        var sbGen = CertificateGen.INSTANCE.generateKeyPair(10001, CertificateContract.descriptor("strongbox"), null, sbParams, 2);
        if (sbGen == null || sbGen.getSecond().size() != 4) throw new AssertionError("Expected 4-cert StrongBox chain, got " + (sbGen == null ? null : sbGen.getSecond().size()));
        var sbChain = sbGen.getSecond();
        if (!hasStrongBoxMarker(sbChain) || !hasStrongBoxOrgRdn((X509Certificate) sbChain.get(1))) {
            throw new AssertionError("StrongBox intermediate marker/O=StrongBox missing");
        }
        ((X509Certificate) sbChain.get(0)).verify(((X509Certificate) sbChain.get(1)).getPublicKey());
        ((X509Certificate) sbChain.get(1)).verify(rkpMidCert.getPublicKey());
        if (sbChain.get(3) != rootCert) throw new AssertionError("Google root changed");

        // 2. LeafHack mode on StrongBox chain (securityLevel=2 in extension) vs TEE chain (securityLevel=1)
        var modifiedSb = CertificateHack.INSTANCE.hackCertificateChain(sbChain.toArray(new java.security.cert.Certificate[0]), 10001);
        if (modifiedSb.length != 4 || !hasStrongBoxMarker(Arrays.asList(modifiedSb))) {
            throw new AssertionError("hackCertificateChain StrongBox path marker failed");
        }
        ((X509Certificate) modifiedSb[0]).verify(((X509Certificate) modifiedSb[1]).getPublicKey());
        ((X509Certificate) modifiedSb[1]).verify(rkpMidCert.getPublicKey());

        // 3. TEE chain (securityLevel=1) MUST remain untouched so RKP extension stays at index 1 adjacent to leaf
        var teeGen = CertificateGen.INSTANCE.generateKeyPair(10001, CertificateContract.descriptor("tee"), null, CertificateContract.params(2, true, 4), 1);
        if (teeGen == null || teeGen.getSecond().size() != 3) throw new AssertionError("TEE chain modified unexpectedly: " + (teeGen == null ? null : teeGen.getSecond().size()));
        var teeMid = (X509Certificate) teeGen.getSecond().get(1);
        if (teeMid.getExtensionValue("1.3.6.1.4.1.11129.2.1.30") == null) throw new AssertionError("TEE RKP extension shifted away from index 1");
        if (hasStrongBoxMarker(teeGen.getSecond())) throw new AssertionError("TEE chain must not contain StrongBox marker");
        var modifiedTee = CertificateHack.INSTANCE.hackCertificateChain(teeGen.getSecond().toArray(new java.security.cert.Certificate[0]), 10001);
        if (modifiedTee.length != 3 || ((X509Certificate) modifiedTee[1]).getExtensionValue("1.3.6.1.4.1.11129.2.1.30") == null) {
            throw new AssertionError("hackCertificateChain shifted TEE RKP adjacency");
        }

        // 4. generateChain (legacy / direct chain helper) on StrongBox vs TEE
        var legacySb = CertificateGen.INSTANCE.generateChain(10001, CertificateContract.params(2, true, 4), rootKey, 2);
        if (legacySb == null || legacySb.size() != 4) throw new AssertionError("generateChain StrongBox size mismatch");
        var legacyTee = CertificateGen.INSTANCE.generateChain(10001, CertificateContract.params(2, true, 4), rootKey, 1);
        if (legacyTee == null || legacyTee.size() != 3) throw new AssertionError("generateChain TEE size mismatch");

        System.out.println("PASS: production StrongBox/TEE generation, LeafHack, generateChain, O=StrongBox/CN marker, Google root, and untouched TEE RKP adjacency");
    }
}
''', encoding='utf-8')

subprocess.run([str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', cp, '-d', str(fixture), str(test)], check=True)
subprocess.run([str(java / 'java.exe'), '-cp', str(fixture) + os.pathsep + cp, 'StrongBoxGeneration'], check=True)
