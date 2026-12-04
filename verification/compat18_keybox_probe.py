"""Exercise compiled production KeyBoxUtils XML parsing, multi-keybox selection, native StrongBox fallback, and CertificateHack CA sync."""
from pathlib import Path
import os
import subprocess
import time

base = Path(__file__).resolve().parent
build = Path(os.environ.get('TSOSS_BUILD_OUT', 'C:/1_generation_temp_50_runs/tee-ta-20261101'))
verify_root = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(build)))
fixture = verify_root / ('compat18-keybox-' + str(time.time_ns()))
fixture.mkdir(parents=True, exist_ok=True)
java = Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/jdk-21/jdk-21.0.12.1+1/bin')
cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
libraries = [next((cache / 'org.jetbrains.kotlin/kotlin-stdlib/2.2.10').rglob('*.jar'))]
libraries += [next((cache / f'org.bouncycastle/{a}/1.86').rglob('*.jar')) for a in ('bcprov-jdk18on', 'bcpkix-jdk18on', 'bcutil-jdk18on')]
libraries.append(next((cache / 'net.sf.kxml/kxml2/2.3.0').rglob('*.jar')))
android_jar = 'C:/Users/PS/Documents/Playground/XHS_Downloader_Android/android-sdk/platforms/android-37.0/android.jar'
classes_dir = build / 'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes'
stub_jar = build / 'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar'

stub_srcs = fixture / 'stub-srcs'
stub_classes = fixture / 'stub-classes'
stub_classes.mkdir(parents=True, exist_ok=True)

stub_files = {
    'org/xmlpull/v1/XmlPullParserFactory.java': '''package org.xmlpull.v1;
public class XmlPullParserFactory {
 public static XmlPullParserFactory newInstance() throws XmlPullParserException { return new XmlPullParserFactory(); }
 public XmlPullParser newPullParser() throws XmlPullParserException { return new org.kxml2.io.KXmlParser(); }
}
''',
    'android/os/Build.java': '''package android.os;
public final class Build { public static final class VERSION { public static final int SDK_INT = 36; } }
''',
    'android/content/pm/Signature.java': '''package android.content.pm;
public final class Signature { public byte[] toByteArray(){ return new byte[]{1, 2, 3}; } }
''',
    'android/content/pm/SigningInfo.java': '''package android.content.pm;
public final class SigningInfo { public Signature[] getSigningCertificateHistory(){ return new Signature[]{new Signature()}; } }
''',
    'android/content/pm/PackageInfo.java': '''package android.content.pm;
public final class PackageInfo { public String packageName = "contract.fixture"; public SigningInfo signingInfo = new SigningInfo(); public long getLongVersionCode(){ return 1L; } }
''',
    'io/github/beakthoven/TrickyStoreOSS/logging/Logger.java': '''package io.github.beakthoven.TrickyStoreOSS.logging;
public final class Logger {
 public static final Logger INSTANCE = new Logger();
 public static final java.util.List<String> warnings = new java.util.concurrent.CopyOnWriteArrayList<>();
 public void v(String m, Throwable t){ if (t != null) t.printStackTrace(); }
 public static void v$default(Logger l, String m, Throwable t, int mask, Object o){ l.v(m, t); }
 public void d(String m, Throwable t){ if (t != null) t.printStackTrace(); }
 public static void d$default(Logger l, String m, Throwable t, int mask, Object o){ l.d(m, t); }
 public void i(String m, Throwable t){ if (t != null) t.printStackTrace(); }
 public static void i$default(Logger l, String m, Throwable t, int mask, Object o){ l.i(m, t); }
 public void w(String m, Throwable t){ warnings.add(m); System.err.println("LOG W: " + m); if (t != null) t.printStackTrace(); }
 public static void w$default(Logger l, String m, Throwable t, int mask, Object o){ l.w(m, t); }
 public void e(String m, Throwable t){ System.err.println("LOG E: " + m); if (t != null) t.printStackTrace(); }
 public static void e$default(Logger l, String m, Throwable t, int mask, Object o){ l.e(m, t); }
}
''',
    'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java': '''package io.github.beakthoven.TrickyStoreOSS.config;
public final class PkgConfig {
 public static final PkgConfig INSTANCE = new PkgConfig();
 private final android.content.pm.IPackageManager pm = (android.content.pm.IPackageManager) java.lang.reflect.Proxy.newProxyInstance(
  PkgConfig.class.getClassLoader(), new Class[]{android.content.pm.IPackageManager.class}, (p, m, a) -> {
   if (m.getName().equals("getPackagesForUid")) return new String[]{"contract.fixture"};
   if (m.getName().equals("getPackageInfo")) return new android.content.pm.PackageInfo();
   return null;
  });
 public android.content.pm.IPackageManager getPm(){ return pm; }
}
''',
    'io/github/beakthoven/TrickyStoreOSS/AndroidUtils.java': '''package io.github.beakthoven.TrickyStoreOSS;
public final class AndroidUtils {
 public static final AndroidUtils INSTANCE = new AndroidUtils();
 public static final int DO_NOT_REPORT = -1;
 public static final class AttestationVersions {
  public int getAttestation(){ return 400; }
  public int getKeymaster(){ return 400; }
 }
 public AttestationVersions attestationVersions(int l){ return new AttestationVersions(); }
 public byte[] getBootKey(){ return new byte[32]; }
 public byte[] getBootHashFromProp(){ return new byte[32]; }
 public byte[] getModuleHash(){ return new byte[32]; }
 public int getOsVersion(){ return 160000; }
 public int patchLevel(int u){ return 202610; }
 public int vendorPatchLevelLong(int u){ return 20261005; }
 public int bootPatchLevelLong(int u){ return 20261005; }
 public Integer patchLevelOverride(int u){ return null; }
 public Integer vendorPatchLevelOverride(int u){ return null; }
 public Integer bootPatchLevelOverride(int u){ return null; }
}
''',
}
for rel, content in stub_files.items():
    sp = stub_srcs / rel
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(content, encoding='utf-8', newline='\n')

stub_cp = os.pathsep.join(map(str, [classes_dir, stub_jar, *libraries, android_jar]))
subprocess.run([str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', stub_cp, '-d', str(stub_classes), *map(str, stub_srcs.rglob('*.java'))], check=True)

real_cp = os.pathsep.join(map(str, [stub_classes, classes_dir, stub_jar, *libraries, android_jar]))
test = fixture / 'Compat18KeyboxProbe.java'
test.write_text(r'''import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import android.system.keystore2.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters;

public class Compat18KeyboxProbe {
    static KeyDescriptor descriptor(String alias) {
        KeyDescriptor d = new KeyDescriptor();
        d.domain = 0;
        d.nspace = -1;
        d.alias = alias;
        return d;
    }

    static KeyGenParameters params(int purpose, boolean challenged, int digest) {
        KeyGenParameters p = new KeyGenParameters();
        p.setAlgorithm(3);
        p.setKeySize(256);
        p.setEcCurve(1);
        p.setEcCurveName("secp256r1");
        p.setPurpose(new ArrayList<>(List.of(purpose)));
        p.setDigest(new ArrayList<>(List.of(digest)));
        p.setNoAuthRequired(true);
        if (challenged) p.setAttestationChallenge(new byte[]{1, 4, 9});
        return p;
    }

    static String toPem(Object obj) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pw = new JcaPEMWriter(sw)) {
            if (obj instanceof KeyPair kp && kp.getPrivate() instanceof java.security.interfaces.ECPrivateKey ecPriv) {
                var spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
                var curveOid = org.bouncycastle.asn1.x9.ECNamedCurveTable.getOID("secp256r1");
                var sec1 = new org.bouncycastle.asn1.sec.ECPrivateKey(
                    256,
                    ecPriv.getS(),
                    new DERBitString(spki.getPublicKeyData().getBytes()),
                    curveOid
                );
                pw.writeObject(new PemObject("EC PRIVATE KEY", sec1.getEncoded()));
            } else {
                pw.writeObject(obj);
            }
        }
        return sw.toString().trim();
    }

    static String makeKeyboxBlock(String algo, KeyPair kp, List<X509Certificate> chain) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("  <Keybox DeviceID=\"dev\">\n");
        sb.append("    <Key algorithm=\"").append(algo).append("\">\n");
        sb.append("      <PrivateKey format=\"pem\">\n").append(toPem(kp)).append("\n      </PrivateKey>\n");
        sb.append("      <CertificateChain>\n");
        sb.append("        <NumberOfCertificates>").append(chain.size()).append("</NumberOfCertificates>\n");
        for (X509Certificate c : chain) {
            sb.append("        <Certificate format=\"pem\">\n").append(toPem(c)).append("\n        </Certificate>\n");
        }
        sb.append("      </CertificateChain>\n");
        sb.append("    </Key>\n");
        sb.append("  </Keybox>\n");
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        var g = KeyPairGenerator.getInstance("EC");
        g.initialize(256);
        var rootKey = g.generateKeyPair();
        var validTeeKey = g.generateKeyPair();
        var expiredTeeKey = g.generateKeyPair();
        var nativeSbKey = g.generateKeyPair();

        var past = new Date(0L);
        var future = new Date(4102444800000L);
        var expired = new Date(1577836800000L);
        var rn = new X500Name("CN=Key Attestation CA1, O=Google LLC");
        var rb = new JcaX509v3CertificateBuilder(rn, BigInteger.ONE, past, future, rn, rootKey.getPublic());
        rb.addExtension(Extension.basicConstraints, true, new BasicConstraints(2));
        rb.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        var rootCert = new JcaX509CertificateConverter().getCertificate(
            rb.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );

        var vBuilder = new JcaX509v3CertificateBuilder(rn, BigInteger.valueOf(10L), past, future, new X500Name("CN=Valid RKP, O=TEE"), validTeeKey.getPublic());
        vBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        vBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        vBuilder.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, new DEROctetString(new byte[]{1}));
        var validMid = new JcaX509CertificateConverter().getCertificate(
            vBuilder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );

        var eBuilder = new JcaX509v3CertificateBuilder(rn, BigInteger.valueOf(20L), past, expired, new X500Name("CN=Expired RKP, O=TEE"), expiredTeeKey.getPublic());
        eBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        eBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        var expiredMid = new JcaX509CertificateConverter().getCertificate(
            eBuilder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );

        // Multi-keybox XML: valid entry first, expired entry second
        String xml = "<AndroidAttestation>\n<NumberOfKeyboxes>2</NumberOfKeyboxes>\n"
            + makeKeyboxBlock("ecdsa", validTeeKey, List.of(validMid, rootCert))
            + makeKeyboxBlock("ecdsa", expiredTeeKey, List.of(expiredMid, rootCert))
            + "</AndroidAttestation>";

        if (!KeyBoxUtils.INSTANCE.readFromXml(xml, null)) {
            throw new AssertionError("KeyBoxUtils.readFromXml failed on multi-keybox XML");
        }
        if (io.github.beakthoven.TrickyStoreOSS.logging.Logger.warnings.stream().anyMatch(w -> w.contains("algorithm attribute disagrees"))) {
            throw new AssertionError("Unexpected false algorithm mismatch warning on ecdsa PEM");
        }
        var chosenPrimary = KeyBoxUtils.INSTANCE.getKeyboxes().get("EC");
        if (chosenPrimary == null || !chosenPrimary.getCertificates().get(0).equals(validMid)) {
            throw new AssertionError("Multi-keybox selection failed: expired second entry overwrote valid first entry");
        }
        System.out.println("PASS 1: KeyBoxUtils.readFromXml selects valid RKP box over subsequent expired box");

        // StrongBox dedicated pool override & clear
        var sbBuilder = new JcaX509v3CertificateBuilder(rn, BigInteger.valueOf(30L), past, future, new X500Name("CN=Native SB, O=StrongBox"), nativeSbKey.getPublic());
        sbBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        sbBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        sbBuilder.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, new DEROctetString(new byte[]{1}));
        var nativeSbMid = new JcaX509CertificateConverter().getCertificate(
            sbBuilder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );
        String sbXml = "<AndroidAttestation>\n<NumberOfKeyboxes>1</NumberOfKeyboxes>\n"
            + makeKeyboxBlock("ecdsa", nativeSbKey, List.of(nativeSbMid, rootCert))
            + "</AndroidAttestation>";
        if (!KeyBoxUtils.INSTANCE.readStrongBoxFromXml(sbXml, null)) {
            throw new AssertionError("KeyBoxUtils.readStrongBoxFromXml failed");
        }
        var sbGen = CertificateGen.INSTANCE.generateKeyPair(10001, descriptor("u-sb"), null, params(2, true, 4), 2);
        if (sbGen == null || !sbGen.getSecond().get(1).equals(nativeSbMid)) {
            throw new AssertionError("Expected native StrongBox keybox to handle level=2");
        }
        if (!KeyBoxUtils.INSTANCE.readStrongBoxFromXml(null, null)) {
            throw new AssertionError("Clearing StrongBox pool failed");
        }
        var sbFallback = CertificateGen.INSTANCE.generateKeyPair(10001, descriptor("u-sb-fb"), null, params(2, true, 4), 2);
        if (sbFallback == null || sbFallback.getSecond().size() != 3 || !sbFallback.getSecond().get(1).equals(validMid)) {
            throw new AssertionError("Cleared StrongBox pool must revert level=2 directly to valid primary RKP box");
        }
        System.out.println("PASS 2: KeyBoxUtils StrongBox XML routing & clean fallback verified");

        // CertificateHack Keystore1 user+CA chain sync test
        var rawGen = CertificateGen.INSTANCE.generateKeyPair(10001, descriptor("raw-sb"), null, params(2, true, 4), 2);
        var hackedUser = CertificateHack.INSTANCE.hackUserCertificate(rawGen.getSecond().get(0).getEncoded(), "ks1-alias", 10001);
        var hackedCa = CertificateHack.INSTANCE.hackCACertificateChain(new byte[1], "ks1-alias", 10001);
        var cf = CertificateFactory.getInstance("X.509");
        var userCert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(hackedUser));
        var caChain = new ArrayList<java.security.cert.Certificate>(cf.generateCertificates(new ByteArrayInputStream(hackedCa)));
        if (caChain.size() != 2 || !caChain.get(0).equals(validMid)) {
            throw new AssertionError("CertificateHack Keystore1 CA sync mismatch: size=" + caChain.size());
        }
        userCert.verify(validMid.getPublicKey());
        System.out.println("PASS 3: CertificateHack Keystore1 user/CA chain synchronization verified");

        String realXmlPath = System.getenv("TSOSS_REAL_KEYBOX_XML");
        if (realXmlPath != null && !realXmlPath.isEmpty()) {
            String realXml = Files.readString(Path.of(realXmlPath));
            if (!KeyBoxUtils.INSTANCE.readFromXml(realXml, null)) {
                throw new AssertionError("Failed to parse real keybox XML: " + realXmlPath);
            }
            var realEc = CertificateGen.INSTANCE.generateKeyPair(10001, descriptor("real-ec"), null, params(2, true, 4), 2);
            var rsaP = params(2, true, 4);
            rsaP.setAlgorithm(1);
            rsaP.setKeySize(2048);
            rsaP.setPadding(new ArrayList<>(List.of(5)));
            var realRsa = CertificateGen.INSTANCE.generateKeyPair(10123, descriptor("real-rsa"), null, rsaP, 2);
            if (realEc == null || realEc.getSecond().size() != 5 || realRsa == null || realRsa.getSecond().size() != 5) {
                throw new AssertionError("Real TAKR55 must emit clean 5-cert RKP chains for both EC & RSA across non-Google/Google UIDs");
            }
            var realRoot = (X509Certificate) realEc.getSecond().get(4);
            var pkix = new PKIXParameters(Set.of(new TrustAnchor(realRoot, null)));
            pkix.setRevocationEnabled(false);
            var val = CertPathValidator.getInstance("PKIX");
            val.validate(cf.generateCertPath(realEc.getSecond().subList(0, 4)), pkix);
            val.validate(cf.generateCertPath(realRsa.getSecond().subList(0, 4)), pkix);
            System.out.println("PASS 4: Real TAKR55 XML parsed and validated 5-cert EC + RSA RKP chains via PKIX!");
        }
    }
}
''', encoding='utf-8')

subprocess.run([str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', real_cp, '-d', str(fixture), str(test)], check=True)
subprocess.run([str(java / 'java.exe'), '-cp', str(fixture) + os.pathsep + real_cp, 'Compat18KeyboxProbe'], check=True)
