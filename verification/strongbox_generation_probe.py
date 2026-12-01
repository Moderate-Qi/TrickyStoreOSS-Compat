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
stub_srcs = fixture / 'stub-srcs'
stub_classes = fixture / 'stub-classes'
stub_classes.mkdir(parents=True, exist_ok=True)
stub_files = {
    'android/os/Binder.java': '''package android.os;
public class Binder { public Binder(){} protected boolean onTransact(int c, Parcel d, Parcel r, int f){ return false; } }
''',
    'android/os/Parcel.java': '''package android.os;
public final class Parcel {
 private final java.util.ArrayList<Object> values = new java.util.ArrayList<>(); private int pos;
 public static Parcel of(Object... v){ Parcel p = obtain(); java.util.Collections.addAll(p.values, v); return p; }
 public static Parcel obtain(){ return new Parcel(); }
 public void enforceInterface(String s){}
 @SuppressWarnings("unchecked") public <T> T readTypedObject(Parcelable.Creator<T> c){ return (T) values.get(pos++); }
 @SuppressWarnings("unchecked") public <T> T[] createTypedArray(Parcelable.Creator<T> c){ return (T[]) values.get(pos++); }
 public int readInt(){ return (Integer) values.get(pos++); }
 public boolean readBoolean(){ return (Boolean) values.get(pos++); }
 public byte[] createByteArray(){ return (byte[]) values.get(pos++); }
 public void readException(){}
 public void writeNoException(){}
 public <T extends Parcelable> void writeTypedObject(T o, int flags){ values.add(o); }
 public void writeException(Exception e){ values.add(e); }
 public int dataAvail(){ return (values.size() - pos) * 16; }
 public void setDataPosition(int p){ pos = p; }
 public void recycle(){}
 public byte[] marshall(){ return new byte[]{1}; }
}
''',
    'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java': '''package io.github.beakthoven.TrickyStoreOSS.config;
public final class PkgConfig {
 public static final PkgConfig INSTANCE = new PkgConfig();
 public static boolean target = true;
 public static final java.util.Set<Integer> googleUids = new java.util.HashSet<>();
 private final android.content.pm.IPackageManager pm = (android.content.pm.IPackageManager) java.lang.reflect.Proxy.newProxyInstance(
  PkgConfig.class.getClassLoader(), new Class[]{android.content.pm.IPackageManager.class}, (p, m, a) -> {
   if (m.getName().equals("getPackagesForUid")) return new String[]{"contract.fixture"};
   if (m.getName().equals("getPackageInfo")) return new android.content.pm.PackageInfo();
   return null;
  });
 public android.content.pm.IPackageManager getPm(){ return pm; }
 public boolean needGenerate(int uid){ return target; }
 public boolean needHack(int uid){ return false; }
 public boolean skipStrongBoxIntermediate(int uid){ return googleUids.contains(uid); }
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
 public byte[] packageSigningIdentityFingerprint(android.content.pm.IPackageManager pm, int uid, int user){ return new byte[32]; }
 public static byte[] packageSigningIdentityFingerprint$default(AndroidUtils self, android.content.pm.IPackageManager pm, int uid, int user, int mask, Object unused){
  return self.packageSigningIdentityFingerprint(pm, uid, user);
 }
}
''',
}
for rel, content in stub_files.items():
    sp = stub_srcs / rel
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(content, encoding='utf-8', newline='\n')
base_cp = os.pathsep.join(map(str, [
    build / 'luna-certificate-contract/core',
    jvm_probes_dir / 'jvm-probes/core',
    jvm_probes_dir / 'jvm-probes/memory-store',
    build / 'luna-certificate-contract/tests',
    build / 'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes',
    build / 'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar',
    'C:/Users/PS/Documents/Playground/XHS_Downloader_Android/android-sdk/platforms/android-37.0/android.jar',
    *libraries,
]))
subprocess.run([str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', base_cp, '-d', str(stub_classes), *map(str, stub_srcs.rglob('*.java'))], check=True)
cp = str(stub_classes) + os.pathsep + base_cp

test = fixture / 'StrongBoxGeneration.java'
test.write_text(r'''import java.io.ByteArrayInputStream;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import android.hardware.security.keymint.*;
import android.os.*;
import android.system.keystore2.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;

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

        // 5. SecurityLevelInterceptor (!) StrongBox capability filter vs TEE unconstrained path
        var rsaBoxGen = KeyPairGenerator.getInstance("RSA");
        rsaBoxGen.initialize(2048);
        var rsaBoxKey = rsaBoxGen.generateKeyPair();
        var rsaCaBuilder = new JcaX509v3CertificateBuilder(
            rn, BigInteger.valueOf(77L), new Date(0), new Date(4102444800000L),
            new X500Name("CN=RSA KeyBox CA, O=Google LLC"), rsaBoxKey.getPublic()
        );
        rsaCaBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        rsaCaBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        var rsaCaCert = new JcaX509CertificateConverter().getCertificate(
            rsaCaBuilder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );
        KeyBoxUtils.boxes.put("RSA", new CertificateGen.KeyBox(rsaBoxKey, List.of(rsaCaCert, rootCert)));

        PkgConfig.target = true;
        IBinder binderTarget = (IBinder) Proxy.newProxyInstance(
            StrongBoxGeneration.class.getClassLoader(), new Class[]{IBinder.class}, (p, m, a) -> null
        );
        var sbService = new SecurityLevelInterceptor(new IKeystoreSecurityLevel() {}, 2);
        var teeService = new SecurityLevelInterceptor(new IKeystoreSecurityLevel() {}, 1);

        java.util.function.BiFunction<Integer, KeyParameterValue, KeyParameter> kp = (tag, val) -> {
            var p = new KeyParameter();
            p.tag = tag;
            p.value = val;
            return p;
        };
        java.util.function.Function<String, KeyDescriptor> kd = (alias) -> {
            var d = new KeyDescriptor();
            d.domain = 0;
            d.nspace = -1;
            d.alias = alias;
            return d;
        };
        java.util.function.BiFunction<Integer, Integer, KeyParameter[]> ecParams = (size, curve) -> new KeyParameter[]{
            kp.apply(Tag.ALGORITHM, KeyParameterValue.algorithm(3)),
            kp.apply(Tag.PURPOSE, KeyParameterValue.keyPurpose(7)),
            kp.apply(Tag.DIGEST, KeyParameterValue.digest(4)),
            kp.apply(Tag.NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
            kp.apply(Tag.KEY_SIZE, KeyParameterValue.integer(size)),
            kp.apply(Tag.EC_CURVE, KeyParameterValue.ecCurve(curve)),
            kp.apply(Tag.ATTESTATION_CHALLENGE, KeyParameterValue.blob(new byte[]{1, 2})),
        };
        java.util.function.Function<Integer, KeyParameter[]> rsaParams = (size) -> new KeyParameter[]{
            kp.apply(Tag.ALGORITHM, KeyParameterValue.algorithm(1)),
            kp.apply(Tag.PURPOSE, KeyParameterValue.keyPurpose(7)),
            kp.apply(Tag.DIGEST, KeyParameterValue.digest(4)),
            kp.apply(Tag.PADDING, KeyParameterValue.paddingMode(5)),
            kp.apply(Tag.RSA_PUBLIC_EXPONENT, KeyParameterValue.longInteger(65537L)),
            kp.apply(Tag.NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
            kp.apply(Tag.KEY_SIZE, KeyParameterValue.integer(size)),
            kp.apply(Tag.ATTESTATION_CHALLENGE, KeyParameterValue.blob(new byte[]{1, 2})),
        };

        var cf = CertificateFactory.getInstance("X.509");
        // StrongBox EC P-256 -> intercepted + StrongBox intermediate + Google root
        var sbP256Reply = sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-p256"), null, ecParams.apply(256, 1), 0, new byte[32]));
        if (!(sbP256Reply instanceof BinderInterceptor.OverrideReply)) throw new AssertionError("StrongBox EC P-256 should return OverrideReply");
        var p256Meta = (KeyMetadata) ((BinderInterceptor.OverrideReply) sbP256Reply).getReply().readTypedObject(KeyMetadata.CREATOR);
        var p256Chain = new ArrayList<java.security.cert.Certificate>();
        p256Chain.add(cf.generateCertificate(new ByteArrayInputStream(p256Meta.certificate)));
        if (p256Meta.certificateChain != null) p256Chain.addAll(cf.generateCertificates(new ByteArrayInputStream(p256Meta.certificateChain)));
        if (!hasStrongBoxMarker(p256Chain) || !p256Chain.get(p256Chain.size() - 1).equals(rootCert)) {
            throw new AssertionError("StrongBox EC P-256 generated chain missing StrongBox intermediate or Google root");
        }

        // StrongBox RSA-2048 -> intercepted + StrongBox intermediate + Google root
        var sbRsa2048Reply = sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-rsa2048"), null, rsaParams.apply(2048), 0, new byte[32]));
        if (!(sbRsa2048Reply instanceof BinderInterceptor.OverrideReply)) throw new AssertionError("StrongBox RSA-2048 should return OverrideReply");
        var rsa2048Meta = (KeyMetadata) ((BinderInterceptor.OverrideReply) sbRsa2048Reply).getReply().readTypedObject(KeyMetadata.CREATOR);
        var rsa2048Chain = new ArrayList<java.security.cert.Certificate>();
        rsa2048Chain.add(cf.generateCertificate(new ByteArrayInputStream(rsa2048Meta.certificate)));
        if (rsa2048Meta.certificateChain != null) rsa2048Chain.addAll(cf.generateCertificates(new ByteArrayInputStream(rsa2048Meta.certificateChain)));
        if (!hasStrongBoxMarker(rsa2048Chain) || !rsa2048Chain.get(rsa2048Chain.size() - 1).equals(rootCert)) {
            throw new AssertionError("StrongBox RSA-2048 generated chain missing StrongBox intermediate or Google root");
        }

        // StrongBox RSA-4096, EC P-384, EC P-521 -> delegated to hardware (Continue)
        if (!(sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-rsa4096"), null, rsaParams.apply(4096), 0, new byte[32])) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox RSA-4096 generateKey must fall back to Continue");
        }
        var rsa4096Gen = KeyPairGenerator.getInstance("RSA");
        rsa4096Gen.initialize(4096);
        var rsa4096Key = rsa4096Gen.generateKeyPair();
        if (!(sbService.onPreTransact(binderTarget, 3, 0, 10001, 1, Parcel.of(kd.apply("sb-rsa4096-imp"), null, rsaParams.apply(4096), 0, rsa4096Key.getPrivate().getEncoded())) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox RSA-4096 importKey must fall back to Continue");
        }
        if (!(sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-p384"), null, ecParams.apply(384, 2), 0, new byte[32])) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox EC P-384 generateKey must fall back to Continue");
        }
        if (!(sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-p521"), null, ecParams.apply(521, 3), 0, new byte[32])) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox EC P-521 generateKey must fall back to Continue");
        }

        // TEE still intercepts RSA-4096 & EC P-384 normally
        if (!(teeService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("tee-rsa4096"), null, rsaParams.apply(4096), 0, new byte[32])) instanceof BinderInterceptor.OverrideReply)) {
            throw new AssertionError("TEE RSA-4096 must keep OverrideReply");
        }
        if (!(teeService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("tee-p384"), null, ecParams.apply(384, 2), 0, new byte[32])) instanceof BinderInterceptor.OverrideReply)) {
            throw new AssertionError("TEE EC P-384 must keep OverrideReply");
        }

        // 6. StrongBox discrete SE latency configuration and measured floors
        if (OperationLatency.Kind.KEY_GEN_EC_STRONGBOX.getMinMs() != 24.0
                || OperationLatency.Kind.FINISH_STRONGBOX.getMinMs() != 3.2
                || OperationLatency.Kind.KEY_GEN_EC.getMinMs() != 0.05
                || OperationLatency.Kind.FINISH.getMinMs() != 0.05) {
            throw new AssertionError("OperationLatency StrongBox/TEE minMs contract mismatch");
        }
        long keygenStart = System.nanoTime();
        OperationLatency.INSTANCE.after(OperationLatency.Kind.KEY_GEN_EC_STRONGBOX);
        long keygenElapsedNs = System.nanoTime() - keygenStart;
        if (keygenElapsedNs < 22_000_000L) {
            throw new AssertionError("StrongBox keygen latency below tripwire safety floor: " + keygenElapsedNs + "ns");
        }

        var ec256Gen = KeyPairGenerator.getInstance("EC");
        ec256Gen.initialize(new ECGenParameterSpec("secp256r1"));
        var opPair = ec256Gen.generateKeyPair();
        var opParams = new CertificateGen.KeyGenParameters();
        opParams.setAlgorithm(3);
        opParams.setKeySize(256);
        opParams.setPurpose(new ArrayList<>(List.of(2)));
        opParams.setDigest(new ArrayList<>(List.of(4)));
        opParams.setNoAuthRequired(true);
        var opReq = OpRequest.Companion.parse(new KeyParameter[]{
            kp.apply(Tag.PURPOSE, KeyParameterValue.keyPurpose(2)),
            kp.apply(Tag.DIGEST, KeyParameterValue.digest(4)),
        });
        var opBinder = SoftwareOperationBinder.Companion.create(
            new SecurityLevelInterceptor.Info(opPair, null, new KeyEntryResponse(), opParams), opReq, null, 10001, 2
        );
        long signStart = System.nanoTime();
        byte[] sig = opBinder.finish(new byte[]{1, 2, 3}, null);
        long signElapsedNs = System.nanoTime() - signStart;
        if (sig == null || sig.length == 0 || signElapsedNs < 2_500_000L) {
            throw new AssertionError("StrongBox finish signature invalid or below tripwire safety floor: " + signElapsedNs + "ns");
        }
        System.out.println(String.format(Locale.ROOT,
            "PASS: StrongBox P-256/RSA-2048 intercepted, RSA-4096/P-384/P-521 delegated, TEE unconstrained, keygenLatency=%.2fms signLatency=%.2fms",
            keygenElapsedNs / 1_000_000.0, signElapsedNs / 1_000_000.0));

        // 7. Google attestation callers skip StrongBox intermediate on pathLen=0 RKP keybox and pass full PKIX
        PkgConfig.googleUids.add(10123);
        var pkixParams = new PKIXParameters(Set.of(new TrustAnchor(rootCert, null)));
        pkixParams.setRevocationEnabled(false);
        var validator = CertPathValidator.getInstance("PKIX");

        var gmsGen = CertificateGen.INSTANCE.generateKeyPair(10123, kd.apply("gms-gen"), null, sbParams, 2);
        if (gmsGen == null || gmsGen.getSecond().size() != 3 || hasStrongBoxMarker(gmsGen.getSecond())) {
            throw new AssertionError("Google UID generateKeyPair must retain 3-cert RKP chain without StrongBox intermediate");
        }
        validator.validate(cf.generateCertPath(gmsGen.getSecond().subList(0, 2)), pkixParams);

        var gmsHacked = CertificateHack.INSTANCE.hackCertificateChain(sbChain.toArray(new java.security.cert.Certificate[0]), 10123);
        if (gmsHacked.length != 3 || hasStrongBoxMarker(Arrays.asList(gmsHacked))) {
            throw new AssertionError("Google UID hackCertificateChain must retain 3-cert RKP chain without StrongBox intermediate");
        }
        validator.validate(cf.generateCertPath(Arrays.asList(gmsHacked).subList(0, 2)), pkixParams);

        var gmsLegacy = CertificateGen.INSTANCE.generateChain(10123, sbParams, rootKey, 2);
        if (gmsLegacy == null || gmsLegacy.size() != 3) {
            throw new AssertionError("Google UID generateChain must retain 3-cert RKP chain");
        }

        var gmsReply = sbService.onPreTransact(binderTarget, 1, 0, 10123, 1, Parcel.of(kd.apply("gms-tx"), null, ecParams.apply(256, 1), 0, new byte[32]));
        if (!(gmsReply instanceof BinderInterceptor.OverrideReply)) throw new AssertionError("Google UID StrongBox P-256 should still use software generation");
        var gmsMeta = (KeyMetadata) ((BinderInterceptor.OverrideReply) gmsReply).getReply().readTypedObject(KeyMetadata.CREATOR);
        var gmsTxChain = new ArrayList<java.security.cert.Certificate>();
        gmsTxChain.add(cf.generateCertificate(new ByteArrayInputStream(gmsMeta.certificate)));
        if (gmsMeta.certificateChain != null) gmsTxChain.addAll(cf.generateCertificates(new ByteArrayInputStream(gmsMeta.certificateChain)));
        if (gmsTxChain.size() != 3 || hasStrongBoxMarker(gmsTxChain)) {
            throw new AssertionError("Google UID SecurityLevelInterceptor StrongBox chain must stay PKIX-clean 3-cert");
        }
        validator.validate(cf.generateCertPath(gmsTxChain.subList(0, 2)), pkixParams);
        System.out.println("PASS: Google Play Integrity UID retains PKIX-valid 3-cert RKP pathLen=0 StrongBox chain across Gen/Hack/IPC while non-Google retains StrongBox marker");
        System.out.println("PASS: production StrongBox/TEE generation, LeafHack, generateChain, O=StrongBox/CN marker, Google root, and untouched TEE RKP adjacency");
    }
}
''', encoding='utf-8')

subprocess.run([str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', cp, '-d', str(fixture), str(test)], check=True)
subprocess.run([str(java / 'java.exe'), '-cp', str(fixture) + os.pathsep + cp, 'StrongBoxGeneration'], check=True)
