"""Exercise compiled production compat.18 direct RKP & native StrongBox generation, LeafHack digest safety, and capability bounds on JVM stubs."""
from pathlib import Path
import os
import subprocess
import time

base = Path(__file__).resolve().parent
build = Path(os.environ.get('TSOSS_BUILD_OUT', 'C:/1_generation_temp_50_runs/tee-ta-20261101'))
verify_root = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(build)))
fixture = verify_root / ('strongbox-generation-' + str(time.time_ns()))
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
 private final android.content.pm.IPackageManager pm = (android.content.pm.IPackageManager) java.lang.reflect.Proxy.newProxyInstance(
  PkgConfig.class.getClassLoader(), new Class[]{android.content.pm.IPackageManager.class}, (p, m, a) -> {
   if (m.getName().equals("getPackagesForUid")) return new String[]{"contract.fixture"};
   if (m.getName().equals("getPackageInfo")) return new android.content.pm.PackageInfo();
   return null;
  });
 public android.content.pm.IPackageManager getPm(){ return pm; }
 public boolean needGenerate(int uid){ return target; }
 public boolean needHack(int uid){ return false; }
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
    verify_root / 'luna-certificate-contract/core',
    jvm_probes_dir / 'jvm-probes/core',
    jvm_probes_dir / 'jvm-probes/memory-store',
    verify_root / 'luna-certificate-contract/tests',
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
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;

public class StrongBoxGeneration {
    static boolean hasExtraInsertedCa(List<java.security.cert.Certificate> chain) {
        if (chain.size() < 3) return false;
        for (int i = 1; i < chain.size() - 1; i++) {
            X500Name n = X500Name.getInstance(((X509Certificate) chain.get(i)).getSubjectX500Principal().getEncoded());
            if (n.toString().contains("Android Keystore StrongBox")) return true;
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

        // RKP + pathLen=0 intermediate CA (real-world RKP keybox shape, O=TEE)
        var mn = new X500Name("CN=Droid CA2, O=TEE");
        var mb = new JcaX509v3CertificateBuilder(rn, BigInteger.TWO, new Date(0), new Date(4102444800000L), mn, rkpKey.getPublic());
        mb.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        mb.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        mb.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, new DEROctetString(new byte[] { 1 }));
        var rkpMidCert = new JcaX509CertificateConverter().getCertificate(
            mb.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );

        KeyBoxUtils.boxes.put("EC", new CertificateGen.KeyBox(rkpKey, List.of(rkpMidCert, rootCert)));
        StrongBoxSigner.INSTANCE.updatePrimaryPool(Collections.emptyMap());
        StrongBoxSigner.INSTANCE.updateStrongBoxPool(Collections.emptyMap());

        var cf = CertificateFactory.getInstance("X.509");
        var pkixParams = new PKIXParameters(Set.of(new TrustAnchor(rootCert, null)));
        pkixParams.setRevocationEnabled(false);
        var validator = CertPathValidator.getInstance("PKIX");

        // 1. Both non-Google (10001) and Google (10123) UIDs get uniform 3-cert RKP chains without intermediate insertion
        var sbParams = CertificateContract.params(2, true, 4);
        for (int uid : new int[]{10001, 10123}) {
            var gen = CertificateGen.INSTANCE.generateKeyPair(uid, CertificateContract.descriptor("u-" + uid), null, sbParams, 2);
            if (gen == null || gen.getSecond().size() != 3 || hasExtraInsertedCa(gen.getSecond())) {
                throw new AssertionError("Expected uniform 3-cert direct RKP chain for uid=" + uid);
            }
            var mid = (X509Certificate) gen.getSecond().get(1);
            if (mid.getExtensionValue("1.3.6.1.4.1.11129.2.1.30") == null) {
                throw new AssertionError("RKP .30 must stay directly above leaf for uid=" + uid);
            }
            validator.validate(cf.generateCertPath(gen.getSecond().subList(0, 2)), pkixParams);

            var hacked = CertificateHack.INSTANCE.hackCertificateChain(gen.getSecond().toArray(new java.security.cert.Certificate[0]), uid);
            if (hacked.length != 3 || hasExtraInsertedCa(Arrays.asList(hacked))) {
                throw new AssertionError("hackCertificateChain must retain uniform 3-cert direct RKP chain for uid=" + uid);
            }
            validator.validate(cf.generateCertPath(Arrays.asList(hacked).subList(0, 2)), pkixParams);

            var legacy = CertificateGen.INSTANCE.generateChain(uid, sbParams, rootKey, 2);
            if (legacy == null || legacy.size() != 3) {
                throw new AssertionError("generateChain must return 3-cert direct chain for uid=" + uid);
            }
        }
        System.out.println("PASS 1: Google and non-Google callers both produce PKIX-valid direct RKP chains without extra CA");

        // 2. Native StrongBox pool entry routes level=2 cleanly while level=1 stays on primary TEE keybox
        var sbKey = g.generateKeyPair();
        var sbn = new X500Name("CN=Native SB CA, O=StrongBox");
        var sbb = new JcaX509v3CertificateBuilder(rn, BigInteger.valueOf(99L), new Date(0), new Date(4102444800000L), sbn, sbKey.getPublic());
        sbb.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        sbb.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        sbb.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, new DEROctetString(new byte[] { 1 }));
        var nativeSbMid = new JcaX509CertificateConverter().getCertificate(
            sbb.build(new JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.getPrivate()))
        );
        StrongBoxSigner.INSTANCE.updateStrongBoxPool(Map.of("EC", List.of(new CertificateGen.KeyBox(sbKey, List.of(nativeSbMid, rootCert)))));
        var sbNativeGen = CertificateGen.INSTANCE.generateKeyPair(10001, CertificateContract.descriptor("sb-native"), null, sbParams, 2);
        var teePrimaryGen = CertificateGen.INSTANCE.generateKeyPair(10001, CertificateContract.descriptor("tee-primary"), null, sbParams, 1);
        if (sbNativeGen == null || sbNativeGen.getSecond().size() != 3 || !sbNativeGen.getSecond().get(1).equals(nativeSbMid)) {
            throw new AssertionError("StrongBox request should use native StrongBox pool directly when valid");
        }
        if (teePrimaryGen == null || teePrimaryGen.getSecond().size() != 3 || !teePrimaryGen.getSecond().get(1).equals(rkpMidCert)) {
            throw new AssertionError("TEE request must remain on primary RKP keybox");
        }
        StrongBoxSigner.INSTANCE.updateStrongBoxPool(Collections.emptyMap());
        System.out.println("PASS 2: Optional native StrongBox pool routes level=2 cleanly while preserving TEE main path");

        // 3. SecurityLevelInterceptor (!) StrongBox bounds (P-256 / RSA-2048 accepted; RSA-4096 / P-384 / P-521 delegated)
        // Also verify single-algorithm EC RKP keybox cleanly signs RSA-2048 requests!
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

        for (int uid : new int[]{10001, 10123}) {
            var sbP256Reply = sbService.onPreTransact(binderTarget, 1, 0, uid, 1, Parcel.of(kd.apply("sb-p256-" + uid), null, ecParams.apply(256, 1), 0, new byte[32]));
            if (!(sbP256Reply instanceof BinderInterceptor.OverrideReply)) throw new AssertionError("StrongBox EC P-256 failed for uid=" + uid);
            var sbRsa2048Reply = sbService.onPreTransact(binderTarget, 1, 0, uid, 1, Parcel.of(kd.apply("sb-rsa2048-" + uid), null, rsaParams.apply(2048), 0, new byte[32]));
            if (!(sbRsa2048Reply instanceof BinderInterceptor.OverrideReply)) throw new AssertionError("StrongBox RSA-2048 failed with EC-only RKP keybox for uid=" + uid);
            var rsaMeta = (KeyMetadata) ((BinderInterceptor.OverrideReply) sbRsa2048Reply).getReply().readTypedObject(KeyMetadata.CREATOR);
            var rsaChain = new ArrayList<java.security.cert.Certificate>();
            rsaChain.add(cf.generateCertificate(new ByteArrayInputStream(rsaMeta.certificate)));
            if (rsaMeta.certificateChain != null) rsaChain.addAll(cf.generateCertificates(new ByteArrayInputStream(rsaMeta.certificateChain)));
            if (rsaChain.size() != 3) throw new AssertionError("Expected 3-cert RSA-over-EC RKP chain");
            validator.validate(cf.generateCertPath(rsaChain.subList(0, 2)), pkixParams);
        }

        // Oversized StrongBox parameters delegate to hardware (Continue), including omitted KEY_SIZE PKCS8 P-521 / RSA-4096 imports
        if (!(sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-rsa4096"), null, rsaParams.apply(4096), 0, new byte[32])) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox RSA-4096 generateKey must fall back to Continue");
        }
        var rsa4096Gen = KeyPairGenerator.getInstance("RSA");
        rsa4096Gen.initialize(4096);
        var rsa4096Key = rsa4096Gen.generateKeyPair();
        if (!(sbService.onPreTransact(binderTarget, 3, 0, 10001, 1, Parcel.of(kd.apply("sb-rsa4096-imp"), null, rsaParams.apply(4096), 0, rsa4096Key.getPrivate().getEncoded())) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox explicit RSA-4096 importKey must fall back to Continue");
        }
        KeyParameter[] rsaInferredParams = new KeyParameter[]{
            kp.apply(Tag.ALGORITHM, KeyParameterValue.algorithm(1)),
            kp.apply(Tag.PURPOSE, KeyParameterValue.keyPurpose(2)),
            kp.apply(Tag.DIGEST, KeyParameterValue.digest(4)),
            kp.apply(Tag.PADDING, KeyParameterValue.paddingMode(5)),
            kp.apply(Tag.NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
        };
        if (!(sbService.onPreTransact(binderTarget, 3, 0, 10001, 1, Parcel.of(kd.apply("sb-rsa4096-imp-inferred"), null, rsaInferredParams, 0, rsa4096Key.getPrivate().getEncoded())) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox PKCS8-inferred RSA-4096 importKey must fall back to Continue");
        }
        var p521Gen = KeyPairGenerator.getInstance("EC");
        p521Gen.initialize(new ECGenParameterSpec("secp521r1"));
        var p521Key = p521Gen.generateKeyPair();
        KeyParameter[] ecInferredParams = new KeyParameter[]{
            kp.apply(Tag.ALGORITHM, KeyParameterValue.algorithm(3)),
            kp.apply(Tag.PURPOSE, KeyParameterValue.keyPurpose(2)),
            kp.apply(Tag.DIGEST, KeyParameterValue.digest(4)),
            kp.apply(Tag.NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
        };
        if (!(sbService.onPreTransact(binderTarget, 3, 0, 10001, 1, Parcel.of(kd.apply("sb-p521-imp-inferred"), null, ecInferredParams, 0, p521Key.getPrivate().getEncoded())) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox PKCS8-inferred P-521 importKey must fall back to Continue");
        }
        if (!(sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-p384"), null, ecParams.apply(384, 2), 0, new byte[32])) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox EC P-384 generateKey must fall back to Continue");
        }
        if (!(sbService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("sb-p521"), null, ecParams.apply(521, 3), 0, new byte[32])) instanceof BinderInterceptor.Continue)) {
            throw new AssertionError("StrongBox EC P-521 generateKey must fall back to Continue");
        }
        if (!(teeService.onPreTransact(binderTarget, 1, 0, 10001, 1, Parcel.of(kd.apply("tee-rsa4096"), null, rsaParams.apply(4096), 0, new byte[32])) instanceof BinderInterceptor.OverrideReply)) {
            throw new AssertionError("TEE RSA-4096 must keep OverrideReply");
        }

        // 4. StrongBox discrete SE latency configuration and measured floors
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
            "PASS 3: StrongBox P-256/RSA-2048 uniform direct RKP (EC signing RSA OK), oversized explicit & inferred imports delegated, keygenLatency=%.2fms signLatency=%.2fms",
            keygenElapsedNs / 1_000_000.0, signElapsedNs / 1_000_000.0));
    }
}
''', encoding='utf-8')

subprocess.run([str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', cp, '-d', str(fixture), str(test)], check=True)
subprocess.run([str(java / 'java.exe'), '-cp', str(fixture) + os.pathsep + cp, 'StrongBoxGeneration'], check=True)
