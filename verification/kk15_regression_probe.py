"""KeyStore Killer 1.5 targeted JVM regressions (K cross-UID KEY_ID, D1 delegated ATTEST_KEY, T/D timing) on compat.16 bytecode."""
from pathlib import Path
import os
import subprocess
import time

base = Path(__file__).resolve().parent
repo = Path(os.environ.get('TSOSS_REPO_ROOT', str(base.parent)))
build = Path(os.environ.get('TSOSS_BUILD_OUT', str(repo / 'verification/out-kk15')))
verify_root = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(build)))
jvm_probes_base = Path(os.environ.get('TSOSS_JVM_PROBES_BASE', str(base)))
fixture = verify_root / ('kk15-regression-' + str(time.time_ns()))
fixture.mkdir(parents=True, exist_ok=True)
java = Path(r'C:\Users\PS\Documents\Playground\XHS_Downloader_Android\jdk-21\jdk-21.0.12.1+1\bin')
cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
libraries = [next((cache / 'org.jetbrains.kotlin/kotlin-stdlib/2.2.10').rglob('*.jar'))]
libraries += [next((cache / f'org.bouncycastle/{a}/1.86').rglob('*.jar')) for a in ('bcprov-jdk18on', 'bcpkix-jdk18on', 'bcutil-jdk18on')]

stub_srcs = fixture / 'stub-srcs'
stub_classes = fixture / 'stub-classes'
stub_classes.mkdir(parents=True, exist_ok=True)

stub_files = {
    'android/os/Binder.java': '''package android.os;
public class Binder { public Binder(){} protected boolean onTransact(int c, Parcel d, Parcel r, int f){ return false; } }
''',
    'android/os/Parcel.java': '''package android.os;
import java.util.*;
public final class Parcel {
 private final ArrayList<Object> values = new ArrayList<>();
 private int pos;
 private RuntimeException pendingException;
 public static Parcel of(Object... v){ Parcel p = obtain(); Collections.addAll(p.values, v); return p; }
 public static Parcel obtain(){ return new Parcel(); }
 public void enforceInterface(String s){}
 @SuppressWarnings("unchecked") public <T> T readTypedObject(Parcelable.Creator<T> c){ return (T) values.get(pos++); }
 @SuppressWarnings("unchecked") public <T> T[] createTypedArray(Parcelable.Creator<T> c){ return (T[]) values.get(pos++); }
 public int readInt(){ return (Integer) values.get(pos++); }
 public boolean readBoolean(){ return (Boolean) values.get(pos++); }
 public String readString(){ return (String) values.get(pos++); }
 public byte[] createByteArray(){ return (byte[]) values.get(pos++); }
 public void writeInt(int v){ values.add(v); }
 public void writeBoolean(boolean v){ values.add(v); }
 public void writeString(String s){ values.add(s); }
 public void writeByteArray(byte[] b){ values.add(b); }
 public void readException(){ if (pendingException != null) throw pendingException; }
 public void writeNoException(){ pendingException = null; }
 public <T extends Parcelable> void writeTypedObject(T o, int flags){ values.add(o); }
 public void writeException(Exception e){ pendingException = (e instanceof RuntimeException) ? (RuntimeException) e : new RuntimeException(e); }
 public int dataAvail(){ return (values.size() - pos) * 32; }
 public int dataSize(){ return values.size() * 32; }
 public void setDataPosition(int p){ pos = p; }
 public void recycle(){}
 public byte[] marshall(){ return new byte[]{1}; }
}
''',
    'android/system/keystore2/IKeystoreService.java': '''package android.system.keystore2;
import android.os.IBinder;
import android.os.RemoteException;
public interface IKeystoreService {
 String DESCRIPTOR = "android.system.keystore2.IKeystoreService";
 IKeystoreSecurityLevel getSecurityLevel(int securityLevel) throws RemoteException;
 void deleteKey(KeyDescriptor key) throws RemoteException;
 class Stub {
  public static final int TRANSACTION_getKeyEntry = 1;
  public static final int TRANSACTION_deleteKey = 2;
  public static final int TRANSACTION_updateSubcomponent = 3;
  public static final int TRANSACTION_listEntries = 4;
  public static final int TRANSACTION_listEntriesBatched = 5;
  public static final int TRANSACTION_getNumberOfEntries = 6;
  public static final int TRANSACTION_grant = 7;
  public static final int TRANSACTION_ungrant = 8;
  public static IKeystoreService asInterface(IBinder b){ return null; }
 }
}
''',
    'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java': '''package io.github.beakthoven.TrickyStoreOSS.config;
import java.util.*;
public final class PkgConfig {
 public static final PkgConfig INSTANCE = new PkgConfig();
 public static final Set<Integer> generateUids = new HashSet<>();
 public static final Set<Integer> hackUids = new HashSet<>();
 public static final Set<Integer> googleUids = new HashSet<>();
 private final android.content.pm.IPackageManager pm = (android.content.pm.IPackageManager) java.lang.reflect.Proxy.newProxyInstance(
  PkgConfig.class.getClassLoader(), new Class[]{android.content.pm.IPackageManager.class}, (p, m, a) -> {
   if (m.getName().equals("getPackagesForUid")) return new String[]{"com.wu.kk"};
   if (m.getName().equals("getPackageInfo")) return new android.content.pm.PackageInfo();
   return null;
  });
 public android.content.pm.IPackageManager getPm(){ return pm; }
 public boolean needGenerate(int uid){ return generateUids.contains(uid); }
 public boolean needHack(int uid){ return hackUids.contains(uid); }
 public boolean skipStrongBoxIntermediate(int uid){ return googleUids.contains(uid); }
 public boolean hasPermissionForUid(int uid, String perm){ return false; }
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
 public byte[] packageSigningIdentityFingerprint(android.content.pm.IPackageManager pm, int uid){ return new byte[32]; }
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
    jvm_probes_base / 'jvm-probes/core',
    jvm_probes_base / 'jvm-probes/memory-store',
    verify_root / 'luna-certificate-contract/tests',
    build / 'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes',
    build / 'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar',
    r'C:\Users\PS\Documents\Playground\XHS_Downloader_Android\android-sdk\platforms\android-37.0\android.jar',
    *libraries,
]))

subprocess.run([
    str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', base_cp,
    '-d', str(stub_classes), *map(str, stub_srcs.rglob('*.java')),
], check=True)
cp = str(stub_classes) + os.pathsep + base_cp

test = fixture / 'Kk15Regression.java'
test.write_text(r'''import java.io.ByteArrayInputStream;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import javax.security.auth.x500.X500Principal;
import android.hardware.security.keymint.*;
import android.os.*;
import android.system.keystore2.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.SecurityLevelInterceptor.Companion.AccessAction;

public class Kk15Regression {
    static int passed = 0;
    static int failed = 0;
    static IBinder target;

    static void check(boolean cond, String name) {
        System.out.println((cond ? "PASS " : "FAIL ") + name);
        if (cond) passed++; else failed++;
    }

    static KeyDescriptor kdApp(String alias) {
        KeyDescriptor d = new KeyDescriptor();
        d.domain = Domain.APP;
        d.nspace = -1L;
        d.alias = alias;
        return d;
    }

    static KeyDescriptor kdId(long nspace) {
        KeyDescriptor d = new KeyDescriptor();
        d.domain = Domain.KEY_ID;
        d.nspace = nspace;
        d.alias = null;
        return d;
    }

    static KeyDescriptor kdGrant(long grantId) {
        KeyDescriptor d = new KeyDescriptor();
        d.domain = Domain.GRANT;
        d.nspace = grantId;
        d.alias = null;
        return d;
    }

    static KeyParameter kp(int tag, KeyParameterValue v) {
        KeyParameter p = new KeyParameter();
        p.tag = tag;
        p.value = v;
        return p;
    }

    static KeyParameter[] ecParams(byte[] challenge) {
        List<KeyParameter> list = new ArrayList<>();
        list.add(kp(Tag.ALGORITHM, KeyParameterValue.algorithm(Algorithm.EC)));
        list.add(kp(Tag.EC_CURVE, KeyParameterValue.ecCurve(1)));
        list.add(kp(Tag.KEY_SIZE, KeyParameterValue.integer(256)));
        list.add(kp(Tag.PURPOSE, KeyParameterValue.keyPurpose(KeyPurpose.SIGN)));
        list.add(kp(Tag.DIGEST, KeyParameterValue.digest(4)));
        list.add(kp(Tag.NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)));
        if (challenge != null) {
            list.add(kp(Tag.ATTESTATION_CHALLENGE, KeyParameterValue.blob(challenge)));
        }
        return list.toArray(new KeyParameter[0]);
    }

    static X509Certificate certFromBytes(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    }

    static X509Certificate selfCert(KeyPair kp, String cn, boolean ca) throws Exception {
        X500Name name = new X500Name("CN=" + cn);
        var b = new JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, new Date(1_700_000_000_000L), new Date(2_000_000_000_000L), name, kp.getPublic()
        );
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate()))
        );
    }

    static X509Certificate signedLeaf(KeyPair child, KeyPair issuer, String childCn, String issuerCn) throws Exception {
        var b = new JcaX509v3CertificateBuilder(
            new X500Name("CN=" + issuerCn), BigInteger.valueOf(2),
            new Date(1_700_000_000_000L), new Date(2_000_000_000_000L),
            new X500Name("CN=" + childCn), child.getPublic()
        );
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.getPrivate()))
        );
    }

    static X509Certificate signedLeafWithAttestationFrom(
            X509Certificate template, KeyPair child, KeyPair issuer, String childCn, String issuerCn) throws Exception {
        var holder = new org.bouncycastle.cert.X509CertificateHolder(template.getEncoded());
        var b = new JcaX509v3CertificateBuilder(
            new X500Name("CN=" + issuerCn), BigInteger.valueOf(3),
            new Date(1_700_000_000_000L), new Date(2_000_000_000_000L),
            new X500Name("CN=" + childCn), child.getPublic()
        );
        var ext = holder.getExtension(new org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"));
        if (ext != null) b.addExtension(ext);
        return new JcaX509CertificateConverter().getCertificate(
            b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.getPrivate()))
        );
    }

    static KeyEntryResponse readKeyEntryReply(BinderInterceptor.Result r) {
        if (!(r instanceof BinderInterceptor.OverrideReply)) return null;
        return ((BinderInterceptor.OverrideReply) r).getReply().readTypedObject(KeyEntryResponse.CREATOR);
    }

    static KeyMetadata readMetadataReply(BinderInterceptor.Result r) {
        if (!(r instanceof BinderInterceptor.OverrideReply)) return null;
        return ((BinderInterceptor.OverrideReply) r).getReply().readTypedObject(KeyMetadata.CREATOR);
    }

    static KeyDescriptor readDescriptorReply(BinderInterceptor.Result r) {
        if (!(r instanceof BinderInterceptor.OverrideReply)) return null;
        return ((BinderInterceptor.OverrideReply) r).getReply().readTypedObject(KeyDescriptor.CREATOR);
    }

    static double median(List<Double> vals) {
        List<Double> sorted = new ArrayList<>(vals);
        Collections.sort(sorted);
        int n = sorted.size();
        return (n % 2 == 1) ? sorted.get(n / 2) : (sorted.get(n / 2 - 1) + sorted.get(n / 2)) / 2.0;
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        target = (IBinder) Proxy.newProxyInstance(Kk15Regression.class.getClassLoader(), new Class[]{IBinder.class}, (p, m, a) -> {
            if ("equals".equals(m.getName())) return a != null && a.length == 1 && p == a[0];
            if ("hashCode".equals(m.getName())) return System.identityHashCode(p);
            if ("toString".equals(m.getName())) return "MockBinder";
            return null;
        });

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair rootKp = ecGen.generateKeyPair();
        X509Certificate rootCert = selfCert(rootKp, "KK15 Root Box", true);
        KeyBoxUtils.boxes.put("EC", new CertificateGen.KeyBox(rootKp, List.of(rootCert)));

        IKeystoreSecurityLevel dummySecLevel = new IKeystoreSecurityLevel(){};
        SecurityLevelInterceptor secTee = new SecurityLevelInterceptor(dummySecLevel, SecurityLevel.TRUSTED_ENVIRONMENT);
        Keystore2Interceptor ks2 = Keystore2Interceptor.INSTANCE;
        var ksField = BaseKeystoreInterceptor.class.getDeclaredField("keystore");
        ksField.setAccessible(true);
        ksField.set(ks2, target);
        var state = SecurityLevelInterceptor.Companion;

        // =========================================================================
        // PART 1: Cross-UID GRANT -> KEY_ID (Issue K) on both SW-generated and HW-patched keys
        // =========================================================================
        int ownerUid = 10300;
        int svcUid = 10301;
        int outsiderUid = 10302;
        PkgConfig.generateUids.add(ownerUid);

        KeyMetadata swMeta = readMetadataReply(
            secTee.onPreTransact(target, 1, 0, ownerUid, 1, Parcel.of(kdApp("kk-sw-grant"), null, ecParams(new byte[]{1, 2, 3}), 0, new byte[0]))
        );
        check(swMeta != null && swMeta.key != null && swMeta.key.nspace != 0L, "K1a: owner generated SW key with nonzero nspace");
        long swNspace = swMeta.key.nspace;

        BinderInterceptor.Result grantRes = ks2.onPreTransact(
            target, IKeystoreService.Stub.TRANSACTION_grant, 0, ownerUid, 1,
            Parcel.of(kdApp("kk-sw-grant"), svcUid, KeyPermission.GET_INFO | KeyPermission.USE)
        );
        KeyDescriptor grantDesc = readDescriptorReply(grantRes);
        check(grantDesc != null && grantDesc.domain == Domain.GRANT, "K1b: owner granted key to Svc UID and got Domain.GRANT");

        KeyEntryResponse svcViaGrant = readKeyEntryReply(
            ks2.onPreTransact(target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, svcUid, 2, Parcel.of(kdGrant(grantDesc.nspace)))
        );
        check(svcViaGrant != null && svcViaGrant.metadata != null && svcViaGrant.metadata.key.nspace == swNspace,
              "K1c: Svc reads metadata via GRANT and learns owner KEY_ID nspace");

        KeyEntryResponse svcViaKeyId = readKeyEntryReply(
            ks2.onPreTransact(target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, svcUid, 2, Parcel.of(kdId(swNspace)))
        );
        check(svcViaKeyId != null && svcViaKeyId.metadata != null && Arrays.equals(svcViaKeyId.metadata.certificate, swMeta.certificate),
              "K1d: Svc reads identical leaf certificate via Domain.KEY_ID across UIDs");

        var delPerm = state.resolveAuthorizedKey(svcUid, kdId(swNspace), AccessAction.DELETE);
        check(delPerm != null && !delPerm.getAllowed(), "K1e: cross-UID KEY_ID enforces grant bitmask (DELETE denied)");

        var outsiderPerm = state.resolveAuthorizedKey(outsiderUid, kdId(swNspace), AccessAction.GET_INFO);
        check(outsiderPerm == null, "K1f: ungranted third-party UID still blocked on KEY_ID");

        KeyParameter[] signParams = new KeyParameter[]{
            kp(Tag.PURPOSE, KeyParameterValue.keyPurpose(KeyPurpose.SIGN)),
            kp(Tag.DIGEST, KeyParameterValue.digest(4)),
        };
        BinderInterceptor.Result opRes = secTee.onPreTransact(
            target, 2, 0, svcUid, 2, Parcel.of(kdId(swNspace), signParams, false)
        );
        IKeystoreOperation svcOp = (opRes instanceof BinderInterceptor.OverrideReply)
            ? ((CreateOperationResponse) ((BinderInterceptor.OverrideReply) opRes).getReply().readTypedObject(CreateOperationResponse.CREATOR)).iOperation
            : null;
        boolean svcSigned = false;
        if (svcOp != null) {
            byte[] payload = new byte[]{9, 8, 7, 6};
            byte[] sig = svcOp.finish(payload, null);
            Signature ver = Signature.getInstance("SHA256withECDSA");
            ver.initVerify(certFromBytes(swMeta.certificate).getPublicKey());
            ver.update(payload);
            svcSigned = ver.verify(sig);
        }
        check(svcSigned, "K1g: Svc creates operation and signs via Domain.KEY_ID with owner's key material");

        ks2.onPreTransact(
            target, IKeystoreService.Stub.TRANSACTION_ungrant, 0, ownerUid, 1,
            Parcel.of(kdApp("kk-sw-grant"), svcUid)
        );
        check(state.resolveAuthorizedKey(svcUid, kdId(swNspace), AccessAction.GET_INFO) == null,
              "K1h: ungrant revokes cross-UID KEY_ID access immediately");

        // Build genuine attested hardware certificates using temporary HW KeyBox so 1.3.6.1.4.1.11129.2.1.17 extension is present
        KeyPair hwRootKp = ecGen.generateKeyPair();
        X509Certificate hwRoot = selfCert(hwRootKp, "LegacyHwCA", true);
        KeyBoxUtils.boxes.put("EC", new CertificateGen.KeyBox(hwRootKp, List.of(hwRoot)));
        var hwGenLegacy = CertificateGen.INSTANCE.generateKeyPair(
            10305, kdApp("tmp-hw-legacy"), null, new CertificateGen.KeyGenParameters(ecParams(new byte[]{10, 20})), SecurityLevel.TRUSTED_ENVIRONMENT
        );
        X509Certificate hwLeaf = (X509Certificate) hwGenLegacy.getSecond().get(0);

        var hwGenNormal = CertificateGen.INSTANCE.generateKeyPair(
            10310, kdApp("tmp-hw-normal"), null, new CertificateGen.KeyGenParameters(ecParams(new byte[]{4, 5})), SecurityLevel.TRUSTED_ENVIRONMENT
        );
        X509Certificate normalHwLeaf = (X509Certificate) hwGenNormal.getSecond().get(0);

        KeyPair attestKp = ecGen.generateKeyPair();
        X509Certificate hwAttestParentCert = selfCert(attestKp, "DelegatedParent", true);
        KeyPair childKp = ecGen.generateKeyPair();
        X509Certificate hwChildSignedByAttest = signedLeafWithAttestationFrom(hwLeaf, childKp, attestKp, "DelegatedChild", "DelegatedParent");

        // Switch active module KeyBox to KK15 Root Box for patching
        KeyBoxUtils.boxes.put("EC", new CertificateGen.KeyBox(rootKp, List.of(rootCert)));

        // Legacy HW key path: pre-existing HW key read via Keystore2Interceptor.onPostTransact populates keysByNspace
        int hwOwnerUid = 10305;
        PkgConfig.hackUids.add(hwOwnerUid);
        KeyEntryResponse legacyReply = new KeyEntryResponse();
        legacyReply.metadata = new KeyMetadata();
        legacyReply.metadata.key = kdId(888999L);
        legacyReply.metadata.keySecurityLevel = SecurityLevel.TRUSTED_ENVIRONMENT;
        legacyReply.metadata.certificate = hwLeaf.getEncoded();
        legacyReply.metadata.certificateChain = hwRoot.getEncoded();
        legacyReply.metadata.authorizations = new Authorization[0];
        Parcel legacyReplyParcel = Parcel.obtain();
        legacyReplyParcel.writeNoException();
        legacyReplyParcel.writeTypedObject(legacyReply, 0);
        BinderInterceptor.Result legacyPost = ks2.onPostTransact(
            target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, hwOwnerUid, 1,
            Parcel.of(kdApp("kk-legacy-hw")), legacyReplyParcel, 0
        );
        KeyEntryResponse patchedLegacy = readKeyEntryReply(legacyPost);
        check(patchedLegacy != null && state.getKeysByNspace().get(888999L) != null,
              "K2a: Keystore2Interceptor.onPostTransact registers legacy HW key nspace in keysByNspace");

        Parcel grantReplyParcel = Parcel.obtain();
        grantReplyParcel.writeNoException();
        grantReplyParcel.writeTypedObject(kdGrant(555666L), 0);
        ks2.onPostTransact(
            target, IKeystoreService.Stub.TRANSACTION_grant, 0, hwOwnerUid, 1,
            Parcel.of(kdApp("kk-legacy-hw"), svcUid, KeyPermission.GET_INFO), grantReplyParcel, 0
        );
        KeyEntryResponse svcLegacyKeyId = readKeyEntryReply(
            ks2.onPreTransact(target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, svcUid, 2, Parcel.of(kdId(888999L)))
        );
        check(svcLegacyKeyId != null && Arrays.equals(svcLegacyKeyId.metadata.certificate, patchedLegacy.metadata.certificate),
              "K2b: Svc receives identical patched certificate for HW key via Domain.KEY_ID");

        // =========================================================================
        // PART 2: Delegated ATTEST_KEY child preserved across LEAF_HACK (Issue D / D1)
        // =========================================================================
        int hackUid = 10310;
        PkgConfig.hackUids.add(hackUid);

        KeyMetadata normalHwMeta = new KeyMetadata();
        normalHwMeta.key = kdId(991001L);
        normalHwMeta.keySecurityLevel = SecurityLevel.TRUSTED_ENVIRONMENT;
        normalHwMeta.certificate = normalHwLeaf.getEncoded();
        normalHwMeta.certificateChain = hwRoot.getEncoded();
        normalHwMeta.authorizations = new Authorization[0];
        Parcel normalPostReply = Parcel.obtain();
        normalPostReply.writeNoException();
        normalPostReply.writeTypedObject(normalHwMeta, 0);
        KeyMetadata normalPatched = readMetadataReply(secTee.onPostTransact(
            target, 1, 0, hackUid, 1,
            Parcel.of(kdApp("normal-leaf"), null, ecParams(new byte[]{4, 5}), 0, new byte[0]),
            normalPostReply, 0
        ));
        boolean normalResignedByBox = false;
        if (normalPatched != null) {
            try { certFromBytes(normalPatched.certificate).verify(rootKp.getPublic()); normalResignedByBox = true; } catch (Exception ignored) {}
        }
        check(normalResignedByBox, "D1a-control: non-delegated hardware key still patched with keybox root");

        KeyMetadata dlgHwMeta = new KeyMetadata();
        dlgHwMeta.key = kdId(991002L);
        dlgHwMeta.keySecurityLevel = SecurityLevel.TRUSTED_ENVIRONMENT;
        dlgHwMeta.certificate = hwChildSignedByAttest.getEncoded();
        dlgHwMeta.certificateChain = hwAttestParentCert.getEncoded();
        dlgHwMeta.authorizations = new Authorization[0];
        Parcel dlgPostReply = Parcel.obtain();
        dlgPostReply.writeNoException();
        dlgPostReply.writeTypedObject(dlgHwMeta, 0);

        KeyMetadata dlgOutMeta = readMetadataReply(secTee.onPostTransact(
            target, 1, 0, hackUid, 1,
            Parcel.of(kdApp("dlg-leaf"), kdApp("dlg-attest"), ecParams(new byte[]{6, 7}), 0, new byte[0]),
            dlgPostReply, 0
        ));
        boolean verifiesParent = false;
        boolean failsKeybox = true;
        if (dlgOutMeta != null) {
            X509Certificate c0 = certFromBytes(dlgOutMeta.certificate);
            try { c0.verify(attestKp.getPublic()); verifiesParent = true; } catch (Exception ignored) {}
            try { c0.verify(rootKp.getPublic()); failsKeybox = false; } catch (Exception ignored) {}
        }
        check(verifiesParent && failsKeybox, "D1b: delegated child cert preserves ATTEST_KEY signature instead of keybox overwrite");
        check(state.shouldSkipLeafHackFor(hackUid, kdApp("dlg-leaf")), "D1c: skipLeafHacks registered for delegated child");

        KeyEntryResponse cachedDlgGet = readKeyEntryReply(
            ks2.onPreTransact(target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, hackUid, 1, Parcel.of(kdApp("dlg-leaf")))
        );
        boolean cachedVerifies = false;
        if (cachedDlgGet != null) {
            try { certFromBytes(cachedDlgGet.metadata.certificate).verify(attestKp.getPublic()); cachedVerifies = true; } catch (Exception ignored) {}
        }
        check(cachedVerifies, "D1d: getKeyEntry cache hit serves intact delegated child cert");

        state.invalidatePatchedResponses();
        BinderInterceptor.Result uncachedPre = ks2.onPreTransact(
            target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, hackUid, 1, Parcel.of(kdApp("dlg-leaf"))
        );
        check(uncachedPre instanceof BinderInterceptor.Continue, "D1e: after cache drop, getKeyEntry pre-hook returns Continue");

        KeyEntryResponse rawHwEntry = new KeyEntryResponse();
        rawHwEntry.metadata = dlgHwMeta;
        Parcel rawHwEntryParcel = Parcel.obtain();
        rawHwEntryParcel.writeNoException();
        rawHwEntryParcel.writeTypedObject(rawHwEntry, 0);
        BinderInterceptor.Result uncachedPost = ks2.onPostTransact(
            target, IKeystoreService.Stub.TRANSACTION_getKeyEntry, 0, hackUid, 1,
            Parcel.of(kdApp("dlg-leaf")), rawHwEntryParcel, 0
        );
        check(uncachedPost instanceof BinderInterceptor.Skip,
              "D1f: getKeyEntry post-hook skips re-signing when skipLeafHacks is set");

        // =========================================================================
        // PART 3: Challenge vs unchallenged latency separation & jitter removal (Issue T / D)
        // =========================================================================
        int timingUid = 10320;
        PkgConfig.generateUids.add(timingUid);

        // Warm up calibration + JIT once
        secTee.onPreTransact(target, 1, 0, timingUid, 1, Parcel.of(kdApp("warm-p"), null, ecParams(null), 0, new byte[0]));
        secTee.onPreTransact(target, 1, 0, timingUid, 1, Parcel.of(kdApp("warm-a"), null, ecParams(new byte[]{1}), 0, new byte[0]));

        List<Double> plainTimes = new ArrayList<>();
        List<Double> attTimes = new ArrayList<>();
        List<Double> dAtts = new ArrayList<>();
        List<Double> ratios = new ArrayList<>();
        int nonPositiveDAtt = 0;

        for (int r = 0; r < 12; r++) {
            long t0 = System.nanoTime();
            KeyMetadata mp = readMetadataReply(secTee.onPreTransact(
                target, 1, 0, timingUid, 1, Parcel.of(kdApp("t-plain-" + r), null, ecParams(null), 0, new byte[0])
            ));
            double pMs = (System.nanoTime() - t0) / 1_000_000.0;

            long t1 = System.nanoTime();
            KeyMetadata ma = readMetadataReply(secTee.onPreTransact(
                target, 1, 0, timingUid, 1, Parcel.of(kdApp("t-att-" + r), null, ecParams(new byte[]{(byte) r, 42}), 0, new byte[0])
            ));
            double aMs = (System.nanoTime() - t1) / 1_000_000.0;

            if (mp == null || ma == null) throw new AssertionError("Timing gen returned null on round " + r);
            double dAtt = aMs - pMs;
            if (dAtt <= 0.0) nonPositiveDAtt++;
            plainTimes.add(pMs);
            attTimes.add(aMs);
            dAtts.add(dAtt);
            ratios.add(aMs / pMs);
        }
        double medPlain = median(plainTimes);
        double medAtt = median(attTimes);
        double medDAtt = median(dAtts);
        double medRatio = medAtt / medPlain;
        double ratioSpread = (Collections.max(ratios) - Collections.min(ratios)) / median(ratios);
        System.out.println(String.format(Locale.US,
            "TIMING plainMed=%.2fms attMed=%.2fms dAttMed=%.2fms nonPos=%d/12 att/plain=%.2f ratioMaxMin/Med=%.2f",
            medPlain, medAtt, medDAtt, nonPositiveDAtt, medRatio, ratioSpread));

        check(nonPositiveDAtt == 0, "T1a: 0/12 rounds had dAtt <= 0");
        check(medPlain >= 6.5, "T1b: plain EC generation median >= 6.5ms (avoids bare-binder trap & <=4.8ms triv flag)");
        check(medDAtt >= 18.0, "T1c: dAtt median >= 18.0ms (clears 15-18ms grey band)");
        check(medRatio > 1.3, "T1d: att/plain ratio > 1.3");
        check(ratioSpread <= 2.5, "T1e: (max-min)/median <= 2.5");

        List<Double> beginTimes = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            long t0 = System.nanoTime();
            OperationLatency.INSTANCE.after(OperationLatency.Kind.BEGIN);
            beginTimes.add((System.nanoTime() - t0) / 1_000_000.0);
        }
        double beginMin = Collections.min(beginTimes);
        double beginMax = Collections.max(beginTimes);
        System.out.println(String.format(Locale.US,
            "BEGIN_STATS min=%.2fms med=%.2fms max=%.2fms min/max=%.3f",
            beginMin, median(beginTimes), beginMax, beginMin / beginMax));
        check(beginMin / beginMax > 0.25, "D2: OperationLatency BEGIN min/max > 0.25 (eliminates <=0.2 ratio spike)");

        System.out.println("RESULT passed=" + passed + " failed=" + failed + "; production SecurityLevelInterceptor, Keystore2Interceptor, OperationLatency bytecode on host JVM stand-ins");
        if (failed != 0) System.exit(1);
    }
}
''', encoding='utf-8', newline='\n')

env = os.environ.copy()
env['JAVA_TOOL_OPTIONS'] = '-Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8'

subprocess.run([
    str(java / 'javac.exe'), '-encoding', 'UTF-8', '-cp', cp,
    '-d', str(fixture), str(test),
], check=True, env=env)

run_res = subprocess.run([
    str(java / 'java.exe'), '-cp', str(fixture) + os.pathsep + cp, 'Kk15Regression',
], capture_output=True, text=True, encoding='utf-8', check=False, env=env)
print(run_res.stdout)
if run_res.stderr:
    print("STDERR:", run_res.stderr)

log_path = fixture / 'kk15-regression.log'
log_path.write_text(run_res.stdout + ("\nSTDERR:\n" + run_res.stderr if run_res.stderr else ""), encoding='utf-8')
raise SystemExit(run_res.returncode)
