from pathlib import Path
import importlib
import os
import sys

BASE = Path(__file__).resolve().parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import luna_certificate_contract as cert

build_out = os.environ.get('TSOSS_BUILD_OUT')
if build_out:
    cert.RUN = Path(build_out)
    cert.CLASSES = cert.RUN / 'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes'
    cert.STUB = cert.RUN / 'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar'
    cert.CP = os.pathsep.join(map(str, [cert.CLASSES, cert.STUB, cert.ANDROID, *cert.LIBS]))

verify_root = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(cert.RUN / 'tee9-usage-limit-probe')))
STORE = verify_root / 'memory-store'
STORE.mkdir(parents=True, exist_ok=True)
if not any(cert.CORE.rglob('*.class')):
    setup_code = (BASE / 'luna_certificate_contract.py').read_text(encoding='utf-8').split('\nput(TEST,', 1)[0]
    exec(compile(setup_code, str(BASE / 'luna_certificate_contract.py'), 'exec'), {'__file__': str(BASE / 'luna_certificate_contract.py')})
    subprocess_mod = __import__('subprocess')
    cert.run([cert.JAVA / 'javac.exe', '-encoding', 'UTF-8', '-cp', os.pathsep.join(map(str, [cert.CORE, cert.CP])), '-d', cert.CORE, *cert.CORE.rglob('*.java')])

p = BASE / 'import_parent_probe.py'
env = {'__file__': str(p), '__name__': 'tee9_usage_limit_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (', 1)[0], str(p), 'exec'), env)
CORE, TEST, put = [env[n] for n in ('CORE', 'TEST', 'put')]

put(STORE, 'io/github/beakthoven/TrickyStoreOSS/PersistenceManager.java', r'''package io.github.beakthoven.TrickyStoreOSS;
import java.security.KeyPair;import java.security.cert.Certificate;import java.util.*;import javax.crypto.SecretKey;import kotlin.jvm.functions.Function1;
public final class PersistenceManager {
    public static final PersistenceManager INSTANCE = new PersistenceManager();
    public static final class UseState {
        public final Integer lifetimeRemaining;public final Integer perBootRemaining;public final String bootIdentity;
        public UseState(Integer a,Integer b,String c){lifetimeRemaining=a;perBootRemaining=b;bootIdentity=c;}
        public Integer getLifetimeRemaining(){return lifetimeRemaining;}
        public Integer getPerBootRemaining(){return perBootRemaining;}
        public String getBootIdentity(){return bootIdentity;}
    }
    public static final class PersistedKey {
        public final int uid;public final String alias;public final int securityLevel;public final boolean skipLeafHack;
        public final long nspace;public final int domain;public final KeyPair keyPair;public final SecretKey secretKey;
        public final List<Certificate> chain;public final byte[] metadataBytes;public final CertificateGen.KeyGenParameters params;
        public final UseState useState;public final byte[] ownerIdentityFingerprint;
        public PersistedKey(int u,String a,int l,boolean s,long n,int d,KeyPair kp,SecretKey sk,List<Certificate> c,byte[] m,CertificateGen.KeyGenParameters p,UseState us,byte[] fp){
            uid=u;alias=a;securityLevel=l;skipLeafHack=s;nspace=n;domain=d;keyPair=kp;secretKey=sk;chain=c;metadataBytes=m;params=p;useState=us;ownerIdentityFingerprint=fp;
        }
        public int getUid(){return uid;}public String getAlias(){return alias;}public int getSecurityLevel(){return securityLevel;}
        public boolean getSkipLeafHack(){return skipLeafHack;}public long getNspace(){return nspace;}public int getDomain(){return domain;}
        public KeyPair getKeyPair(){return keyPair;}public SecretKey getSecretKey(){return secretKey;}public List<Certificate> getChain(){return chain;}
        public byte[] getMetadataBytes(){return metadataBytes;}public CertificateGen.KeyGenParameters getParams(){return params;}
        public UseState getUseState(){return useState;}public byte[] getOwnerIdentityFingerprint(){return ownerIdentityFingerprint;}
    }
    public static volatile boolean succeeds = true;
    public static volatile boolean deleteSucceeds = true;
    public static int retired = 0;
    public static final List<PersistedKey> stored = new ArrayList<>();
    private PersistenceManager(){}
    public boolean saveKey(int uid,String alias,int securityLevel,boolean skipLeafHack,long nspace,int domain,KeyPair keyPair,SecretKey secretKey,List<? extends Certificate> chain,byte[] metadataBytes,CertificateGen.KeyGenParameters params,UseState useState,byte[] ownerIdentityFingerprint){
        if(!succeeds) return false;
        synchronized(stored){
            stored.removeIf(k -> k.uid == uid && Objects.equals(k.alias, alias));
            stored.add(new PersistedKey(uid,alias,securityLevel,skipLeafHack,nspace,domain,keyPair,secretKey,chain==null?null:new ArrayList<>(chain),metadataBytes,params,useState,ownerIdentityFingerprint));
        }
        return true;
    }
    public List<PersistedKey> loadAll(Function1<? super Integer, byte[]> resolver){
        synchronized(stored){return new ArrayList<>(stored);}
    }
    public boolean deleteKey(int uid,String alias){
        retired++;
        if(!succeeds || !deleteSucceeds) return false;
        synchronized(stored){stored.removeIf(k -> k.uid == uid && Objects.equals(k.alias, alias));}
        return true;
    }
}''')

put(TEST, 'Tee9UsageLimitProbe.java', r'''
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.Certificate;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import android.hardware.security.keymint.*;
import android.os.*;
import android.security.keymaster.KeymasterDefs;
import android.system.keystore2.*;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.config.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;

public class Tee9UsageLimitProbe {
    static int passed = 0, failed = 0;
    static IBinder target;
    static SecurityLevelInterceptor service;

    interface Call { void run() throws Exception; }

    static void check(boolean cond, String label) {
        System.out.println((cond ? "PASS " : "FAIL ") + label);
        if (cond) passed++; else failed++;
    }

    static KeyParameter p(int tag, KeyParameterValue val) {
        return ImportParentProbe.p(tag, val);
    }

    static Object reply(BinderInterceptor.Result r) {
        return r instanceof BinderInterceptor.OverrideReply
            ? ((BinderInterceptor.OverrideReply) r).getReply().readTypedObject(null)
            : null;
    }

    static int errCode(Call c) {
        try {
            c.run();
            return 0;
        } catch (ServiceSpecificException e) {
            return e.errorCode;
        } catch (Exception e) {
            System.out.println("  UNEXPECTED EX: " + e);
            return 1000000;
        }
    }

    static KeyParameter[] tee9Params(int usageLimit) {
        long now = System.currentTimeMillis();
        return new KeyParameter[] {
            p(Tag.ALGORITHM, KeyParameterValue.algorithm(3)),
            p(Tag.KEY_SIZE, KeyParameterValue.integer(256)),
            p(Tag.EC_CURVE, KeyParameterValue.ecCurve(1)),
            p(Tag.PURPOSE, KeyParameterValue.keyPurpose(2)),
            p(Tag.DIGEST, KeyParameterValue.digest(4)),
            p(Tag.NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
            p(Tag.ACTIVE_DATETIME, KeyParameterValue.dateTime(now - 60_000L)),
            p(Tag.ORIGINATION_EXPIRE_DATETIME, KeyParameterValue.dateTime(now + 3_600_000L)),
            p(805306773, KeyParameterValue.integer(usageLimit)), // Tag.USAGE_COUNT_LIMIT
        };
    }

    static KeyMetadata generateCountedKey(String alias, int usageLimit) {
        Object o = reply(service.onPreTransact(
            target, 1, 0, 10001, 1,
            Parcel.of(ImportParentProbe.key(alias), null, tee9Params(usageLimit), 0, new byte[32])
        ));
        if (!(o instanceof KeyMetadata)) throw new AssertionError("generateKey failed: " + o);
        return (KeyMetadata) o;
    }

    static IKeystoreOperation beginSign(String alias) {
        var ps = new KeyParameter[] {
            p(Tag.PURPOSE, KeyParameterValue.keyPurpose(2)),
            p(Tag.DIGEST, KeyParameterValue.digest(4)),
        };
        Object o = reply(service.onPreTransact(
            target, 2, 0, 10001, 1,
            Parcel.of(ImportParentProbe.key(alias), ps, false)
        ));
        if (!(o instanceof CreateOperationResponse)) throw new AssertionError("createOperation failed: " + o);
        return ((CreateOperationResponse) o).iOperation;
    }

    static boolean verifySig(KeyMetadata meta, byte[] msg, byte[] sig) throws Exception {
        if (sig == null || sig.length == 0) return false;
        var v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(ImportParentProbe.cert(meta.certificate).getPublicKey());
        v.update(msg);
        return v.verify(sig);
    }

    static boolean opClosed(IKeystoreOperation op) {
        return errCode(() -> op.update(new byte[]{1})) == KeymasterDefs.KM_ERROR_INVALID_OPERATION_HANDLE
            && errCode(() -> op.finish(new byte[]{1}, null)) == KeymasterDefs.KM_ERROR_INVALID_OPERATION_HANDLE
            && errCode(op::abort) == KeymasterDefs.KM_ERROR_INVALID_OPERATION_HANDLE;
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        target = (IBinder) java.lang.reflect.Proxy.newProxyInstance(
            Tee9UsageLimitProbe.class.getClassLoader(),
            new Class[] { IBinder.class },
            (p, m, a) -> null
        );
        service = new SecurityLevelInterceptor(new IKeystoreSecurityLevel() {}, 1);

        var root = ImportParentProbe.pair("EC", "secp256r1");
        var rn = new org.bouncycastle.asn1.x500.X500Name("CN=TEE9 Fixture Root");
        var rc = new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(
            new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                rn, java.math.BigInteger.ONE, new Date(0), new Date(253402300799000L), rn, root.getPublic()
            ).build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate()))
        );
        KeyBoxUtils.boxes.put("EC", new CertificateGen.KeyBox(root, List.of(rc)));

        byte[] msg = "spring-4.6.3-tee9-message".getBytes(StandardCharsets.UTF_8);

        // 1. Exact Chunqiu 4.6.3 TEE-Spoofing(9) flow: USAGE_COUNT_LIMIT=1, open op1 & op2, finish op1 then op2.
        String a1 = "tee9-limit1";
        KeyMetadata m1 = generateCountedKey(a1, 1);
        var op1 = beginSign(a1);
        var op2 = beginSign(a1);
        byte[] sig1 = op1.finish(msg, null);
        check(verifySig(m1, msg, sig1), "1a USAGE_COUNT_LIMIT=1 first pre-opened op finishes with valid ECDSA signature");
        var k1 = new SecurityLevelInterceptor.Key(10001, a1);
        check(!SecurityLevelInterceptor.Companion.getKeys().containsKey(k1), "1b exhausted key retired from active map after op1");
        int op2Err = errCode(() -> op2.finish(msg, null));
        check(op2Err == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "1c second pre-opened op2.finish fails with KM_ERROR_KEY_MAX_OPS_EXCEEDED (-56), got " + op2Err);
        check(opClosed(op2), "1d rejected op2 handle is closed (-28 on follow-up calls)");

        // 2. USAGE_COUNT_LIMIT=2 with three pre-opened operations.
        String a2 = "tee9-limit2";
        KeyMetadata m2 = generateCountedKey(a2, 2);
        var t2_1 = beginSign(a2);
        var t2_2 = beginSign(a2);
        var t2_3 = beginSign(a2);
        check(verifySig(m2, msg, t2_1.finish(msg, null)), "2a USAGE_COUNT_LIMIT=2 op1 succeeds");
        check(verifySig(m2, msg, t2_2.finish(msg, null)), "2b USAGE_COUNT_LIMIT=2 op2 succeeds and retires key");
        check(!SecurityLevelInterceptor.Companion.getKeys().containsKey(new SecurityLevelInterceptor.Key(10001, a2)), "2c key retired after 2 uses");
        check(errCode(() -> t2_3.finish(msg, null)) == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "2d third pre-opened op3 rejects with -56");

        // 3. Concurrent race on USAGE_COUNT_LIMIT=1 across 10 rounds.
        ExecutorService pool = Executors.newFixedThreadPool(2);
        boolean raceOk = true;
        for (int round = 0; round < 10; round++) {
            String ar = "tee9-race-" + round;
            KeyMetadata mr = generateCountedKey(ar, 1);
            var r1 = beginSign(ar);
            var r2 = beginSign(ar);
            CountDownLatch ready = new CountDownLatch(2);
            CountDownLatch go = new CountDownLatch(1);
            AtomicInteger okCount = new AtomicInteger();
            AtomicInteger maxOpsCount = new AtomicInteger();
            Callable<Void> task1 = () -> {
                ready.countDown(); go.await();
                try {
                    byte[] s = r1.finish(msg, null);
                    if (verifySig(mr, msg, s)) okCount.incrementAndGet();
                } catch (ServiceSpecificException e) {
                    if (e.errorCode == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED) maxOpsCount.incrementAndGet();
                }
                return null;
            };
            Callable<Void> task2 = () -> {
                ready.countDown(); go.await();
                try {
                    byte[] s = r2.finish(msg, null);
                    if (verifySig(mr, msg, s)) okCount.incrementAndGet();
                } catch (ServiceSpecificException e) {
                    if (e.errorCode == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED) maxOpsCount.incrementAndGet();
                }
                return null;
            };
            Future<Void> f1 = pool.submit(task1);
            Future<Void> f2 = pool.submit(task2);
            ready.await();
            go.countDown();
            f1.get(); f2.get();
            if (okCount.get() != 1 || maxOpsCount.get() != 1) {
                raceOk = false;
                System.out.println("  RACE MISMATCH round=" + round + " ok=" + okCount.get() + " maxOps=" + maxOpsCount.get());
            }
        }
        pool.shutdown();
        check(raceOk, "3 concurrent dual-finish race on USAGE_COUNT_LIMIT=1 always yields 1 signature + 1 -56 across 10 rounds");

        // 4a. Retired alias replaced by a fresh key: old pre-opened op must throw -56 without touching replacement.
        String a4 = "tee9-replace-after-retire";
        KeyMetadata m4Old = generateCountedKey(a4, 2);
        var o4_1 = beginSign(a4);
        var o4_2 = beginSign(a4);
        var o4_3 = beginSign(a4);
        check(verifySig(m4Old, msg, o4_1.finish(msg, null)) && verifySig(m4Old, msg, o4_2.finish(msg, null)), "4a-pre old key consumes 2 uses and retires");
        KeyMetadata m4New = generateCountedKey(a4, 2);
        var k4 = new SecurityLevelInterceptor.Key(10001, a4);
        int retiredOldAfterReplace = errCode(() -> o4_3.finish(msg, null));
        check(retiredOldAfterReplace == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "4a old pre-opened op after retire+replace throws -56, got " + retiredOldAfterReplace);
        check(Objects.equals(SecurityLevelInterceptor.Companion.getUsageRemaining().get(k4), 2), "4b replacement key counter untouched (=2)");
        var n4_1 = beginSign(a4);
        var n4_2 = beginSign(a4);
        var n4_3 = beginSign(a4);
        check(verifySig(m4New, msg, n4_1.finish(msg, null)) && verifySig(m4New, msg, n4_2.finish(msg, null)), "4c replacement key completes its own 2 uses");
        check(errCode(() -> n4_3.finish(msg, null)) == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "4d replacement key 3rd op throws -56");

        // 4e. Non-exhausted alias replaced mid-flight: old key finishes its remaining 1 use with old signature, then throws -56 on extra op, never harming replacement.
        String a5 = "tee9-replace-midflight";
        KeyMetadata m5Old = generateCountedKey(a5, 2);
        var m5_1 = beginSign(a5);
        var m5_2 = beginSign(a5);
        var m5_3 = beginSign(a5);
        check(verifySig(m5Old, msg, m5_1.finish(msg, null)), "4e-pre old key consumes 1 of 2 uses");
        KeyMetadata m5New = generateCountedKey(a5, 2);
        var k5 = new SecurityLevelInterceptor.Key(10001, a5);
        check(verifySig(m5Old, msg, m5_2.finish(msg, null)), "4e old key remaining 1 use completes across alias replacement");
        check(Objects.equals(SecurityLevelInterceptor.Companion.getUsageRemaining().get(k5), 2) && SecurityLevelInterceptor.Companion.getKeys().containsKey(k5), "4f replacement key stays intact with counter=2");
        check(errCode(() -> m5_3.finish(msg, null)) == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "4g old key extra pre-opened op3 throws -56 after exhausting own tracked quota");
        check(Objects.equals(SecurityLevelInterceptor.Companion.getUsageRemaining().get(k5), 2) && SecurityLevelInterceptor.Companion.getKeys().containsKey(k5), "4h replacement key still intact after old key throws -56");

        // 5. Persistence failure rollback and loadPersistedKeys reload consistency (including stale 0 cleanup).
        String a6 = "tee9-persist";
        KeyMetadata m6 = generateCountedKey(a6, 1);
        var k6 = new SecurityLevelInterceptor.Key(10001, a6);
        var p6_1 = beginSign(a6);
        var p6_2 = beginSign(a6);
        PersistenceManager.succeeds = false;
        int persistErr = errCode(() -> p6_1.finish(msg, null));
        PersistenceManager.succeeds = true;
        check(persistErr == ResponseCode.SYSTEM_ERROR, "5a persistence write failure throws SYSTEM_ERROR (4), got " + persistErr);
        check(Objects.equals(SecurityLevelInterceptor.Companion.getUsageRemaining().get(k6), 1) && SecurityLevelInterceptor.Companion.getKeys().containsKey(k6), "5b failed persistence leaves counter=1 and key active");

        // Simulate daemon restart while a6 still has lifetime=1 and another stale key has lifetime=0 in storage.
        synchronized (PersistenceManager.stored) {
            var stale = PersistenceManager.stored.stream().filter(s -> s.alias.equals(a6)).findFirst().orElseThrow();
            PersistenceManager.stored.add(new PersistenceManager.PersistedKey(
                10001, "tee9-stale-zero", stale.securityLevel, stale.skipLeafHack, stale.nspace + 999L,
                stale.domain, stale.keyPair, stale.secretKey, stale.chain, stale.metadataBytes,
                stale.params, new PersistenceManager.UseState(0, null, null), stale.ownerIdentityFingerprint
            ));
        }
        SecurityLevelInterceptor.Companion.getKeys().clear();
        SecurityLevelInterceptor.Companion.getUsageRemaining().clear();
        SecurityLevelInterceptor.Companion.getKeysByNspace().clear();
        service.loadPersistedKeys();
        check(!SecurityLevelInterceptor.Companion.getKeys().containsKey(new SecurityLevelInterceptor.Key(10001, "tee9-stale-zero")), "5c stale lifetime=0 key cleaned on loadPersistedKeys");
        check(Objects.equals(SecurityLevelInterceptor.Companion.getUsageRemaining().get(k6), 1), "5d valid lifetime=1 key restored on loadPersistedKeys");
        var p6_afterReload1 = beginSign(a6);
        var p6_afterReload2 = beginSign(a6);
        check(verifySig(m6, msg, p6_afterReload1.finish(msg, null)), "5e restored key completes 1 use after reload");
        check(errCode(() -> p6_afterReload2.finish(msg, null)) == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "5f second pre-opened op on reloaded key throws -56");
        check(errCode(() -> p6_2.finish(msg, null)) == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "5g earlier pre-opened op after persistence rollback throws -56 once key retired");

        // 5h. Retirement deleteKey failure preserves zero remaining budget and blocks op2 instead of resetting.
        String a7 = "tee9-retire-fail";
        generateCountedKey(a7, 1);
        var k7 = new SecurityLevelInterceptor.Key(10001, a7);
        var p7_1 = beginSign(a7);
        var p7_2 = beginSign(a7);
        PersistenceManager.deleteSucceeds = false;
        int retireErr = errCode(() -> p7_1.finish(msg, null));
        PersistenceManager.deleteSucceeds = true;
        check(retireErr == ResponseCode.SYSTEM_ERROR, "5h cleanup failure returns SYSTEM_ERROR (4) without signature, got " + retireErr);
        check(Objects.equals(SecurityLevelInterceptor.Companion.getUsageRemaining().get(k7), 0), "5i cleanup failure keeps remaining usage at 0");
        check(errCode(() -> p7_2.finish(msg, null)) == KeymasterDefs.KM_ERROR_KEY_MAX_OPS_EXCEEDED, "5j second pre-opened op after cleanup failure still rejects with -56");
        // Verify daemon restart after failed cleanup cleans up the persisted zero entry instead of restoring it as active.
        SecurityLevelInterceptor.Companion.getKeys().clear();
        SecurityLevelInterceptor.Companion.getUsageRemaining().clear();
        service.loadPersistedKeys();
        check(!SecurityLevelInterceptor.Companion.getKeys().containsKey(k7), "5k restart after failed cleanup retires persisted zero-remaining key");

        System.out.println("RESULT passed=" + passed + " failed=" + failed + "; production KeyGen/Operation/Persistence with host Android stand-ins");
        if (failed != 0) System.exit(1);
    }
}
''')

core_cp = os.pathsep.join(map(str, [STORE, CORE, cert.CORE, BASE / 'jvm-probes/core', BASE / 'jvm-probes/memory-store', cert.CP]))
for cmd in (
    [cert.JAVA / 'javac.exe', '-encoding', 'UTF-8', '-cp', core_cp, '-d', cert.CORE, *cert.CORE.rglob('*.java')],
    [cert.JAVA / 'javac.exe', '-encoding', 'UTF-8', '-cp', core_cp, '-d', BASE / 'jvm-probes/core', *(BASE / 'jvm-probes/core').rglob('*.java')] if (BASE / 'jvm-probes/core').exists() else None,
    [cert.JAVA / 'javac.exe', '-encoding', 'UTF-8', '-cp', core_cp, '-d', CORE, *CORE.rglob('*.java')],
    [cert.JAVA / 'javac.exe', '-encoding', 'UTF-8', '-cp', core_cp, '-d', STORE, *STORE.rglob('*.java')],
    [cert.JAVA / 'javac.exe', '-encoding', 'UTF-8', '-cp', core_cp, '-d', TEST, TEST / 'ImportParentProbe.java', TEST / 'Tee9UsageLimitProbe.java'],
):
    if cmd is not None and cert.run(cmd).returncode:
        sys.exit(2)

res = cert.run([cert.JAVA / 'java.exe', '-cp', os.pathsep.join(map(str, [TEST, STORE, CORE, cert.CORE, BASE / 'jvm-probes/core', cert.CP])), 'Tee9UsageLimitProbe'])
label = sys.argv[1] if len(sys.argv) > 1 else 'current'
log_dir = Path(os.environ.get('TSOSS_LOG_DIR', str(verify_root)))
log_dir.mkdir(parents=True, exist_ok=True)
(log_dir / f'tee9-usage-limit-{label}.log').write_text(res.stdout.decode('utf-8') + res.stderr.decode('utf-8'), encoding='utf-8')
sys.exit(res.returncode)
