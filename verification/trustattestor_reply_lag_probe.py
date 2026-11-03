from pathlib import Path
import os, sys
BASE=Path(__file__).resolve().parent
label=sys.argv[1] if len(sys.argv)>1 else 'compat10'
p=BASE/'import_parent_probe.py'
env={'__file__':str(p),'__name__':'reply_lag_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (',1)[0],str(p),'exec'),env)
cert,SHARED,OLDTEST,put=[env[n] for n in ('cert','CORE','TEST','put')]
ROOT=cert.RUN/('reply-lag-'+label);CORE=ROOT/'core';TEST=ROOT/'tests'
CORE.mkdir(parents=True,exist_ok=True);TEST.mkdir(parents=True,exist_ok=True)
ref=BASE.parent/'trustattestor-v15/source/android/dex/src/main/java/com/lingqing/trustattestor'
for n in ('OmkTimingProbes.java','OmkTimingEvidence.java','KeystoreTimingStatistics.java','KeystoreTimingClock.java','SilentProbeEvidence.java'):
 put(TEST,'com/lingqing/trustattestor/'+n,(ref/n).read_text(encoding='utf-8'))
put(TEST,'com/lingqing/trustattestor/Keystore2ProbeAccess.java','''package com.lingqing.trustattestor;
final class Keystore2ProbeAccess {static android.os.IBinder binder(){throw new AssertionError("raw-read probe is outside reply-lag fixture");}}''')
put(CORE,'android/os/Process.java','''package android.os;public class Process {public static int myPid(){return 12345;}}''')
put(CORE,'android/security/keystore/KeyGenParameterSpec.java','''package android.security.keystore;
public class KeyGenParameterSpec implements java.security.spec.AlgorithmParameterSpec {
 public String alias;public byte[] challenge;
 public static class Builder {private final KeyGenParameterSpec s=new KeyGenParameterSpec();
  public Builder(String a,int p){s.alias=a;}public Builder setAlgorithmParameterSpec(java.security.spec.AlgorithmParameterSpec p){return this;}
  public Builder setDigests(String...d){return this;}public Builder setAttestationChallenge(byte[] c){s.challenge=c;return this;}
  public KeyGenParameterSpec build(){return s;}}
}''')
put(TEST,'com/lingqing/trustattestor/ReplyLagProbe.java',r'''package com.lingqing.trustattestor;
import java.security.*;import java.security.cert.Certificate;import java.security.spec.*;import java.util.*;
import java.io.*;import java.util.concurrent.*;import java.util.concurrent.atomic.*;
import android.os.*;import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.security.keystore.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.SecurityLevelInterceptor.Companion.AccessAction;
import org.bouncycastle.asn1.x500.X500Name;import org.bouncycastle.cert.jcajce.*;import org.bouncycastle.operator.jcajce.*;
public class ReplyLagProbe {
 static final int UID=10001;static int passed,failed;static SecurityLevelInterceptor service;static IBinder target;
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)passed++;else failed++;}
 static KeyDescriptor desc(String alias){var d=new KeyDescriptor();d.domain=0;d.nspace=-1;d.alias=alias;return d;}
 static SecurityLevelInterceptor.Info info(String a){var r=SecurityLevelInterceptor.Companion.resolveAuthorizedKey(UID,desc(a),AccessAction.GET_INFO);return r==null?null:r.getInfo();}
 static KeyParameter param(int t,KeyParameterValue v){var p=new KeyParameter();p.tag=t;p.value=v;return p;}
 static KeyMetadata generate(String alias,boolean attested){
  var p=new ArrayList<KeyParameter>(List.of(param(Tag.ALGORITHM,KeyParameterValue.algorithm(3)),param(Tag.KEY_SIZE,KeyParameterValue.integer(256)),param(Tag.EC_CURVE,KeyParameterValue.ecCurve(1)),param(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),param(Tag.PURPOSE,KeyParameterValue.keyPurpose(3)),param(Tag.DIGEST,KeyParameterValue.digest(4)),param(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true))));
  if(attested)p.add(param(Tag.ATTESTATION_CHALLENGE,KeyParameterValue.blob(new byte[32])));
  var r=service.onPreTransact(target,1,0,UID,123,Parcel.of(desc(alias),null,p.toArray(new KeyParameter[0]),0,new byte[32]));
  if(!(r instanceof BinderInterceptor.OverrideReply))throw new IllegalStateException("generation returned "+r);
  var o=((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null);if(!(o instanceof KeyMetadata))throw new IllegalStateException("generation metadata missing: "+o);return (KeyMetadata)o;
 }
 public static final class Generator extends KeyPairGeneratorSpi {
  KeyGenParameterSpec spec;public void initialize(int n,SecureRandom r){throw new UnsupportedOperationException();}
  public void initialize(AlgorithmParameterSpec s,SecureRandom r){spec=(KeyGenParameterSpec)s;}
  public KeyPair generateKeyPair(){generate(spec.alias,spec.challenge!=null);return info(spec.alias).getKeyPair();}
 }
 public static final class Store extends KeyStoreSpi {
  public void engineLoad(InputStream i,char[] p){}public void engineStore(OutputStream o,char[] p){}
  public boolean engineContainsAlias(String a){return info(a)!=null;}
  public void engineDeleteEntry(String a){SecurityLevelInterceptor.Companion.cleanupKey(UID,a);}
  public Key engineGetKey(String a,char[] p){var i=info(a);return i==null?null:i.getKeyPair().getPrivate();}
  public Certificate[] engineGetCertificateChain(String a){throw new UnsupportedOperationException();}
  public Certificate engineGetCertificate(String a){throw new UnsupportedOperationException();}
  public Date engineGetCreationDate(String a){return null;}public String engineGetCertificateAlias(Certificate c){return null;}
  public Enumeration<String> engineAliases(){return Collections.emptyEnumeration();}public int engineSize(){return 0;}
  public boolean engineIsKeyEntry(String a){return engineContainsAlias(a);}public boolean engineIsCertificateEntry(String a){return false;}
  public void engineSetKeyEntry(String a,Key k,char[] p,Certificate[] c){throw new UnsupportedOperationException();}
  public void engineSetKeyEntry(String a,byte[] k,Certificate[] c){throw new UnsupportedOperationException();}
  public void engineSetCertificateEntry(String a,Certificate c){throw new UnsupportedOperationException();}
 }
 static class FixedRandom extends SecureRandom {public double nextGaussian(){return 0.0;}public double nextDouble(){return 0.5;}}
 static class GateRandom extends FixedRandom {
  final CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
  public double nextGaussian(){entered.countDown();try{if(!release.await(5,TimeUnit.SECONDS))throw new IllegalStateException("fixture gate timeout");}catch(InterruptedException e){Thread.currentThread().interrupt();throw new RuntimeException(e);}return 0.0;}
 }
 static void random(SecureRandom r)throws Exception{
  var c=Class.forName("io.github.beakthoven.TrickyStoreOSS.interceptors.OperationLatency");var instance=c.getField("INSTANCE").get(null);
  var f=c.getDeclaredField("random");f.setAccessible(true);
  var uc=Class.forName("sun.misc.Unsafe");var uf=uc.getDeclaredField("theUnsafe");uf.setAccessible(true);var u=uf.get(null);
  Object base=uc.getMethod("staticFieldBase",java.lang.reflect.Field.class).invoke(u,f);long offset=(long)uc.getMethod("staticFieldOffset",java.lang.reflect.Field.class).invoke(u,f);
  uc.getMethod("putObjectVolatile",Object.class,long.class,Object.class).invoke(u,base,offset,r);
 }
 public static void main(String[] args)throws Exception {
  boolean baseline=args.length>0&&args[0].contains("baseline");
  Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
  var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));var root=g.generateKeyPair();var name=new X500Name("CN=Reply Lag Fixture Root");
  var cert=new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(name,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),name,root.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));
  KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(cert)));
  target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(ReplyLagProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);service=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  var provider=new Provider("AndroidKeyStore","1","host adapter to production service methods"){};
  provider.put("KeyStore.AndroidKeyStore",Store.class.getName());provider.put("KeyPairGenerator.EC",Generator.class.getName());Security.addProvider(provider);
  var gate=new GateRandom();random(gate);var response=new AtomicReference<KeyMetadata>();var failure=new AtomicReference<Throwable>();
  var worker=new Thread(()->{try{response.set(generate("publication-fresh",true));}catch(Throwable e){failure.set(e);}});worker.start();
  check(gate.entered.await(3,TimeUnit.SECONDS),"generation reaches latency boundary");
  boolean early=info("publication-fresh")!=null;check(baseline?early:!early,"fresh key visibility during generation wait: "+early);
  gate.release.countDown();worker.join(3000);check(!worker.isAlive()&&failure.get()==null&&response.get()!=null,"generation returns metadata after wait");
  var original=info("publication-fresh");check(original!=null,"generated key becomes visible on completion");
  byte[] message={1,3,5,7};var sign=Signature.getInstance("SHA256withECDSA");sign.initSign(original.getKeyPair().getPrivate());sign.update(message);var signature=sign.sign();sign.initVerify(original.getKeyPair().getPublic());sign.update(message);check(sign.verify(signature),"published key material supports real signing and verification");
  var replaceGate=new GateRandom();random(replaceGate);var replacement=new Thread(()->generate("publication-fresh",false));replacement.start();check(replaceGate.entered.await(3,TimeUnit.SECONDS),"replacement reaches latency boundary");
  boolean previous=info("publication-fresh")==original;check(baseline?!previous:previous,"previous alias remains visible until replacement commit: "+previous);replaceGate.release.countDown();replacement.join(3000);check(!replacement.isAlive()&&info("publication-fresh")!=original,"replacement commits fresh material and returns");
  SecurityLevelInterceptor.Companion.cleanupKey(UID,"publication-fresh");random(new FixedRandom());
  var result=OmkTimingProbes.runReplyLag();System.out.println(result.debugDetail());
  check(result.status==(baseline?SilentProbeEvidence.Status.UNAVAILABLE:SilentProbeEvidence.Status.VERIFIED),"unmodified TrustAttestor reply-lag run: "+result.status);
  check(SecurityLevelInterceptor.Companion.getKeys().isEmpty(),"original probe cleanup removes all temporary keys");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; unmodified full TrustAttestor reply-lag sampling, production generation/lookup/delete, host JCA/Android adapters; fixed latency randomness for reproducible publication-order measurement");if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,SHARED,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',SHARED,*SHARED.rglob('*.java')],
 [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],
 [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,*TEST.rglob('*.java')]):
 if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'com.lingqing.trustattestor.ReplyLagProbe',label])
(BASE/f'trustattestor-reply-lag-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
