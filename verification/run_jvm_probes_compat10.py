from pathlib import Path
import subprocess, os, json

BASE=Path(__file__).resolve().parent
RUN=Path('C:/1_generation_temp_50_runs/tee-ta-20261101')
ROOT=Path('C:/1_generation_temp_50_runs/tee-ta-20261101/jvm-probes-compat10')
CORE=ROOT/'core'; DISK=ROOT/'memory-store'; TEST=ROOT/'tests'
for p in (CORE,DISK,TEST): p.mkdir(parents=True,exist_ok=True)
JAVA=Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/jdk-21/jdk-21.0.12.1+1/bin')
ANDROID=Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/android-sdk/platforms/android-37.0/android.jar')
CLASSES=RUN/'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes'
STUB=RUN/'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar'
CACHE=Path('C:/Users/PS/.gradle/caches/modules-2/files-2.1')
LIBS=[next((CACHE/'org.jetbrains.kotlin/kotlin-stdlib/2.2.10').rglob('*.jar'))]
for artifact in ('bcprov-jdk18on','bcpkix-jdk18on','bcutil-jdk18on'):
    LIBS.append(next((CACHE/'org.bouncycastle'/artifact/'1.86').rglob('*.jar')))
CP=os.pathsep.join(map(str,[CLASSES,STUB,ANDROID,*LIBS]))

def put(root,name,text):
    p=root/name; p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding='utf-8',newline='\n');return p

put(CORE,'android/os/ServiceSpecificException.java','''package android.os;
public class ServiceSpecificException extends RuntimeException {
 public final int errorCode;
 public ServiceSpecificException(int c){this(c,"");}
 public ServiceSpecificException(int c,String s){super(s);errorCode=c;}
}''')
put(CORE,'android/os/Parcel.java','''package android.os;
public final class Parcel {
 public static Parcel obtain(){return new Parcel();}
 public <T extends Parcelable> void writeTypedObject(T x,int flags){}
 public byte[] marshall(){return new byte[]{1};}
 public void recycle(){}
}''')
union=['package android.hardware.security.keymint; public final class KeyParameterValue { private String kind; private Object value; private static KeyParameterValue of(String k,Object v){KeyParameterValue p=new KeyParameterValue();p.kind=k;p.value=v;return p;} private Object read(String k){if(!k.equals(kind))throw new IllegalStateException("union tag");return value;}']
for name,typ,box in [('algorithm','int','Integer'),('blockMode','int','Integer'),('paddingMode','int','Integer'),('digest','int','Integer'),('ecCurve','int','Integer'),('origin','int','Integer'),('keyPurpose','int','Integer'),('hardwareAuthenticatorType','int','Integer'),('integer','int','Integer'),('longInteger','long','Long'),('dateTime','long','Long'),('boolValue','boolean','Boolean'),('blob','byte[]','byte[]')]:
    union.append(f'public static KeyParameterValue {name}({typ} v){{return of("{name}",v);}} public {typ} get{name[0].upper()+name[1:]}(){{return ({box})read("{name}");}}')
union.append('}')
put(CORE,'android/hardware/security/keymint/KeyParameterValue.java','\n'.join(union))
put(CORE,'android/system/keystore2/IKeystoreOperation.java','''package android.system.keystore2;
public interface IKeystoreOperation {
 byte[] update(byte[] x); void updateAad(byte[] x); byte[] finish(byte[] x,byte[] signature); void abort();
 abstract class Stub implements IKeystoreOperation {}
}''')
put(CORE,'android/system/keystore2/IKeystoreSecurityLevel.java','''package android.system.keystore2;
public interface IKeystoreSecurityLevel {
 String DESCRIPTOR="android.system.keystore2.IKeystoreSecurityLevel";
 abstract class Stub {
  public static final int TRANSACTION_generateKey=1,TRANSACTION_createOperation=2,TRANSACTION_importKey=3;
 }
}''')
put(CORE,'io/github/beakthoven/TrickyStoreOSS/AndroidUtils.java','''package io.github.beakthoven.TrickyStoreOSS;
public final class AndroidUtils {
 public static final AndroidUtils INSTANCE=new AndroidUtils();
 public Integer patchLevelOverride(int uid){return null;}
 public Integer vendorPatchLevelOverride(int uid){return null;}
 public Integer bootPatchLevelOverride(int uid){return null;}
}''')
put(CORE,'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java','''package io.github.beakthoven.TrickyStoreOSS.config;
public final class PkgConfig {
 public static final PkgConfig INSTANCE=new PkgConfig();
 public android.content.pm.IPackageManager getPm(){return null;}
 public boolean skipStrongBoxIntermediate(int uid){return false;}
}''')
put(DISK,'io/github/beakthoven/TrickyStoreOSS/PersistenceManager.java','''package io.github.beakthoven.TrickyStoreOSS;
public final class PersistenceManager {
 public static final PersistenceManager INSTANCE=new PersistenceManager();
 public static boolean succeeds=true; public static int retired=0;
 public static final class UseState {
  public UseState(Integer a,Integer b,String c){}
 }
 public boolean saveKey(int u,String a,int l,boolean s,long n,int d,java.security.KeyPair k,
 javax.crypto.SecretKey sk,java.util.List<? extends java.security.cert.Certificate> c,byte[] m,
 CertificateGen.KeyGenParameters p,UseState state,byte[] identity){return succeeds;}
 public boolean deleteKey(int uid,String alias){retired++;return succeeds;}
}''')
put(TEST,'SevenProbes.java','''
import java.util.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.security.auth.x500.X500Principal;
import android.hardware.security.keymint.*;
import android.system.keystore2.*;
import android.security.keymaster.KeymasterDefs;
import android.os.ServiceSpecificException;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
import org.bouncycastle.asn1.*;
public class SevenProbes {
 static int groups=0;
 static void ok(boolean b,String s){if(!b)throw new AssertionError(s);}
 static void pass(String s){groups++;System.out.println("PASS "+s);}
 static KeyParameter param(int tag,KeyParameterValue v){KeyParameter p=new KeyParameter();p.tag=tag;p.value=v;return p;}
 static KeyGenParameters ec(int digest){KeyGenParameters p=new KeyGenParameters();p.setAlgorithm(Algorithm.EC);p.setKeySize(256);p.setPurpose(new ArrayList<>(List.of(KeyPurpose.SIGN)));p.setDigest(new ArrayList<>(List.of(digest)));return p;}
 static OpRequest sign(int digest){return OpRequest.Companion.parse(new KeyParameter[]{param(Tag.PURPOSE,KeyParameterValue.keyPurpose(KeyPurpose.SIGN)),param(Tag.DIGEST,KeyParameterValue.digest(digest))});}
 static SoftwareOperationBinder operation(KeyPair pair,KeyGenParameters p,OpRequest r){return SoftwareOperationBinder.Companion.create(new SecurityLevelInterceptor.Info(pair,null,new KeyEntryResponse(),p),r,null);}
 interface Throwing {void run() throws Exception;}
 static void error(int expected,Throwing r)throws Exception{try{r.run();throw new AssertionError("expected error "+expected);}catch(ServiceSpecificException e){ok(e.errorCode==expected,"wrong error "+e.errorCode);}}
 public static void main(String[] args)throws Exception {
  // b: exercise the production metadata RootOfTrust patch; full import IPC remains a device test.
  byte[] root=new DERSequence(new ASN1Encodable[]{new DEROctetString(new byte[]{1}),ASN1Boolean.FALSE,new ASN1Enumerated(2),new DEROctetString(new byte[]{2})}).getEncoded();
  Authorization auth=new Authorization();auth.securityLevel=1;auth.keyParameter=param(Tag.ROOT_OF_TRUST,KeyParameterValue.blob(root));
  Authorization out=CertificateHack.INSTANCE.patchAuthorizations(new Authorization[]{auth},10001)[0];
  ASN1Sequence seq=ASN1Sequence.getInstance(out.keyParameter.value.getBlob());
  ok(ASN1Boolean.getInstance(seq.getObjectAt(1)).isTrue(),"lock state");
  ok(ASN1Enumerated.getInstance(seq.getObjectAt(2)).getValue().intValue()==0,"boot state");
  ok(Arrays.equals(ASN1OctetString.getInstance(seq.getObjectAt(3)).getOctets(),new byte[]{2}),"preserve hash");pass("b metadata RootOfTrust consistency helper");
  // h: real JCA ECDSA, including data split across update and finish.
  KeyPairGenerator kpg=KeyPairGenerator.getInstance("EC");kpg.initialize(new ECGenParameterSpec("secp256r1"));KeyPair kp=kpg.generateKeyPair();
  KeyGenParameters raw=ec(0);ok(SoftwareOperationBinderKt.authorizeOperation(raw,sign(0))==null,"NONE authorized");
  byte[] data=new byte[128];new SecureRandom().nextBytes(data);
  for(int split:new int[]{0,16,47,127}){SoftwareOperationBinder op=operation(kp,raw,sign(0));op.update(Arrays.copyOf(data,split));byte[] sig=op.finish(Arrays.copyOfRange(data,split,128),null);Signature v=Signature.getInstance("NONEwithECDSA");v.initVerify(kp.getPublic());v.update(Arrays.copyOf(data,32));ok(v.verify(sig),"leftmost curve-order truncation");}
  pass("h raw ECDSA 128-byte input and split-stream truncation");
  // i: real RSA encryption/decryption and structured length errors.
  KeyPairGenerator rsa=KeyPairGenerator.getInstance("RSA");rsa.initialize(2048);KeyPair rp=rsa.generateKeyPair();
  KeyGenParameters p=new KeyGenParameters();p.setAlgorithm(Algorithm.RSA);p.setPurpose(new ArrayList<>(List.of(KeyPurpose.DECRYPT)));p.setPadding(new ArrayList<>(List.of(4)));p.setDigest(new ArrayList<>(List.of(4)));
  OpRequest decrypt=OpRequest.Companion.parse(new KeyParameter[]{param(Tag.PURPOSE,KeyParameterValue.keyPurpose(KeyPurpose.DECRYPT)),param(Tag.PADDING,KeyParameterValue.paddingMode(4))});
  Cipher cipher=Cipher.getInstance("RSA/ECB/PKCS1Padding");cipher.init(Cipher.ENCRYPT_MODE,rp.getPublic());byte[] message={1,3,5,7};
  ok(Arrays.equals(message,operation(rp,p,decrypt).finish(cipher.doFinal(message),null)),"RSA valid control");
  error(-21,()->operation(rp,p,decrypt).finish(new byte[257],null));
  error(-21,()->operation(rp,p,decrypt).finish(new byte[255],null));
  SoftwareOperationBinder stream=operation(rp,p,decrypt);stream.update(new byte[180]);error(-21,()->stream.finish(new byte[80],null));
  pass("i valid RSA and oversized/short/streamed ciphertext errors");
  // j: actual request parser and authorization, including both duplicate orders.
  byte[] binding={1,2,3,4},wrong={4,3,2,1};KeyGenParameters bound=ec(4);bound.setApplicationId(binding);
  for(byte[] value:new byte[][]{binding,wrong}){OpRequest r=OpRequest.Companion.parse(new KeyParameter[]{param(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),param(Tag.DIGEST,KeyParameterValue.digest(4)),param(Tag.APPLICATION_ID,KeyParameterValue.blob(value))});ok(Objects.equals(SoftwareOperationBinderKt.authorizeOperation(bound,r),value==binding?null:-33),"binding match");}
  ok(SoftwareOperationBinderKt.authorizeOperation(bound,sign(4))==-33,"missing binding");
  for(boolean reverse:new boolean[]{false,true}){OpRequest r=OpRequest.Companion.parse(new KeyParameter[]{param(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),param(Tag.DIGEST,KeyParameterValue.digest(4)),param(Tag.APPLICATION_ID,KeyParameterValue.blob(reverse?wrong:binding)),param(Tag.APPLICATION_ID,KeyParameterValue.blob(reverse?binding:wrong))});ok(SoftwareOperationBinderKt.authorizeOperation(bound,r)==-33,"duplicates rejected");}
  pass("j correct/missing/wrong/duplicate application binding");
  // V: generation uses the same production validation for challenged and unchallenged keys.
  KeyGenParameters mixed=ec(4);mixed.getPurpose().add(KeyPurpose.ATTEST_KEY);ok(SoftwareOperationBinderKt.validateGenerationPurposes(mixed)==-3,"mixed purpose");mixed.setPurpose(new ArrayList<>(List.of(KeyPurpose.ATTEST_KEY)));ok(SoftwareOperationBinderKt.validateGenerationPurposes(mixed)==null,"attestation parent control");pass("V exclusive ATTEST_KEY policy");
  // ab: original Subject DER passes through the production parser.
  byte[] subject=new X500Principal("CN=U52 Subject Fidelity,O=Rkp Audit,C=CN").getEncoded();KeyGenParameters parsed=new KeyGenParameters(new KeyParameter[]{param(Tag.CERTIFICATE_SUBJECT,KeyParameterValue.blob(subject))});ok(Arrays.equals(subject,parsed.getCertificateSubject().getEncoded()),"subject DER round-trip");pass("ab explicit Subject DER fidelity");
  // g: actual production counter/retirement flow; persistence and Parcel are host stand-ins.
  var state=SecurityLevelInterceptor.Companion;var key=new SecurityLevelInterceptor.Key(10001,"usage");KeyGenParameters counted=ec(4);counted.setUsageCountLimit(2);
  KeyEntryResponse response=new KeyEntryResponse();response.metadata=new KeyMetadata();response.metadata.key=new KeyDescriptor();response.metadata.key.nspace=123;
  Authorization limit=new Authorization();limit.securityLevel=0;limit.keyParameter=param(Tag.USAGE_COUNT_LIMIT,KeyParameterValue.integer(2));response.metadata.authorizations=new Authorization[]{limit};
  state.getKeys().put(key,new SecurityLevelInterceptor.Info(kp,null,response,counted));state.getUsageRemaining().put(key,2);state.getKeysByNspace().put(123L,key);
  state.consumeUsage(key,counted);ok(state.getUsageRemaining().get(key)==1,"2 to 1");ok(response.metadata.authorizations[0].keyParameter.value.getInteger()==1,"metadata updated");
  PersistenceManager.succeeds=false;error(4,()->state.consumeUsage(key,counted));ok(state.getUsageRemaining().get(key)==1,"failed persistence restores counter");ok(response.metadata.authorizations[0].keyParameter.value.getInteger()==1,"failed persistence restores metadata");
  PersistenceManager.succeeds=true;state.consumeUsage(key,counted);ok(!state.getKeys().containsKey(key)&&!state.getKeysByNspace().containsKey(123L),"retired alias and key ID");ok(PersistenceManager.retired==1,"one retirement");pass("g 2-to-1 count, persistence failure rollback, exhausted key retirement");
  KeyGenParameters replacement=ec(4);replacement.setUsageCountLimit(2);state.getKeys().put(key,new SecurityLevelInterceptor.Info(kp,null,response,replacement));state.getUsageRemaining().put(key,2);state.consumeUsage(key,counted);ok(state.getUsageRemaining().get(key)==2&&PersistenceManager.retired==1,"old operation preserves replacement counter and key");
  System.out.println("PASS replacement-key usage isolation");
  System.out.println("GROUPS="+groups+"; device IPC/hardware tests pending");
 }
}''')

def run(args,log):
    env=os.environ.copy()
    env['JAVA_TOOL_OPTIONS']='-Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8 -Duser.language=en -Duser.country=US'
    r=subprocess.run([str(x) for x in args],capture_output=True,timeout=120,env=env)
    (ROOT/(log+'.stdout.bin')).write_bytes(r.stdout)
    (ROOT/(log+'.stderr.bin')).write_bytes(r.stderr)
    text=r.stdout.decode('utf-8')+r.stderr.decode('utf-8')
    (ROOT/log).write_text(text,encoding='utf-8')
    print(text)
    if r.returncode:raise SystemExit(r.returncode)

run([JAVA/'javac.exe','-encoding','UTF-8','-cp',CP,'-d',CORE,*CORE.rglob('*.java')],'compile-core.log')
run([JAVA/'javac.exe','-encoding','UTF-8','-cp',str(CORE)+os.pathsep+CP,'-d',DISK,*DISK.rglob('*.java')],'compile-store.log')
FULL=os.pathsep.join([str(DISK),str(CORE),CP])
run([JAVA/'javac.exe','-encoding','UTF-8','-cp',FULL,'-d',TEST,*TEST.rglob('*.java')],'compile-tests.log')
run([JAVA/'java.exe','-cp',str(TEST)+os.pathsep+FULL,'SevenProbes'],'run.log')
