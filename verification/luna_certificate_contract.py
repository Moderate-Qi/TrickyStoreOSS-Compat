from pathlib import Path
import os, subprocess, sys

BASE = Path(__file__).resolve().parent
RUN = Path(os.environ.get('TSOSS_BUILD_OUT', 'C:/1_generation_temp_50_runs/tee-ta-20261101'))
ROOT = Path(os.environ.get('TSOSS_VERIFY_ROOT', str(RUN))) / 'luna-certificate-contract'
CORE = ROOT / 'core'
TEST = ROOT / 'tests'
for p in (CORE, TEST):
    p.mkdir(parents=True, exist_ok=True)
JAVA = Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/jdk-21/jdk-21.0.12.1+1/bin')
ANDROID = Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/android-sdk/platforms/android-37.0/android.jar')
CLASSES = RUN / 'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes'
STUB = RUN / 'stub/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar'
CACHE = Path('C:/Users/PS/.gradle/caches/modules-2/files-2.1')
LIBS = [next((CACHE / 'org.jetbrains.kotlin/kotlin-stdlib/2.2.10').rglob('*.jar'))]
for a in ('bcprov-jdk18on', 'bcpkix-jdk18on', 'bcutil-jdk18on'):
    LIBS.append(next((CACHE / 'org.bouncycastle' / a / '1.86').rglob('*.jar')))
CP = os.pathsep.join(map(str, [CLASSES, STUB, ANDROID, *LIBS]))


def put(root, name, data):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data, encoding='utf-8', newline='\n')


put(CORE, 'io/github/beakthoven/TrickyStoreOSS/AndroidUtils.java', '''package io.github.beakthoven.TrickyStoreOSS;
public final class AndroidUtils {
 public static final AndroidUtils INSTANCE=new AndroidUtils();
 public static final int DO_NOT_REPORT=-1;
 public static final class AttestationVersions {
  public int getAttestation(){return 400;} public int getKeymaster(){return 400;}
 }
 public AttestationVersions attestationVersions(int l){return new AttestationVersions();}
 public byte[] getBootKey(){return new byte[32];} public byte[] getBootHashFromProp(){return new byte[32];}
 public byte[] getModuleHash(){return new byte[32];} public int getOsVersion(){return 160000;}
 public int patchLevel(int u){return 202610;} public int vendorPatchLevelLong(int u){return 20261005;}
 public int bootPatchLevelLong(int u){return 20261005;}
 public Integer patchLevelOverride(int u){return null;} public Integer vendorPatchLevelOverride(int u){return null;}
 public Integer bootPatchLevelOverride(int u){return null;}
}''')
put(CORE, 'io/github/beakthoven/TrickyStoreOSS/KeyBoxUtils.java', '''package io.github.beakthoven.TrickyStoreOSS;
public final class KeyBoxUtils {
 public static final KeyBoxUtils INSTANCE=new KeyBoxUtils();
 public static final java.util.Map<String,CertificateGen.KeyBox> boxes=new java.util.HashMap<>();
 public java.util.Map<String,CertificateGen.KeyBox> getKeyboxes(){return boxes;}
}''')
logger = ['package io.github.beakthoven.TrickyStoreOSS.logging; public final class Logger { public static final Logger INSTANCE=new Logger();']
for method in ('v', 'd', 'i', 'w', 'e'):
    logger.append(f'public void {method}(String m,Throwable t){{if(t!=null)t.printStackTrace();}} public static void {method}$default(Logger l,String m,Throwable t,int mask,Object o){{l.{method}(m,t);}}')
logger.append('}')
put(CORE, 'io/github/beakthoven/TrickyStoreOSS/logging/Logger.java', '\n'.join(logger))
put(CORE, 'android/os/Build.java', '''package android.os; public final class Build { public static final class VERSION { public static final int SDK_INT=36; } }''')
put(CORE, 'android/content/pm/Signature.java', '''package android.content.pm; public final class Signature {public byte[] toByteArray(){return new byte[]{1,2,3};}}''')
put(CORE, 'android/content/pm/SigningInfo.java', '''package android.content.pm; public final class SigningInfo { public Signature[] getSigningCertificateHistory(){return new Signature[]{new Signature()};}}''')
put(CORE, 'android/content/pm/PackageInfo.java', '''package android.content.pm; public final class PackageInfo { public String packageName="contract.fixture"; public SigningInfo signingInfo=new SigningInfo(); public long getLongVersionCode(){return 1;} }''')
put(CORE, 'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java', '''package io.github.beakthoven.TrickyStoreOSS.config;
public final class PkgConfig {
 public static final PkgConfig INSTANCE=new PkgConfig();
 private final android.content.pm.IPackageManager pm=(android.content.pm.IPackageManager)java.lang.reflect.Proxy.newProxyInstance(
  PkgConfig.class.getClassLoader(),new Class[]{android.content.pm.IPackageManager.class},(p,m,a)->{
   if(m.getName().equals("getPackagesForUid"))return new String[]{"contract.fixture"};
   if(m.getName().equals("getPackageInfo"))return new android.content.pm.PackageInfo();
   return null;
  });
 public android.content.pm.IPackageManager getPm(){return pm;}
}''')
put(TEST, 'CertificateContract.java', '''
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import java.io.ByteArrayOutputStream;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import android.hardware.security.keymint.*;
import android.system.keystore2.*;
import io.github.beakthoven.TrickyStoreOSS.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.SecurityLevelInterceptor;
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters;
public class CertificateContract {
 static int passes=0, failures=0;
 static final String OID="1.3.6.1.4.1.11129.2.1.17";
 static void check(boolean ok,String s){System.out.println((ok?"PASS ":"FAIL ")+s);if(ok)passes++;else failures++;}
 static KeyDescriptor descriptor(String a){KeyDescriptor d=new KeyDescriptor();d.domain=0;d.nspace=-1;d.alias=a;return d;}
 static KeyGenParameters params(int purpose,boolean challenged,int digest){KeyGenParameters p=new KeyGenParameters();p.setAlgorithm(3);p.setKeySize(256);p.setEcCurve(1);p.setEcCurveName("secp256r1");p.setPurpose(new ArrayList<>(List.of(purpose)));p.setDigest(new ArrayList<>(List.of(digest)));p.setNoAuthRequired(true);if(challenged)p.setAttestationChallenge(new byte[]{1,4,9});return p;}
 static kotlin.Pair<KeyPair,List<java.security.cert.Certificate>> generate(String alias,KeyDescriptor parent,KeyGenParameters p){return CertificateGen.INSTANCE.generateKeyPair(10001,descriptor(alias),parent,p,1);}
 static void store(String alias,kotlin.Pair<KeyPair,List<java.security.cert.Certificate>> pair,KeyGenParameters p)throws Exception{
  KeyMetadata m=new KeyMetadata();m.keySecurityLevel=1;m.certificate=pair.getSecond().get(0).getEncoded();
  ByteArrayOutputStream b=new ByteArrayOutputStream();for(int i=1;i<pair.getSecond().size();i++)b.write(pair.getSecond().get(i).getEncoded());m.certificateChain=b.size()==0?null:b.toByteArray();
  Authorization a=new Authorization();a.securityLevel=1;a.keyParameter=new KeyParameter();a.keyParameter.tag=Tag.PURPOSE;a.keyParameter.value=KeyParameterValue.keyPurpose(7);m.authorizations=new Authorization[]{a};
  KeyEntryResponse r=new KeyEntryResponse();r.metadata=m;
  SecurityLevelInterceptor.Companion.getKeys().put(new SecurityLevelInterceptor.Key(10001,alias),new SecurityLevelInterceptor.Info(pair.getFirst(),null,r,p));
 }
 public static void main(String[] args)throws Exception{
  Security.addProvider(new BouncyCastleProvider());
  KeyPairGenerator g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));KeyPair root=g.generateKeyPair();
  X500Name name=new X500Name("CN=Contract Fixture Root");
  X509Certificate cert=new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(name,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),name,root.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));
  KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(cert)));
  KeyGenParameters parentParams=params(7,false,4);
  var parent=generate("parent",null,parentParams);if(parent==null)throw new AssertionError("production generation returned null");
  X509Certificate leaf=(X509Certificate)parent.getSecond().get(0);
  check(parent.getSecond().size()==1,"unattested ATTEST_KEY returns exactly one certificate");
  check(leaf.getExtensionValue(OID)==null,"unattested ATTEST_KEY omits attestation extension");
  boolean self=false;try{leaf.verify(parent.getFirst().getPublic());self=leaf.getIssuerX500Principal().equals(leaf.getSubjectX500Principal());}catch(GeneralSecurityException ignored){}
  check(self,"unattested ATTEST_KEY self-signature and issuer");
  check(leaf.getBasicConstraints()>=0 && leaf.getKeyUsage()!=null && leaf.getKeyUsage()[5],"ATTEST_KEY certificate has CA and keyCertSign");
  store("parent",parent,parentParams);
  var child=generate("child",descriptor("parent"),params(2,true,6));
  if(child==null)throw new AssertionError("production child generation returned null");
  X509Certificate childCert=(X509Certificate)child.getSecond().get(0);childCert.verify(parent.getFirst().getPublic());
  check(childCert.getIssuerX500Principal().equals(leaf.getSubjectX500Principal()),"delegated child signed by requested parent");
  check(child.getSecond().size()==parent.getSecond().size()+1 && Arrays.equals(child.getSecond().get(1).getEncoded(),leaf.getEncoded()),"keystore metadata includes designated parent's stored chain");
  check(childCert.getSigAlgName().equalsIgnoreCase("SHA256withECDSA"),"certificate signing digest independent of subject key's SHA512 authorization");
  boolean missing=false;try{generate("missing",descriptor("parent"),params(2,false,4));}catch(android.os.ServiceSpecificException e){missing=e.errorCode==-63;}
  check(missing,"designated attest key without challenge returns -63");
  KeyGenParameters attestedParentParams=params(7,true,4);
  var attestedParent=generate("attested-parent",null,attestedParentParams);store("attested-parent",attestedParent,attestedParentParams);
  var nested=generate("nested",descriptor("attested-parent"),params(7,true,4));
  check(nested.getSecond().size()==attestedParent.getSecond().size()+1,"nested attestation retains complete parent chain");
  X509Certificate nestedCert=(X509Certificate)nested.getSecond().get(0);nestedCert.verify(attestedParent.getFirst().getPublic());
  check(nestedCert.getBasicConstraints()>=0 && nestedCert.getExtensionValue(OID)!=null,"challenged nested ATTEST_KEY keeps CA and attestation extension");
  System.out.println("RESULT passed="+passes+" failed="+failures+"; host certificate contract, not full Luna execution");
  if(failures!=0)System.exit(1);
 }
}''')


def run(args):
    env = os.environ.copy()
    env['JAVA_TOOL_OPTIONS'] = '-Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8'
    r = subprocess.run([str(a) for a in args], capture_output=True, timeout=90, env=env)
    print(r.stdout.decode('utf-8') + r.stderr.decode('utf-8'))
    return r


if __name__ == '__main__':
    if run([JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', CP, '-d', CORE, *CORE.rglob('*.java')]).returncode:
        sys.exit(2)
    old = Path(os.environ.get('TSOSS_JVM_PROBES_BASE', str(BASE)))/'jvm-probes'
    runtime = os.pathsep.join(map(str, [CORE, old/'core', old/'memory-store', CP]))
    if run([JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', TEST, TEST/'CertificateContract.java']).returncode:
        sys.exit(2)
    r = run([JAVA/'java.exe', '-cp', str(TEST)+os.pathsep+runtime, 'CertificateContract'])
    label = sys.argv[1] if len(sys.argv)>1 else 'current'
    (BASE/f'luna-certificate-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'), encoding='utf-8')
    sys.exit(r.returncode)
