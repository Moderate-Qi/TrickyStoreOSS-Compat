from pathlib import Path
import os,sys

BASE=Path(__file__).resolve().parent
p=BASE/'import_parent_probe.py'
env={'__file__':str(p),'__name__':'generation_coverage_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (',1)[0],str(p),'exec'),env)
cert,CORE,TEST,put=[env[n] for n in ('cert','CORE','TEST','put')]
put(TEST,'GenerationCoverageProbe.java',r'''
import java.util.*;import java.security.*;import java.security.cert.*;import java.security.spec.*;import java.math.BigInteger;import javax.crypto.*;
import org.bouncycastle.asn1.x500.X500Name;import org.bouncycastle.cert.jcajce.*;import org.bouncycastle.operator.jcajce.*;import org.bouncycastle.jce.provider.BouncyCastleProvider;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.config.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public class GenerationCoverageProbe {
 static int passed,failed;
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)passed++;else failed++;}
 static KeyParameter p(int t,KeyParameterValue v){return ImportParentProbe.p(t,v);}
 static KeyParameter[] ps(int algorithm,int purpose,boolean digest){var a=new ArrayList<KeyParameter>();a.add(p(Tag.ALGORITHM,KeyParameterValue.algorithm(algorithm)));a.add(p(Tag.PURPOSE,KeyParameterValue.keyPurpose(purpose)));a.add(p(Tag.KEY_SIZE,KeyParameterValue.integer(algorithm==3?256:2048)));a.add(p(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true)));if(algorithm==3)a.add(p(Tag.EC_CURVE,KeyParameterValue.ecCurve(1)));else{a.add(p(Tag.RSA_PUBLIC_EXPONENT,KeyParameterValue.longInteger(65537)));a.add(p(Tag.PADDING,KeyParameterValue.paddingMode(4)));}if(digest)a.add(p(Tag.DIGEST,KeyParameterValue.digest(4)));return a.toArray(new KeyParameter[0]);}
 static Object reply(BinderInterceptor.Result r){return r instanceof BinderInterceptor.OverrideReply?((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null):null;}
 static KeyMetadata generate(SecurityLevelInterceptor s,IBinder target,String alias,KeyParameter[] params){var r=s.onPreTransact(target,1,0,10001,1,Parcel.of(ImportParentProbe.key(alias),null,params,0,new byte[32]));var o=reply(r);return o instanceof KeyMetadata?(KeyMetadata)o:null;}
 static IKeystoreOperation operation(SecurityLevelInterceptor s,IBinder t,String alias,int purpose,boolean digest){var a=new ArrayList<KeyParameter>();a.add(p(Tag.PURPOSE,KeyParameterValue.keyPurpose(purpose)));if(digest)a.add(p(Tag.DIGEST,KeyParameterValue.digest(4)));else a.add(p(Tag.PADDING,KeyParameterValue.paddingMode(4)));var o=reply(s.onPreTransact(t,2,0,10001,1,Parcel.of(ImportParentProbe.key(alias),a.toArray(new KeyParameter[0]),false)));if(!(o instanceof CreateOperationResponse))throw new AssertionError("operation response "+o);return ((CreateOperationResponse)o).iOperation;}
 static void crypto(SecurityLevelInterceptor s,IBinder t,String alias,KeyMetadata m,int alg)throws Exception{
  byte[] msg={2,3,5,7,11};var c=ImportParentProbe.cert(m.certificate);
  if(alg==3){var signed=operation(s,t,alias,2,true).finish(msg,null);var verify=Signature.getInstance("SHA256withECDSA");verify.initVerify(c.getPublicKey());verify.update(msg);check(verify.verify(signed),alias+" performs actual EC signing");}
  else{var cipher=Cipher.getInstance("RSA/ECB/PKCS1Padding");cipher.init(Cipher.ENCRYPT_MODE,c.getPublicKey());check(Arrays.equals(msg,operation(s,t,alias,1,false).finish(cipher.doFinal(msg),null)),alias+" performs RSA decryption without a digest authorization");}
 }
 public static void main(String[] args)throws Exception{
  Security.addProvider(new BouncyCastleProvider());var root=ImportParentProbe.pair("EC","secp256r1");var rn=new X500Name("CN=Generation Coverage Fixture Root");
  var rc=new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(rn,BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rc)));
  IBinder target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(GenerationCoverageProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);var s=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  var ec=generate(s,target,"plain-ec",ps(3,2,true));check(ec!=null,"! mode owns an unchallenged EC signing key");
  if(ec!=null){var c=ImportParentProbe.cert(ec.certificate);c.verify(c.getPublicKey());check(c.getExtensionValue(ImportParentProbe.OID)==null&&ec.certificateChain==null,"unattested EC has one self-signed certificate and no attestation extension");crypto(s,target,"plain-ec",ec,3);}
  var rsa=generate(s,target,"plain-rsa",ps(1,1,false));check(rsa!=null,"! mode owns an unchallenged RSA decrypt key");
  if(rsa!=null){var c=ImportParentProbe.cert(rsa.certificate);check(c.getSignature().length==0&&c.getExtensionValue(ImportParentProbe.OID)==null,"non-signing RSA certificate has empty signature and no attestation extension");check(c.getKeyUsage()!=null&&c.getKeyUsage()[2]&&c.getKeyUsage()[3],"RSA decrypt certificate carries keyEncipherment and dataEncipherment");crypto(s,target,"plain-rsa",rsa,1);}
  for(int alg:new int[]{3,1}){String alias="ordinary-import-"+alg;var pair=ImportParentProbe.pair(alg==3?"EC":"RSA","secp256r1");var params=ps(alg,alg==3?2:1,alg==3);var r=reply(s.onPreTransact(target,3,0,10001,1,ImportParentProbe.req(alias,params,pair.getPrivate().getEncoded())));var m=r instanceof KeyMetadata?(KeyMetadata)r:null;check(m!=null,"! mode owns ordinary no-auth asymmetric import "+alg);if(m!=null){check(ImportParentProbe.origin(m)==2&&Arrays.equals(ImportParentProbe.cert(m.certificate).getPublicKey().getEncoded(),pair.getPublic().getEncoded()),alias+" retains imported origin and exact public key");crypto(s,target,alias,m,alg);}}
  var verifyParams=new CertificateGen.KeyGenParameters(ps(3,3,true));var v=CertificateGen.INSTANCE.generateKeyPair(10001,ImportParentProbe.key("verify-only"),null,verifyParams,1);var vc=(X509Certificate)v.getSecond().get(0);check(vc.getSignature().length==0&&vc.getKeyUsage()!=null&&vc.getKeyUsage()[0],"VERIFY-only certificate has empty signature and digitalSignature usage");
  var decryptParams=new CertificateGen.KeyGenParameters(ps(1,1,false));var d=CertificateGen.INSTANCE.generateKeyPair(10001,ImportParentProbe.key("decrypt-only"),null,decryptParams,1);var dc=(X509Certificate)d.getSecond().get(0);check(dc.getSignature().length==0&&dc.getKeyUsage()!=null&&dc.getKeyUsage()[2]&&dc.getKeyUsage()[3],"direct RSA non-signing certificate matches AOSP signature and usage shape");
  if(args.length>0){
   var agree=generate(s,target,"plain-agreement",ps(3,6,false));check(agree!=null&&ImportParentProbe.cert(agree.certificate).getSignature().length==0,"ordinary ECDH key has an unsigned certificate");
   if(agree!=null){var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));var peer=g.generateKeyPair();var ja=KeyAgreement.getInstance("ECDH");ja.init(peer.getPrivate());ja.doPhase(ImportParentProbe.cert(agree.certificate).getPublicKey(),true);var r=(CreateOperationResponse)reply(s.onPreTransact(target,2,0,10001,1,Parcel.of(ImportParentProbe.key("plain-agreement"),new KeyParameter[]{p(Tag.PURPOSE,KeyParameterValue.keyPurpose(6))},false)));check(Arrays.equals(ja.generateSecret(),r.iOperation.finish(peer.getPublic().getEncoded(),null)),"plain ECDH operation derives the actual matching shared secret");}
   var pair=ImportParentProbe.pair("RSA","secp256r1");var oaep=new ArrayList<KeyParameter>();for(var a:ps(1,1,true))if(a.tag!=Tag.PADDING)oaep.add(a);oaep.add(p(Tag.PADDING,KeyParameterValue.paddingMode(2)));oaep.add(p(Tag.RSA_OAEP_MGF_DIGEST,KeyParameterValue.digest(4)));
   var om=ImportParentProbe.metadata(s.onPreTransact(target,3,0,10001,1,ImportParentProbe.req("oaep-import",oaep.toArray(new KeyParameter[0]),pair.getPrivate().getEncoded())));check(om!=null,"ordinary RSA-OAEP import with explicit MGF digest is owned by ! mode");
   if(om!=null){byte[] msg={13,17,19};var c=Cipher.getInstance("RSA/ECB/OAEPPadding");c.init(Cipher.ENCRYPT_MODE,pair.getPublic(),new javax.crypto.spec.OAEPParameterSpec("SHA-256","MGF1",MGF1ParameterSpec.SHA256,javax.crypto.spec.PSource.PSpecified.DEFAULT));var r=(CreateOperationResponse)reply(s.onPreTransact(target,2,0,10001,1,Parcel.of(ImportParentProbe.key("oaep-import"),new KeyParameter[]{p(Tag.PURPOSE,KeyParameterValue.keyPurpose(1)),p(Tag.PADDING,KeyParameterValue.paddingMode(2)),p(Tag.DIGEST,KeyParameterValue.digest(4)),p(Tag.RSA_OAEP_MGF_DIGEST,KeyParameterValue.digest(4))},false)));check(Arrays.equals(msg,r.iOperation.finish(c.doFinal(msg),null)),"imported RSA-OAEP SHA256/MGF256 performs actual decryption");}
  }
  check(s.onPreTransact(target,1,0,10001,1,Parcel.of(ImportParentProbe.key("hardware-wrap"),null,ps(1,5,false),0,new byte[32])) instanceof BinderInterceptor.Continue,"secure wrapped-import parent retains hardware path");
  PkgConfig.target=false;check(s.onPreTransact(target,1,0,10001,1,Parcel.of(ImportParentProbe.key("outside"),null,ps(3,2,true),0,new byte[32])) instanceof BinderInterceptor.Skip,"non-target plain generation retains hardware path");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; generation-mode production routing, certificates and actual crypto with host Android stand-ins, not Luna runtime");if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,TEST/'ImportParentProbe.java',TEST/'GenerationCoverageProbe.java']):
    if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'GenerationCoverageProbe',*sys.argv[2:]])
label=sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'generation-coverage-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
