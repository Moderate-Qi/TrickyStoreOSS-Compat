from pathlib import Path
import os, sys

BASE = Path(__file__).resolve().parent
p = BASE / 'auth_route_probe.py'
setup = p.read_text(encoding='utf-8').split('for args in (', 1)[0]
env = {'__file__': str(p), '__name__': 'import_parent_setup'}
exec(compile(setup, str(p), 'exec'), env)
cert, CORE, TEST, put = [env[n] for n in ('cert', 'CORE', 'TEST', 'put')]
android = (cert.CORE / 'io/github/beakthoven/TrickyStoreOSS/AndroidUtils.java').read_text(encoding='utf-8')
android = android.replace('public static final int DO_NOT_REPORT=-1;', '''public static final int DO_NOT_REPORT=-1;
 public byte[] packageSigningIdentityFingerprint(android.content.pm.IPackageManager pm,int uid,int user){return new byte[32];}
 public static byte[] packageSigningIdentityFingerprint$default(AndroidUtils self,android.content.pm.IPackageManager pm,int uid,int user,int mask,Object unused){return self.packageSigningIdentityFingerprint(pm,uid,user);}
''')
put(CORE, 'io/github/beakthoven/TrickyStoreOSS/AndroidUtils.java', android)
put(TEST, 'ImportParentProbe.java', r'''
import java.security.*;import java.security.cert.*;import java.security.spec.*;import java.util.*;
import java.math.BigInteger;
import org.bouncycastle.asn1.*;import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.*;import org.bouncycastle.cert.jcajce.*;import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.config.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public final class ImportParentProbe {
 static int pass,fail;static final String OID="1.3.6.1.4.1.11129.2.1.17";
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)pass++;else fail++;}
 static KeyParameter p(int t,KeyParameterValue v){KeyParameter p=new KeyParameter();p.tag=t;p.value=v;return p;}
 static KeyDescriptor key(String a){KeyDescriptor d=new KeyDescriptor();d.domain=0;d.nspace=-1;d.alias=a;return d;}
 static KeyParameter[] params(int alg,int size,Integer curve){var a=new ArrayList<KeyParameter>(List.of(p(Tag.ALGORITHM,KeyParameterValue.algorithm(alg)),p(Tag.PURPOSE,KeyParameterValue.keyPurpose(7)),p(Tag.DIGEST,KeyParameterValue.digest(4)),p(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true))));
  if(size!=0)a.add(p(Tag.KEY_SIZE,KeyParameterValue.integer(size)));if(curve!=null)a.add(p(Tag.EC_CURVE,KeyParameterValue.ecCurve(curve)));return a.toArray(new KeyParameter[0]);}
 static KeyParameter[] extra(KeyParameter[] a,KeyParameter p){var b=Arrays.copyOf(a,a.length+1);b[a.length]=p;return b;}
 static Parcel req(String alias,KeyParameter[] ps,byte[] raw){return Parcel.of(key(alias),null,ps,0,raw);}
 static KeyMetadata metadata(BinderInterceptor.Result r){if(!(r instanceof BinderInterceptor.OverrideReply))return null;Object o=((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(KeyMetadata.CREATOR);return o instanceof KeyMetadata?(KeyMetadata)o:null;}
 static X509Certificate cert(byte[] b)throws Exception{return (X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(b));}
 static Integer tagInt(KeyMetadata m,int tag){for(var a:m.authorizations)if(a.keyParameter.tag==tag)return a.keyParameter.value.getInteger();return null;}
 static Integer origin(KeyMetadata m){for(var a:m.authorizations)if(a.keyParameter.tag==Tag.ORIGIN)return a.keyParameter.value.getOrigin();return null;}
 static boolean locked(X509Certificate c){var kd=ASN1Sequence.getInstance(new X509CertificateHolderUnchecked(c).record);var hw=ASN1Sequence.getInstance(kd.getObjectAt(7));for(var a:hw){var t=ASN1TaggedObject.getInstance(a);if(t.getTagNo()==704){var rot=ASN1Sequence.getInstance(t.getBaseObject());return ASN1Boolean.getInstance(rot.getObjectAt(1)).isTrue()&&ASN1Enumerated.getInstance(rot.getObjectAt(2)).getValue().intValue()==0;}}return false;}
 static final class X509CertificateHolderUnchecked{byte[] record;X509CertificateHolderUnchecked(X509Certificate c){try{record=new X509CertificateHolder(c.getEncoded()).getExtension(new ASN1ObjectIdentifier(OID)).getExtnValue().getOctets();}catch(Exception e){throw new RuntimeException(e);}}}
 static KeyPair pair(String alg,String curve)throws Exception{var g=KeyPairGenerator.getInstance(alg,"BC");if(alg.equals("EC"))g.initialize(new ECGenParameterSpec(curve));else g.initialize(2048);return g.generateKeyPair();}
 public static void main(String[] a)throws Exception{
  Security.addProvider(new BouncyCastleProvider());var root=pair("EC","secp256r1");var rn=new X500Name("CN=Imported Parent Fixture Root");
  var rc=new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(rn,BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));
  KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rc)));
  IBinder target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(ImportParentProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,v)->null);
  var s=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);var state=SecurityLevelInterceptor.Companion;
  for(String alg:List.of("EC","RSA")){
   String alias="import-"+alg;var supplied=pair(alg,"secp256r1");var ps=params(alg.equals("EC")?3:1,0,null);
   var result=s.onPreTransact(target,3,0,10001,1,req(alias,ps,supplied.getPrivate().getEncoded()));var m=metadata(result);
   check(m!=null,alg+" import handled through production transaction path");if(m==null)continue;
   var stored=state.getKeys().get(new SecurityLevelInterceptor.Key(10001,alias));var c=cert(m.certificate);
   check(Arrays.equals(supplied.getPublic().getEncoded(),c.getPublicKey().getEncoded())&&Arrays.equals(supplied.getPrivate().getEncoded(),stored.getKeyPair().getPrivate().getEncoded()),alg+" import preserves supplied public and private key material");
   c.verify(supplied.getPublic());check(c.getExtensionValue(OID)==null&&c.getBasicConstraints()>=0,alg+" unchallenged imported parent is self-signed CA without attestation extension");
   check(origin(m)==2&&stored.getParams().getOrigin()==2,alg+" imported origin and inferred metadata");
   var childP=new CertificateGen.KeyGenParameters(params(3,256,1));childP.setPurpose(new ArrayList<>(List.of(2)));childP.setAttestationChallenge(new byte[]{3,5,7});
   var child=CertificateGen.INSTANCE.generateKeyPair(10001,key("child-"+alg),key(alias),childP,1);var cc=(X509Certificate)child.getSecond().get(0);cc.verify(supplied.getPublic());
   check(child.getSecond().size()==2&&Arrays.equals(child.getSecond().get(1).getEncoded(),c.getEncoded())&&locked(cc),alg+" imported parent signs child with complete chain and patched boot metadata");
  }
  var p224=pair("EC","secp224r1");var m224=metadata(s.onPreTransact(target,3,0,10001,1,req("p224",params(3,224,null),p224.getPrivate().getEncoded())));
  check(m224!=null&&Arrays.stream(m224.authorizations).anyMatch(x->x.keyParameter.tag==Tag.EC_CURVE&&x.keyParameter.value.getEcCurve()==0),"P224 enum zero remains present in returned metadata");
  var ec=pair("EC","secp256r1");var sizeOnly=new CertificateGen.KeyGenParameters(params(3,256,null));
  check("secp256r1".equals(sizeOnly.getEcCurveName()),"size-only EC parameters infer P256 rather than enum-zero P224");
  var challenged=extra(params(3,256,1),p(Tag.ATTESTATION_CHALLENGE,KeyParameterValue.blob(new byte[]{8,9})));
  var im=metadata(s.onPreTransact(target,3,0,10001,1,req("challenged",challenged,ec.getPrivate().getEncoded())));
  check(im!=null&&locked(cert(im.certificate))&&im.certificateChain!=null,"challenged import retains attestation and keybox chain");
  var malformed=extra(params(3,256,1),p(Tag.CERTIFICATE_SUBJECT,KeyParameterValue.blob(new byte[]{0x30,0x7f})));
  check(s.onPreTransact(target,3,0,10001,1,req("malformed",malformed,ec.getPrivate().getEncoded())) instanceof BinderInterceptor.Continue,"malformed known import parameter is validated by hardware");
  check(s.onPreTransact(target,3,0,10001,1,req("wrong-size",params(3,384,2),ec.getPrivate().getEncoded())) instanceof BinderInterceptor.Continue,"import key/parameter mismatch is validated by hardware");
  check(s.onPreTransact(target,3,0,10001,1,req("invalid-pkcs8",params(3,256,1),new byte[]{1,2,3})) instanceof BinderInterceptor.Continue,"invalid PKCS8 import is validated by hardware");
  PkgConfig.target=false;check(s.onPreTransact(target,3,0,10001,1,req("outside",params(3,256,1),ec.getPrivate().getEncoded())) instanceof BinderInterceptor.Skip,"non-target imports keep original path");PkgConfig.target=true;
  String alias="replace-import";var k=new SecurityLevelInterceptor.Key(10001,alias);var oldResponse=new KeyEntryResponse();oldResponse.metadata=new KeyMetadata();oldResponse.metadata.key=key(null);oldResponse.metadata.key.nspace=777;
  state.getPatchedResponses().put(k,oldResponse);state.getKeysByNspace().put(777L,k);state.getGrants().put(44L,new SecurityLevelInterceptor.GrantInfo(10001,10002,k,1));
  PersistenceManager.succeeds=false;var bad=metadata(s.onPreTransact(target,3,0,10001,1,req(alias,params(3,256,1),ec.getPrivate().getEncoded())));
  check(bad==null&&state.getPatchedResponses().get(k)==oldResponse&&state.getGrants().containsKey(44L)&&state.getKeysByNspace().containsKey(777L),"failed persistence preserves previous cache, grant and key-ID mapping");
  PersistenceManager.succeeds=true;var good=metadata(s.onPreTransact(target,3,0,10001,1,req(alias,params(3,256,1),ec.getPrivate().getEncoded())));
  check(good!=null&&!state.getPatchedResponses().containsKey(k)&&!state.getGrants().containsKey(44L)&&!state.getKeysByNspace().containsKey(777L),"successful replacement clears stale hardware cache, grants and old key-ID mapping");
  System.out.println("RESULT passed="+pass+" failed="+fail+"; production crypto/transaction methods with queued Parcel and persistence stand-ins, not phone or Luna runtime");if(fail!=0)System.exit(1);
 }
}''')
runtime = os.pathsep.join(map(str, [CORE, cert.CORE, BASE/'jvm-probes/core', BASE/'jvm-probes/memory-store', cert.CP]))
for args in ([cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', CORE, *CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', TEST, TEST/'ImportParentProbe.java']):
    if cert.run(args).returncode: sys.exit(2)
r = cert.run([cert.JAVA/'java.exe', '-cp', str(TEST)+os.pathsep+runtime, 'ImportParentProbe'])
label = sys.argv[1] if len(sys.argv) > 1 else 'compat3'
(BASE/f'import-parent-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'), encoding='utf-8')
sys.exit(r.returncode)
