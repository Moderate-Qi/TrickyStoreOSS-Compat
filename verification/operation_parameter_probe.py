from pathlib import Path
import os, sys

BASE = Path(__file__).resolve().parent
p = BASE / 'import_parent_probe.py'
env = {'__file__': str(p), '__name__': 'operation_parameter_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (', 1)[0], str(p), 'exec'), env)
cert, CORE, TEST, put = [env[n] for n in ('cert', 'CORE', 'TEST', 'put')]
put(TEST, 'OperationParameterProbe.java', r'''
import java.util.*;import java.security.*;import java.security.interfaces.*;import java.math.BigInteger;import javax.crypto.*;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public final class OperationParameterProbe {
 static int passed,failed;static IBinder target;static SecurityLevelInterceptor service;
 static void check(boolean b,String text){System.out.println((b?"PASS ":"FAIL ")+text);if(b)passed++;else failed++;}
 static KeyParameter p(int t,KeyParameterValue v){return ImportParentProbe.p(t,v);}
 static KeyParameter digest(int d){return p(Tag.DIGEST,KeyParameterValue.digest(d));}
 static KeyParameter padding(int d){return p(Tag.PADDING,KeyParameterValue.paddingMode(d));}
 static KeyParameter mgf(int d){return p(Tag.RSA_OAEP_MGF_DIGEST,KeyParameterValue.digest(d));}
 static KeyParameter purpose(int d){return p(Tag.PURPOSE,KeyParameterValue.keyPurpose(d));}
 static Object reply(BinderInterceptor.Result r){return r instanceof BinderInterceptor.OverrideReply?((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null):null;}
 static Object begin(String alias,KeyParameter...ps){return reply(service.onPreTransact(target,2,0,10001,1,Parcel.of(ImportParentProbe.key(alias),ps,false)));}
 static int code(Object o){return o instanceof ServiceSpecificException?((ServiceSpecificException)o).errorCode:o instanceof CreateOperationResponse?0:99999;}
 static void rejected(String alias,int expected,String title,KeyParameter...ps){Object o=begin(alias,ps);int actual=code(o);check(actual==expected,title+" expected="+expected+" actual="+actual);if(o instanceof CreateOperationResponse)((CreateOperationResponse)o).iOperation.abort();}
 static IKeystoreOperation op(String alias,KeyParameter...ps){Object o=begin(alias,ps);if(!(o instanceof CreateOperationResponse))throw new AssertionError("begin "+alias+" "+o+" code="+code(o));return ((CreateOperationResponse)o).iOperation;}
 static KeyMetadata generate(String name,boolean rsa,int purpose,int[] ds,int[] pads){var ps=new ArrayList<KeyParameter>(List.of(p(Tag.ALGORITHM,KeyParameterValue.algorithm(rsa?1:3)),purpose(purpose),p(Tag.KEY_SIZE,KeyParameterValue.integer(rsa?2048:256)),p(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true))));if(!rsa)ps.add(p(Tag.EC_CURVE,KeyParameterValue.ecCurve(1)));for(int d:ds)ps.add(digest(d));for(int pad:pads)ps.add(padding(pad));if(rsa&&purpose==1)ps.add(mgf(2));Object m=reply(service.onPreTransact(target,1,0,10001,1,Parcel.of(ImportParentProbe.key(name),null,ps.toArray(new KeyParameter[0]),0,new byte[32])));if(!(m instanceof KeyMetadata))throw new AssertionError("generate "+name+" "+m);return (KeyMetadata)m;}
 static boolean verify(KeyMetadata m,String algorithm,byte[] data,byte[] sig)throws Exception{Signature v=Signature.getInstance(algorithm);v.initVerify(ImportParentProbe.cert(m.certificate).getPublicKey());v.update(data);return v.verify(sig);}
 static byte[] rawFinish(IKeystoreOperation op,byte[] data){try{return op.finish(data,null);}catch(ServiceSpecificException e){System.out.println("  raw finish error="+e.errorCode);return null;}}
 static boolean rawRsa(KeyMetadata m,byte[] data,byte[] sig)throws Exception{RSAPublicKey pub=(RSAPublicKey)ImportParentProbe.cert(m.certificate).getPublicKey();return sig!=null&&sig.length==256&&new BigInteger(1,sig).modPow(pub.getPublicExponent(),pub.getModulus()).equals(new BigInteger(1,data));}
 interface Call{void run()throws Exception;}
 static int error(Call c){try{c.run();return 0;}catch(ServiceSpecificException e){return e.errorCode;}catch(Exception e){return 1000000;}}
 public static void main(String[] args)throws Exception{
  Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(OperationParameterProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);service=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  var root=ImportParentProbe.pair("EC","secp256r1");var rn=new org.bouncycastle.asn1.x500.X500Name("CN=Operation Contract Fixture Root");var rc=new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(rn,BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rc)));
  var ec=generate("ec",false,2,new int[]{4},new int[]{});generate("ec-no-digest",false,2,new int[]{},new int[]{});
  rejected("ec",-12,"EC requires an explicit operation digest",purpose(2));
  rejected("ec",-12,"EC rejects a repeated digest",purpose(2),digest(4),digest(4));
  rejected("ec",-12,"EC rejects malformed digest union",purpose(2),p(Tag.DIGEST,KeyParameterValue.integer(4)));
  rejected("ec",-12,"EC rejects MD5",purpose(2),digest(1));
  rejected("ec",-12,"EC rejects unknown digest",purpose(2),digest(99));
  rejected("ec",-13,"EC rejects known unauthorized SHA512 with INCOMPATIBLE_DIGEST",purpose(2),digest(6));
  rejected("ec",-13,"EC rejects unauthorized raw digest",purpose(2),digest(0));
  rejected("ec-no-digest",-13,"EC empty digest authorization grants no SHA256 permission",purpose(2),digest(4));
  byte[] msg={2,3,5,7,11};check(verify(ec,"SHA256withECDSA",msg,op("ec",purpose(2),digest(4)).finish(msg,null)),"authorized EC SHA256 remains valid");
  var rsa=generate("rsa",true,2,new int[]{0,4},new int[]{1,3,5});var pkcs=generate("rsa-pkcs",true,2,new int[]{0,4},new int[]{5});
  rejected("rsa",-10,"RSA requires an explicit operation padding",purpose(2),digest(4));
  rejected("rsa",-12,"RSA signing requires an explicit digest",purpose(2),padding(5));
  rejected("rsa",-10,"RSA rejects repeated padding",purpose(2),padding(5),padding(5),digest(4));
  rejected("rsa",-12,"RSA rejects repeated digest",purpose(2),padding(5),digest(4),digest(4));
  rejected("rsa",-10,"RSA rejects malformed padding union",purpose(2),p(Tag.PADDING,KeyParameterValue.integer(5)),digest(4));
  rejected("rsa",-10,"RSA signing rejects encryption padding",purpose(2),padding(4),digest(4));
  rejected("rsa",-10,"RSA signing rejects unknown padding",purpose(2),padding(99),digest(4));
  rejected("rsa-pkcs",-11,"RSA rejects known unauthorized padding with INCOMPATIBLE_PADDING_MODE",purpose(2),padding(1),digest(0));
  rejected("rsa",-13,"RSA rejects known unauthorized digest with INCOMPATIBLE_DIGEST",purpose(2),padding(5),digest(6));
  rejected("rsa",-13,"raw RSA requires Digest.NONE",purpose(2),padding(1),digest(4));
  check(verify(pkcs,"SHA256withRSA",msg,op("rsa-pkcs",purpose(2),padding(5),digest(4)).finish(msg,null)),"authorized PKCS1 SHA256 remains valid");
  check(verify(pkcs,"NONEwithRSA",msg,op("rsa-pkcs",purpose(2),padding(5),digest(0)).finish(msg,null)),"authorized PKCS1 raw digest remains valid");
  var raw=op("rsa",purpose(2),padding(1),digest(0));check(rawRsa(rsa,msg,rawFinish(raw,msg)),"raw RSA returns an unpadded modulus-width signature");
  var stream=op("rsa",purpose(2),padding(1),digest(0));byte[] prefix={2,3};stream.update(prefix);check(rawRsa(rsa,msg,rawFinish(stream,new byte[]{5,7,11})),"raw RSA preserves update plus finish input");
  byte[] full=new byte[256];full[0]=1;full[255]=7;check(rawRsa(rsa,full,rawFinish(op("rsa",purpose(2),padding(1),digest(0)),full)),"raw RSA accepts a complete modulus-width input below the modulus");
  var over=op("rsa",purpose(2),padding(1),digest(0));check(error(()->over.update(new byte[257]))==-21,"raw RSA rejects oversized update with INVALID_INPUT_LENGTH");check(error(()->over.finish(msg,null))==-28,"raw RSA update rejection retires the operation");
  var badFinish=op("rsa",purpose(2),padding(1),digest(0));check(error(()->badFinish.finish(new byte[257],null))==-21,"raw RSA rejects oversized finish with INVALID_INPUT_LENGTH");check(error(badFinish::abort)==-28,"raw RSA finish rejection retires the operation");
  generate("oaep",true,1,new int[]{2,4},new int[]{2,4});
  rejected("oaep",-12,"OAEP requires an explicit digest",purpose(1),padding(2));
  rejected("oaep",-13,"OAEP rejects Digest.NONE with INCOMPATIBLE_DIGEST",purpose(1),padding(2),digest(0));
  rejected("oaep",-79,"OAEP rejects repeated MGF digest",purpose(1),padding(2),digest(4),mgf(2),mgf(2));
  rejected("oaep",-79,"OAEP rejects MGF Digest.NONE",purpose(1),padding(2),digest(4),mgf(0));
  rejected("oaep",-78,"OAEP rejects a known unauthorized MGF digest",purpose(1),padding(2),digest(4),mgf(4));
  Object defaultMgf=begin("oaep",purpose(1),padding(2),digest(4));check(code(defaultMgf)==0,"OAEP defaults only the MGF digest to SHA1");if(defaultMgf instanceof CreateOperationResponse)((CreateOperationResponse)defaultMgf).iOperation.abort();
  Object decrypt=begin("oaep",purpose(1),padding(4));check(code(decrypt)==0,"PKCS1 decryption keeps digest-free operation support");if(decrypt instanceof CreateOperationResponse)((CreateOperationResponse)decrypt).iOperation.abort();
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production ! transactions and crypto with Android host stand-ins; AOSP cfeefc94 operation contract, not a Spring phone verdict");if(failed!=0)System.exit(1);
 }
}''')
runtime = os.pathsep.join(map(str, [CORE, cert.CORE, BASE/'jvm-probes/core', BASE/'jvm-probes/memory-store', cert.CP]))
for args in ([cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', CORE, *CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', TEST, TEST/'ImportParentProbe.java', TEST/'OperationParameterProbe.java']):
    if cert.run(args).returncode: sys.exit(2)
r = cert.run([cert.JAVA/'java.exe', '-cp', str(TEST)+os.pathsep+runtime, 'OperationParameterProbe'])
label = sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'operation-parameter-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'), encoding='utf-8')
sys.exit(r.returncode)
