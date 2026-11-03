from pathlib import Path
import os, sys

BASE = Path(__file__).resolve().parent
p = BASE / 'import_parent_probe.py'
env = {'__file__': str(p), '__name__': 'operation_lifecycle_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (', 1)[0], str(p), 'exec'), env)
cert, CORE, TEST, put = [env[n] for n in ('cert', 'CORE', 'TEST', 'put')]
put(TEST, 'OperationLifecycleProbe.java', r'''
import java.util.*;import java.security.*;import java.security.spec.*;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.config.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public class OperationLifecycleProbe {
 static int passed,failed;static IBinder target;static SecurityLevelInterceptor service;static KeyMetadata metadata;static String alias="lifecycle-plain-ec";
 interface Call {void run()throws Exception;}
 static void check(boolean b,String text){System.out.println((b?"PASS ":"FAIL ")+text);if(b)passed++;else failed++;}
 static KeyParameter p(int t,KeyParameterValue v){return ImportParentProbe.p(t,v);}
 static Object reply(BinderInterceptor.Result r){return r instanceof BinderInterceptor.OverrideReply?((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null):null;}
 static int error(Call c){try{c.run();return 0;}catch(ServiceSpecificException e){return e.errorCode;}catch(Exception e){System.out.println("UNSTRUCTURED "+e);return 1000000;}}
 static boolean invalid(IKeystoreOperation op){int a=error(()->op.update(new byte[]{1}));int b=error(()->op.finish(new byte[]{1},null));int c=error(op::abort);int d=error(()->op.updateAad(new byte[]{1}));System.out.println("  terminal errors update="+a+" finish="+b+" abort="+c+" aad="+d);return a==-28&&b==-28&&c==-28&&d==-28;}
 static IKeystoreOperation begin(String name,boolean rsa){var ps=new KeyParameter[]{p(Tag.PURPOSE,KeyParameterValue.keyPurpose(rsa?1:2)),p(rsa?Tag.PADDING:Tag.DIGEST,rsa?KeyParameterValue.paddingMode(4):KeyParameterValue.digest(4))};Object o=reply(service.onPreTransact(target,2,0,10001,1,Parcel.of(ImportParentProbe.key(name),ps,false)));if(!(o instanceof CreateOperationResponse))throw new AssertionError("create operation "+o);return ((CreateOperationResponse)o).iOperation;}
 static IKeystoreOperation begin(){return begin(alias,false);}
 static boolean signature(byte[] msg,byte[] sig)throws Exception{var v=Signature.getInstance("SHA256withECDSA");v.initVerify(ImportParentProbe.cert(metadata.certificate).getPublicKey());v.update(msg);return v.verify(sig);}
 static KeyParameter[] params(boolean rsa){return new KeyParameter[]{p(Tag.ALGORITHM,KeyParameterValue.algorithm(rsa?1:3)),p(Tag.PURPOSE,KeyParameterValue.keyPurpose(rsa?1:2)),p(Tag.KEY_SIZE,KeyParameterValue.integer(rsa?2048:256)),p(rsa?Tag.PADDING:Tag.EC_CURVE,rsa?KeyParameterValue.paddingMode(4):KeyParameterValue.ecCurve(1)),p(Tag.DIGEST,KeyParameterValue.digest(4)),p(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true)),p(Tag.USAGE_COUNT_LIMIT,KeyParameterValue.integer(16))};}
 public static void main(String[] args)throws Exception{
  Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(OperationLifecycleProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);service=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  var root=ImportParentProbe.pair("EC","secp256r1");var rn=new org.bouncycastle.asn1.x500.X500Name("CN=Lifecycle Fixture Root");var rc=new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(rn,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rc)));
  metadata=(KeyMetadata)reply(service.onPreTransact(target,1,0,10001,1,Parcel.of(ImportParentProbe.key(alias),null,params(false),0,new byte[32])));
  check(metadata!=null,"! generation owns the same ordinary EC key used by Demo raw lifecycle checks");
  byte[] msg={2,3,5,7,11};var n=begin();check(signature(msg,n.finish(msg,null)),"N successful finish returns a valid signature");check(invalid(n),"N finished operation rejects update/finish/abort/AAD with -28");
  var o=begin();check(error(o::abort)==0,"O first abort succeeds");check(invalid(o),"O aborted operation rejects update/finish/abort/AAD with -28");
  var q=begin();check(error(()->q.update(new byte[32769]))==21,"Q oversized update returns TOO_MUCH_DATA (21)");check(invalid(q),"Q oversized update retires the operation");
  var s=begin();check(error(()->s.finish(new byte[32769],null))==21,"S oversized finish returns TOO_MUCH_DATA (21)");check(invalid(s),"S oversized finish retires the operation");
  byte[] boundary=new byte[32768];new SecureRandom().nextBytes(boundary);var pp=begin();pp.update(boundary);check(signature(boundary,pp.finish(new byte[0],null)),"P exact 32768-byte update remains accepted and signs the complete input");
  var r=begin();check(signature(boundary,r.finish(boundary,null)),"R exact 32768-byte finish remains accepted and signs the complete input");
  var aad=begin();check(error(()->aad.updateAad(new byte[32769]))==21,"oversized AAD returns the same structured size error");check(invalid(aad),"oversized AAD retires the operation");
  var wrongAad=begin();check(error(()->wrongAad.updateAad(new byte[]{1}))==-40,"AAD unsupported by EC returns INVALID_TAG (-40)");check(invalid(wrongAad),"failed AAD retires the operation");
  var rm=reply(service.onPreTransact(target,1,0,10001,1,Parcel.of(ImportParentProbe.key("rsa-stream"),null,params(true),0,new byte[32])));check(rm instanceof KeyMetadata,"RSA stream error control uses a !-owned key");
  var stream=begin("rsa-stream",true);check(error(()->stream.update(new byte[257]))==-21,"RSA update over modulus size returns INVALID_INPUT_LENGTH (-21)");check(invalid(stream),"cryptographic update error retires the operation");
  var badFinish=begin("rsa-stream",true);check(error(()->badFinish.finish(new byte[255],null))==-21,"malformed RSA finish preserves its structured error");check(invalid(badFinish),"cryptographic finish error retires the operation");
  var key=new SecurityLevelInterceptor.Key(10001,alias);check(SecurityLevelInterceptor.Companion.getUsageRemaining().get(key)==13,"only the three successful EC finishes consume usage; aborts and rejected input do not");
  var fresh=begin();check(signature(msg,fresh.finish(msg,null)),"a new operation on the same key still succeeds after all rejection paths");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production ! generation/createOperation/crypto with host Android stand-ins, not a full Demo or Luna phone run");if(failed!=0)System.exit(1);
 }
}''')
runtime = os.pathsep.join(map(str, [CORE, cert.CORE, BASE/'jvm-probes/core', BASE/'jvm-probes/memory-store', cert.CP]))
for args in ([cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', CORE, *CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', TEST, TEST/'ImportParentProbe.java', TEST/'OperationLifecycleProbe.java']):
    if cert.run(args).returncode: sys.exit(2)
r = cert.run([cert.JAVA/'java.exe', '-cp', str(TEST)+os.pathsep+runtime, 'OperationLifecycleProbe'])
label = sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'operation-lifecycle-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'), encoding='utf-8')
sys.exit(r.returncode)
