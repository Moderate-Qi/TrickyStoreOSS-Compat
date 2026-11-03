from pathlib import Path
import os, sys

BASE = Path(__file__).resolve().parent
p = BASE / 'import_parent_probe.py'
env = {'__file__': str(p), '__name__': 'app_namespace_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (', 1)[0], str(p), 'exec'), env)
cert, CORE, TEST, put = [env[n] for n in ('cert', 'CORE', 'TEST', 'put')]
put(TEST, 'AppNamespaceProbe.java', r'''
import java.security.*;import java.util.*;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.SecurityLevelInterceptor.Companion.AccessAction;
public final class AppNamespaceProbe {
 static int passed,failed;static IBinder target;static SecurityLevelInterceptor service;
 static void check(boolean v,String s){System.out.println((v?"PASS ":"FAIL ")+s);if(v)passed++;else failed++;}
 static KeyDescriptor app(String a,long ns){var d=ImportParentProbe.key(a);d.nspace=ns;return d;}
 static KeyParameter[] params(int purpose){var ps=ImportParentProbe.params(3,256,1);ps[1]=ImportParentProbe.p(Tag.PURPOSE,KeyParameterValue.keyPurpose(purpose));return ps;}
 static KeyMetadata generate(int uid,KeyDescriptor d,KeyDescriptor parent,KeyParameter[] ps){return ImportParentProbe.metadata(service.onPreTransact(target,1,0,uid,1,Parcel.of(d,parent,ps,0,new byte[32])));}
 static IKeystoreOperation begin(int uid,KeyDescriptor d){var ps=new KeyParameter[]{ImportParentProbe.p(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),ImportParentProbe.p(Tag.DIGEST,KeyParameterValue.digest(4))};var r=service.onPreTransact(target,2,0,uid,1,Parcel.of(d,ps,false));if(!(r instanceof BinderInterceptor.OverrideReply))return null;Object o=((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null);return o instanceof CreateOperationResponse?((CreateOperationResponse)o).iOperation:null;}
 public static void main(String[] args)throws Exception{
  Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(AppNamespaceProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);service=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  var root=ImportParentProbe.pair("EC","secp256r1");var rn=new org.bouncycastle.asn1.x500.X500Name("CN=Namespace Fixture Root");var rc=new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(rn,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rc)));
  var state=SecurityLevelInterceptor.Companion;
  var own=generate(10001,app("same-alias",0),null,params(2));var other=generate(10002,app("same-alias",0),null,params(2));
  check(own!=null&&other!=null,"two UIDs generate independent APP keys with default nspace zero");
  for(long ns:new long[]{-1,10001,0,10002,Long.MIN_VALUE+321}){
   var a=state.resolveAuthorizedKey(10001,app("same-alias",ns),AccessAction.GET_INFO);
   check(a!=null&&a.getInfo()!=null&&a.getKey().getUid()==10001&&Arrays.equals(a.getInfo().getResponse().metadata.certificate,own.certificate),"APP nspace="+ns+" resolves caller UID and caller certificate");
  }
  var stranger=state.resolveAuthorizedKey(10003,app("same-alias",10001),AccessAction.GET_INFO);
  check(stranger==null||stranger.getInfo()==null,"APP input nspace never selects another UID's key");
  var raw=begin(10001,app("same-alias",0));boolean signed=false;
  if(raw!=null){byte[] msg={3,5,7};var sig=raw.finish(msg,null);var v=Signature.getInstance("SHA256withECDSA");v.initVerify(ImportParentProbe.cert(own.certificate).getPublicKey());v.update(msg);signed=v.verify(sig);}
  check(signed,"APP default descriptor supports a valid createOperation signature");
  var parent=generate(10001,app("raw-parent",0),null,params(7));check(parent!=null,"raw default descriptor creates attestation parent");
  var childParams=ImportParentProbe.extra(params(2),ImportParentProbe.p(Tag.ATTESTATION_CHALLENGE,KeyParameterValue.blob(new byte[]{11,13,17})));
  var child=generate(10001,app("raw-child",0),app("raw-parent",0),childParams);boolean chain=false;
  if(child!=null){var c=ImportParentProbe.cert(child.certificate);c.verify(ImportParentProbe.cert(parent.certificate).getPublicKey());chain=Arrays.equals(child.certificateChain,parent.certificate);}
  check(chain,"raw APP parent supports child attestation and exact parent certificate chain");
  var imported=ImportParentProbe.pair("EC","secp256r1");var im=ImportParentProbe.metadata(service.onPreTransact(target,3,0,10001,1,Parcel.of(app("raw-import",0),null,params(7),0,imported.getPrivate().getEncoded())));
  check(im!=null&&Arrays.equals(ImportParentProbe.cert(im.certificate).getPublicKey().getEncoded(),imported.getPublic().getEncoded()),"APP default descriptor imports supplied parent material");
  var kid=new KeyDescriptor();kid.domain=4;kid.nspace=own.key.nspace;
  check(state.resolveAuthorizedKey(10001,kid,AccessAction.USE)!=null,"KEY_ID owner lookup retained");
  check(state.resolveAuthorizedKey(10002,kid,AccessAction.USE)==null,"KEY_ID preserves caller ownership enforcement");
  var ownedKey=new SecurityLevelInterceptor.Key(10001,"same-alias");state.getGrants().put(12345L,new SecurityLevelInterceptor.GrantInfo(10001,10002,ownedKey,KeyPermission.GET_INFO));
  var gd=new KeyDescriptor();gd.domain=1;gd.nspace=12345;
  var read=state.resolveAuthorizedKey(10002,gd,AccessAction.GET_INFO);var use=state.resolveAuthorizedKey(10002,gd,AccessAction.USE);
  check(read!=null&&read.getAllowed()&&use!=null&&!use.getAllowed(),"GRANT read-only permission remains distinct from USE");
  check(state.resolveAuthorizedKey(10003,gd,AccessAction.GET_INFO)==null,"GRANT preserves designated recipient UID");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production APP descriptor resolution and crypto/transaction paths, Android host stand-ins");if(failed!=0)System.exit(1);
 }
}''')
runtime = os.pathsep.join(map(str, [CORE, cert.CORE, BASE/'jvm-probes/core', BASE/'jvm-probes/memory-store', cert.CP]))
for args in ([cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', CORE, *CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe', '-encoding', 'UTF-8', '-cp', runtime, '-d', TEST, TEST/'ImportParentProbe.java', TEST/'AppNamespaceProbe.java']):
    if cert.run(args).returncode: sys.exit(2)
r = cert.run([cert.JAVA/'java.exe', '-cp', str(TEST)+os.pathsep+runtime, 'AppNamespaceProbe'])
label = sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'app-namespace-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'), encoding='utf-8')
sys.exit(r.returncode)
