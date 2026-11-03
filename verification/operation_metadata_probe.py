from pathlib import Path
import os,sys
BASE=Path(__file__).resolve().parent
p=BASE/'import_parent_probe.py'
env={'__file__':str(p),'__name__':'operation_metadata_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (',1)[0],str(p),'exec'),env)
cert,CORE,TEST,put=[env[n] for n in ('cert','CORE','TEST','put')]
META=cert.RUN/'operation-metadata-api-v3'
META.mkdir(exist_ok=True)
# Stable AIDL adds these abstract methods to the real platform interface. Its
# generated Stub dispatches both metadata transactions to the subclass methods.
put(META,'android/system/keystore2/IKeystoreOperation.java','''package android.system.keystore2;
public interface IKeystoreOperation {
 int VERSION=3;String HASH="4f1c704008e5687ed0d6f1590464aed39fc7f64e";
 byte[] update(byte[] x);void updateAad(byte[] x);byte[] finish(byte[] x,byte[] s);void abort();
 int getInterfaceVersion();String getInterfaceHash();
 abstract class Stub implements IKeystoreOperation {}
}''')
put(TEST,'OperationMetadataProbe.java',r'''
import java.security.*;import java.security.spec.*;import java.util.*;
import android.hardware.security.keymint.*;import android.system.keystore2.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public final class OperationMetadataProbe {
 static int passed,failed;static KeyPair pair;
 static void check(boolean v,String s){System.out.println((v?"PASS ":"FAIL ")+s);if(v)passed++;else failed++;}
 static IKeystoreOperation op(){var p=new CertificateGen.KeyGenParameters();p.setAlgorithm(3);p.setKeySize(256);p.setPurpose(new ArrayList<>(List.of(2)));p.setDigest(new ArrayList<>(List.of(4)));return SoftwareOperationBinder.Companion.create(new SecurityLevelInterceptor.Info(pair,null,new KeyEntryResponse(),p),OpRequest.Companion.parse(new KeyParameter[]{ImportParentProbe.p(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),ImportParentProbe.p(Tag.DIGEST,KeyParameterValue.digest(4))}),null);}
 static void metadata(IKeystoreOperation o,String state){
  try{check(o.getInterfaceVersion()==IKeystoreOperation.VERSION,state+" interface version matches platform");}catch(Throwable e){check(false,state+" version query raised "+e.getClass().getSimpleName());}
  try{check(IKeystoreOperation.HASH.equals(o.getInterfaceHash()),state+" interface identity matches platform");}catch(Throwable e){check(false,state+" identity query raised "+e.getClass().getSimpleName());}
 }
 public static void main(String[] a)throws Exception{
  var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));pair=g.generateKeyPair();
  var sign=op();metadata(sign,"active");byte[] data={2,3,5,7};byte[] sig=sign.finish(data,null);var v=Signature.getInstance("SHA256withECDSA");v.initVerify(pair.getPublic());v.update(data);check(v.verify(sig),"metadata queries preserve the active signing operation");metadata(sign,"finished");
  var aborted=op();aborted.abort();metadata(aborted,"aborted");
  var rejected=op();try{rejected.update(new byte[32769]);}catch(Exception expected){}metadata(rejected,"failed update");
  var a2=op();for(int i=0;i<10;i++){try{a2.getInterfaceVersion();a2.getInterfaceHash();}catch(Throwable e){break;}}byte[] s2=a2.finish(data,null);v.initVerify(pair.getPublic());v.update(data);check(v.verify(s2),"repeated metadata queries preserve signing");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production operation linked against AOSP stable-AIDL abstract metadata contract with Android host stand-ins; Spring phone verdict separate");if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[META,CORE,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],
 [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',META,META/'android/system/keystore2/IKeystoreOperation.java'],
 [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,TEST/'ImportParentProbe.java',TEST/'OperationMetadataProbe.java']):
 if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(META)+os.pathsep+str(TEST)+os.pathsep+runtime,'OperationMetadataProbe'])
label=sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'operation-metadata-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
