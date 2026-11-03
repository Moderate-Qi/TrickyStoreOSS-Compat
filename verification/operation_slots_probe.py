from pathlib import Path
import os, sys

BASE=Path(__file__).resolve().parent
p=BASE/'import_parent_probe.py'
env={'__file__':str(p),'__name__':'operation_slots_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (',1)[0],str(p),'exec'),env)
cert,CORE,TEST,put=[env[n] for n in ('cert','CORE','TEST','put')]
put(TEST,'OperationSlotsProbe.java',r'''
import java.security.*;import java.util.*;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public final class OperationSlotsProbe {
 static int passed,failed;static IBinder target;static Set<String> keys=new HashSet<>();
 static SecurityLevelInterceptor tee=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1),sb=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},2);
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)passed++;else failed++;}
 static Object response(BinderInterceptor.Result r){return r instanceof BinderInterceptor.OverrideReply?((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null):null;}
 static IKeystoreOperation begin(int uid,int level){var service=level==2?sb:tee;String alias="slots-"+uid+"-"+level;if(keys.add(alias)){var ps=ImportParentProbe.params(3,256,1);ps[1]=ImportParentProbe.p(Tag.PURPOSE,KeyParameterValue.keyPurpose(2));Object m=response(service.onPreTransact(target,1,0,uid,1,Parcel.of(ImportParentProbe.key(alias),null,ps,0,new byte[32])));if(!(m instanceof KeyMetadata))throw new AssertionError("key generation "+m);}
  var ps=new KeyParameter[]{ImportParentProbe.p(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),ImportParentProbe.p(Tag.DIGEST,KeyParameterValue.digest(4))};Object o=response(service.onPreTransact(target,2,0,uid,1,Parcel.of(ImportParentProbe.key(alias),ps,false)));if(o instanceof ServiceSpecificException)throw (ServiceSpecificException)o;if(!(o instanceof CreateOperationResponse))throw new AssertionError("begin "+o);return ((CreateOperationResponse)o).iOperation;
 }
 static boolean active(IKeystoreOperation o){try{o.update(new byte[0]);return true;}catch(ServiceSpecificException e){if(e.errorCode!=-28)throw e;return false;}}
 static void end(IKeystoreOperation o){try{o.abort();}catch(ServiceSpecificException e){if(e.errorCode!=-28)throw e;}}
 static void end(List<IKeystoreOperation> ops){ops.forEach(OperationSlotsProbe::end);}
 static int terminal(IKeystoreOperation o){try{o.finish(new byte[]{7},null);return 0;}catch(ServiceSpecificException e){return e.errorCode;}}
 public static void main(String[] args)throws Exception{
  Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(OperationSlotsProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);
  var root=ImportParentProbe.pair("EC","secp256r1");var rn=new org.bouncycastle.asn1.x500.X500Name("CN=Operation Slot Fixture Root");var rc=new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(rn,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rc)));
  var burst=new ArrayList<IKeystoreOperation>();for(int i=0;i<40;i++)burst.add(begin(10001,1));int old=0,recent=0;for(int i=0;i<40;i++)if(active(burst.get(i))){if(i<24)old++;else recent++;}
  check(old==0&&recent==16,"40 retained TEE handles leave exactly the newest 16 live");check(terminal(burst.get(0))==-28,"pruned handle returns INVALID_OPERATION_HANDLE");end(burst);
  var lru=new ArrayList<IKeystoreOperation>();for(int i=0;i<16;i++)lru.add(begin(10001,1));lru.get(0).update(new byte[]{1});var next=begin(10001,1);
  check(active(lru.get(0))&&!active(lru.get(1))&&active(next),"successful update refreshes LRU and protects the touched operation");end(lru);end(next);
  var recycling=new ArrayList<IKeystoreOperation>();for(int i=0;i<16;i++)recycling.add(begin(10001,1));recycling.get(0).abort();var reused=begin(10001,1);
  check(active(recycling.get(1))&&active(reused),"abort releases a slot without pruning another operation");reused.finish(new byte[]{2,3},null);var afterFinish=begin(10001,1);
  check(active(recycling.get(1))&&active(afterFinish),"finish releases its slot");try{afterFinish.update(new byte[32769]);}catch(ServiceSpecificException expected){}var afterError=begin(10001,1);
  check(active(recycling.get(1))&&active(afterError),"failed update releases its slot");end(recycling);end(afterError);
  var strong=new ArrayList<IKeystoreOperation>();for(int i=0;i<8;i++)strong.add(begin(10001,2));int strongLive=0;for(var o:strong)if(active(o))strongLive++;
  check(strongLive==4&&!active(strong.get(0))&&active(strong.get(7)),"StrongBox uses its own four reference-KeyMint slots");
  var teeLive=new ArrayList<IKeystoreOperation>();for(int i=0;i<16;i++)teeLive.add(begin(10001,1));boolean independent=true;for(int i=4;i<8;i++)independent&=active(strong.get(i));for(var o:teeLive)independent&=active(o);
  check(independent,"TEE and StrongBox operation pools are independent");end(strong);end(teeLive);
  var many=new ArrayList<IKeystoreOperation>();for(int i=0;i<15;i++)many.add(begin(10001,1));var single=begin(10002,1);var newcomer=begin(10003,1);
  check(!active(many.get(0))&&active(single)&&active(newcomer),"fair pruning targets the owner with many sibling operations");end(many);end(single);end(newcomer);
  var fair=new ArrayList<IKeystoreOperation>();for(int uid=10010;uid<10026;uid++)fair.add(begin(uid,1));int busy=0;try{var extra=begin(10099,1);end(extra);}catch(ServiceSpecificException e){busy=e.errorCode;}
  check(busy==18,"sixteen fresh independent owners return BACKEND_BUSY for a new owner");boolean retained=true;for(var o:fair)retained&=active(o);check(retained,"BACKEND_BUSY preserves all existing independent operations");end(fair);
  var finalOp=begin(10099,1);check(finalOp.finish(new byte[]{3,5,7},null).length>0,"slot cleanup preserves subsequent normal signing");
  var workers=java.util.concurrent.Executors.newFixedThreadPool(6);
  try{
   var futures=new ArrayList<java.util.concurrent.Future<IKeystoreOperation>>();for(int i=0;i<48;i++)futures.add(workers.submit(()->begin(10001,1)));
   var parallel=new ArrayList<IKeystoreOperation>();for(var f:futures)parallel.add(f.get(20,java.util.concurrent.TimeUnit.SECONDS));int live=0;for(var o:parallel)if(active(o))live++;
   check(live==16,"concurrent admissions retain exactly sixteen live TEE handles");end(parallel);
   var signing=new ArrayList<java.util.concurrent.Future<Boolean>>();var stored=SecurityLevelInterceptor.Companion.getKeys().get(new SecurityLevelInterceptor.Key(10001,"slots-10001-1"));
   for(int i=0;i<48;i++)signing.add(workers.submit(()->{var op=begin(10001,1);byte[] msg=new byte[8192];Arrays.fill(msg,(byte)13);op.update(msg);byte[] sig=op.finish(new byte[0],null);var v=Signature.getInstance("SHA256withECDSA");v.initVerify(stored.getKeyPair().getPublic());v.update(msg);return v.verify(sig);}));
   boolean valid=true;for(var f:signing)valid&=f.get(20,java.util.concurrent.TimeUnit.SECONDS);check(valid,"six concurrent clients complete forty-eight valid streamed signatures");
  }finally{workers.shutdownNow();}
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production operation admission, LRU, per-owner fairness and crypto with host Android stand-ins");if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],
 [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,TEST/'ImportParentProbe.java',TEST/'OperationSlotsProbe.java']):
 if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'OperationSlotsProbe'])
label=sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'operation-slots-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
