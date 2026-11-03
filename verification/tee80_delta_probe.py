from pathlib import Path
import os, sys

BASE=Path(__file__).resolve().parent
p=BASE/'auth_route_probe.py'
env={'__file__':str(p),'__name__':'tee80_delta_setup'}
exec(compile(p.read_text(encoding='utf-8').split('for args in (',1)[0],str(p),'exec'),env)
cert,CORE,TEST,put=[env[n] for n in ('cert','CORE','TEST','put')]
pkg_path=CORE/'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java'
pkg=pkg_path.read_text(encoding='utf-8').replace('public static boolean target=true;', 'public static boolean target=true; public static boolean patch=false;').replace('needGenerate(int uid){return target;}', 'needGenerate(int uid){return target&&!patch;}').replace('needHack(int uid){return false;}', 'needHack(int uid){return target&&patch;}')
pkg_path.write_text(pkg,encoding='utf-8')
put(TEST,'Tee80DeltaProbe.java',r'''
import java.util.*;import java.security.*;import java.security.spec.*;import java.lang.reflect.*;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.config.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public class Tee80DeltaProbe {
 static int passed,failed;static byte[] keyData;
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)passed++;else failed++;}
 static KeyParameter p(int t,KeyParameterValue v){var p=new KeyParameter();p.tag=t;p.value=v;return p;}
 static KeyDescriptor key(String name){var d=new KeyDescriptor();d.alias=name;d.domain=0;d.nspace=-1;return d;}
 static KeyParameter[] ps(int alg){return new KeyParameter[]{p(Tag.ALGORITHM,KeyParameterValue.algorithm(alg)),p(Tag.PURPOSE,KeyParameterValue.keyPurpose(7)),p(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true)),p(Tag.EARLY_BOOT_ONLY,KeyParameterValue.boolValue(true))};}
 static int error(BinderInterceptor.Result r){if(!(r instanceof BinderInterceptor.OverrideReply))return 0;Object o=((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null);return o instanceof ServiceSpecificException?((ServiceSpecificException)o).errorCode:0;}
 static Parcel req(String name,KeyDescriptor parent,int alg){return Parcel.of(key(name),parent,ps(alg),0,keyData);}
 static double median(double[] x){Arrays.sort(x);return x[x.length/2];}
 public static void main(String[] args)throws Exception{
  var generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));keyData=generator.generateKeyPair().getPrivate().getEncoded();
  IBinder target=(IBinder)Proxy.newProxyInstance(Tee80DeltaProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->null);
  var s=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  check(error(s.onPreTransact(target,3,0,10001,1,req("early-import",null,3)))==-73,"selected ordinary asymmetric EARLY_BOOT_ONLY import returns EARLY_BOOT_ENDED (-73)");
  PkgConfig.patch=true;check(error(s.onPreTransact(target,3,0,10001,1,req("patch-early-import",null,3)))==-73,"patch-mode target receives the same early-boot import error");PkgConfig.patch=false;
  var oldKey=new SecurityLevelInterceptor.Key(10001,"keep-existing");var oldInfo=new SecurityLevelInterceptor.Info(null,null,new KeyEntryResponse(),new io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters());SecurityLevelInterceptor.Companion.getKeys().put(oldKey,oldInfo);
  check(error(s.onPreTransact(target,3,0,10001,1,req("keep-existing",null,3)))==-73&&SecurityLevelInterceptor.Companion.getKeys().get(oldKey)==oldInfo,"rejected early-boot import preserves an existing alias");
  check(s.onPreTransact(target,3,0,10001,1,req("early-symmetric",null,32)) instanceof BinderInterceptor.Continue,"symmetric import preserves hardware path");
  check(s.onPreTransact(target,3,0,1000,1,req("system-import",null,3)) instanceof BinderInterceptor.Continue,"system UID import preserves hardware path");
  check(s.onPreTransact(target,3,0,10001,1,req("foreign-parent",key("foreign"),3)) instanceof BinderInterceptor.Continue,"foreign attestation parent preserves hardware path");
  PkgConfig.target=false;check(s.onPreTransact(target,3,0,10001,1,req("outside",null,3)) instanceof BinderInterceptor.Skip,"non-target import preserves original path");PkgConfig.target=true;
  var latency=Class.forName("io.github.beakthoven.TrickyStoreOSS.interceptors.OperationLatency");Object instance=latency.getField("INSTANCE").get(null);
  double[] samples=new double[9];boolean newApi=Arrays.stream(latency.getDeclaredMethods()).anyMatch(m->m.getName().equals("after"));
  if(newApi){
   var kind=Class.forName(latency.getName()+"$Kind");Object ec=Arrays.stream(kind.getEnumConstants()).filter(e->e.toString().equals("KEY_GEN_EC")).findFirst().orElseThrow();var m=latency.getMethod("after",kind);
   m.invoke(instance,ec);
   for(int i=0;i<samples.length;i++){long start=System.nanoTime();m.invoke(instance,ec);samples[i]=(System.nanoTime()-start)/1e6;}
  }else{
   var m=latency.getMethod("pad",long.class,double.class);m.invoke(instance,System.nanoTime()-1_000_000_000L,18.0);
   for(int i=0;i<samples.length;i++){long start=System.nanoTime();m.invoke(instance,start-1_000_000_000L,18.0);samples[i]=(System.nanoTime()-start)/1e6;}
  }
  System.out.println("MEASURE completed-work EC extra delay median ms="+median(samples)+"; host runtime, not phone timing");
  check(median(samples)>2.0,"TEE80 post-operation delay remains after operation work has completed");
  if(!newApi){
   Field f=SecurityLevelInterceptor.class.getDeclaredField("realKeygenEmaMs");f.setAccessible(true);f.set(s,1.0);
   Method m=SecurityLevelInterceptor.class.getDeclaredMethod("padForgedKeygen",long.class,int.class);m.setAccessible(true);
   for(int i=0;i<samples.length;i++){long start=System.nanoTime();m.invoke(s,start,3);samples[i]=(System.nanoTime()-start)/1e6;}
   System.out.println("MEASURE EC delay after 1ms shared HAL calibration median ms="+median(samples));
  }else check(Arrays.stream(SecurityLevelInterceptor.class.getDeclaredFields()).noneMatch(f->f.getName().equals("realKeygenEmaMs")),"unrelated hardware operations cannot shorten EC/RSA software delay");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; host production-method probe, not Luna runtime");
  if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,TEST/'Tee80DeltaProbe.java']):
    if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'Tee80DeltaProbe'])
label=sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'tee80-delta-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
