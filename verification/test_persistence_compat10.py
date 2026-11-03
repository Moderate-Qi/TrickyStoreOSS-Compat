from pathlib import Path
import importlib.util, subprocess, os

BASE=Path(__file__).resolve().parent
# Read the shared harness setup up to compilation, without running its seven-case suite.
p=BASE/'run_jvm_probes_compat10.py'
setup=p.read_text(encoding='utf-8').split("run([JAVA/'javac.exe'",1)[0]
env={'__file__':str(p),'__name__':'persistence_probe_setup'}
exec(compile(setup,str(p),'exec'),env)
CORE=env['CORE']; CP=env['CP']; JAVA=env['JAVA']; ROOT=env['ROOT']; put=env['put']; run=env['run']
dest=ROOT/'persistence-tests';dest.mkdir(exist_ok=True)
fixture=ROOT/'storage-fixture';fixture.mkdir(exist_ok=True)
put(dest,'PersistenceProbe.java','''
import java.nio.file.*;import java.lang.reflect.*;import java.util.*;import java.security.*;import java.security.spec.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters;
public class PersistenceProbe {
 static void ok(boolean b,String s){if(!b)throw new AssertionError(s);}
 public static void main(String[] args)throws Exception {
  Path dir=Path.of(args[0]);Object manager=PersistenceManager.INSTANCE;
  Class<?> uc=Class.forName("sun.misc.Unsafe");Field uf=uc.getDeclaredField("theUnsafe");uf.setAccessible(true);Object unsafe=uf.get(null);
  Field field=PersistenceManager.class.getDeclaredField("dir");Object base=uc.getMethod("staticFieldBase",Field.class).invoke(unsafe,field);long offset=(long)uc.getMethod("staticFieldOffset",Field.class).invoke(unsafe,field);uc.getMethod("putObject",Object.class,long.class,Object.class).invoke(unsafe,base,offset,dir.toFile());
  Method serializer=Arrays.stream(PersistenceManager.class.getDeclaredMethods()).filter(m->m.getName().equals("serializeSnapshot")).findFirst().orElseThrow();serializer.setAccessible(true);
  KeyPairGenerator gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));KeyPair pair=gen.generateKeyPair();byte[] owner=new byte[32];Arrays.fill(owner,(byte)7);
  for(int i=0;i<4;i++){
   KeyGenParameters p=new KeyGenParameters();p.setAlgorithm(3);p.setKeySize(256);p.setPurpose(new ArrayList<>(List.of(2)));p.setDigest(new ArrayList<>(List.of(4)));p.setNoAuthRequired(true);p.setAuthPolicyProvenance(CertificateGen.AuthPolicyProvenance.RAW_REQUEST);p.setUsageCountLimit(2);
   if(i>=2){p.setOrigin(2);p.setPurpose(new ArrayList<>(List.of(7)));}
   if(i%2==1){p.setApplicationId(new byte[]{1,2,3});p.setApplicationData(new byte[]{4,5});}
   byte[] data=(byte[])serializer.invoke(PersistenceManager.INSTANCE,10001,"key"+i,1,false,123L+i,0,pair,null,Collections.emptyList(),new byte[]{1},p,new PersistenceManager.UseState(2,null,"boot"),owner);
   ok((data[0]&255)==4+i%2,"version selection");Files.write(dir.resolve("key"+i+".bin"),data);
  }
  var loaded=PersistenceManager.INSTANCE.loadAll(uid->owner);ok(loaded.size()==4,"all four records reload");
  for(var k:loaded){int i=Integer.parseInt(k.getAlias().substring(3));if(i%2==0)ok(k.getParams().getApplicationId()==null,"format 4 unchanged");else{ok(Arrays.equals(k.getParams().getApplicationId(),new byte[]{1,2,3}),"binding id survives reload");ok(Arrays.equals(k.getParams().getApplicationData(),new byte[]{4,5}),"binding data survives reload");}ok(k.getKeyPair().getPublic().equals(pair.getPublic()),"key pair survives reload");if(i>=2)ok(k.getParams().getOrigin()==2&&k.getParams().getPurpose().equals(List.of(7)),"imported parent origin/purpose survive reload");}
  System.out.println("PASS original format-4 and bound format-5 round-trip, key pair, owner identity, application bindings; imported-parent origin/purpose retained");
 }
}''')
full=str(CORE)+os.pathsep+CP
run([JAVA/'javac.exe','-encoding','UTF-8','-cp',full,'-d',dest,*dest.rglob('*.java')],'compile-persistence.log')
run([JAVA/'java.exe','-cp',str(dest)+os.pathsep+full,'PersistenceProbe',fixture],'run-persistence.log')
