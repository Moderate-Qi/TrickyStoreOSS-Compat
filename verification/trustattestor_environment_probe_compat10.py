from pathlib import Path
import os, sys, shutil
BASE=Path(__file__).resolve().parent
p=BASE/'import_parent_probe.py'
env={'__file__':str(p),'__name__':'environment_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (',1)[0],str(p),'exec'),env)
cert, SHARED, OLDTEST, put=[env[n] for n in ('cert','CORE','TEST','put')]
ROOT=cert.RUN/'trustattestor-env-compat10'; CORE=ROOT/'core'; TEST=ROOT/'tests'
CORE.mkdir(parents=True,exist_ok=True);TEST.mkdir(parents=True,exist_ok=True)
classes=cert.RUN/'app/intermediates/built_in_kotlinc/release/compileReleaseKotlin/classes'
prefix='io/github/beakthoven/TrickyStoreOSS'
for rel,patterns in [(prefix,['AndroidUtils*.class','AttestUtils*.class']), (prefix+'/config',['PkgConfig*.class','CustomPatchLevel*.class'])]:
 for pattern in patterns:
  for src in (classes/rel).glob(pattern):
   dest=CORE/rel/src.name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dest)
put(CORE,'android/os/Build.java','''package android.os;public class Build {
 public static class VERSION {public static int SDK_INT=36;public static String RELEASE="16",SECURITY_PATCH="2026-10-01";}
}''')
put(CORE,'android/os/SystemProperties.java','''package android.os;public class SystemProperties {
 public static java.util.Map<String,String> values=new java.util.HashMap<>();
 public static String get(String k,String d){return values.getOrDefault(k,d);}public static void set(String k,String v){values.put(k,v);}
}''')
ref_dir=BASE/'reference/TrustAttestor-v1.5'
source=ref_dir if ref_dir.exists() else BASE.parent/'trustattestor-v15/source/android/dex/src/main/java/com/lingqing/trustattestor'
put(TEST,'com/lingqing/trustattestor/AttestationStateEvidence.java',(source/'AttestationStateEvidence.java').read_text(encoding='utf-8'))
# Keep the original patch-level decision methods verbatim; only Android I/O carriers are supplied.
text=(source/'KeyAttestation.java').read_text(encoding='utf-8')
methods=text[text.index('    private static int patchMonthIndexFromString('):text.index('    private static byte[] getX509ExtensionInnerBytes(',text.index('    private static int patchMonthIndexFromString('))]
put(TEST,'com/lingqing/trustattestor/PatchDecision.java','''package com.lingqing.trustattestor;
import android.os.Build;import android.os.SystemProperties;
public class PatchDecision {
 static class Attestation {Integer os,s,v,b;Integer getOsVersion(){return os;}Integer getOsPatchLevel(){return s;}Integer getVendorPatchLevel(){return v;}Integer getBootPatchLevel(){return b;}}
 static class AttestationResult {Attestation showAttestation=new Attestation();}
 static class ActiveProbeResult {int highCount;void high(String s){highCount++;}void skipped(String s){}void notApplicable(String s){}void normal(String s){}void warn(String s){}}
 static int parseReleaseMajor(String s){return Integer.parseInt(s.split("\\\\.")[0]);}
 public static int verify(int os,Integer s,Integer v,Integer b){var a=new AttestationResult();a.showAttestation.os=os;a.showAttestation.s=s;a.showAttestation.v=v;a.showAttestation.b=b;var r=new ActiveProbeResult();runPatchLevelConsistencyProbe(a,r);return r.highCount;}
'''+methods+'\n}\n')
put(TEST,'EnvironmentProbe.java',r'''
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.config.*;
import android.os.*;import java.nio.file.*;import java.util.*;
import com.lingqing.trustattestor.*;
public class EnvironmentProbe {
 static int passed,failed;static Path root;
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)passed++;else failed++;}
 static void config(String s)throws Exception{var p=root.resolve("config-"+System.nanoTime()+".txt");Files.writeString(p,s);PkgConfig.INSTANCE.updatePatchLevel(p.toFile());}
 static void cached(int os,Integer vendor,Integer boot)throws Exception{
  var d=new AttestUtils.AttestationData(new byte[32],new byte[32],300,300,os,new byte[32],vendor,boot);
  var r=new AttestUtils.ProbeResult(AttestUtils.ProbeStatus.AVAILABLE,d,null,null);
  var f=AttestUtils.class.getDeclaredField("cachedProbeResult");f.setAccessible(true);f.set(null,r);
 }
 public static void main(String[] args)throws Exception{
  root=Path.of(args[0]);Files.createDirectories(root);
  var pm=(android.content.pm.IPackageManager)java.lang.reflect.Proxy.newProxyInstance(EnvironmentProbe.class.getClassLoader(),new Class[]{android.content.pm.IPackageManager.class},(p,m,a)->m.getName().equals("getPackagesForUid")?new String[]{((Integer)a[0])==10002?"com.google.android.gms":"com.fixture.client"}:null);
  var field=PkgConfig.class.getDeclaredField("iPm");field.setAccessible(true);field.set(null,pm);
  var u=AndroidUtils.INSTANCE;cached(140000,20250805,20250805);
  SystemProperties.values.put("ro.vendor.build.security_patch","2026-10-01");
  long built=java.time.LocalDate.of(2025,8,12).atStartOfDay(java.time.ZoneOffset.UTC).toEpochSecond();SystemProperties.values.put("ro.bootimage.build.date.utc",Long.toString(built));
  PkgConfig.INSTANCE.updatePatchLevel(null);
  check(u.getOsVersion()==160000,"framework Android version takes precedence over stale native version");
  check(u.patchLevel(10001)==202610&&u.vendorPatchLevelLong(10001)==20261001&&u.bootPatchLevelLong(10001)==20250805,"component defaults use framework, vendor property and native boot independently");
  check(PatchDecision.verify(u.getOsVersion(),u.patchLevel(10001),u.vendorPatchLevelLong(10001),u.bootPatchLevelLong(10001))==0,"original TrustAttestor patch decision accepts coherent component defaults");
  check(PatchDecision.verify(140000,202610,20261001,20261001)>0,"original TrustAttestor reproduces old OS/version and copied-boot-date mismatch");
  config("system=202610\nboot=2026-10-01\nvendor=2026-10-01\n# PIF_GOOGLE_PATCH_BEGIN\n[com.google.android.gms]\nsystem=202610\nboot=2026-10-05\nvendor=2026-10-05\n# PIF_GOOGLE_PATCH_END\n");
  check(u.bootPatchLevelLong(10001)==20250805,"existing PIF split global boot date resolves to native component");
  check(u.patchLevel(10002)==202610&&u.bootPatchLevelLong(10002)==20261005&&u.vendorPatchLevelLong(10002)==20261005,"explicit Google package dates remain unchanged");
  check(PatchDecision.verify(u.getOsVersion(),u.patchLevel(10001),u.vendorPatchLevelLong(10001),u.bootPatchLevelLong(10001))==0,"original TrustAttestor accepts migrated PIF split defaults");
  config("system=202610\nboot=2026-10-05\nvendor=2026-10-05\n");check(u.bootPatchLevelLong(10001)==20261005,"explicit global date outside managed PIF split remains honored");
  config("system=prop\nvendor=device_default\nboot=device_default\n");check(u.vendorPatchLevelLong(10001)==20250805&&u.bootPatchLevelLong(10001)==20250805,"device_default retains native per-component values");
  config("system=prop\nboot=no\nvendor=no\n");check(u.bootPatchLevelLong(10001)==-1&&u.vendorPatchLevelLong(10001)==-1,"explicit omission setting preserved");
  config("system=prop\nboot=no\nvendor=no\n# PIF_GOOGLE_PATCH_BEGIN\n# PIF_GOOGLE_PATCH_END\n");check(u.bootPatchLevelLong(10001)==-1,"explicit omission setting preserved inside managed PIF split");
  PkgConfig.INSTANCE.updatePatchLevel(null);cached(140000,null,null);check(u.bootPatchLevelLong(10001)==20250812,"absent native boot field uses boot image build date");
  SystemProperties.values.put("ro.bootimage.build.security_patch","2025-08-05");check(u.bootPatchLevelLong(10001)==20250805,"boot image SPL property takes precedence over date fallback");
  SystemProperties.values.remove("ro.bootimage.build.security_patch");SystemProperties.values.remove("ro.bootimage.build.date.utc");check(u.bootPatchLevelLong(10001)==-1,"unavailable boot component omitted instead of borrowing framework date");
  Build.VERSION.RELEASE="12.1";check(u.getOsVersion()==120100,"Android maintenance release encoding preserved");Build.VERSION.RELEASE="preview";check(u.getOsVersion()==160000,"preview release uses SDK map");Build.VERSION.RELEASE="16";
  check(AttestationStateEvidence.isDeviceStateConsistent(0,true,"locked")&&AttestationStateEvidence.isBootStateConsistent(0,"green"),"original TrustAttestor state decision accepts locked/verified plus matching properties");
  check(!AttestationStateEvidence.isDeviceStateConsistent(0,true,"unlocked")&&!AttestationStateEvidence.isBootStateConsistent(0,"orange"),"original TrustAttestor reproduces inconsistent boot-property finding");
  var auth=new android.system.keystore2.Authorization();auth.keyParameter=new android.hardware.security.keymint.KeyParameter();auth.keyParameter.tag=android.hardware.security.keymint.Tag.OS_VERSION;auth.keyParameter.value=android.hardware.security.keymint.KeyParameterValue.integer(140000);auth.securityLevel=1;
  var patched=CertificateHack.INSTANCE.patchAuthorizations(new android.system.keystore2.Authorization[]{auth},10001);check(patched[0].keyParameter.value.getInteger()==160000,"patched hardware metadata OS version agrees with certificate presentation");
  java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
  var gen=java.security.KeyPairGenerator.getInstance("EC");gen.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));var key=gen.generateKeyPair();
  var cn=new org.bouncycastle.asn1.x500.X500Name("CN=Component Fixture");var builder=new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(cn,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),cn,key.getPublic());
  var tee=new org.bouncycastle.asn1.DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{new org.bouncycastle.asn1.DERTaggedObject(true,705,new org.bouncycastle.asn1.ASN1Integer(140000)),new org.bouncycastle.asn1.DERTaggedObject(true,718,new org.bouncycastle.asn1.ASN1Integer(20250805)),new org.bouncycastle.asn1.DERTaggedObject(true,719,new org.bouncycastle.asn1.ASN1Integer(20250805))});
  var ext=new org.bouncycastle.asn1.DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{new org.bouncycastle.asn1.ASN1Integer(300),new org.bouncycastle.asn1.ASN1Enumerated(1),new org.bouncycastle.asn1.ASN1Integer(300),new org.bouncycastle.asn1.ASN1Enumerated(1),new org.bouncycastle.asn1.DEROctetString(new byte[]{1,2,3}),new org.bouncycastle.asn1.DEROctetString(new byte[0]),new org.bouncycastle.asn1.DERSequence(),tee});
  builder.addExtension(new org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"),false,ext);var encoded=builder.build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(key.getPrivate())).getEncoded();
  var parse=AttestUtils.class.getDeclaredMethod("parseAttestationData",byte[].class,byte[].class);parse.setAccessible(true);var parsed=(AttestUtils.AttestationData)parse.invoke(AttestUtils.INSTANCE,encoded,new byte[]{1,2,3});check(parsed!=null&&parsed.getBootPatchLevel()==20250805&&parsed.getVendorPatchLevel()==20250805,"production native-attestation parser retains vendor and boot fields from signed DER certificate");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production AndroidUtils/Config with host properties and original TrustAttestor decisions");if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,SHARED,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],[cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,*TEST.rglob('*.java')]):
 if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'EnvironmentProbe',ROOT/'fixtures'])
(BASE/'trustattestor-environment-compat10.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
