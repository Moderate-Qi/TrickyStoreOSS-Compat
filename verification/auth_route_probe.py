from pathlib import Path
import importlib.util, os, subprocess, sys

BASE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('cert_fixture_setup',BASE/'luna_certificate_contract.py')
cert=importlib.util.module_from_spec(spec);spec.loader.exec_module(cert)
ROOT=cert.RUN/'auth-route-probe'
CORE=ROOT/'core';TEST=ROOT/'tests'
for p in (CORE,TEST):p.mkdir(parents=True,exist_ok=True)
put=cert.put
put(CORE,'android/os/Binder.java','''package android.os;
public class Binder {public Binder(){} protected boolean onTransact(int c,Parcel d,Parcel r,int f){return false;}}
''')
put(CORE,'android/os/Parcel.java','''package android.os;
public final class Parcel {
 private final java.util.ArrayList<Object> values=new java.util.ArrayList<>();private int pos;
 public static Parcel of(Object...v){Parcel p=obtain();java.util.Collections.addAll(p.values,v);return p;}
 public static Parcel obtain(){return new Parcel();} public void enforceInterface(String s){}
 @SuppressWarnings("unchecked") public <T>T readTypedObject(Parcelable.Creator<T> c){return (T)values.get(pos++);}
 @SuppressWarnings("unchecked") public <T>T[] createTypedArray(Parcelable.Creator<T> c){return (T[])values.get(pos++);}
 public int readInt(){return (Integer)values.get(pos++);} public boolean readBoolean(){return (Boolean)values.get(pos++);}
 public byte[] createByteArray(){return (byte[])values.get(pos++);}
 public void readException(){} public void writeNoException(){}
 public <T extends Parcelable>void writeTypedObject(T o,int flags){values.add(o);}
 public void writeException(Exception e){values.add(e);} public int dataAvail(){return (values.size()-pos)*16;}
 public void setDataPosition(int p){pos=p;} public void recycle(){} public byte[] marshall(){return new byte[]{1};}
}''')
pkg=(cert.CORE/'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java').read_text(encoding='utf-8')
pkg=pkg.replace('public static final PkgConfig INSTANCE=new PkgConfig();','public static final PkgConfig INSTANCE=new PkgConfig(); public static boolean target=true; public boolean needGenerate(int uid){return target;} public boolean needHack(int uid){return false;}')
put(CORE,'io/github/beakthoven/TrickyStoreOSS/config/PkgConfig.java',pkg)
put(TEST,'AuthRouteProbe.java','''
import java.security.*;import java.security.cert.*;import java.security.spec.*;import java.util.*;
import org.bouncycastle.asn1.*;import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.*;import org.bouncycastle.cert.jcajce.*;import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import android.hardware.security.keymint.*;import android.system.keystore2.*;import android.os.*;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.config.*;
import io.github.beakthoven.TrickyStoreOSS.interceptors.*;
public final class AuthRouteProbe {
 static int pass,fail;static final String OID="1.3.6.1.4.1.11129.2.1.17";
 static void check(boolean b,String s){System.out.println((b?"PASS ":"FAIL ")+s);if(b)pass++;else fail++;}
 static KeyParameter p(int t,KeyParameterValue v){KeyParameter p=new KeyParameter();p.tag=t;p.value=v;return p;}
 static KeyDescriptor key(String alias){KeyDescriptor d=new KeyDescriptor();d.domain=0;d.nspace=-1;d.alias=alias;return d;}
 static KeyParameter[] params(boolean auth,boolean unlocked){ArrayList<KeyParameter> ps=new ArrayList<>(List.of(p(Tag.ALGORITHM,KeyParameterValue.algorithm(3)),p(Tag.PURPOSE,KeyParameterValue.keyPurpose(2)),p(Tag.DIGEST,KeyParameterValue.digest(4)),p(Tag.ATTESTATION_CHALLENGE,KeyParameterValue.blob(new byte[]{1,2}))));
  if(auth){ps.add(p(Tag.USER_SECURE_ID,KeyParameterValue.longInteger(7)));ps.add(p(Tag.USER_AUTH_TYPE,KeyParameterValue.hardwareAuthenticatorType(2)));ps.add(p(Tag.AUTH_TIMEOUT,KeyParameterValue.integer(30)));}
  else ps.add(p(Tag.NO_AUTH_REQUIRED,KeyParameterValue.boolValue(true)));
  if(unlocked)ps.add(p(Tag.UNLOCKED_DEVICE_REQUIRED,KeyParameterValue.boolValue(true)));
  return ps.toArray(new KeyParameter[0]);}
 static Parcel request(String alias,KeyParameter[] ps){return Parcel.of(key(alias),null,ps,0,new byte[32]);}
 public static void main(String[] a)throws Exception{
  Security.addProvider(new BouncyCastleProvider());
  IBinder target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(AuthRouteProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,v)->null);
  SecurityLevelInterceptor interceptor=new SecurityLevelInterceptor(new IKeystoreSecurityLevel(){},1);
  var auth=interceptor.onPreTransact(target,1,0,10001,1,request("auth",params(true,false)));
  check(auth instanceof BinderInterceptor.Continue,"auth-bound target keeps post-transaction processing");
  var unlocked=interceptor.onPreTransact(target,1,0,10001,1,request("unlocked",params(false,true)));
  check(unlocked instanceof BinderInterceptor.Continue,"unlocked-device policy keeps post-transaction processing");
  PkgConfig.target=false;check(interceptor.onPreTransact(target,1,0,10001,1,request("other",params(true,false))) instanceof BinderInterceptor.Skip,"non-target policy is forwarded without interception");PkgConfig.target=true;
  for(int curve:new int[]{4,9}){
   var ps=new ArrayList<KeyParameter>(Arrays.asList(params(false,false)));ps.add(p(Tag.EC_CURVE,KeyParameterValue.ecCurve(curve)));
   check(interceptor.onPreTransact(target,1,0,10001,1,request("curve-"+curve,ps.toArray(new KeyParameter[0]))) instanceof BinderInterceptor.Continue,"unsupported EC curve "+curve+" stays in hardware with reply processing");
  }
  var badSize=new ArrayList<KeyParameter>(Arrays.asList(params(false,false)));badSize.add(p(Tag.EC_CURVE,KeyParameterValue.ecCurve(1)));badSize.add(p(Tag.KEY_SIZE,KeyParameterValue.integer(384)));
  check(interceptor.onPreTransact(target,1,0,10001,1,request("bad-size",badSize.toArray(new KeyParameter[0]))) instanceof BinderInterceptor.Continue,"EC curve/size mismatch retains hardware validation");
  var tripleDes=params(false,false);tripleDes[0]=p(Tag.ALGORITHM,KeyParameterValue.algorithm(33));
  check(interceptor.onPreTransact(target,1,0,10001,1,request("3des",tripleDes)) instanceof BinderInterceptor.Continue,"non-RSA/EC algorithm retains hardware implementation");
  var badSubject=new ArrayList<KeyParameter>(Arrays.asList(params(false,false)));badSubject.add(p(Tag.EC_CURVE,KeyParameterValue.ecCurve(1)));badSubject.add(p(Tag.CERTIFICATE_SUBJECT,KeyParameterValue.blob(new byte[]{0x30,0x7f})));
  check(interceptor.onPreTransact(target,1,0,10001,1,request("bad-subject",badSubject.toArray(new KeyParameter[0]))) instanceof BinderInterceptor.Continue,"malformed known generation parameter retains hardware validation");
  KeyPairGenerator g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));KeyPair root=g.generateKeyPair(),subject=g.generateKeyPair();X500Name rn=new X500Name("CN=Auth Fixture Root");
  var rootCert=new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(rn,java.math.BigInteger.ONE,new Date(0),new Date(253402300799000L),rn,root.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));
  KeyBoxUtils.boxes.put("EC",new CertificateGen.KeyBox(root,List.of(rootCert)));
  DERSequence rot=new DERSequence(new ASN1Encodable[]{new DEROctetString(new byte[32]),ASN1Boolean.FALSE,new ASN1Enumerated(2),new DEROctetString(new byte[32])});
  DERSequence kd=new DERSequence(new ASN1Encodable[]{new ASN1Integer(400),new ASN1Enumerated(1),new ASN1Integer(400),new ASN1Enumerated(1),new DEROctetString(new byte[]{1,2}),new DEROctetString(new byte[0]),new DERSequence(),new DERSequence(new DERTaggedObject(true,704,rot))});
  var b=new JcaX509v3CertificateBuilder(rn,java.math.BigInteger.TWO,new Date(0),new Date(253402300799000L),new X500Name("CN=Auth Fixture Leaf"),subject.getPublic());b.addExtension(new org.bouncycastle.asn1.ASN1ObjectIdentifier(OID),false,kd);
  var leaf=new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())));
  KeyMetadata meta=new KeyMetadata();meta.certificate=leaf.getEncoded();meta.certificateChain=rootCert.getEncoded();meta.key=key(null);meta.key.nspace=123;
  var state=SecurityLevelInterceptor.Companion;var oldKey=new SecurityLevelInterceptor.Key(10001,"auth");var oldResponse=new KeyEntryResponse();oldResponse.metadata=new KeyMetadata();oldResponse.metadata.key=key(null);oldResponse.metadata.key.nspace=999;
  state.getKeys().put(oldKey,new SecurityLevelInterceptor.Info(root,null,oldResponse,new CertificateGen.KeyGenParameters()));state.getKeysByNspace().put(999L,oldKey);state.getGrants().put(55L,new SecurityLevelInterceptor.GrantInfo(10001,10002,oldKey,1));
  var post=interceptor.onPostTransact(target,1,0,10001,1,request("auth",params(true,false)),Parcel.of(meta),0);
  check(post instanceof BinderInterceptor.OverrideReply,"real hardware reply has a supported metadata post-processor");
  ASN1Sequence record=ASN1Sequence.getInstance(new X509CertificateHolder(meta.certificate).getExtension(new ASN1ObjectIdentifier(OID)).getExtnValue().getOctets());
  ASN1Sequence hw=ASN1Sequence.getInstance(record.getObjectAt(7));ASN1Sequence patched=null;for(var e:hw){var tag=ASN1TaggedObject.getInstance(e);if(tag.getTagNo()==704)patched=ASN1Sequence.getInstance(tag.getBaseObject());}
  check(patched!=null && ASN1Boolean.getInstance(patched.getObjectAt(1)).isTrue() && ASN1Enumerated.getInstance(patched.getObjectAt(2)).getValue().intValue()==0,"post-processor produces internally consistent boot-state metadata");
  check(!SecurityLevelInterceptor.Companion.getKeys().containsKey(new SecurityLevelInterceptor.Key(10001,"auth")),"auth-bound private key stays in the hardware service");
  check(!state.getKeysByNspace().containsKey(999L)&&!state.getGrants().containsKey(55L),"successful hardware replacement retires previous service-owned key ID and grants");
  KeyMetadata next=new KeyMetadata();next.certificate=meta.certificate;next.certificateChain=meta.certificateChain;next.key=key(null);next.key.nspace=124;
  interceptor.onPostTransact(target,1,0,10001,1,request("auth",params(true,false)),Parcel.of(next),0);
  check(!state.getKeysByNspace().containsKey(123L)&&state.getKeysByNspace().containsKey(124L),"hardware-to-hardware replacement retires previous cached key ID");
  System.out.println("RESULT passed="+pass+" failed="+fail+"; queued Parcel host stand-ins, not Android IPC or Luna runtime");
  if(fail!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],
             [cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,TEST/'AuthRouteProbe.java']):
    if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'AuthRouteProbe'])
label=sys.argv[1] if len(sys.argv)>1 else 'current'
(BASE/f'auth-route-{label}.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
