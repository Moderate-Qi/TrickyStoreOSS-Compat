from pathlib import Path
import os, sys
BASE=Path(__file__).resolve().parent
p=BASE/'import_parent_probe.py'
env={'__file__':str(p),'__name__':'inventory_setup'}
exec(compile(p.read_text(encoding='utf-8').rsplit('\nfor args in (',1)[0],str(p),'exec'),env)
cert, SHARED, OLDTEST, put=[env[n] for n in ('cert','CORE','TEST','put')]
ROOT=cert.RUN/'trustattestor-compat10'; CORE=ROOT/'core'; TEST=ROOT/'tests'
CORE.mkdir(parents=True,exist_ok=True);TEST.mkdir(parents=True,exist_ok=True)
parcel=(SHARED/'android/os/Parcel.java').read_text(encoding='utf-8')
parcel=parcel.replace('public void readException(){}','public void readException(){if(pos<values.size()&&values.get(pos) instanceof RuntimeException)throw (RuntimeException)values.get(pos++);}')
parcel=parcel.replace('return (values.size()-pos)*16;', 'return 512;')
parcel=parcel.replace(' public int readInt()', ''' public int dataSize(){return 512;}
 public long readLong(){return (Long)values.get(pos++);} public String readString(){return (String)values.get(pos++);}
 public void writeInt(int x){values.add(x);} public void writeLong(long x){values.add(x);} public void writeString(String x){values.add(x);}
 public <T extends Parcelable>void writeTypedArray(T[] x,int f){values.add(x);}
 public int readInt()''')
put(CORE,'android/os/Parcel.java',parcel)
put(CORE,'android/system/keystore2/IKeystoreService.java', '''package android.system.keystore2;
public interface IKeystoreService {String DESCRIPTOR="android.system.keystore2.IKeystoreService";
 class Stub {public static final int TRANSACTION_getKeyEntry=2,TRANSACTION_updateSubcomponent=3,TRANSACTION_listEntries=4,TRANSACTION_deleteKey=5,TRANSACTION_grant=6,TRANSACTION_ungrant=7,TRANSACTION_getNumberOfEntries=9,TRANSACTION_listEntriesBatched=10;}}
''')
put(CORE,'android/database/Cursor.java', '''package android.database;
public interface Cursor extends java.io.Closeable {boolean moveToNext();String getString(int n);void close();}''')
put(CORE,'android/database/sqlite/SQLiteDatabase.java', '''package android.database.sqlite;
import java.util.*;import android.database.Cursor;
public final class SQLiteDatabase implements java.io.Closeable { public interface CursorFactory {}
 public static final int OPEN_READONLY=1,NO_LOCALIZED_COLLATORS=16;
 public static final Map<String,List<String>> aliases=new HashMap<>();public static int opens,closes,cursors;public static boolean fail;
 public static SQLiteDatabase openDatabase(String p,CursorFactory f,int flags){opens++;if(!p.equals("/data/misc/keystore/persistent.sqlite")||flags!=17)throw new AssertionError("read-only database path/flags");if(fail)throw new IllegalStateException("fixture read denied");return new SQLiteDatabase();}
 public Cursor rawQuery(String q,String[] args){if(!q.contains("namespace = ?")||!q.contains("key_type = 0")||!q.contains("state = 1"))throw new AssertionError("live CLIENT APP owner filter");var rows=aliases.getOrDefault(args[0],List.of());return new Cursor(){int i=-1;public boolean moveToNext(){return ++i<rows.size();}public String getString(int n){return rows.get(i);}public void close(){cursors++;}};}
 public void close(){closes++;}
}''')
ref_dir=BASE/'reference/TrustAttestor-v1.5'
source=(ref_dir if ref_dir.exists() else BASE.parent/'trustattestor-v15/source/android/dex/src/main/java/com/lingqing/trustattestor')/'KeystoreStatePlaneEvidence.java'
put(TEST,'com/lingqing/trustattestor/KeystoreStatePlaneEvidence.java',source.read_text(encoding='utf-8'))
put(TEST,'com/lingqing/trustattestor/InventoryProbe.java',r'''package com.lingqing.trustattestor;
import android.os.*;import android.system.keystore2.*;import android.database.sqlite.SQLiteDatabase;
import io.github.beakthoven.TrickyStoreOSS.*;import io.github.beakthoven.TrickyStoreOSS.interceptors.*;import java.util.*;
public class InventoryProbe {
 static int passed,failed;static final int UID=10001;static Keystore2Interceptor k=Keystore2Interceptor.INSTANCE;static IBinder target;
 static void check(boolean v,String s){System.out.println((v?"PASS ":"FAIL ")+s);if(v)passed++;else failed++;}
 static KeyDescriptor descriptor(String alias,int domain,long n){var d=new KeyDescriptor();d.alias=alias;d.domain=domain;d.nspace=n;return d;}
 static KeyEntryResponse store(String alias,long n,int uid){var r=new KeyEntryResponse();r.metadata=new KeyMetadata();r.metadata.key=descriptor(null,4,n);r.metadata.certificate=new byte[]{1,2,3,(byte)n};r.metadata.certificateChain=new byte[]{4,5,6};var key=new SecurityLevelInterceptor.Key(uid,alias);SecurityLevelInterceptor.Companion.getKeys().put(key,new SecurityLevelInterceptor.Info(null,null,r,new CertificateGen.KeyGenParameters()));SecurityLevelInterceptor.Companion.getKeysByNspace().put(n,key);return r;}
 static BinderInterceptor.Result post(int uid,int domain,long ns,int real){return k.onPostTransact(target,9,0,uid,1,Parcel.of(domain,ns),Parcel.of(real),0);}
 static int count(int uid,int real){var r=post(uid,0,-1,real);return r instanceof BinderInterceptor.OverrideReply?((BinderInterceptor.OverrideReply)r).getReply().readInt():real;}
 static KeyEntryResponse read(KeyDescriptor d){var r=k.onPreTransact(target,2,0,UID,1,Parcel.of(d));return r instanceof BinderInterceptor.OverrideReply?((BinderInterceptor.OverrideReply)r).getReply().readTypedObject(null):null;}
 static KeystoreStatePlaneEvidence.AliasObservation observation(String a,long n){var app=read(descriptor(a,0,-1));var id=read(descriptor(null,4,n));return new KeystoreStatePlaneEvidence.AliasObservation(a,4,n,snapshot("APP",app),snapshot("KEY_ID",id),app.metadata.certificate);}
 static KeystoreStatePlaneEvidence.RouteSnapshot snapshot(String name,KeyEntryResponse r){var m=r.metadata;return new KeystoreStatePlaneEvidence.RouteSnapshot(name,m.key.domain,m.key.nspace,m.certificate,m.certificateChain);}
 public static void main(String[] args)throws Exception{
  target=(IBinder)java.lang.reflect.Proxy.newProxyInstance(InventoryProbe.class.getClassLoader(),new Class[]{IBinder.class},(p,m,a)->m.getName().equals("equals")?p==a[0]:null);var f=BaseKeystoreInterceptor.class.getDeclaredField("keystore");f.setAccessible(true);f.set(k,target);
  var state=SecurityLevelInterceptor.Companion;state.getKeys().clear();state.getKeysByNspace().clear();
  int before=count(UID,0);check(before==0,"empty inventory baseline retained");
  store("first",777,UID);int first=count(UID,0);var a=observation("first",777);check(first==1,"first software key increments platform count");
  store("second",778,UID);int second=count(UID,0);var b=observation("second",778);check(second==2,"second distinct software key increments platform count");
  var list=k.onPostTransact(target,4,0,UID,1,Parcel.of(0,-1L),Parcel.of((Object)new KeyDescriptor[0]),0);check(((BinderInterceptor.OverrideReply)list).getReply().createTypedArray(KeyDescriptor.CREATOR).length==second,"listEntries and getNumberOfEntries agree");
  for(String alias:List.of("first","second"))check(k.onPreTransact(target,5,0,UID,1,Parcel.of(descriptor(alias,0,-1))) instanceof BinderInterceptor.OverrideReply,"production deleteKey completes for "+alias);
  int cleanup=count(UID,0);check(cleanup==before,"delete cleanup restores baseline");
  check(KeystoreStatePlaneEvidence.ledger(before,first,second,cleanup,a,b,true).status==KeystoreStatePlaneEvidence.Status.VERIFIED,"original TrustAttestor v1.5 ledger decision VERIFIED");
  check(KeystoreStatePlaneEvidence.ledger(0,0,0,0,a,b,true).status==KeystoreStatePlaneEvidence.Status.DETECTED,"unmerged compat8 count trajectory reproduces original detector finding");
  check(SQLiteDatabase.opens==0,"empty hardware inventory uses zero database reads");
  store("shared",790,UID);store("new",791,UID);store("other",792,10002);SQLiteDatabase.aliases.put("10001",List.of("shared","hardware"));
  check(count(UID,2)==3,"same native/software alias counted once alongside real-only and software-only keys");
  check(count(10003,7)==7,"other UID inventory preserved");
  check(post(UID,2,-1,8) instanceof BinderInterceptor.Skip,"SELINUX inventory retains native response");
  check(SQLiteDatabase.opens==SQLiteDatabase.closes&&SQLiteDatabase.closes==SQLiteDatabase.cursors,"read-only connections and cursors close after query");
  SQLiteDatabase.fail=true;check(post(UID,0,-1,2) instanceof BinderInterceptor.Skip,"database permission/read failure retains original platform reply");SQLiteDatabase.fail=false;
  check(k.onPostTransact(target,9,0,UID,1,Parcel.of(0,-1L),Parcel.of(new android.os.ServiceSpecificException(6)),0) instanceof BinderInterceptor.Skip,"platform exception retained");
  check(k.onPostTransact(target,9,0,UID,1,Parcel.of(0,-1L),Parcel.of(2),-32) instanceof BinderInterceptor.Skip,"failed Binder transaction retained");
  check(post(UID,0,-1,-1) instanceof BinderInterceptor.Skip,"invalid native count retained");
  check(post(UID,0,10003,2) instanceof BinderInterceptor.OverrideReply,"APP input namespace uses caller UID consistently with listEntries");
  System.out.println("RESULT passed="+passed+" failed="+failed+"; production Binder handlers, Android Parcel/SQLite host stand-ins, original TrustAttestor v1.5 classification");if(failed!=0)System.exit(1);
 }
}''')
runtime=os.pathsep.join(map(str,[CORE,SHARED,cert.CORE,BASE/'jvm-probes/core',BASE/'jvm-probes/memory-store',cert.CP]))
for args in ([cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',CORE,*CORE.rglob('*.java')],[cert.JAVA/'javac.exe','-encoding','UTF-8','-cp',runtime,'-d',TEST,*TEST.rglob('*.java')]):
 if cert.run(args).returncode:sys.exit(2)
r=cert.run([cert.JAVA/'java.exe','-cp',str(TEST)+os.pathsep+runtime,'com.lingqing.trustattestor.InventoryProbe'])
(BASE/'trustattestor-inventory-compat10.log').write_text(r.stdout.decode('utf-8')+r.stderr.decode('utf-8'),encoding='utf-8')
sys.exit(r.returncode)
