using System;
using System.IO;
using System.Runtime.InteropServices;
public partial class Engine {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
 struct Catalog {public int size;[MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string path;}
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
 struct Member {public int size,version;public string catalog,tag,path;public IntPtr handle,hash;public int length;public IntPtr context,admin;}
 const string Trust="wintrust.dll";
 [DllImport(Trust,CharSet=CharSet.Unicode,ExactSpelling=true)]static extern bool CryptCATAdminAcquireContext2(out IntPtr ctx,IntPtr subsystem,string alg,IntPtr policy,int flags);
 [DllImport(Trust)]static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr ctx,IntPtr file,ref int length,[Out]byte[] hash,int flags);
 [DllImport(Trust)]static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr ctx,byte[] hash,int length,int flags,IntPtr prev);
 [DllImport(Trust)]static extern bool CryptCATCatalogInfoFromContext(IntPtr cat,ref Catalog info,int flags);
 [DllImport(Trust)]static extern bool CryptCATAdminReleaseCatalogContext(IntPtr ctx,IntPtr cat,int flags);
 [DllImport(Trust)]static extern bool CryptCATAdminReleaseContext(IntPtr ctx,int flags);
 static bool CatalogValid(string path){
  IntPtr ctx,cat=IntPtr.Zero;
  if(!CryptCATAdminAcquireContext2(out ctx,IntPtr.Zero,"SHA256",IntPtr.Zero,0))return false;
  try{
   using(var stream=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
    var handle=stream.SafeFileHandle.DangerousGetHandle();int length=32;byte[] hash=new byte[length];
    if(!CryptCATAdminCalcHashFromFileHandle2(ctx,handle,ref length,hash,0)||length!=32)return false;
    cat=CryptCATAdminEnumCatalogFromHash(ctx,hash,length,0,IntPtr.Zero);
    var info=new Catalog{size=Marshal.SizeOf(typeof(Catalog))};
    if(cat==IntPtr.Zero||!CryptCATCatalogInfoFromContext(cat,ref info,0))return false;
    var m=new Member{size=Marshal.SizeOf(typeof(Member)),catalog=info.path,tag=Hex(hash),path=path,handle=handle,admin=ctx};
    IntPtr p=Marshal.AllocHGlobal(m.size);Marshal.StructureToPtr(m,p,false);
    try{
     var g=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
     var d=new Data{size=Marshal.SizeOf(typeof(Data)),ui=2,choice=2,file=p,flags=0x1010};
     return WinVerifyTrust(new IntPtr(-1),ref g,ref d)==0;
    }finally{Marshal.DestroyStructure(p,typeof(Member));Marshal.FreeHGlobal(p);}
   }
  }finally{if(cat!=IntPtr.Zero)CryptCATAdminReleaseCatalogContext(ctx,cat,0);CryptCATAdminReleaseContext(ctx,0);}
 }
}
