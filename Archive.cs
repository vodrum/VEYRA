using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 long zipBudget=512L*1024*1024;
 int zipCount,zipMembers,zipPartial;
 readonly HashSet<string> zipSeen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 static bool BoundedDirectory(Stream f){
  if(f.Length<22||f.Length>134217728)return false;
  f.Position=f.Length-22;
  using(var r=new BinaryReader(f,Encoding.UTF8,true)){
   if(r.ReadUInt32()!=0x06054b50||r.ReadUInt32()!=0)return false;
   int count=r.ReadUInt16();
   if(r.ReadUInt16()!=count||count>512)return false;
   long bytes=r.ReadUInt32(),start=r.ReadUInt32();
   return bytes<=2097152&&bytes+start==f.Length-22&&r.ReadUInt16()==0;
  }
 }
 void ScanZip(string path,string source){
  zipCount++;
  try{
   if(zipBudget<=0||zipCount>4096){zipPartial++;return;}
   using(var f=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
    if(!BoundedDirectory(f)){zipPartial++;return;}
    f.Position=0;
    using(var z=new ZipArchive(f,ZipArchiveMode.Read,false)){
     long remaining=67108864;bool partial=false;
     foreach(var file in z.Entries){
      Stop.ThrowIfCancellationRequested();
      string ext=Path.GetExtension(file.Name).ToLowerInvariant();
      if(!Executable(ext))continue;
      long len=file.Length;
      if(len<=0||len>33554432||len>remaining||len>zipBudget||file.CompressedLength<=0||len>100*file.CompressedLength){partial=true;continue;}
      remaining-=len;zipBudget-=len;
      string hash;
      using(var stream=file.Open())
      using(var sha=SHA256.Create()){
       long read=0;int n;
       while((n=stream.Read(diskBlock,0,65536))>0){
        Stop.ThrowIfCancellationRequested();read+=n;if(read>len)throw new InvalidDataException();
        sha.TransformBlock(diskBlock,0,n,diskBlock,0);
       }
       if(read!=len)throw new InvalidDataException();
       sha.TransformFinalBlock(diskBlock,0,0);hash=Hex(sha.Hash);
      }
      zipMembers++;
      if((Db.Lookup(hash)==null&&!S.Filters.Matches(hash))||!zipSeen.Add(source+"|"+hash))continue;
      S.Items.Add(new Entry{Area="File",Name="ZIP · SHA-256",Hash=hash,Detail=source+" · ZIP · "+len+" B",State=Check});
     }
     if(partial)zipPartial++;
    }
   }
  }catch(OperationCanceledException){throw;}
   catch(Exception){zipPartial++;}
 }
 void ZipSummary(){
  S.Items.Add(new Entry{Area="Archivio",Name="ZIP",State=zipPartial==0?Info:Miss,Detail="ZIP "+zipCount+" · SHA-256 "+zipMembers+" · N/A "+zipPartial});
 }
 public static void ArchiveExplain(Map item){
  item["criterion"]=L.T("SHA-256 di un file tecnico dentro uno ZIP. I nomi interni e il percorso non sono raccolti.");
  item["alternative"]=L.T("Una copia archiviata non dimostra estrazione o utilizzo.");
 }

}
