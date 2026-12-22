using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Threading;
using System.Security.Cryptography;
using System.Diagnostics;
using Microsoft.Win32;

public partial class Engine {
 static bool LocalDrive(DriveType t){return t==DriveType.Fixed||t==DriveType.Removable;}
 static bool Executable(string ext){
  return binary.Contains(ext)||ext==".cpl"||ext==".ocx"||ext==".com"||ext==".drv"||ext==".efi";
 }
 static bool HasGame(byte[] buf,int length){
  for(int i=0;i+4<length;i++){
   if((buf[i]|32)!=102)continue;
   if((buf[i+1]|32)==105&&(buf[i+2]|32)==118&&(buf[i+3]|32)==101&&(buf[i+4]|32)==109)return true;
   if(i+9<length&&buf[i+1]==0&&(buf[i+2]|32)==105&&buf[i+3]==0&&(buf[i+4]|32)==118&&buf[i+5]==0&&(buf[i+6]|32)==101&&buf[i+7]==0&&(buf[i+8]|32)==109&&buf[i+9]==0)return true;
  }
  return false;
 }
 readonly byte[] diskBlock=new byte[262144+9];
 string ReadCandidate(string path,bool pe,out bool relevant,out long size){
  relevant=false;int carry=0;long read=0;var buf=diskBlock;
  using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,65536,FileOptions.SequentialScan))
  using(var sha=new SHA256CryptoServiceProvider()){
   size=f.Length;
   while(true){
    Stop.ThrowIfCancellationRequested();
    int n=f.Read(buf,carry,262144);if(n==0)break;
    if(read==0)pe=pe&&n>=2&&buf[0]==77&&buf[1]==90;
    sha.TransformBlock(buf,carry,n,buf,carry);read+=n;
    if(pe&&!relevant)relevant=HasGame(buf,n+carry);
    int end=carry+n;carry=Math.Min(end,9);Buffer.BlockCopy(buf,end-carry,buf,0,carry);
   }
   if(size!=read)throw new IOException();
   sha.TransformFinalBlock(buf,0,0);return Hex(sha.Hash);
  }
 }
 static readonly string[] protectedDirs={"$Recycle.Bin","System Volume Information"};
 readonly HashSet<string> otherProfiles=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 void ExcludeProfiles(){
  var home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
  using(var profiles=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")){
   if(profiles==null)return;
   foreach(var id in profiles.GetSubKeyNames()){
    using(var key=profiles.OpenSubKey(id)){
     var value=key==null?null:key.GetValue("ProfileImagePath") as string;
     if(!String.IsNullOrEmpty(value)&&!String.Equals(value.TrimEnd('\\'),home.TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))otherProfiles.Add(value.TrimEnd('\\'));
    }
   }
  }
 }
 public sealed class Counts {
  public string volume;
  public long hashed,excluded,errors,queued,oversize,metadata,own,denied,busy,longPath,gone,other;
  public void Failure(Exception ex){
   errors++;
   if(ex is UnauthorizedAccessException||ex is System.Security.SecurityException)denied++;
   else if(ex is PathTooLongException)longPath++;
   else if(ex is FileNotFoundException||ex is DirectoryNotFoundException)gone++;
   else if(ex is IOException&&((ex.HResult&65535)==32||(ex.HResult&65535)==33))busy++;
   else other++;
  }
 }
 readonly Dictionary<string,string> expectedHashes=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 void Visit(string path,string source,Counts count){
  var ext=Path.GetExtension(path).ToLowerInvariant();
  if(ext==".rpf"){
   var rule=FiveM.Curated(Path.GetFileName(path));
   if(rule!=null)S.Items.Add(new Entry{Area="File",Name=Path.GetFileName(path),Rule=rule+" [FileName]",State=Check,Detail=source+" · RPF"});
   return;
  }
  if(ext==".zip")ScanZip(path,source);
  if(ext==".bit"||ext==".bin"||archive.Contains(ext))FirmwareFile(path,source);
  bool pe=Executable(ext);
  if(!pe&&!archive.Contains(ext))return;
  bool candidate;long size;
  string hash=ReadCandidate(path,pe,out candidate,out size);count.hashed++;
  if(ownBuild.Value.Contains(hash,StringComparer.OrdinalIgnoreCase)){count.own++;return;}
  bool hit=Db.Lookup(hash)!=null||S.Filters.Matches(hash);
  var item=new Entry{Area="File",Name=Path.GetFileName(path),Detail=source+" · "+size+" B · SHA-256",Hash=hash,State=hit?Check:Info};
  FiveM.Apply(item,path);
  if(item.MetadataIncomplete)count.metadata++;
  if(item.State==Check){MarkImage(path,item);S.Items.Add(item);}
  if(item.State==Check||ext==".sys")RegistryMatch(path,item);
  if(candidate){
   if(size>134217728){count.oversize++;return;}
   queue[path]=source;expectedHashes[path]=hash;count.queued++;
  }
 }
 void Disk(string source,string root){
  area="Automatico";var count=new Counts{volume=source};
  var pending=new Stack<string>();pending.Push(root);
  var timer=Stopwatch.StartNew();
  while(pending.Count>0){
   Stop.ThrowIfCancellationRequested();
   string dir=pending.Pop();
   try{
    if(otherProfiles.Contains(dir)||(File.GetAttributes(dir)&(FileAttributes.ReparsePoint|FileAttributes.Offline))!=0){count.excluded++;continue;}
    foreach(var path in Directory.EnumerateFileSystemEntries(dir)){
     Stop.ThrowIfCancellationRequested();
     if(timer.ElapsedMilliseconds>=400){Progress(source+" · SHA-256 · "+count.hashed);timer.Restart();}
     try{
      var attr=File.GetAttributes(path);
      if((attr&(FileAttributes.ReparsePoint|FileAttributes.Offline))!=0){count.excluded++;continue;}
      if((attr&FileAttributes.Directory)!=0){
       if(protectedDirs.Contains(Path.GetFileName(path),StringComparer.OrdinalIgnoreCase)||otherProfiles.Contains(path))count.excluded++;
       else pending.Push(path);
      }else Visit(path,source,count);
     }catch(OperationCanceledException){throw;}catch(Exception ex){count.Failure(ex);}
    }
   }catch(OperationCanceledException){throw;}catch(Exception ex){count.Failure(ex);}
  }
  S.Volumes.Add(count);
  Add(source,"SHA-256 "+count.hashed+" · YARA in coda "+count.queued+" · YARA oltre 128 MiB "+count.oversize+" · errori "+count.errors+" · metadati incompleti "+count.metadata+" · esclusioni "+count.excluded+" · copie VEYRA "+count.own,count.errors+count.oversize+count.metadata>0?Miss:Info);
 }
 public void AutomaticFiles(){
  Stage(66);area="Automatico";
  ExcludeProfiles();
  var drives=DriveInfo.GetDrives().Where(d=>LocalDrive(d.DriveType)).OrderByDescending(d=>d.Name,StringComparer.OrdinalIgnoreCase).ToArray();
  if(drives.Length==0)Add("Volumi locali","Nessuna unità locale disponibile",Miss);
  for(int j=0;j<drives.Length;j++){
   var drive=drives[j];string label="Disco "+drive.Name.Substring(0,2);
   Stage(66+j*10/drives.Length);Progress(label);
   Try(label,delegate{
    if(!drive.IsReady){Add(label,"Unità non pronta",Miss);return;}
    Disk(label,drive.Name);
   });
  }
  ZipSummary();
  Stage(76);Try("YARA-X automatico",RunQueue);
 }
}
