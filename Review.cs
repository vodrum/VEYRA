using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using System.Windows;
using System.Windows.Controls;

public partial class Engine {
 public Action<int> Stage=delegate{};
 public static readonly string[] Ext={".rpf",".meta",".asi",".dll",".exe",".ytd",".ymap",".yft",".lua",".json",".xml",".fx",".ini",".cfg"};
 static readonly string[] SkipDirs={"cache","server-cache","server-cache-priv","logs","crashes","nui-storage","browser","citizen-cache","game-storage","storage"};
 public void Library(string root){
  area="GTA / FiveM";
  if(root==null){Add("Cartella di gioco","Non selezionato per questa sessione.","Saltato");return;}
  root=Path.GetFullPath(root).TrimEnd('\\');
  if(root.Length<4||root[1]!=':'||new DriveInfo(root.Substring(0,3)).DriveType!=DriveType.Fixed)throw new IOException();
  for(var p=root;p!=null;p=Path.GetDirectoryName(p))if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new IOException();
  var pending=new Stack<string>();pending.Push(root);int count=0,skips=0,visited=0;
  while(pending.Count>0){
   Stop.ThrowIfCancellationRequested();
   string dir=pending.Pop();
   try{
    if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0){skips++;continue;}
    foreach(var path in Directory.EnumerateFileSystemEntries(dir)){
     Stop.ThrowIfCancellationRequested();
     if(++visited>30000||count>=1500){Add("Limite inventario","1500 / 30000",Miss);pending.Clear();break;}
     var attr=File.GetAttributes(path);
     if((attr&FileAttributes.ReparsePoint)!=0){skips++;continue;}
     string name=Path.GetFileName(path);
     if((attr&FileAttributes.Directory)!=0){if(!SkipDirs.Contains(name,StringComparer.OrdinalIgnoreCase))pending.Push(path);continue;}
     var ext=Path.GetExtension(name).ToLowerInvariant();
     if(!Ext.Contains(ext))continue;
     string key=path.Substring(root.Length+1);count++;
     if(count%10==1)Progress("GTA / FiveM  ·  "+count);
     try{
      var file=new FileInfo(path);
      if(file.Length>2147483648L)throw new IOException();
      string hash;
      using(var stream=file.Open(FileMode.Open,FileAccess.Read,FileShare.Read))
      using(var sha=System.Security.Cryptography.SHA256.Create()){
       byte[] buf=new byte[262144];int n;
       while((n=stream.Read(buf,0,buf.Length))>0){Stop.ThrowIfCancellationRequested();sha.TransformBlock(buf,0,n,buf,0);}
       sha.TransformFinalBlock(buf,0,0);hash=Hex(sha.Hash);
      }
      string type=ext==".rpf"?"RPF":ext==".meta"?"META":ext==".asi"?"ASI":ext.ToUpperInvariant().TrimStart('.');
      string quality="";
      if(ext==".meta"){
       if(file.Length>8388608)quality=" · XML oltre limite";
       else try{
        var settings=new System.Xml.XmlReaderSettings{DtdProcessing=System.Xml.DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=8388608};
        using(var reader=System.Xml.XmlReader.Create(path,settings)){while(reader.Read())Stop.ThrowIfCancellationRequested();}
        quality=" · XML OK";
       }catch(System.Xml.XmlException){quality=" · XML non verificato";}
      }
      if(ext==".rpf")quality=" · Solo archivio esterno";
      Add(key,type+" · "+file.Length+" B"+quality,quality.Contains("XML ")&&!quality.Contains("OK")?Miss:Info,hash);
      FiveM.Apply(S.Items.Last(),path);
     }catch(OperationCanceledException){throw;}catch{Add(key,"File non letto",Miss);S.Items.Last().MissingFile=true;}
    }
   }catch(OperationCanceledException){throw;}catch{skips++;}
  }
  Add("Inventario di gioco",count+" · "+skips+" "+ "percorsi non letti",skips>0||count==0?Miss:Info);
 }
 public void GameCompare(Session old){
  area="Confronto";
  var now=S.Items.Where(x=>x.Area=="GTA / FiveM"&&(x.Hash!=null||x.MissingFile)).ToArray();
  var before=old.Items.Where(x=>x.Area=="GTA / FiveM"&&x.Hash!=null&&x.Name!=null).ToLookup(x=>x.Name,StringComparer.OrdinalIgnoreCase);
  if(now.Length==0||before.Count==0){if(now.Length+before.Count>0)Add("Confronto gioco","Riferimento non disponibile",Miss);return;}
  int same=0,delta=0,added=0,absent=0;
  var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
  foreach(var x in now){
   seen.Add(x.Name);if(x.Hash==null)continue;
   var prior=before[x.Name];
   if(!prior.Any()){added++;x.Reference="Nuovo";continue;}
   if(prior.Count()!=1){x.Reference="Riferimento ambiguo";continue;}
   if(string.Equals(prior.First().Hash,x.Hash,StringComparison.OrdinalIgnoreCase)){same++;x.Reference="Invariato";}
   else{delta++;x.Reference="Modificato";x.State=Check;}
  }
  foreach(var key in before.Select(x=>x.Key).Where(k=>!seen.Contains(k))){
   if(++absent<=100)Add(key.Substring(0,Math.Min(256,key.Length)),"Non osservato",Miss);
  }
  Add("Confronto gioco","= "+same+"   Δ "+delta+"   + "+added+"   ? "+absent+(delta>0?" · "+ "Verificare gli aggiornamenti":""),delta>0?Check:Info);
 }
 public void Exceptions(string path){
  area="Confronto";if(path==null)return;
  if(!LocalFile(path)||new FileInfo(path).Length>1000000)throw new InvalidDataException();
  var hashes=new HashSet<string>(File.ReadAllLines(path).Select(x=>x.Trim()).Where(x=>x!=""&&!x.StartsWith("#")),StringComparer.OrdinalIgnoreCase);
  if(hashes.Count==0||hashes.Any(x=>x.Length!=64||!x.All(Uri.IsHexDigit)))throw new InvalidDataException();
  int n=0;
  foreach(var x in S.Items.Where(x=>x.Hash!=null&&hashes.Contains(x.Hash))){x.Allowed=true;n++;}
  Add("Eccezioni locali",n+" · SHA-256 · "+Digest(path));
 }
 public void Server(string path){
  area="Server";if(path==null){Add("Server","Non selezionato per questa sessione.","Saltato");return;}
  if(!LocalFile(path)||new FileInfo(path).Length>1048576)throw new InvalidDataException();
  var lines=File.ReadAllLines(path);
  if(lines.Length<2||lines.Length>2001||lines[0]!="utc,event,sha256")throw new InvalidDataException();
  var events=new HashSet<string>();int linked=0;
  foreach(string line in lines.Skip(1)){
   string[] a=line.Split(',');DateTime date;
   if(a.Length!=3||!DateTime.TryParseExact(a[0],"yyyy-MM-dd'T'HH:mm:ss'Z'",System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.None,out date)||!Regex.IsMatch(a[1],"^[A-Za-z0-9_-]{1,48}$")||!Regex.IsMatch(a[2],"^[0-9a-fA-F]{64}$"))throw new InvalidDataException();
   events.Add(line.ToUpperInvariant());
  }
  var files=S.Items.Where(x=>x.Hash!=null).ToLookup(x=>x.Hash,StringComparer.OrdinalIgnoreCase);
  foreach(var line in events){
   var a=line.Split(',');var hits=files[a[2]].ToArray();if(hits.Length==0)continue;linked++;
   Add(a[1],a[0]+" · SHA-256 · "+hits.First().Name,Info);S.Items.Last().Link=a[2];
   foreach(var x in hits)x.Link=a[1]+" · "+a[0];
  }
  Add("Eventi collegati",linked+" / "+events.Count+" · CSV · "+Digest(path));
 }
 public static string YrPath{get{return Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"yr.exe");}}
 const string YrHash="0BCBC58048BEF61B7A6A37602D68FDF2D23780BC1CF35ABC25AAA3E4678979EC";
 public class MatchResult{public List<Hit> rules;}
 public class Hit{public string identifier;}
 static void RemoveScratch(string path){
  for(int retry=0;;retry++){
   try{File.Delete(path);return;}
   catch(IOException){if(retry>=6)throw;}
   catch(UnauthorizedAccessException){if(retry>=6)throw;}
   Thread.Sleep(25<<retry);
  }
 }
 public void BuiltIn(string[] files){
  area="YARA-X";
  if(files.Length==0)return;
  var temp=Path.Combine(Path.GetTempPath(),"VEYRA-"+Guid.NewGuid().ToString("N")+".yar");
  using(var resource=System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("FiveM.yar")){
   using(var output=File.Open(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))resource.CopyTo(output);
   try{
    using(var locked=File.Open(temp,FileMode.Open,FileAccess.Read,FileShare.Read))
    using(var sha=System.Security.Cryptography.SHA256.Create()){
     resource.Position=0;
     if(!sha.ComputeHash(resource).SequenceEqual(sha.ComputeHash(locked)))throw new InvalidDataException();
     Yara(temp,files);
    }
   }finally{RemoveScratch(temp);}
  }
 }
 public void Yara(string rules,string[] files){
  area="YARA-X";
  if(rules==null){Add(area,"Non selezionato per questa sessione.","Saltato");return;}
  if(files.Length==0){Add(area,"Scegli file",Miss);return;}
  var path=YrPath;
  using(var component=System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("yr.exe")){
   if(component==null){
    if(!File.Exists(path)){Add(area,"Componente yr.exe assente",Miss);return;}
    YaraFiles(rules,files,path);return;
   }
   path=Path.Combine(Path.GetTempPath(),"VEYRA-"+Guid.NewGuid().ToString("N")+".exe");
   using(var output=File.Open(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))component.CopyTo(output);
   try{YaraFiles(rules,files,path);}
   finally{RemoveScratch(path);}
  }
 }
 Dictionary<string,string> queueHashes;
 void YaraFiles(string rules,string[] files,string YrPath){
  if(!LocalFile(YrPath)||!LocalFile(rules)||new FileInfo(rules).Length>1048576)throw new InvalidDataException();
  using(var guard=File.Open(YrPath,FileMode.Open,FileAccess.Read,FileShare.Read))
  using(var ruleGuard=File.Open(rules,FileMode.Open,FileAccess.Read,FileShare.Read)){
   if(Digest(YrPath)!=YrHash||Regex.IsMatch(File.ReadAllText(rules,new UTF8Encoding(false,true)),@"(?i)\binclude\b"))throw new InvalidDataException();
   Add("YARA-X 1.25.0","SHA-256 · "+Digest(rules));
   foreach(var file in files){
    Stop.ThrowIfCancellationRequested();string name=Path.GetFileName(file);
    try{
     if(!LocalFile(file)||new FileInfo(file).Length>134217728)throw new IOException();
     Progress("YARA-X · "+name);
     using(var locked=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read))
     using(var p=new Process()){
      if(queueHashes!=null&&Digest(file)!=queueHashes[file])throw new IOException();
      p.StartInfo=new ProcessStartInfo(YrPath,"scan --disable-console-logs -a 8 -o ndjson \""+rules+"\" \""+file+"\""){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory,RedirectStandardOutput=true,RedirectStandardError=true};
      p.Start();
      var log=new StringBuilder();bool err=false;
      p.OutputDataReceived+=(s,e)=>{if(e.Data!=null&&log.Length<100000)log.AppendLine(e.Data);};
      p.ErrorDataReceived+=(s,e)=>{if(!String.IsNullOrWhiteSpace(e.Data))err=true;};
      p.BeginOutputReadLine();p.BeginErrorReadLine();
      var clock=Stopwatch.StartNew();
      while(!p.WaitForExit(100))if(clock.ElapsedMilliseconds>12000||Stop.IsCancellationRequested){p.Kill();p.WaitForExit();Stop.ThrowIfCancellationRequested();throw new TimeoutException();}
      p.WaitForExit();
      if(p.ExitCode!=0||err||log.Length>100000)throw new InvalidDataException();
      if(log.Length==0)Add(name,"Nessuna regola corrispondente");
      else{
       var parsed=new JavaScriptSerializer().Deserialize<MatchResult>(log.ToString());
       if(parsed.rules==null||parsed.rules.Count==0)throw new InvalidDataException();
       Add(name,String.Join(", ",parsed.rules.Take(20).Select(h=>h.identifier)),Check);
      }
     }
    }catch(OperationCanceledException){throw;}catch{Add(name,"Controllo incompleto",Miss);}
   }
  }
 }
}
partial class App {
 string game,server,yara,baseline,allow;
 void Extra(){
  B("advanced").Click+=delegate{
   var d=new OpenFileDialog{Filter="FiveM|*.rules|SHA-256|*.txt;*.sha256",Title=T("Importa regole")};
   if(d.ShowDialog(w)!=true)return;
   try{if(Path.GetExtension(d.FileName).Equals(".rules",StringComparison.OrdinalIgnoreCase))FiveM.Load(d.FileName);else Db.Import(d.FileName);Options();}
   catch{MessageBox.Show(w,T("Lista non valida. Usa il formato ID")+"|MyFile.dll  (.rules)  /  SHA-256 (.txt)");}
  };
 }
 void ExtraLabels(){
  int n=Db.Local+FiveM.Count;
  B("advanced").Content="+  "+T("Importa regole")+(n>0?" · "+n:"");
  B("advanced").ToolTip="FiveM (.rules)    /    SHA-256 (.txt, .sha256)";
 }
 void Review(Engine e){
  e.Stage(66);
  if(game!=null)e.Try("Cartella di gioco",()=>e.Library(game));
  e.Try("Scansione automatica",e.AutomaticFiles);
  e.Try("DMA Live",e.Live);

  if(selectedFiles.Length>0)e.Try("FiveM · YARA-X",()=>e.BuiltIn(selectedFiles));
  if(yara!=null)e.Try("YARA-X",()=>e.Yara(yara,selectedFiles));e.Stage(90);
  e.Try("Server",()=>e.Server(server));e.Stage(95);
  if(baseline!=null)e.Try("Riferimento",delegate{
   if(!Engine.LocalFile(baseline)||new FileInfo(baseline).Length>16000000)throw new InvalidDataException();
   e.Compare(L.Import(Serializer().Deserialize<Session>(File.ReadAllText(baseline))));
  });
  if(allow!=null)e.Try("Eccezioni locali",()=>e.Exceptions(allow));
  e.CrossCheck();e.Stage(100);
 }
 void MoveBar(double value){
  if(value==0)lastPercent=0;value=Math.Max(lastPercent,Math.Min(100,value));lastPercent=value;Phase(value);
  var bar=Get<ProgressBar>("progress");
  var anim=new System.Windows.Media.Animation.DoubleAnimation(value,TimeSpan.FromMilliseconds(motion&&SystemParameters.ClientAreaAnimation?300:0)){EasingFunction=new System.Windows.Media.Animation.CubicEase{EasingMode=System.Windows.Media.Animation.EasingMode.EaseOut}};
  if(motion&&SystemParameters.ClientAreaAnimation)bar.BeginAnimation(ProgressBar.ValueProperty,anim);else bar.Value=value;
  Text("percent",value.ToString("0")+"%");
 }
}
