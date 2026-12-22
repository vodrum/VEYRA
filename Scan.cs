using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.ServiceProcess;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32;

public class Entry {
 [System.Web.Script.Serialization.ScriptIgnore] public string PciPosition,PciClass,PciPolicy;
 public string Area,State,Name,Detail,Hash;
 public bool Allowed; public bool MissingFile,MetadataIncomplete; public string Rule,Link,Reference;
 [System.Web.Script.Serialization.ScriptIgnore] public string Match {get{return Db.Lookup(Hash);}}
 [System.Web.Script.Serialization.ScriptIgnore] public string Title {get{return L.Name(this);}}
 [System.Web.Script.Serialization.ScriptIgnore] public string Body {get{return L.T(Area)+"   /   "+L.Detail(this)+(String.IsNullOrEmpty(Hash)?"":"\nSHA-256   "+Hash)+Db.Note(Match)+FiveM.Note(this)+(Allowed?"\n"+L.T("Eccezione locale, esito conservato"):"")+(Link==null?"":"\nServer · "+Link)+(Reference==null?"":"\n"+L.T("Riferimento")+" · "+L.T(Reference));}}
 [System.Web.Script.Serialization.ScriptIgnore] public string Status {get{return L.T(State);}}
 [System.Web.Script.Serialization.ScriptIgnore] public string Ink {get{return State=="Esaminare"?"#FFBC78":State=="Limite"?"#BBADFF":State=="Saltato"?"#B0BCD1":"#60E2CA";}}
}
public class Session {
 [System.Web.Script.Serialization.ScriptIgnore] public ScanFilter Filters=new ScanFilter();
 public string Language;
 public string Version="VEYRA 1.0",Id=Guid.NewGuid().ToString("N").Substring(0,8).ToUpperInvariant(),Start=DateTimeOffset.Now.ToString("o"),End,OS=Engine.OS(),Mode;
 [System.Web.Script.Serialization.ScriptIgnore] public List<Engine.Counts> Volumes=new List<Engine.Counts>();
 public List<Entry> Items=new List<Entry>();
}
public partial class Engine {
 public Session S=new Session();
 public CancellationToken Stop;
 public Action<string> Progress=delegate{};
 string area;
 public const string Info="Dato",Check="Esaminare",Miss="Limite";
 public void Add(string name,string detail,string status=Info,string hash=null){
  if(Db.Lookup(hash)!=null)status=Check;
  S.Items.Add(new Entry{Area=area,State=status,Name=name,Detail=detail,Hash=hash});
 }
 public static string Reg(string key,string name){return Convert.ToString(Registry.GetValue("HKEY_LOCAL_MACHINE\\"+key,name,null));}
 public static string OS(){
  string k=@"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
  string b=Reg(k,"CurrentBuild");int n;int.TryParse(b,out n);
  return "Windows "+(n>=22000?"11":"10")+"  "+Reg(k,"DisplayVersion")+"  ·  "+b+"."+Reg(k,"UBR");
 }
 public void Try(string name,Action f){
  Stop.ThrowIfCancellationRequested();Progress(name);
  try{f();}catch(OperationCanceledException){throw;}catch(System.Management.ManagementException e){Add(name,"Dati WMI non disponibili · "+e.ErrorCode,Miss);}catch(Exception e){Add(name,"Controllo incompleto · "+e.GetType().Name+" · 0x"+e.HResult.ToString("X8"),Miss);}
 }
 public static string Hex(byte[] b){return BitConverter.ToString(b).Replace("-","");}
 public static string Digest(string path){
  using(var a=SHA256.Create())using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
   if(f.Length>536870912)throw new IOException();return Hex(a.ComputeHash(f));
  }
 }
 public void Run(int mode,int pid,long started=0,string targetName=null,bool automatic=false){
  Scope();
  S.Mode=new[]{"Panoramica","Kernel e driver","EFI e avvio","PCIe e DMA","Mouse e USB","Processo"}[mode];
  if(mode==0||mode==1){
   Stage(3);area="Kernel";Add("Memoria kernel","Analisi dei file su disco. Patch in RAM e driver nascosti non verificati.",Miss);
   Try("Driver attivi",Drivers);
   Stage(30);Try("Code Integrity",()=>Events("Microsoft-Windows-CodeIntegrity/Operational","*",100));
   Try("Protezione memoria",Guard);
  }
  if(mode==0||mode==2){
   Stage(36);area="EFI";Add("Memoria EFI e flash SPI","La mappa runtime e il contenuto del firmware non vengono acquisiti.",Miss);
   Try("Firmware",Firmware);Try("TPM",Tpm);Try("Dispositivi di sicurezza",()=>Devices("TPM"));
   Try("Registro di avvio TCG",Boot);
   Try("Eventi Secure Boot",()=>Events("System","*[System[Provider[@Name='Microsoft-Windows-TPM-WMI'] and (EventID=1033 or EventID=1795 or EventID=1796 or EventID=1797)]]",40));
  }
  if(mode==0||mode==3){
   Stage(46);area="PCIe";Add("Traffico DMA","Inventario passivo. Nessuna prova attiva, verifica elettrica o attribuzione di traffico DMA.",Miss);
   Try("Dispositivi PCI",()=>Devices("PCI"));Try("Capacità DMA",delegate{
    try{NativePolicies();}catch(System.ComponentModel.Win32Exception){Add("Capacità DMA","SetupAPI · WMI fallback",Miss);Dma();}

   });
   Try("PCI history",SlotHistory);Try("PCI · PnP 90 d",TraceEvents);
   area="Monitor";Try("Monitor · SetupAPI",MonitorInventory);Try("DisplayConfig",Topology);area="PnP";Try("Kernel-PnP · 30 giorni",DeviceEvents);area="PCIe";FinishPciHistory();CorrelatePci();
   Try("WHEA",()=>Events("System","*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and EventID=17 and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 2592000000]]]",30));
   area="DMA";Try("Kernel-Power 41",PowerEvents);

   area="PCIe";Try("Arresti 0xE6",()=>Events("System","*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001 and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 2592000000]]]",50));
  }
  if(mode==0||mode==4){
   Stage(55);area="Input";Try("Dispositivi USB",()=>Devices("USB"));Try("Mouse",()=>Devices("MOUSE"));

  }
  if(mode==0&&automatic){Stage(60);area="Processo";
   Try("RAM · Windows",PhysicalMemory);
   area="Registro";Try("Registro driver",DriverPaths);DriverInstalls();
   area="Sysmon";Try("Sysmon",SysmonHistory);
   area="Defender";Try("Defender",DefenderHistory);
   ExecutionSignals();
   area="Processo";

   Try("Ricerca processi",AutoProcesses);}
  if(mode==0&&pid==0&&!automatic){area="Processo";Add("Processo","Non selezionato per questa sessione.","Saltato");}
  if(mode==5||pid>0){
   Stage(60);area="Processo";Add("File dei moduli","Verifica dei file su disco. La memoria del processo è esclusa.",Miss);
   Try("Moduli del processo",delegate{
    using(var p=Process.GetProcessById(pid)){
     if(started!=0&&p.StartTime.ToUniversalTime().Ticks!=started){Add(targetName,"Non disponibile o terminato.",Miss);return;}
     Add("Processo",p.ProcessName);
     foreach(ProcessModule m in p.Modules){Stop.ThrowIfCancellationRequested();var path=m.FileName;Inspect(m.ModuleName,path);FiveM.Apply(S.Items.Last(),path);}
    }
   });
  }
  S.End=DateTimeOffset.Now.ToString("o");
 }
 public static bool LocalFile(string path){
  if(String.IsNullOrEmpty(path)||path.Length<4||path[1]!=':'||path[2]!='\\'||!LocalDrive(new DriveInfo(path.Substring(0,3)).DriveType)||!File.Exists(path))return false;
  for(string p=Path.GetFullPath(path);p!=null;p=Path.GetDirectoryName(p))
   if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)return false;
  return true;
 }
 public void Selected(string[] paths){
  area="File";
  foreach(var path in paths){
   Stop.ThrowIfCancellationRequested();var name=Path.GetFileName(path);
   try{
    Progress("File · "+name);
    if(!LocalFile(path))throw new IOException();
    Add(name,"Impronta e controllo FiveM",Info,Digest(path));FiveM.Apply(S.Items.Last(),path);
   }catch(Exception){Add(name,"File non leggibile o oltre 512 MiB",Miss);S.Items.Last().MissingFile=true;}
  }
  S.End=DateTimeOffset.Now.ToString("o");
 }
 void Inspect(string name,string path){
  string hash=null;
  try{
   if(String.IsNullOrEmpty(path)||path.Length<3||path[1]!=':'||path[2]!='\\'||new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed||!File.Exists(path)){
    Add(name,"File locale non disponibile",Miss);S.Items.Last().MissingFile=true;return;
   }
   hash=Digest(path);int code=Verify(path);
   if(code==unchecked((int)0x800B0100)&&CatalogValid(path)){Add(name,Path.GetFileName(path)+" · Firma di catalogo valida",Info,hash);return;}
   string status=code==0?"Firma incorporata valida":code==unchecked((int)0x800B0100)?"Firma non confermata · incorporata o catalogo SHA-256":"Firma da verificare · 0x"+code.ToString("X8");
   Add(name,Path.GetFileName(path)+" · "+status,code==0?Info:code==unchecked((int)0x80096010)?Check:Miss,hash);
  }catch(Exception e){Add(name,"Verifica file incompleta · "+e.GetType().Name,Miss,hash);S.Items.Last().MissingFile=hash==null;}
 }
 void Drivers(){
  string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
  var all=ServiceController.GetDevices();int count=0;
  try{
   foreach(var d in all.OrderBy(x=>x.ServiceName)){
    Stop.ThrowIfCancellationRequested();
    try{
     if(d.Status!=ServiceControllerStatus.Running)continue;
     string n=d.ServiceName;count++;
     if(count%10==1)Progress("Verifica driver  /  "+count);
     string p=Reg(@"SYSTEM\CurrentControlSet\Services\"+n,"ImagePath").Trim();
     if(p=="")p=@"System32\drivers\"+n+".sys";
     if(p.StartsWith("\""))p=p.Split('"')[1];
     if(p.StartsWith(@"\??\"))p=p.Substring(4);
     if(p.StartsWith(@"\SystemRoot\",StringComparison.OrdinalIgnoreCase))p=Path.Combine(win,p.Substring(12));
     if(p.StartsWith(@"System32\",StringComparison.OrdinalIgnoreCase))p=Path.Combine(win,p);
     Inspect(n,p);
    }catch(Exception e){Add(d.ServiceName,e.GetType().Name,Miss);}
   }
  }finally{foreach(var d in all)d.Dispose();}
  Add("Servizi driver attivi",count+" rilevati da Service Control Manager",count==0?Miss:Info);
 }
 void Events(string log,string query,int max){
  var q=new EventLogQuery(log,PathType.LogName,query){ReverseDirection=true};
  int read=0,used=0;
  var counts=new Dictionary<string,int>();var first=new Dictionary<string,Entry>();
  using(var r=new EventLogReader(q)){
   while(read<max){
    Stop.ThrowIfCancellationRequested();
    using(var e=r.ReadEvent()){
     if(e==null)break;read++;
     int id=e.Id;string note="";
     if(id==17){WheaEvent(e,first,counts);used++;continue;}

     if(id==1001){
      string code=e.Properties.Count>0?Convert.ToString(e.Properties[0].Value):"";
      if(!System.Text.RegularExpressions.Regex.IsMatch(code,@"(?i)^0xe6\b|^0x0+e6\b"))continue;
      note=System.Text.RegularExpressions.Regex.IsMatch(code,@"(?i)\(\s*0x0*26\b")?"0xE6 · violazione IOMMU registrata":"0xE6 · errore DMA";
     }else if(id==17)note="Errore hardware corretto";
     else if(id==1033)note="Possibile boot manager revocato";
     else if(id==3085)note="Requisito WHQL non imposto in quell’avvio";
     else if(id==3076)note="App Control · solo audit";
     else if(id==3077)note="App Control · blocco applicato";
     else if(id==3004||id==3033)note="Verifica integrità da riesaminare";
     else if(log=="System")note="Evento di aggiornamento Secure Boot";
     else continue;
     string file="";
     if(area=="Kernel")foreach(var v in e.Properties){
      var s=v.Value as string;
      if(s!=null && s.Contains("\\")&&s.Length<1024)file+=" · "+s.Substring(s.LastIndexOf('\\')+1);
     }
     string key=id+file+(id==1001?note:"");used++;
     if(counts.ContainsKey(key)){counts[key]++;continue;}
     counts[key]=1;
     Add(e.ProviderName.Replace("Microsoft-Windows-","")+"  #"+id,"Ultimo "+e.TimeCreated.Value.ToString("dd/MM/yyyy HH:mm")+" · "+note+file,id==3085||id==3076?Info:Check);
     first[key]=S.Items.Last();
    }
   }
  }
  foreach(var pair in counts)first[pair.Key].Detail+=" · "+pair.Value+(pair.Value==1?" occorrenza":" occorrenze");
  if(read==max)Add("Eventi · "+log,"MAX · "+max,Miss);
  Add(log=="System"?(query.Contains("WHEA")?"WHEA":query.Contains("1001")?"Diagnostica DMA":"TPM-WMI"):"Code Integrity",read+" record recenti letti · "+used+" pertinenti. Eventi storici, nessuna attribuzione automatica.");
 }
 public void Compare(Session old){
  area="Confronto";
  if(old==null||old.Version!=S.Version||old.Mode!=S.Mode||old.Items==null||old.Items.Any(x=>x==null))throw new InvalidDataException();
  GameCompare(old);
  bool match=S.Items.Any(x=>x.Area=="Processo"&&x.Name=="Processo"&&x.State==Info&&old.Items.Any(y=>y.Area=="Processo"&&y.Name=="Processo"&&y.Detail==x.Detail));
  var prior=old.Items.Where(x=>!String.IsNullOrEmpty(x.Hash)&&(x.Area=="Kernel"||(match&&x.Area=="Processo"))).ToLookup(x=>x.Area+"|"+x.Name,StringComparer.OrdinalIgnoreCase);
  int seen=0,delta=0;
  foreach(var x in S.Items.Where(x=>x.Hash!=null&&(x.Area=="Kernel"||x.Area=="Processo")).ToArray()){
   var matches=prior[x.Area+"|"+x.Name];if(matches.Count()!=1)continue;seen++;
   if(matches.First().Hash!=x.Hash){delta++;Add(x.Name,"SHA-256 diverso dal riferimento. Controllare anche aggiornamenti legittimi.",Check);}
  }
  if(S.Mode=="Panoramica"||S.Mode=="Kernel e driver"||S.Mode=="Processo"){
   int unavailable=S.Items.Count(x=>x.Hash!=null&&!prior.Contains(x.Area+"|"+x.Name));
   Add("Confronto file",seen+" nomi univoci nel riferimento · "+delta+" differenze · "+unavailable+" senza riferimento. Il JSON locale non è autenticato.",seen==0?Miss:Info);
  }
  Func<Entry,bool> hardware=x=>x.Name!=null&&((x.Area=="PCIe"&&x.Name.StartsWith("PCI · "))||(x.Area=="Input"&&(x.Name.StartsWith("USB · ")||x.Name.StartsWith("MOUSE · "))));
  var now=S.Items.Where(hardware).GroupBy(x=>x.Name+" / "+x.Detail).ToDictionary(x=>x.Key,x=>x.Count());
  var before=old.Items.Where(hardware).GroupBy(x=>x.Name+" / "+x.Detail).ToDictionary(x=>x.Key,x=>x.Count());
  if(now.Count>0&&before.Count>0){
   int diffs=0;
   foreach(var key in now.Keys.Union(before.Keys)){
    int a,b;now.TryGetValue(key,out a);before.TryGetValue(key,out b);
    if(a!=b){diffs++;if(diffs<=100)Add("Inventario cambiato",key.Substring(0,Math.Min(256,key.Length))+" · prima "+b+", ora "+a,Check);}
   }
   Add("Confronto periferiche",diffs+" variazioni di nome, quantità o proprietà. Massimo 100 dettagli. Cambi di porta e aggiornamenti possono produrre differenze.");
  }else if(now.Count+before.Count>0)Add("Confronto periferiche","Inventario mancante in una delle sessioni.",Miss);
 }
}
