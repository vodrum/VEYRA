using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 sealed class PnpTrace {
  public string Position,Service;
  public bool Present;
  public int[] Totals=new int[4];
  public DateTime? LastError,Latest;public int LastId;
  public string Last(){return Latest.HasValue?"#"+LastId+" "+Stamp(Latest):"N/A";}
  public string Counts(){return String.Join("/",Totals);}
  public void Record(int id,DateTime? stamp){
   int i=Array.IndexOf(new[]{400,410,411,420},id);
   if(i<0)return;
   Totals[i]++;
   if(stamp.HasValue&&(!Latest.HasValue||Latest.Value<stamp.Value)){Latest=stamp;LastId=id;}
   if(id==411&&stamp.HasValue&&(!LastError.HasValue||LastError.Value<stamp.Value))LastError=stamp;
  }
 }
 readonly Dictionary<string,PnpTrace> traces=new Dictionary<string,PnpTrace>(StringComparer.OrdinalIgnoreCase);
 readonly List<Tuple<Entry,PnpTrace,PnpTrace>> paired=new List<Tuple<Entry,PnpTrace,PnpTrace>>();
 readonly Dictionary<string,List<PnpTrace>> driverNodes=new Dictionary<string,List<PnpTrace>>(StringComparer.OrdinalIgnoreCase);
 readonly HashSet<string> processImages=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 int pathMiss;
 void Coverage(string name,string detail,bool partial){
  S.Items.Add(new Entry{Area="Verifiche",Name=name,Detail=detail,State=partial?Miss:Info});
 }
 void Scope(){
  bool admin=false;
  try{using(var id=WindowsIdentity.GetCurrent())admin=new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);}catch(Exception){}
  Coverage("Token",admin?"Admin":"Standard",!admin);
 }
 void RecordTrace(string id,string pos,string service,bool active){
  var trace=new PnpTrace{Position=pos,Service=service,Present=active};
  traces[id]=trace;
  if(service.Length==0)return;
  List<PnpTrace> list;
  if(!driverNodes.TryGetValue(service,out list))driverNodes[service]=list=new List<PnpTrace>();
  list.Add(trace);
 }
 void TraceReport(int read,int joined,int errors,bool capped){
  foreach(var pair in paired){
   pair.Item1.Reference="PnP 90 d · 400/410/411/420 · A "+pair.Item2.Counts()+" · B "+pair.Item3.Counts()+" · A "+pair.Item2.Last()+" · B "+pair.Item3.Last();
  }
  foreach(var t in traces.Values.Where(v=>v.Totals[2]>=2&&v.LastError.HasValue)){
   S.Items.Add(new Entry{Area="PCIe",Rule="PCI-START-02",Name="Kernel-PnP #411",State=Check,
    Detail="Ultimo "+Stamp(t.LastError)+" · "+t.Position+" · "+(t.Present?"B":"A")+" · #411 ×"+t.Totals[2]});
  }
  Coverage("PnP 90 d",read+" / "+joined+" / "+errors+(capped?" MAX":""),read==0||errors>0||capped||traces.Count==0);
 }
 public void TraceEvents(){
  int read=0,joined=0,errors=0;bool capped=false;
  try{
   var q=new EventLogQuery("Microsoft-Windows-Kernel-PnP/Configuration",PathType.LogName,
    "*[System[Provider[@Name='Microsoft-Windows-Kernel-PnP'] and (EventID=400 or EventID=410 or EventID=411 or EventID=420) and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 7776000000]]]"){ReverseDirection=true};
   using(var reader=new EventLogReader(q)){
    while(true){
     Stop.ThrowIfCancellationRequested();
     using(var ev=reader.ReadEvent()){
      if(ev==null)break;if(read==8192){capped=true;break;}read++;
      try{
       string id;var bus=Bus(ev.ToXml(),out id);if(bus==null){errors++;continue;}
       PnpTrace t;
       if(bus!="PCI"||!traces.TryGetValue(id,out t))continue;
       joined++;t.Record(ev.Id,ev.TimeCreated);
      }catch(EventLogException){errors++;}catch(System.Xml.XmlException){errors++;}
     }
    }
   }
   TraceReport(read,joined,errors,capped);
  }catch(OperationCanceledException){throw;}catch(Exception){Coverage("PnP 90 d","N/A",true);}
 }
 public void DriverInstalls(){
  int n=0,errors=0,drivers=0;bool capped=false;
  try{
   var q=new EventLogQuery("System",PathType.LogName,"*[System[Provider[@Name='Service Control Manager'] and EventID=7045 and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 7776000000]]]"){ReverseDirection=true};
   var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   using(var sel=SelectFields("ImagePath"))
   using(var r=new EventLogReader(q)){
    while(true){
     Stop.ThrowIfCancellationRequested();
     using(var ev=r.ReadEvent()){
      if(ev==null)break;if(n>=2000){capped=true;break;}n++;
      var raw=Values(ev,sel).FirstOrDefault();
      if(String.IsNullOrWhiteSpace(raw)){errors++;continue;}
      if(raw.IndexOf(".sys",StringComparison.OrdinalIgnoreCase)<0)continue;
      string path=DriverPath(raw,Environment.GetFolderPath(Environment.SpecialFolder.Windows));
      if(path==null||!ev.TimeCreated.HasValue){errors++;continue;}
      drivers++;var zone=FolderRisk(path);
      if(zone==null||!seen.Add(path))continue;
      S.Items.Add(new Entry{Area="Registro",Name=Path.GetFileName(path),Rule="DRV-INSTALL-01",State=Check,
       Detail="Ultimo "+Stamp(ev.TimeCreated)+" · #7045 · "+zone+" · "+(configured.Contains(path)?"ImagePath":"N/A")});
     }
    }
   }
   Coverage("SCM 7045",n+" / "+drivers+" / "+errors+(capped?" MAX":""),capped||n==0||errors>0);
  }catch(OperationCanceledException){throw;}catch(Exception){Coverage("SCM 7045","N/A",true);}
 }
 static string FolderRisk(string p){
  if(String.IsNullOrEmpty(p))return null;
  var normalized=p.Replace('/','\\');
  var m=Regex.Match(normalized,@"(?i)\A[a-z]:\\(?:Users\\[^\\]+\\(AppData|Downloads|Desktop)|Windows\\(Temp)|(?<tmp>Temp))\\");
  return !m.Success?null:m.Groups[1].Success?m.Groups[1].Value.ToUpperInvariant():"TEMP";
 }
 readonly HashSet<string> pathNotices=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 readonly Dictionary<string,List<PnpTrace>> driverByPath=new Dictionary<string,List<PnpTrace>>(StringComparer.OrdinalIgnoreCase);
 static string DriverEvidence(string key,string path){
  string state="N/A",file="N/A";
  try{
   using(var service=new System.ServiceProcess.ServiceController(key))state=service.Status.ToString();
  }catch(Exception){}
  try{
   if(new DriveInfo(path.Substring(0,3)).DriveType==DriveType.Fixed){
    var dir=new DirectoryInfo(Path.GetDirectoryName(path));
    while(dir!=null){
     if((File.GetAttributes(dir.FullName)&FileAttributes.ReparsePoint)!=0)return state+" · N/A";
     dir=dir.Parent;
    }
    var a=File.GetAttributes(path);
    if((a&(FileAttributes.Directory|FileAttributes.ReparsePoint|FileAttributes.Offline))==0)file="Present";
   }
  }catch(FileNotFoundException){file="Missing";}catch(DirectoryNotFoundException){file="Missing";}catch(Exception){}
  return state+" · "+file;
 }
 void MapDriver(string key,string path){
  List<PnpTrace> list;
  if(driverNodes.TryGetValue(key,out list)){
   List<PnpTrace> known;
   if(!driverByPath.TryGetValue(path,out known))driverByPath[path]=known=new List<PnpTrace>();
   known.AddRange(list);
  }
  var folder=FolderRisk(path);if(folder==null)return;
  string category=list==null?"SYS":list.Any(x=>x.Present)?"PCI ACTIVE":"PCI HISTORY";
  if(!pathNotices.Add(path+"|"+category))return;
  S.Items.Add(new Entry{Area="Registro",Name=Path.GetFileName(path),Rule="DRV-PATH-01",State=Check,Detail="ImagePath · "+category+" · "+folder+" · "+DriverEvidence(key,path)});
 }
 [DllImport("kernel32.dll")]static extern IntPtr OpenProcess(uint rights,bool inherit,int pid);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern bool QueryFullProcessImageName(IntPtr process,uint flags,StringBuilder name,ref int length);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr handle);
 void CaptureImage(int pid){
  if(pid==0||pid==4)return;
  var h=OpenProcess(0x1000,false,pid);
  if(h==IntPtr.Zero){pathMiss++;return;}
  try{
   int len=1024;var image=new StringBuilder(len);
   if(QueryFullProcessImageName(h,0,image,ref len)&&image.Length>=3&&image[1]==':')processImages.Add(image.ToString());
   else pathMiss++;
  }finally{CloseHandle(h);}
 }
 void MarkImage(string path,Entry x){
  if(x.State==Check&&x.Hash!=null&&processImages.Contains(path))x.Reference=String.IsNullOrEmpty(x.Reference)?"EXE · snapshot":x.Reference+" · EXE · snapshot";
 }
 static string Binding(List<PnpTrace> nodes){
  return nodes==null?"":nodes.Any(t=>t.Present)?"PCI ACTIVE":"PCI HISTORY";
 }
 public static bool Focus(Map x){
  return x.S("level")!="INFORMATIONAL"&&x.S("level")!="INCOMPLETE"&&
   (x.S("rule")=="PCI-HISTORY-01"||x.S("rule")=="PCI-START-02"||x.S("rule")=="DRV-PATH-01"||
   x.S("context").Contains("EXE · snapshot")||x.S("context").Contains("PCI ACTIVE")||x.S("context").Contains("PCI HISTORY")||
   x.S("area")=="DMA"||x.S("area")=="Sysmon"||x.S("area")=="Registro"||x.S("area")=="Security"||x.S("area")=="Process list");
 }
 public static void ExplainLinks(Map x){
  string rule=x.S("rule"),context=x.S("context");
  if(rule=="PCI-HISTORY-01"&&context.StartsWith("PnP 90 d"))x["criterion"]=x.S("criterion")+" "+L.T("A assente, B presente. Conteggi di configurazione, avvio, errore e rimozione in 90 giorni, per istanza.");
  if(rule=="DRV-INSTALL-01"){
   x["source"]="Windows · Service Control Manager · 7045";x["level"]="UNVERIFIED";x["confidence"]="LOW";
   x["criterion"]=L.T("Installazione di un servizio con percorso SYS in un profilo utente o temporaneo. ImagePath indica che il percorso compare anche nel registro attuale.");
   x["alternative"]=L.T("Possibile installazione legittima. L’evento non dimostra l’avvio del driver.");
   x["next"]=L.T("Controlla origine, firma del produttore e riscontri indipendenti prima di decidere.");
  }
  if(x.S("name")=="Copertura · SCM 7045")x["criterion"]=L.T("Installazioni lette, percorsi SYS interpretabili ed errori negli ultimi 90 giorni.");
  if(rule=="DRV-PATH-01"||rule=="PCI-START-02"){
   bool d=rule=="DRV-PATH-01";
   x["level"]="UNVERIFIED";x["confidence"]="LOW";
   x["source"]=d?"HKLM · Services · ImagePath / SetupAPI":"Microsoft-Windows-Kernel-PnP · 411";
   x["criterion"]=L.T(d?"Percorso driver configurato in un profilo utente o in una cartella temporanea. PCI ACTIVE indica una periferica presente, non un driver in esecuzione.":"Almeno due errori di avvio della stessa istanza PCIe in 90 giorni. A assente, B presente.");
   x["alternative"]=L.T(d?"Possibile programma di installazione o aggiornamento. Verificare la firma e il produttore.":"Possibile guasto, incompatibilità o reinstallazione del driver.");
   if(d&&x.S("detail").EndsWith(" · Missing"))x["alternative"]=L.T("File assente al controllo. Può essere una voce rimasta dopo una disinstallazione.");
   x["next"]=L.T("Confrontare con un inventario noto. Nessuna prova del modello, di trasferimenti DMA o di cheating.");
  }
  if(context.Contains("EXE · snapshot"))x["criterion"]=x.S("criterion")+" "+L.T("Il percorso corrispondeva a un processo attivo. L’impronta è del file su disco, non della memoria.");
  if(x.S("name")=="Copertura · PnP 90 d")x["criterion"]=L.T("Eventi letti, associati a istanze PCIe ed errori. MAX indica copertura parziale. Lo storico può essere già stato sovrascritto.");
  if(x.S("name")=="Copertura · EXE")x["criterion"]=L.T("Percorsi di processo distinti e letture non riuscite. Nessun PID trasmesso.");
  if(x.S("name")=="Copertura · Token")x["criterion"]=L.T("Privilegi effettivi dello scanner. Anche un amministratore può trovare registri assenti o protetti.");
 }

}
