using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

static class History {
 public static bool EventArea(string a){return Engine.ExecutionArea(a)||new[]{"Registro","Sysmon","Defender","DMA"}.Contains(a);}
 public static void Explain(Map[] items,Session s){
  foreach(var x in items){
   string area=x.S("area"),name=x.S("name"),match=Db.Lookup(x.S("hash"));
   if(Db.Community(match)){
    x["alternative"]=L.T("Campione segnalato da una sola fonte. L’attribuzione richiede verifica.");
    x["source"]=x.S("source")+" · "+Db.Url(match);
   }
   if(area=="Automatico"&&name.StartsWith("Copertura · ")){
    string zone=name.Substring("Copertura · ".Length);
    if(EventArea(zone)){
     var notes=s.Items.Where(v=>v.Area==zone&&v.State!=Engine.Check).Select(v=>v.Detail).Take(4);
     x["criterion"]=String.Join(" · ",notes);
     if(x.S("criterion").Contains("0x80070005"))x["alternative"]=L.T("Accesso negato");
     if(x.S("level")=="INCOMPLETE")x["next"]=L.T("Verifica autorizzazioni e disponibilità del registro. Nessun esito negativo deducibile.");
    }
   }
   if(area=="Registro"){
    x["criterion"]=L.T("Il percorso configurato per un driver coincide con un file segnalato sul disco.");
    x["next"]=L.T("Verificare il produttore. Una configurazione non prova il caricamento.");
   }
   if(area=="Sysmon"){
    x["criterion"]=L.T("SHA-256 registrato da Sysmon e presente nel database.")+" "+x.S("detail");
    x["next"]=L.T("Confrontare ora, tipo di evento e origine del campione.");
   }
   if(area=="Defender"){
    x["criterion"]=L.T("Defender ha segnalato un file con un nome presente nelle regole FiveM.");
    x["alternative"]=L.T("Il nome può essere riutilizzato. La rilevazione non prova esecuzione o rimozione.");
   }
   if(area=="DMA"){
    x["level"]="UNVERIFIED";x["source"]="Microsoft-Windows-Kernel-Power · 41";
    x["criterion"]=x.S("detail");
    x["alternative"]=L.T("Anche un guasto o un driver difettoso può causare questo arresto.");
   }
   if(area=="PCIe"&&name.Contains("WHEA-Logger")){
    x["level"]="INFORMATIONAL";
    x["alternative"]=L.T("Errore hardware corretto. Verificare driver e collegamenti. L’evento non identifica una scheda DMA.");
    x["criterion"]=L.T("Confronto per modello PCIe. La porta può servire più dispositivi.");
    x["next"]=L.T("Il collegamento è quello di oggi. Verificare se la configurazione è cambiata dopo l’evento.");
   }
  }
 }
}
public partial class Engine {
 readonly HashSet<string> configured=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 static string DriverPath(string raw,string root){
  if(String.IsNullOrWhiteSpace(raw)||raw.Length>2048)return null;
  string p=raw.Trim().Trim('"');
  if(p.StartsWith(@"\??\",StringComparison.Ordinal))p=p.Substring(4);
  foreach(var prefix in new[]{@"\SystemRoot\",@"%SystemRoot%\",@"%windir%\"})
   if(p.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))p=root+"\\"+p.Substring(prefix.Length);
  if(p.StartsWith(@"System32\",StringComparison.OrdinalIgnoreCase))p=root+"\\"+p;
  if(!Regex.IsMatch(p,@"^[A-Za-z]:\\[^:<>""|*?\r\n]+\.sys\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))return null;
  return Path.GetFullPath(p);
 }
 void DriverPaths(){
  int errors=0,total=0,unsupported=0,accepted=0;
  string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
  using(var services=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services")){
   if(services==null)throw new IOException();
   foreach(string key in services.GetSubKeyNames()){
    Stop.ThrowIfCancellationRequested();
    try{
     using(var k=services.OpenSubKey(key)){
      if(k==null){errors++;continue;}
      var type=k.GetValue("Type");
      if(!(type is int)||((int)type&3)==0)continue;
      total++;
      var p=DriverPath(k.GetValue("ImagePath",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string,win);
      if(p!=null){configured.Add(p);accepted++;MapDriver(key,p);}else unsupported++;
     }
    }catch(Exception){errors++;}
   }
  }
  Add("HKLM · Services","ImagePath · "+accepted+" / "+total+" · "+L.T("Percorsi distinti")+" "+configured.Count+" · "+L.T("Assenti o esclusi")+" "+unsupported+" · "+L.T("Errori")+" "+errors,errors+unsupported>0||total==0?Miss:Info);
 }
 void RegistryMatch(string path,Entry item){
  if(!configured.Contains(path))return;
  if(PublicData.Drivers.Contains(item.Hash))S.Items.Add(new Entry{Area="Driver DB",Name="ImagePath",Hash=item.Hash,State=Info,Detail="HKLM · ImagePath"});
  if(item.Match==null&&!S.Filters.Matches(item.Hash))return;
  List<PnpTrace> links;driverByPath.TryGetValue(path,out links);
  S.Items.Add(new Entry{Area="Registro",Name=Path.GetFileName(path),Hash=item.Hash,Reference=Binding(links),Detail="HKLM · Services · ImagePath · SHA-256",State=Check});
 }
 [DllImport("cfgmgr32.dll")]static extern int CM_Get_Parent(out int parent,int node,uint flags);
 readonly Dictionary<string,string> modelNames=new Dictionary<string,string>();
 readonly Dictionary<int,string> pciModels=new Dictionary<int,string>();
 readonly Dictionary<int,int> pciParents=new Dictionary<int,int>();
 void RecordParent(int node,string model,string name){
  if(model=="—")return;
  if(!String.IsNullOrEmpty(name)&&name.Length<=100&&!name.Contains("\\"))modelNames[model]=name;
  pciModels[node]=model;int parent;
  if(CM_Get_Parent(out parent,node,0)==0&&parent!=node)pciParents[node]=parent;
 }
 string ChildrenOf(string model){
  var matches=pciModels.Where(p=>p.Value==model).Select(p=>p.Key).Take(2).ToArray();
  if(matches.Length!=1)return "";
  var children=pciParents.Where(p=>p.Value==matches[0]&&pciModels.ContainsKey(p.Key)).Select(p=>pciModels[p.Key]).GroupBy(x=>x).OrderBy(g=>g.Key).Select(g=>g.Key+(modelNames.ContainsKey(g.Key)&&models[g.Key].Count==1?" ("+modelNames[g.Key]+")":"")+" ×"+g.Count()).ToArray();
  return children.Length==0?"":" · "+L.T("Collegamenti PCIe attuali")+" "+String.Join(", ",children);
 }
 readonly Dictionary<string,List<int>> models=new Dictionary<string,List<int>>(StringComparer.OrdinalIgnoreCase);
 void TrackModel(string model,int policy){
  if(model=="—")return;
  if(!models.ContainsKey(model))models[model]=new List<int>();
  models[model].Add(policy);
 }
 string ModelNote(string raw){
  var m=Regex.Match(raw??"",@"(?i)^PCI\\(VEN_[A-F0-9]{4}&DEV_[A-F0-9]{4})(?:&|\\|$)");
  if(!m.Success)return "PCIe · —";
  var id=m.Groups[1].Value.ToUpperInvariant();List<int> values;
  if(!models.TryGetValue(id,out values))return id+" · 0";
  return id+(values.Count==1&&modelNames.ContainsKey(id)?" ("+modelNames[id]+")":"")+" · ×"+values.Count+(values.Count==1&&values[0]<3?" · DMA policy "+values[0]:"")+ChildrenOf(id);
 }
 static string[] Values(EventRecord ev,EventLogPropertySelector selector){
  return ((EventLogRecord)ev).GetPropertyValues(selector).Select(v=>Convert.ToString(v,CultureInfo.InvariantCulture)??"").ToArray();
 }
 static EventLogPropertySelector SelectFields(params string[] fields){
  return new EventLogPropertySelector(fields.Select(n=>"Event/EventData/Data[@Name='"+n+"']"));
 }
 void WheaEvent(EventRecord ev,Dictionary<string,Entry> first,Dictionary<string,int> counts){
  string model;
  using(var f=SelectFields("PrimaryDeviceName"))model=ModelNote(Values(ev,f).FirstOrDefault());
  if(counts.ContainsKey(model)){counts[model]++;return;}
  counts[model]=1;
  Add("WHEA-Logger #17","Ultimo "+Stamp(ev.TimeCreated)+" · PCIe · "+model,Check);
  first[model]=S.Items.Last();
 }
 static string Stamp(DateTime? t){return t.HasValue?t.Value.ToUniversalTime().ToString("u"):"—";}
 static bool Number(string raw,out ulong n){
  string s=(raw??"").Trim();bool hex=s.StartsWith("0x",StringComparison.OrdinalIgnoreCase);
  return UInt64.TryParse(hex?s.Substring(2):s,hex?NumberStyles.AllowHexSpecifier:NumberStyles.None,CultureInfo.InvariantCulture,out n);
 }
 static string Crash(string code,string a){
  ulong c,p;if(!Number(code,out c)||c!=230)return null;
  return Number(a,out p)&&p==38?"0xE6 · 0x26 · IOMMU":"0xE6 · DMA";
 }
 static string LoggedHash(string hashes){
  var found=Regex.Matches(hashes??"",@"(?:^|,)\s*SHA256=([0-9a-f]{64})(?=\s*(?:,|$))",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase);
  return found.Count==1?found[0].Groups[1].Value.ToUpperInvariant():null;
 }
 static string Leaf(string raw){
  string s=(raw??"").Split('\\','/').Last();
  return Regex.IsMatch(s,@"(?i)^[^:;<>""|\x00-\x1f]{1,200}\.(sys|exe|dll|asi|zip|rar|7z)\z")?s:null;
 }
 static Entry Observe(int id,string[] v,string when){
  if(id==41){
   string cause=Crash(v[0],v[1]);
   return cause==null?null:new Entry{Area="DMA",Name="Kernel-Power #41",Detail="Ultimo "+when+" · "+cause,State=Check};
  }
  if(id==1116){
   var name=Leaf(v[0]);if(name==null||!Regex.IsMatch(v[0],@"(?i)^(?:file:_?)?[A-Z]:\\[^;\r\n]+$"))return null;
   string rule=FiveM.Evaluate(name,null,null);
   return rule==null?null:new Entry{Area="Defender",Name=name,Rule=rule,Detail="Ultimo "+when+" · Defender #1116",State=Check};
  }
  var hash=LoggedHash(v[2]);if(hash==null)return null;
  if(Db.Lookup(hash)==null){
   if(id==6&&PublicData.Drivers.Contains(hash))return new Entry{Area="Driver DB",Name="Sysmon #6",Hash=hash,State=Info,Detail="Sysmon #6 · "+when};
   return null;
  }
  if(id==7){
   string target=Leaf(v[0]);if(target==null||!target.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||!GameName(Path.GetFileNameWithoutExtension(target)))return null;
  }
  var file=Leaf(id==1?v[0]:v[1]);
  return new Entry{Area="Sysmon",Name=file??"SHA-256",Hash=hash,State=Check,Detail="Ultimo "+when+" · Sysmon #"+id+" · "+L.T(id==1?"Avvio processo":id==6?"Caricamento driver":"Modulo caricato nel gioco")};
 }
 void HistoryWindow(string channel,string provider,string ids,int max,params string[] fields){
  int read=0,errors=0,withoutHash=0;bool capped=false;
  var groups=new Dictionary<string,Entry>();var counts=new Dictionary<string,int>();
  string query="*[System[Provider[@Name='"+provider+"'] and ("+ids+") and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 2592000000]]]";
  try{
   using(var selector=SelectFields(fields))
   using(var reader=new EventLogReader(new EventLogQuery(channel,PathType.LogName,query){ReverseDirection=true})){
    while(true){
     Stop.ThrowIfCancellationRequested();
     using(var ev=reader.ReadEvent()){
      if(ev==null)break;if(read==max){capped=true;break;}read++;
      try{
       string[] v=Values(ev,selector);if(v.Length!=fields.Length){errors++;continue;}
       if(area=="Sysmon"&&LoggedHash(v[2])==null){withoutHash++;continue;}
       var item=Observe(ev.Id,v,Stamp(ev.TimeCreated));if(item==null)continue;
       string key=ev.Id+"|"+item.Name+"|"+item.Hash+(ev.Id==41?item.Detail.Substring(item.Detail.IndexOf('·')):"");
       if(!groups.ContainsKey(key)){groups[key]=item;counts[key]=0;}
       counts[key]++;
      }catch(EventLogException){errors++;}catch(ArgumentException){errors++;}
     }
    }
   }
  }catch(EventLogNotFoundException){Add(area,L.T("Registro eventi non disponibile."),Miss);return;}
  catch(UnauthorizedAccessException){Add(area,L.T("Accesso negato"),Miss);return;}
  catch(EventLogException){errors++;}
  foreach(var kv in groups){kv.Value.Detail+=" · ×"+counts[kv.Key];S.Items.Add(kv.Value);}
  Add(area,"30 d · "+read+" / "+max+" · "+L.T("Errori")+" "+errors+(area=="Sysmon"?" · SHA-256 — "+withoutHash:"")+(capped?" · MAX":""),errors>0||capped||withoutHash>0||read==0?Miss:Info);
 }
 void PowerEvents(){HistoryWindow("System","Microsoft-Windows-Kernel-Power","EventID=41",200,"BugcheckCode","BugcheckParameter1");}
 void SysmonHistory(){HistoryWindow("Microsoft-Windows-Sysmon/Operational","Microsoft-Windows-Sysmon","EventID=1 or EventID=6 or EventID=7",10000,"Image","ImageLoaded","Hashes");}
 void DefenderHistory(){HistoryWindow("Microsoft-Windows-Windows Defender/Operational","Microsoft-Windows-Windows Defender","EventID=1116",500,"Path");}

}
