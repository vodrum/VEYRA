using System.Windows.Controls;
using System;
using System.IO;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 [StructLayout(LayoutKind.Sequential)] struct Mem {
  public uint length,load;
  public ulong total,available,page,freePage,virt,freeVirt,extended;
 }
 [DllImport("kernel32",SetLastError=true)]static extern bool GlobalMemoryStatusEx(ref Mem m);
 void PhysicalMemory(){
  var m=new Mem{length=(uint)Marshal.SizeOf(typeof(Mem))};
  if(!GlobalMemoryStatusEx(ref m)||m.total==0||m.available>m.total)throw new IOException();
  Add("RAM · Windows",m.total/1048576+" MiB · "+L.T("Disponibile")+" "+m.available/1048576+" MiB · "+m.load+"%");
 }
 void GameMemory(Process p){
  try{
   var ws=p.WorkingSet64;var commit=p.PrivateMemorySize64;
   Add("RAM · "+p.ProcessName,"Working set "+ws/1048576+" MiB · Private bytes "+commit/1048576+" MiB");
  }catch(InvalidOperationException){Add("RAM · FiveM / GTA","Processo terminato",Miss);}
   catch(System.ComponentModel.Win32Exception){Add("RAM · FiveM / GTA","Accesso negato",Miss);}
 }
 [StructLayout(LayoutKind.Sequential)] struct Key { public Guid fmt;public uint id; }
 [DllImport("setupapi.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool SetupDiGetDevicePropertyW(IntPtr h,ref Dev d,ref Key key,out uint type,out int val,uint size,out uint required,uint flags);
 [DllImport("setupapi.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool SetupDiGetDeviceInstanceIdW(IntPtr h,ref Dev d,StringBuilder text,int size,out int required);
 static int PolicyIndex(bool success,int error,uint type,uint size,int value){
  if(!success)return error==1168?3:4;
  if(type==0)return 3;
  return (type==6||type==7)&&size==4&&value>=0&&value<=2?value:4;
 }
 static string ReadPci(IntPtr h,Dev d,int key,Func<string,string> parse){
  var buffer=new byte[8192];int type,size;
  if(!SetupDiGetDeviceRegistryProperty(h,ref d,key,out type,buffer,buffer.Length,out size)||type!=7||size<2||size>buffer.Length)return "";
  return Encoding.Unicode.GetString(buffer,0,size).Split('\0').Select(parse).FirstOrDefault(v=>v.Length!=0)??"";
 }
 void NativePolicies(){
  var h=SetupDiGetClassDevs(IntPtr.Zero,"PCI",IntPtr.Zero,6);
  if(h==new IntPtr(-1))throw new System.ComponentModel.Win32Exception();
  var key=new Key{fmt=new Guid("83DA6326-97A6-4088-9453-A1923F573B29"),id=18};
  var counts=new int[5];int joinErrors=0;
  try{
   var d=new Dev{size=Marshal.SizeOf(typeof(Dev))};
   for(int i=0;;i++){
    Stop.ThrowIfCancellationRequested();
    if(!SetupDiEnumDeviceInfo(h,i,ref d)){
     if(Marshal.GetLastWin32Error()!=259)throw new System.ComponentModel.Win32Exception();
     break;
    }
    uint type,len;int v;
    bool ok=SetupDiGetDevicePropertyW(h,ref d,ref key,out type,out v,4,out len,0);
    int ix=PolicyIndex(ok,Marshal.GetLastWin32Error(),type,len,v);counts[ix]++;
    string name=Prop(h,d,12);if(name=="")name=Prop(h,d,0);
    var model=Regex.Match(Prop(h,d,1),@"(?i)VEN_[0-9a-f]{4}&DEV_[0-9a-f]{4}");
    string modelId=model.Success?model.Value.ToUpperInvariant():"—";
    var s=new StringBuilder(512);int needed;
    bool linked=SetupDiGetDeviceInstanceIdW(h,ref d,s,s.Capacity,out needed);
    if(!linked)joinErrors++;
    uint status,problem;bool hasStatus=CM_Get_DevNode_Status(out status,out problem,d.inst,0)==0;
    if(ix<3)Policy(linked?s.ToString():"",name,ix.ToString(),hasStatus?problem.ToString():"");
    TrackModel(modelId,ix);RecordParent(d.inst,modelId,name);
    string meaning=new[]{"0 · INF —","1 · Opt-out","2 · "+L.T("Compatibile"),L.T("Proprietà assente"),L.T("Dato non leggibile")}[ix];
    Add("PCIe · "+modelId,name+" · DMA "+meaning+" · PnP "+(hasStatus?problem.ToString():"—"),ix==4||!hasStatus?Miss:Info);
    var node=S.Items.Last();if(linked&&s.Length>0)presentPci[s.ToString()]=node;node.PciPosition=ReadPci(h,d,35,PciComparison.Position);node.PciClass=ReadPci(h,d,2,PciComparison.DeviceClass);node.PciPolicy=ix.ToString();
   }
  }finally{SetupDiDestroyDeviceInfoList(h);}
  Add("Criteri DMA",counts.Sum()+" PCIe · 2 = "+counts[2]+" · 1 = "+counts[1]+" · 0 = "+counts[0]+" · "+L.T("Proprietà assente")+" "+counts[3]+" · "+L.T("Errori")+" "+counts[4]+" · PnP ID — "+joinErrors,counts.Sum()==0||counts[4]+joinErrors>0?Miss:Info);
 }
 public static Map[] HardwareRows(Session s){
  var rows=new List<Map>();
  foreach(var x in s.Items){
   if(x.Area=="File"||x.Area=="GTA / FiveM"||x.Area=="YARA-X"&&x.Name!="Build VEYRA · SHA-256")continue;
   string n=x.Name;
   string group=x.Area=="DMA"||x.Area=="PCIe"&&n.StartsWith("WHEA-Logger")?"DMA":n.StartsWith("RAM · ")||n=="Ricerca FiveM e GTA"?"RAM":
    n=="Criteri DMA"||n=="Protezione DMA hardware"||n=="Traffico DMA"||n=="Capacità DMA"?"DMA":
    n.StartsWith("PCIe · ")?"PCIe":x.Area=="Monitor"?"Monitor":
    n=="Build VEYRA · SHA-256"||n=="VBS"||n=="Integrità memoria"||n=="Protezione memoria"?"Windows":null;
   if(group==null||x.Hash!=null)continue;
   rows.Add(new Map{{"group",group},{"name",n},{"detail",x.Detail},{"status",x.State==Miss?"INCOMPLETE":x.Area=="DMA"&&x.State==Check?"UNVERIFIED":"INFORMATIONAL"}});
   if(group=="PCIe"&&x.PciPolicy!=null){
    var r=rows.Last();r["position"]=x.PciPosition;r["class"]=x.PciClass;r["policy"]=x.PciPolicy;
    r["detail"]=r.S("detail")+" · "+PciComparison.Description(r);
   }
  }
  if(s.Items.Any(x=>x.Area=="Monitor"&&x.Name=="Monitor · SetupAPI"&&x.Detail.StartsWith("Istanze presenti 0 "))&&s.Items.Any(x=>x.Area=="Monitor"&&x.Name=="DisplayConfig · topologia"))
   rows.Insert(0,new Map{{"group","Monitor"},{"name","SetupAPI / DisplayConfig"},{"detail",L.T("Percorso video attivo senza monitor presente in SetupAPI. Le due fonti non coincidono.")},{"status","INCOMPLETE"}});
  PublicData.Append(s,rows);
  return rows.OrderBy(x=>x.S("group")=="PCIe"?1:0).ToArray();
 }

}

partial class Reader {
 static Dictionary<string,int> Inventory(Map report){
  var rows=report.Rows("hardware").Take(1025).ToArray();
  if(rows.Length>1024||!rows.Any(r=>r.S("name")=="Criteri DMA"&&r.S("status")=="INFORMATIONAL"))throw new InvalidDataException();
  var keys=rows.Where(r=>r.S("group")=="PCIe").Select(r=>r.S("name")).ToArray();
  if(!rows.Any(r=>r.S("name")=="Criteri DMA"&&r.S("detail").StartsWith(keys.Length+" PCIe · "))||keys.Length==0||keys.Any(k=>!Regex.IsMatch(k,@"\APCIe · VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}\z")))throw new InvalidDataException();
  return keys.GroupBy(k=>k).ToDictionary(g=>g.Key,g=>g.Count());
 }
 internal static string[] Changes(Map previous,Map current){
  var a=Inventory(previous);var b=Inventory(current);
  return a.Keys.Union(b.Keys).OrderBy(k=>k).Select(k=>{
   int oldCount,newCount;a.TryGetValue(k,out oldCount);b.TryGetValue(k,out newCount);
   return oldCount==newCount?null:k+"     "+oldCount+" → "+newCount;
  }).Where(x=>x!=null).Concat(PciComparison.Diff(previous,current)).ToArray();
 }
 void CompareHardware(Map report,StackPanel panel){
  var d=new Microsoft.Win32.OpenFileDialog{Filter="VEYRA 3.5 / 3.6 / 3.7 / 3.8 / 3.9 / 3.10 / 3.11 / 3.12 / 3.13 / 3.14 / 3.15 / 3.16 / WIP|*.json",CheckFileExists=true};
  if(d.ShowDialog(w)!=true)return;
  try{
   if(!Engine.LocalFile(d.FileName)||new FileInfo(d.FileName).Length>8000000)throw new InvalidDataException();
   string json;
   using(var f=new StreamReader(d.FileName)){
    var buf=new char[8000001];int n=f.ReadBlock(buf,0,buf.Length);
    if(n==buf.Length)throw new InvalidDataException();json=new string(buf,0,n);
   }
   var parser=new System.Web.Script.Serialization.JavaScriptSerializer{MaxJsonLength=8000000,RecursionLimit=10};
   var previous=parser.Deserialize<Map>(json);var changes=Changes(previous,report);status.Text="";
   panel.Children.Clear();Label(panel,T("Modelli PCIe sullo stesso PC. Prima → ora. Nessuna attribuzione automatica."),15,Blue);
   if(changes.Length==0)Label(panel,T("Nessuna variazione nei conteggi PCIe."));
   foreach(string change in changes)Label(panel,change,16,White);
  }catch(Exception){status.Text=T("Confronto non disponibile. Serve un JSON locale con inventario PCIe completo.");}
 }
 public void Hardware(Map report,string initial="DMA"){
  Start("Hardware · RAM / DMA");
  Label(page,T("Misure locali al momento della scansione. Nessun contenuto della memoria viene acquisito."),15,Blue);
  var tools=Row(page);var panel=new StackPanel();page.Children.Add(panel);
  var rows=report.Rows("hardware").ToArray();
  Action<string> show=g=>{
   panel.Children.Clear();
   if(g=="Live"){ShowLive(panel,rows);return;}
   Label(panel,T(g=="FPGA"?"Compatibilità dichiarata con driver FPGA. Le schede di sviluppo legittime possono avere gli stessi codici.":g=="Driver"?"Driver vulnerabili censiti da LOLDrivers. Verificare gli aggiornamenti. Nessuna prova di abuso.":g=="RAM"?"Il working set include pagine condivise. I byte privati indicano memoria impegnata.":g=="Monitor"?"Un fuser trasparente può non essere visibile a Windows.":g=="Windows"?"Stato delle protezioni esposto da Windows.":"2 indica compatibilità, 1 esclusione, 0 o proprietà assente nessuna direttiva. Il traffico DMA non è osservato."),15,Blue);
   if(g=="PCIe")Label(panel,"PnP su 30 giorni per istanza presente. 400 configurazione, 410 avvio, 411 errore di avvio, 420 rimozione. Il registro può essere parziale.");
   if(g=="FPGA")foreach(var item in report.Rows("items").Where(v=>v.S("area")=="FPGA")){
    Label(panel,item.S("level")+" · "+item.S("name")+" · "+item.S("detail"),16,Blue);
    Label(panel,item.S("criterion")+" "+item.S("alternative")+" "+item.S("next"));
   }
   var selected=rows.Where(r=>r.S("group")==g&&!r.S("name").StartsWith("Live · ")).ToArray();
   if(selected.Length==0)Label(panel,"INCOMPLETE");
   foreach(var r in selected){
    Label(panel,r.S("name"),16,White);
    Label(panel,r.S("status")+"   /   "+L.Fragments(r.S("detail")),14,r.S("status")=="INCOMPLETE"?"#FFB572":Muted);
   }
  };
  if(rows.Any(r=>r.S("name").StartsWith("Live · ")))Go(tools,"Live",()=>show("Live"));
  foreach(var k in new[]{"DMA","PCIe","FPGA","Driver","RAM","Monitor","Windows"}){var g=k;Go(tools,k,()=>show(g));}
  if(!local)Go(tools,"Report",()=>Render(report));
  if(local)Go(tools,"Salva riferimento PCIe",()=>{
   var snapshot=PciComparison.Reference(report);
   try{Inventory(snapshot);}catch(InvalidDataException){status.Text=T("Inventario PCIe incompleto.");return;}
   var save=new Microsoft.Win32.SaveFileDialog{FileName="PCIe-"+report.S("code")+".json",Filter="JSON|*.json"};
   if(save.ShowDialog(w)==true)File.WriteAllText(save.FileName,Api.Json().Serialize(snapshot),new UTF8Encoding(false));
  });
  if(local)Go(tools,T("Confronta PCIe"),()=>CompareHardware(report,panel));
  show(initial);
 }
}
