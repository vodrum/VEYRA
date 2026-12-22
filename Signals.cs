using System;
using System.IO;
using System.Linq;
using System.Xml;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;

public partial class Engine {
 static int MonitorNodes(bool present){
  var h=SetupDiGetClassDevs(IntPtr.Zero,"DISPLAY",IntPtr.Zero,present?6u:4u);
  if(h==new IntPtr(-1))throw new System.ComponentModel.Win32Exception();
  int total=0;
  try{
   var d=new Dev{size=Marshal.SizeOf(typeof(Dev))};
   for(int i=0;;i++){
    if(!SetupDiEnumDeviceInfo(h,i,ref d)){
     if(Marshal.GetLastWin32Error()!=259)throw new System.ComponentModel.Win32Exception();
     return total;
    }
    if(d.guid==new Guid("4d36e96e-e325-11ce-bfc1-08002be10318"))total++;
   }
  }finally{SetupDiDestroyDeviceInfoList(h);}
 }
 void MonitorInventory(){
  int count=MonitorNodes(false),live=MonitorNodes(true);
  if(live>count||count==0){Add("Monitor · SetupAPI","Inventario vuoto o cambiato durante la lettura.",Miss);return;}
  Add("Monitor · SetupAPI","Istanze presenti "+live+" · non presenti "+(count-live)+" · totali "+count+". Un monitor può avere più istanze.");
 }
 static string Bus(string xml){string ignored;return Bus(xml,out ignored);}
 static string Bus(string xml,out string instance){
  instance=null;
  var doc=new XmlDocument{XmlResolver=null};doc.LoadXml(xml);
  var node=doc.SelectSingleNode("//*[local-name()='EventData']/*[local-name()='Data' and (@Name='DeviceInstanceId' or @Name='DeviceInstanceID')]");
  if(node==null)return null;
  instance=node.InnerText;
  var key=node.InnerText.Split('\\')[0].ToUpperInvariant();
  return key=="DISPLAY"||key=="PCI"||key=="USB"?key:"";
 }
 sealed class DisplayHistory {
  readonly Dictionary<string,DateTime> starts=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
  public int Pairs;public DateTime Latest;
  public void Observe(string id,int type,DateTime utc){
   if(type==410){starts[id]=utc;return;}
   DateTime start;
   if(type!=420||!starts.TryGetValue(id,out start))return;
   starts.Remove(id);
   var gap=(start-utc).TotalSeconds;
   if(gap<0||gap>600)return;
   Pairs++;if(start>Latest)Latest=start;
  }
 }
 void DeviceEvents(){
  var history=new DisplayHistory();
  const string path="Microsoft-Windows-Kernel-PnP/Configuration";
  var query=new EventLogQuery(path,PathType.LogName,"*[System[Provider[@Name='Microsoft-Windows-Kernel-PnP'] and (EventID=400 or EventID=410 or EventID=411 or EventID=420) and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 2592000000]]]"){ReverseDirection=true};
  var counts=new Dictionary<string,int>();var first=new Dictionary<string,string>();
  int skipped=0,read=0;bool capped=false;
  using(var log=new EventLogReader(query)){
   while(true){
    Stop.ThrowIfCancellationRequested();
    using(var ev=log.ReadEvent()){
     if(ev==null)break;
     if(read==500){capped=true;break;}
     read++;
     string instance;var bus=Bus(ev.ToXml(),out instance);
     if(bus=="DISPLAY"&&ev.TimeCreated.HasValue)history.Observe(instance,ev.Id,ev.TimeCreated.Value.ToUniversalTime());
     if(bus=="PCI")PciHistory(instance,ev.Id);
     if(bus=="PCI"&&ev.Id==411){int n;failedStart.TryGetValue(instance,out n);failedStart[instance]=n+1;}
     if(bus==null){skipped++;continue;}
     if(bus=="")continue;
     var key=bus+"  #"+ev.Id;
     if(!counts.ContainsKey(key)){
      counts[key]=0;first[key]=ev.TimeCreated.HasValue?ev.TimeCreated.Value.ToUniversalTime().ToString("u"):"—";
     }
     counts[key]++;
    }
   }
  }
  foreach(var pair in counts){
   string id=pair.Key.Split('#').Last();
   var action=id=="400"?"Configurazione":id=="410"?"Avvio":id=="411"?"Problema di avvio":"Rimozione";
   Add("Kernel-PnP · "+pair.Key,"Ultimo "+first[pair.Key]+" · "+action+" · "+pair.Value+" eventi in 30 giorni",id=="411"?Check:Info);
  }
  if(history.Pairs>0)Add("DISPLAY · 420 → 410","Ultimo "+history.Latest.ToString("u")+" · "+history.Pairs+" coppie rimozione e avvio della stessa istanza entro 10 minuti. Finestra descrittiva.");
  Add("Kernel-PnP · 30 giorni",read+" eventi letti · "+counts.Values.Sum()+" PCI, USB o DISPLAY · "+skipped+" senza identificativo"+(capped?" · limite di 500 raggiunto":""),capped||skipped>0?Miss:Info);
 }
 public void CrossCheck(){
  area="FiveM";
  var files=S.Items.Where(x=>x.Hash!=null&&(x.Area=="File"||x.Area=="GTA / FiveM")).ToLookup(x=>x.Hash,StringComparer.OrdinalIgnoreCase);
  foreach(var item in S.Items.Where(x=>x.Area=="Processo"&&x.Hash!=null).GroupBy(x=>x.Hash,StringComparer.OrdinalIgnoreCase).Select(g=>g.First()).ToList()){
   var matches=files[item.Hash];
   if(!matches.Any())continue;
   string rule=matches.Select(x=>x.Rule).FirstOrDefault(x=>x!=null);
   if(rule==null&&item.Match==null)continue;
   Add("Modulo · SHA-256",item.Name+" · stessa impronta su disco del file esaminato e del modulo elencato nel processo selezionato.",Check,item.Hash);
   S.Items.Last().Rule=rule;
  }
 }

}
