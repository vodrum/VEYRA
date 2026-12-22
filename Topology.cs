using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.IO;

public partial class Engine {
 [StructLayout(LayoutKind.Sequential)] struct VideoPath {
  public uint srcLow,srcHigh,srcId,srcMode,srcFlags;
  public uint low,high,id,mode,technology,rotation,scaling,numerator,denominator,ordering,available,status,flags;
 }
 [StructLayout(LayoutKind.Sequential,Size=64)] struct VideoMode {public uint type;}
 [StructLayout(LayoutKind.Sequential,Size=420)] struct VideoName {
  public uint type,size,low,high,id,flags,technology;
  public ushort vendor,product;
  public uint instance;
 }
 [DllImport("user32.dll")] static extern int GetDisplayConfigBufferSizes(uint flags,out uint paths,out uint modes);
 [DllImport("user32.dll")] static extern int QueryDisplayConfig(uint flags,ref uint paths,[Out] VideoPath[] entries,ref uint modes,[Out] VideoMode[] modeInfo,IntPtr topology);
 [DllImport("user32.dll")] static extern int DisplayConfigGetDeviceInfo(ref VideoName target);
 static string Connector(uint type){
  switch(type){
   case 0:return "VGA";case 4:return "DVI";case 5:return "HDMI";case 10:return "DisplayPort";
   case 6:case 11:case 13:case 0x80000000:return "Internal";
   case 15:return "Miracast";case 16:return "Indirect wired";case 17:return "Virtual";
   default:return "Other ("+type+")";
  }
 }
 void Topology(){
  for(int attempt=0;attempt<3;attempt++){
   uint n,m;int rc=GetDisplayConfigBufferSizes(2,out n,out m);
   if(rc!=0||n==0||n>256||m>1024){Add("DisplayConfig","Buffer · "+rc+" · "+n,Miss);return;}
   var paths=new VideoPath[n];var modes=new VideoMode[m];
   rc=QueryDisplayConfig(2,ref n,paths,ref m,modes,IntPtr.Zero);
   if(rc==122)continue;
   if(rc!=0||n==0){Add("DisplayConfig","QueryDisplayConfig · "+rc,Miss);return;}
   var active=paths.Take((int)n).ToArray();
   Describe(active,p=>{
    var target=new VideoName{type=2,size=420,low=p.low,high=p.high,id=p.id};
    return DisplayConfigGetDeviceInfo(ref target)==0?(uint?)target.flags:null;
   });return;
  }
  Add("DisplayConfig","Topologia variata durante la lettura",Miss);
 }
 void Describe(VideoPath[] paths,Func<VideoPath,uint?> flags){
  var groups=paths.GroupBy(p=>new{p.srcLow,p.srcHigh,p.srcId}).ToArray();
  int clones=groups.Count(g=>g.Count()>1);
  Add("DisplayConfig · topologia","Percorsi attivi "+paths.Length+" · sorgenti "+groups.Length+" · sorgenti duplicate "+clones+". Una sorgente può alimentare più uscite.");
  int number=0;
  foreach(var p in paths){
   Stop.ThrowIfCancellationRequested();
   var f=flags(p);
   var rate=p.denominator==0?"—":((double)p.numerator/p.denominator).ToString("0.##",System.Globalization.CultureInfo.InvariantCulture);
   bool valid=f.HasValue&&(f.Value&4)!=0;
   string edid=!f.HasValue?"non disponibile":valid?"ID validi":"ID non esposti";
   Add("DisplayConfig · "+(++number),Connector(p.technology)+" · "+rate+" Hz · EDID "+edid+(p.available==0?" · destinazione non disponibile":""),p.available==0||!f.HasValue?Miss:Info);
  }
 }
 readonly Dictionary<string,string> optedOut=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 readonly Dictionary<string,int> failedStart=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
 void Policy(string id,string name,string v,string error="0"){
  uint problem;
  if(v=="1"&&UInt32.TryParse(error,out problem)&&problem!=0&&problem!=22&&problem!=45)
   Add("PCI · stato PnP + DMA",name+" · codice PnP "+problem+" · criterio di remapping 1 sulla stessa istanza presente.",Check);
  if(v=="1"&&!String.IsNullOrEmpty(id))optedOut[id]=name;
  Add("DMA · "+name,v=="2"?"Driver compatibili con remapping":v=="1"?"Almeno un driver ha escluso il remapping":"Direttiva non specificata");
 }
 void CorrelatePci(){
  foreach(var x in failedStart){
   string name;
   if(optedOut.TryGetValue(x.Key,out name))
    Add("PCI · 411 + DMA",name+" · "+x.Value+" errori di avvio in 30 giorni. Almeno un driver oggi esclude il remapping. Verificare driver e aggiornamenti.",Check);
  }
  optedOut.Clear();failedStart.Clear();
 }

}
