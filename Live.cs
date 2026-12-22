using System;
using System.IO;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Linq;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 const DllImportSearchPath SafeGpu=DllImportSearchPath.System32;
 [DefaultDllImportSearchPaths(SafeGpu),DllImport("nvml.dll")]static extern int nvmlInit_v2();
 [DefaultDllImportSearchPaths(SafeGpu),DllImport("nvml.dll")]static extern int nvmlShutdown();
 [DefaultDllImportSearchPaths(SafeGpu),DllImport("nvml.dll")]static extern int nvmlDeviceGetHandleByIndex_v2(uint i,out IntPtr dev);
 [DefaultDllImportSearchPaths(SafeGpu),DllImport("nvml.dll")]static extern int nvmlDeviceGetPcieThroughput(IntPtr dev,uint counter,out uint value);
 string[] LivePci(LinkWatch links,int index){
  var h=SetupDiGetClassDevs(IntPtr.Zero,"PCI",IntPtr.Zero,6);
  if(h==new IntPtr(-1))throw new IOException();
  try{
   var d=new Dev{size=Marshal.SizeOf(typeof(Dev))};
   var result=new List<string>();
   for(int i=0;;i++){
    Stop.ThrowIfCancellationRequested();
    if(!SetupDiEnumDeviceInfo(h,i,ref d)){
     if(Marshal.GetLastWin32Error()!=259||result.Count==0)throw new IOException();
     return result.OrderBy(x=>x,StringComparer.Ordinal).ToArray();
    }
    var id=new StringBuilder(512);int needed;uint flags,problem;
    if(!SetupDiGetDeviceInstanceIdW(h,ref d,id,id.Capacity,out needed)||CM_Get_DevNode_Status(out flags,out problem,d.inst,0)!=0)throw new IOException();
    links.Observe(h,d,id.ToString(),index);
    result.Add(id.ToString()+"|"+problem);
   }
  }finally{SetupDiDestroyDeviceInfoList(h);}
 }
 void LiveLog(string channel,string filter,string label,DateTime start,DateTime end){
  try{
   using(var c=new EventLogConfiguration(channel))if(!c.IsEnabled)throw new IOException();
   string query="*[System["+filter+"TimeCreated[@SystemTime >= '"+start.ToString("o")+"' and @SystemTime <= '"+end.ToString("o")+"']]]";
   int total=0;
   using(var reader=new EventLogReader(new EventLogQuery(channel,PathType.LogName,query))){
    while(total<1000){
     Stop.ThrowIfCancellationRequested();
     using(var item=reader.ReadEvent()){if(item==null)break;total++;}
    }
   }
   Add(label,total.ToString(),total==1000?Miss:Info);
  }catch(OperationCanceledException){throw;}catch(Exception){Add(label,"N/A",Miss);}
 }
 public void Live(){
  area="DMA";
  var tx=new List<string>();var rx=new List<string>();var topology=new List<string>();
  bool initialized=false;IntPtr gpu=IntPtr.Zero;
  try{
   try{initialized=nvmlInit_v2()==0;if(initialized&&nvmlDeviceGetHandleByIndex_v2(0,out gpu)!=0)gpu=IntPtr.Zero;}
   catch(Exception){gpu=IntPtr.Zero;}
   var links=new LinkWatch();links.Bind();
   var start=DateTime.UtcNow;
   var timer=Stopwatch.StartNew();string[] previous=null;
   for(int i=0;i<=60;i++){
    long wait=i*1000L-timer.ElapsedMilliseconds;
    if(wait>0)Stop.WaitHandle.WaitOne((int)wait);
    Stop.ThrowIfCancellationRequested();
    bool late=timer.ElapsedMilliseconds-i*1000L>=1000;
    if(i>0){
     uint a=0,b=0;bool valid=false;
     try{valid=!late&&gpu!=IntPtr.Zero&&nvmlDeviceGetPcieThroughput(gpu,0,out a)==0&&nvmlDeviceGetPcieThroughput(gpu,1,out b)==0;}
     catch(Exception){gpu=IntPtr.Zero;}
     tx.Add(valid?a.ToString():"-");rx.Add(valid?b.ToString():"-");
    }
    if(i%5==0){
     try{
      if(late)throw new IOException();
      var now=LivePci(links,i/5);
      topology.Add(now.Length+(previous!=null&&!previous.SequenceEqual(now)?"*":""));
      previous=now;
     }catch(OperationCanceledException){throw;}catch(Exception){topology.Add("-");previous=null;}
    }
    Progress("DMA Live · "+i+" / 60 s");Stage(80+i*9/60);
   }
   var end=DateTime.UtcNow;
   Add("Live · UTC",start.ToString("o")+" / "+end.ToString("o"));
   Add("Live · PCIe",String.Join(",",topology),topology.Contains("-")?Miss:Info);
   Add("Live · GPU 0 TX KB/s",String.Join(",",tx),tx.Contains("-")?Miss:Info);
   Add("Live · GPU 0 RX KB/s",String.Join(",",rx),rx.Contains("-")?Miss:Info);
   links.Emit(this);
   Add("Live · DMA / FPGA","N/A",Miss);
   LiveLog("System","Provider[@Name='Microsoft-Windows-WHEA-Logger'] and EventID=17 and ","Live · WHEA 17",start,end);
   LiveLog("Microsoft-Windows-Kernel-PnP/Configuration","(EventID=400 or EventID=410 or EventID=411 or EventID=420) and ","Live · PnP",start,end);
   LiveLog("Microsoft-Windows-Kernel-IOMMU/Operational","","Live · IOMMU",start,end);
  }finally{if(initialized)try{nvmlShutdown();}catch(Exception){}}
 }
 public Map[] LiveProbe(){
  area="PCIe";Try("SetupAPI",NativePolicies);area="Kernel";Try("DeviceGuard",Guard);
  Live();return HardwareRows(S);
 }
}
public partial class Reader {
 void ShowLive(System.Windows.Controls.Panel panel,Map[] rows){
  Label(panel,"DMA Live    /    PCIe    ·    60 s",19,Blue);
  Label(panel,T("Il traffico della scheda DMA non è misurabile. I campioni NVIDIA riguardano solo la GPU 0."),15,White);
  LiveLinks(panel,rows);
  foreach(var row in rows.Where(v=>v.S("name").StartsWith("Live · ")&&!v.S("name").StartsWith("Live · Link "))){
   string name=row.S("name"),value=row.S("detail");
   if(name.StartsWith("Live · GPU")){
    var points=value.Split(',');
    if(points.Length!=60){Label(panel,name+" · INCOMPLETE");continue;}
    var values=points.Select(p=>{uint v;return uint.TryParse(p,out v)?(double)v:-1;}).ToArray();
    var valid=values.Where(v=>v>=0).ToArray();
    if(valid.Length==0){Label(panel,name+" · INCOMPLETE");continue;}
    double peak=valid.Max();
    Label(panel,name+"    /    "+valid.Length+" / 60   ·   Ø "+valid.Average().ToString("N0")+"    ·    Max "+peak.ToString("N0"),15,Blue);
    var plot=new System.Windows.Controls.Primitives.UniformGrid{Rows=1,Columns=60,Height=88};
    for(int i=0;i<values.Length;i++){
     double v=values[i];
     plot.Children.Add(new System.Windows.Controls.Border{
      VerticalAlignment=System.Windows.VerticalAlignment.Bottom,Margin=new System.Windows.Thickness(1,0,1,0),
      Height=v<0?4:Math.Max(1,86*v/Math.Max(peak,1)),ToolTip=(i+1)+" s · "+points[i]+" KB/s",
      Background=Ink(v<0?"#87909B":name.Contains("TX")?"#FFAB65":"#43E7FF")
     });
    }
    panel.Children.Add(plot);
    Label(panel,"1 s                                      60 s    /    0 – "+peak+" KB/s",12,Muted);
   }else Label(panel,name+"    /    "+value+"   ·   "+row.S("status"),14,White);
  }
  Label(panel,T("PCIe ogni 5 s. * indica un cambio di istanze o stato PnP. Un trattino indica un campione mancante. I conteggi eventi non provano uso di cheat."));
 }
}
