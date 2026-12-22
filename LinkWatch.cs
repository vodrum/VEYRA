using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 sealed class LinkWatch {
  readonly Dictionary<string,string[]> timeline=new Dictionary<string,string[]>();
  readonly Dictionary<string,string> network=new Dictionary<string,string>();
  readonly Dictionary<string,string> identity=new Dictionary<string,string>();
  HashSet<string> adapters;
  static readonly Guid pci=new Guid("3AB22E31-8264-4B4E-9AF5-A8D2D8E33E62");
  static readonly Guid device=new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0");
  public void Bind(){
   try{
    var set=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    using(var q=new ManagementObjectSearcher("SELECT PNPDeviceID FROM Win32_NetworkAdapter WHERE PhysicalAdapter=True"))
    using(var list=q.Get())foreach(ManagementObject row in list){
     var id=row["PNPDeviceID"] as string;
     if(id!=null&&id.StartsWith("PCI\\",StringComparison.OrdinalIgnoreCase))set.Add(id);
    }
    if(set.Count>0)adapters=set;
   }catch(Exception){adapters=null;}
  }
  static int Property(IntPtr h,Dev d,Guid g,uint id,int cap){
   var k=new Key{fmt=g,id=id};uint type,len;int v;
   return SetupDiGetDevicePropertyW(h,ref d,ref k,out type,out v,4,out len,0)&&type==7&&len==4&&v>0&&v<=cap?v:0;
  }
  public void Observe(IntPtr h,Dev d,string id,int index){
   string path=ReadPci(h,d,35,PciComparison.Position);
   if(path==""||path.IndexOf("#PCI(",StringComparison.Ordinal)==path.LastIndexOf("#PCI(",StringComparison.Ordinal))return;
   var slot=Property(h,d,device,18,65535);
   var gen=Property(h,d,pci,9,7);var width=Property(h,d,pci,10,32);
   Record(path,index,id,slot,gen,width);
  }
  void Record(string path,int index,string id,int slot,int gen,int width){
   string[] values;
   if(!timeline.TryGetValue(path,out values)){
    timeline.Add(path,values=Enumerable.Repeat("-",13).ToArray());
    network[path]=adapters==null?"?":adapters.Contains(id)?"NET":"OTHER";
    identity[path]=id;
   }
   if(identity[path]!=id||values[index]!="-")network[path]="?";
   values[index]=width==0||gen==0?"-":slot+"."+gen+"."+width;
  }
  public void Emit(Engine engine){
   if(timeline.Count==0||timeline.Count>128){engine.Add("Live · Links","N/A",Miss);return;}
   foreach(var pair in timeline.OrderBy(p=>p.Key)){
    string role=network[pair.Key];
    engine.Add("Live · Link "+pair.Key,role+"|"+String.Join(",",pair.Value),role=="?"||pair.Value.Contains("-")?Miss:Info);
   }
  }

 }
}
public partial class Reader {
 static bool ReviewLink(string value){
  var fields=value.Split('|');
  if(fields.Length!=2||fields[0]!="OTHER")return false;
  var rows=fields[1].Split(',');
  return rows.Length==13&&rows.All(x=>Regex.IsMatch(x,@"\A[0-9]{1,5}\.[1-7]\.1\z"))&&rows.Distinct().Count()==1;
 }
 void LiveLinks(System.Windows.Controls.Panel panel,Map[] rows){
  var nodes=rows.Where(x=>x.S("name").StartsWith("Live · Link ")).ToArray();
  if(nodes.Length==0)return;
  Label(panel,"PCIe    /    "+T("Collegamenti ogni 5 secondi"),17,Blue);
  Label(panel,T("x1 indica una corsia. La velocità del collegamento non misura il traffico. Anche periferiche comuni usano x1."));
  foreach(var row in nodes.OrderByDescending(x=>ReviewLink(x.S("detail")))){
   var fields=row.S("detail").Split('|');if(fields.Length!=2)continue;
   var values=fields[1].Split(',');
   var profiles=values.Where(v=>v!="-").Distinct().Select(v=>v.Split('.')).Where(p=>p.Length==3).Select(p=>"UI "+(p[0]=="0"?"?":p[0])+" · Gen"+p[1]+" x"+p[2]);
   var role=fields[0]=="NET"?T("Rete fisica"):fields[0]=="OTHER"?T("Nessuna associazione di rete"):"N/A";
   Label(panel,row.S("name").Substring(12)+"   /   "+role+"   /   "+row.S("status"),14,White);
   Label(panel,String.Join("  /  ",profiles)+"   ·   "+values.Count(v=>v!="-")+" / 13",14,Blue);
   if(ReviewLink(row.S("detail")))Label(panel,T("x1 stabile senza associazione di rete. Controllare la posizione fisica. Modello non identificato."),14,"#FFB572");
  }
 }
}
