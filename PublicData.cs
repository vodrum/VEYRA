using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

static class PublicData {
 public const string Advisory="https://github.com/magicsword-io/LOLDrivers/blob/main/detections/hashes/samples_vulnerable.sha256";
 public static readonly Dictionary<string,string> Models=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 public static readonly HashSet<string> Drivers=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 static string[] Load(string name){
  using(var reader=new StreamReader(typeof(PublicData).Assembly.GetManifestResourceStream(name)))
   return reader.ReadToEnd().Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries);
 }
 static PublicData(){
  foreach(var row in Load("FpgaModels.txt")){
   var parts=row.Split('|');
   if(parts.Length!=2||!Regex.IsMatch(parts[0],@"\AVEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}\z")||
     parts[1].Split(',').Any(x=>!new[]{"XDMA","QDMA","LitePCIe","DFL","XRT"}.Contains(x)))throw new InvalidDataException("FPGA");
   Models.Add(parts[0],parts[1]);
  }
  foreach(var row in Load("DriverAdvisory.txt")){
   if(row.Length!=64||!row.All(Uri.IsHexDigit)||!Drivers.Add(row))throw new InvalidDataException("LOLDrivers");
  }
  if(Models.Count!=466||Drivers.Count!=1918)throw new InvalidDataException("Database");

 }
 public static string Match(string model){
  string sources;return Models.TryGetValue(model,out sources)?sources:"";
 }
 public static void Append(Session s,List<Map> rows){
  var nodes=rows.Where(r=>r.S("group")=="PCIe").ToArray();
  int unknown=0,matched=0;
  foreach(var r in nodes){
   var model=r.S("name").Substring("PCIe · ".Length);
   if(model=="—"){unknown++;continue;}
   string source=Match(model);
   if(source=="")continue;
   matched++;
   rows.Add(new Map{{"group","FPGA"},{"name",model+" · "+source},{"detail",r.S("detail")},{"status","INFORMATIONAL"}});
  }
  if(s.Items.Any(x=>x.Area=="PCIe")){
   bool partial=unknown>0||nodes.Length==0||!s.Items.Any(x=>x.Name=="Criteri DMA");
   rows.Add(new Map{{"group","FPGA"},{"name","FPGA / PCIe"},{"detail",L.T("Modelli in catalogo")+" "+Models.Count+" · "+L.T("Istanze confrontate")+" "+(nodes.Length-unknown)+" / "+nodes.Length+" · "+L.T("Corrispondenze")+" "+matched},{"status",partial?"INCOMPLETE":"INFORMATIONAL"}});
  }
  var candidates=s.Items.Where(x=>x.Hash!=null&&Drivers.Contains(x.Hash)&&(x.Area=="Kernel"||x.Area=="Driver DB")).GroupBy(x=>x.Hash,StringComparer.OrdinalIgnoreCase);
  foreach(var g in candidates){
   string context=String.Join(" · ",g.Select(x=>x.Area=="Kernel"?L.T("File di servizio driver attivo"):x.Detail).Distinct());
   rows.Add(new Map{{"group","Driver"},{"name","LOLDrivers · SHA-256"},{"detail",g.Key+" · "+context+" · "+L.T("Controllare la versione e gli aggiornamenti del produttore.")},{"status","INFORMATIONAL"},{"source",Advisory}});
  }
  if(s.Items.Any(x=>x.Area=="Kernel")){
   int count=s.Items.Count(x=>x.Area=="Kernel"&&x.Hash!=null);
   rows.Add(new Map{{"group","Driver"},{"name","LOLDrivers"},{"detail",Drivers.Count+" SHA-256 · "+L.T("File di servizi attivi confrontati")+" "+count+" · "+L.T("Impronte distinte")+" "+candidates.Count()},{"status",count==0?"INCOMPLETE":"INFORMATIONAL"}});
  }

 }
}

public partial class Engine {

}
