using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 static string ExecutionName(string name){
  if(String.IsNullOrEmpty(name)||!name.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))return null;
  var rule=FiveM.Evaluate(name,null,null);
  if(rule==null)return null;
  return rule.Split(new[]{", "},StringSplitOptions.None).Select(x=>x.Split(' ')[0]).FirstOrDefault(x=>x.StartsWith("FM-"));
 }
 static string FromPf(string name){
  var m=Regex.Match(name,@"\A([^\\/:]{1,160}\.exe)-[0-9a-f]{8}\.pf\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
  return m.Success?ExecutionName(m.Groups[1].Value):null;
 }
 public void ExecutionSignals(){
  var seen=new HashSet<string>();
  Action<string,string,string> add=(kind,rule,detail)=>{
   if(rule!=null&&seen.Add(kind+"|"+rule))S.Items.Add(new Entry{Area=kind,Name=rule,Rule=rule,State=Check,Detail=detail});
  };
  area="Prefetch";
  Try("Prefetch",()=>{
   int n=0;
   var folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"Prefetch");
   foreach(string path in Directory.EnumerateFiles(folder,"*.pf",SearchOption.TopDirectoryOnly)){
    Stop.ThrowIfCancellationRequested();
    if(++n>5000)break;
    add(area,FromPf(Path.GetFileName(path)),"Prefetch · EXE");
   }
   Add(area,"PF "+Math.Min(n,5000),n==0||n>5000?Miss:Info);
  });
  area="Process list";
  Try(area,()=>{
   int read=0,errors=0;
   var all=Process.GetProcesses();
   try{
    foreach(var p in all){
     Stop.ThrowIfCancellationRequested();
     try{CaptureImage(p.Id);add(area,ExecutionName(p.ProcessName+".exe"),"Windows · EXE");read++;}
     catch(InvalidOperationException){errors++;}catch(System.ComponentModel.Win32Exception){errors++;}
    }
   }finally{foreach(var p in all)p.Dispose();}
   Coverage("EXE",processImages.Count+" / "+pathMiss,pathMiss!=0||processImages.Count==0);
   Add(area,"EXE "+read+" · N/A "+errors,read==0||errors>0?Miss:Info);
  });
  area="Security";
  Try("Security 4688",()=>{
   var q=new EventLogQuery("Security",PathType.LogName,"*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4688 and TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 2592000000]]]"){ReverseDirection=true};
   int read=0,errors=0;
   using(var sel=SelectFields("NewProcessName"))
   using(var r=new EventLogReader(q)){
    while(read<=5000){
     Stop.ThrowIfCancellationRequested();
     using(var ev=r.ReadEvent()){
      if(ev==null)break;if(++read>5000)break;
      string leaf=Leaf(Values(ev,sel).FirstOrDefault());
      if(leaf==null||!ev.TimeCreated.HasValue){errors++;continue;}
      add(area,ExecutionName(leaf),"Ultimo "+Stamp(ev.TimeCreated)+" · Security #4688");
     }
    }
   }
   Add(area,"4688 · "+Math.Min(read,5000)+" · N/A "+errors,read==0||read>5000||errors>0?Miss:Info);
  });
 }
 public static bool ExecutionArea(string area){return area=="Prefetch"||area=="Process list"||area=="Security";}
 public static void ExecutionExplain(Map row){
  var a=row.S("area");
  row["source"]=a=="Security"?"Windows Security · 4688":a=="Prefetch"?"Windows Prefetch":"Windows · ProcessName";
  row["criterion"]=L.T(a=="Security"?"Creazione di un processo con nome riconosciuto.":a=="Prefetch"?"Nome EXE riconosciuto nel nome di un file Prefetch. Nessuna data di esecuzione dedotta.":"Nome riconosciuto tra i processi attivi.");
  row["alternative"]=L.T("Il nome può essere riutilizzato. Più osservazioni dello stesso nome non verificano il contenuto.");
  row["next"]=L.T("Controlla origine, firma del produttore e riscontri indipendenti prima di decidere.");
 }

}
