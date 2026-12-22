using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

public partial class Engine {
 readonly HashSet<string> modules=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 readonly Dictionary<string,string> queue=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 static readonly Lazy<string[]> ownBuild=new Lazy<string[]>(delegate{
  var asm=System.Reflection.Assembly.GetExecutingAssembly();
  return new[]{Digest(asm.Location)};
 });
 static readonly string[] binary={".exe",".asi",".dll",".sys",".scr"};
 static readonly string[] archive={".zip",".7z",".rar"};
 static bool GameName(string n){
  return Regex.IsMatch(n,@"^(FiveM(?:_b[0-9]{3,5})?(?:_(GTA|ROS|Game|GTA5|GTA5_Enhanced)Process)?|GTA5(?:_Enhanced)?)$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
 }
 void AutoProcesses(){
  area="Processo";int discovered=0,errors=0;
  var candidates=new List<Tuple<int,long,string>>();
  foreach(var p in Process.GetProcesses()){
   using(p)try{
    var name=p.ProcessName;if(!GameName(name))continue;
    discovered++;candidates.Add(Tuple.Create(p.Id,p.StartTime.ToUniversalTime().Ticks,name));
   }catch(System.ComponentModel.Win32Exception){errors++;}catch(InvalidOperationException){errors++;}
  }
  foreach(var candidate in candidates.OrderByDescending(c=>c.Item3.EndsWith("GTAProcess",StringComparison.OrdinalIgnoreCase)).Take(8)){
   Stop.ThrowIfCancellationRequested();
   Try("Moduli · "+candidate.Item3,()=>{
    using(var p=Process.GetProcessById(candidate.Item1)){
     if(p.StartTime.ToUniversalTime().Ticks!=candidate.Item2||p.ProcessName!=candidate.Item3){Add("Processo terminato","Identità cambiata durante la scansione",Miss);return;}
     GameMemory(p);

     Add("Processo",candidate.Item3);
     int count=0;
     foreach(ProcessModule m in p.Modules){
      Stop.ThrowIfCancellationRequested();
      var path=m.FileName;if(modules.Count>=1200){Add("Limite moduli","1200",Miss);break;}
      if(!LocalFile(path)||!modules.Add(path))continue;
      Inspect(m.ModuleName,path);FiveM.Apply(S.Items.Last(),path);count++;
     }
     Add("Moduli · "+candidate.Item3,count+" nuovi file univoci su disco. La memoria del processo è esclusa.");
    }
   });
  }
  Add("Ricerca FiveM e GTA",discovered+" processi corrispondenti · "+errors+" errori · massimo 8",discovered==0||discovered>8||errors>0?Miss:Info);
 }
 void RunQueue(){
  area="YARA-X";
  if(queue.Count==0){Add("FiveM · automatico","Nessun candidato con intestazione MZ e stringa FiveM",Info);return;}
  var paths=queue.Keys.ToArray();int completed=0,failed=0;
  var worker=new Engine{Stop=Stop,queueHashes=expectedHashes,Progress=x=>{completed++;Progress("YARA-X · "+completed+" / "+paths.Length);Stage(76+Math.Min(4,completed*4/paths.Length));}};
  worker.BuiltIn(paths);
  int pos=0,contextOnly=0;
  foreach(var x in worker.S.Items){
   if(pos==0&&(x.Name=="YARA-X 1.25.0"||x.Name=="Componente yr.exe assente")){S.Items.Add(x);continue;}
   if(pos>=paths.Length)throw new InvalidDataException();
   string path=paths[pos++];
   if(!String.Equals(x.Name,Path.GetFileName(path),StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("YARA-X");
   if(x.State==Miss){failed++;continue;}
   if(x.State==Check){
    x.Link=null;x.Reference=queue[path];x.Hash=expectedHashes[path];MarkImage(path,x);S.Items.Add(x);}
  }

  Add("FiveM · automatico","YARA-X · "+(pos-failed)+" / "+paths.Length+" file analizzati · "+failed+" errori · "+(worker.S.Items.Count(x=>x.State==Check)-contextOnly)+" riscontri",failed>0||pos<paths.Length?Miss:Info);
 }

}
