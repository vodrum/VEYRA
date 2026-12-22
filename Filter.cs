using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.IO;
using Map=System.Collections.Generic.Dictionary<string,object>;

public sealed class ScanFilter {
 readonly HashSet<string> remote=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 readonly HashSet<string> off=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 string salt="";
 public ScanFilter(){}
 public ScanFilter(Map info,string ticket){
  if(info.S("policy")!="WIP")throw new InvalidDataException("Backend WIP");
  salt=ticket;
  foreach(var v in (System.Collections.IEnumerable)info["match"])remote.Add((string)v);
  foreach(var v in (System.Collections.IEnumerable)info["disabled"])off.Add((string)v);
 }
 string Tag(string value){
  using(var sha=SHA256.Create())return Engine.Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(salt+"|"+value.ToLowerInvariant())));
 }
 public bool Matches(string digest){return digest!=null&&remote.Count!=0&&remote.Contains(Tag(digest));}
 bool Disabled(string value){return !String.IsNullOrEmpty(value)&&off.Count!=0&&off.Contains(Tag(value));}
 bool Include(Entry x){
  if(x.State!=Engine.Check&&!Matches(x.Hash))return false;
  if(Disabled(x.Hash)||Disabled(x.Match)||Disabled(x.Rule==null?null:x.Rule.Split(' ')[0]))return false;
  if(x.Area=="YARA-X"&&x.Detail.Split(new[]{" · ",", "},StringSplitOptions.RemoveEmptyEntries).All(Disabled))return false;
  return true;
 }
 public IEnumerable<Entry> Output(Session s){
  foreach(var g in s.Items.GroupBy(x=>x.Area)){
   if(g.Key=="Verifiche"){
    foreach(var v in g)yield return new Entry{Area="Automatico",Name="Copertura · "+v.Name,State=v.State,Detail=v.Detail};
    continue;
   }
   if(g.Key=="Archivio"){
    foreach(var zip in g)yield return new Entry{Area="Automatico",Name="Copertura · Archivio",State=zip.State,Detail=zip.Detail};
    continue;
   }
   if(g.Key=="Automatico"){
    foreach(var x in g){
     if(x.Name.StartsWith("Disco ")&&x.Detail.StartsWith("SHA-256 "))yield return x;
     else yield return new Entry{Area="Automatico",Name="Volumi locali",Detail="Verifica non completata",State=Engine.Miss};
    }
    continue;
   }
   var flagged=g.Where(Include).ToArray();
   int missing=g.Count(x=>x.State==Engine.Miss),skipped=g.Count(x=>x.State=="Saltato");
   yield return new Entry{Area="Automatico",Name="Copertura · "+g.Key,Detail="Voci "+g.Count()+" · segnalazioni "+flagged.Length+" · limiti "+missing+" · saltate "+skipped,State=missing>0?Engine.Miss:skipped==g.Count()?"Saltato":Engine.Info};
   foreach(var x in flagged)yield return x;
  }
 }
}
