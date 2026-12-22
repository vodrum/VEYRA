using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text.RegularExpressions;

static class FiveM {
 static readonly Dictionary<string,string> curated=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 static FiveM(){
  using(var r=new StreamReader(typeof(FiveM).Assembly.GetManifestResourceStream("Context314.txt"))){
   string line;
   while((line=r.ReadLine())!=null){
    var a=line.Split('|');
    if(a.Length!=2||!Regex.IsMatch(a[0],@"^FM-[A-Z0-9]+$"))throw new InvalidDataException();
    curated.Add(a[1],a[0]);
   }
  }
 }
 public static string Curated(string file){string id;return file!=null&&curated.TryGetValue(file,out id)?id:null;}
 static Dictionary<string,string> local=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 public static int Count{get{return local.Count;}}
 public static void Clear(){local.Clear();}
 public static void Load(string path){
  if(!Engine.LocalFile(path)||new FileInfo(path).Length>65536)throw new InvalidDataException();
  var rules=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
  foreach(string line in File.ReadLines(path)){
   if(line.Trim()==""||line.TrimStart().StartsWith("#"))continue;
   var f=line.Split('|');
   if(f.Length!=2||!Regex.IsMatch(f[0],@"^[A-Za-z0-9_-]{2,36}$")||
    !Regex.IsMatch(f[1],@"^[A-Za-z0-9_][A-Za-z0-9_ .()-]{2,99}\.(exe|dll|asi|zip|rar|7z)$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant)||
    rules.Count>=200||rules.Values.Contains(f[0],StringComparer.OrdinalIgnoreCase))throw new InvalidDataException();
   rules.Add(f[1],f[0]);
  }
  if(rules.Count==0)throw new InvalidDataException();local=rules;
 }
 static string Brand(string s){
  if(String.IsNullOrWhiteSpace(s)||s.Length>160)return null;
  var key=Regex.Replace(s.ToLowerInvariant(),@"[ _.\-()]","");
  if(Regex.IsMatch(key,@"^(?:fivemeulen|eulenfivem|eulencheats?(?:fivem)?|fivemeulencheats?)(?:v?\d+)?$"))return "FM-EULEN";
  if(Regex.IsMatch(key,@"^(?:fivemghostcheats?|ghostcheats?fivem|ghostfivemcheats?)(?:v?\d+)?$"))return "FM-GHOST";
  return null;
 }
 public static string Evaluate(string name,string product,string original){
  if(!Regex.IsMatch(name,@"\.(exe|dll|asi|zip|rar|7z)$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))return null;
  var found=new List<string>();string id;
  if(local.TryGetValue(name,out id))found.Add("LOCAL-"+id+" [FileName]");
  if(curated.TryGetValue(name,out id))found.Add(id+" [FileName]");
  if(!String.IsNullOrEmpty(original)&&curated.TryGetValue(original,out id))found.Add(id+" [OriginalFilename]");
  var a=Brand(Path.GetFileNameWithoutExtension(name));if(a!=null)found.Add(a+" [FileName]");
  var b=Brand(product);if(b!=null)found.Add(b+" [ProductName]");
  if(!String.IsNullOrEmpty(original)&&original.Length<=160){
   var c=Brand(Regex.Replace(original,@"(?i)\.(exe|dll|asi)$",""));if(c!=null)found.Add(c+" [OriginalFilename]");
  }
  return found.Count==0?null:String.Join(", ",found);
 }
 public static void Apply(Entry e,string path){
  if(e.Hash==null||(e.Area!="GTA / FiveM"&&e.Area!="File"&&e.Area!="Processo"))return;
  string name=Path.GetFileName(path),product=null,original=null;
  if(Regex.IsMatch(name,@"(?i)\.(exe|dll|asi)$")){
   try{var v=FileVersionInfo.GetVersionInfo(path);product=v.ProductName;original=v.OriginalFilename;}
   catch(Exception){e.MetadataIncomplete=true;}
  }
  e.Rule=Evaluate(name,product,original);
  if(e.Rule!=null)e.State=Engine.Check;
 }
 public static string Note(Entry e){
  return (e.Rule==null?"":"\nFiveM · "+e.Rule+" · "+L.T("Indizio nominale, identità non verificata"))+
    (e.MetadataIncomplete?"\n"+L.T("Metadati non leggibili"):"");
 }
 public static int Hints(Session s){return s.Items.Count(x=>x.Rule!=null);}
 public static int Exact(Session s){return s.Items.Count(x=>x.Match!=null&&x.Match.StartsWith("EU"));}
 public static int Examined(Session s){return s.Items.Count(x=>x.Hash!=null&&(x.Area=="GTA / FiveM"||x.Area=="Processo"||x.Area=="File")&&Regex.IsMatch(x.Name,@"(?i)\.(exe|dll|asi|zip|rar|7z)$"));}
 public static string Summary(Session s){
  return "FiveM  ·  "+L.T("File per nome")+" "+Examined(s)+"   /   "+L.T("Campioni Triage")+" "+Exact(s)+"   /   "+L.T("Indizi nominali")+" "+Hints(s)+"   /   "+L.T("Regole locali")+" "+Count;
 }

}
