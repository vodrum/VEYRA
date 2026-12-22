using System;
using System.IO;
using System.Reflection;
using System.Collections.Generic;
using System.Linq;
using System.Windows;

static class Db {
 public const string Snapshot="2026.12.22-r7";

 static readonly Dictionary<string,string> community=new Dictionary<string,string>();
 public static bool Community(string code){return code!=null&&community.ContainsKey(code);}
 public const string Drivers="https://github.com/magicsword-io/LOLDrivers/blob/main/detections/hashes/samples_malicious.sha256";
 public const string Blitz="https://unit42.paloaltonetworks.com/blitz-malware-2025/";
 public const string Caveat="Solo file con SHA-256 calcolato. Un riscontro identifica il file, non dimostra l’uso di cheat. Zero riscontri non esclude altre minacce.";
 public static readonly string[] Links={Drivers,Blitz,"https://www.threatlocker.com/blog/powercat-malware-campaign-fake-game-cheats-deliver-infostealer-targeting-discord-roblox-and-crypto-wallets","https://www.huntress.com/blog/gta-vi-malware-3","https://research.checkpoint.com/2025/youtube-ghost-network/","https://tria.ge/241010-vc8wvawcna/static1","https://tria.ge/250405-dg7e5sytax/static1"};
 public static readonly string[] Credits={"LOLDrivers · 319","Unit 42 · Blitz · 78","ThreatLocker · Powercat · 3","Huntress · REVSTEALER · 5","Check Point Research · Ghost Network · 8","Triage · EulenCheats.zip · 3","Triage · FiveM Cheat.exe · 1"};
 static HashSet<string> extra=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 public static int Local {get{return extra.Count;}}
 public static string ListId="";
 public static void Clear(){extra.Clear();ListId="";}
 public static void Import(string path){
  if(!Engine.LocalFile(path)||new FileInfo(path).Length>8000000)throw new InvalidDataException();
  var values=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
  foreach(var line in File.ReadLines(path)){
   var v=line.Trim();if(v==""||v.StartsWith("#"))continue;
   if(v.Length!=64||!v.All(Uri.IsHexDigit))throw new InvalidDataException();
   if(!index.ContainsKey(v))values.Add(v.ToUpperInvariant());
   if(values.Count>100000)throw new InvalidDataException();
  }
  if(values.Count==0)throw new InvalidDataException();
  using(var sha=System.Security.Cryptography.SHA256.Create())ListId=Engine.Hex(sha.ComputeHash(System.Text.Encoding.ASCII.GetBytes(String.Join("\n",values.OrderBy(x=>x,StringComparer.Ordinal)))));
  extra=values;
 }
 static readonly Dictionary<string,string> groups=new Dictionary<string,string>{
  {"FM32","FiveM Cheat.exe · etichetta campione"},{"EU0","EulenCheats.zip"},{"EU1","EulenCheats.zip / license.dll"},{"EU2","EulenCheats.zip / loader_prod.exe"},{"PC","Powercat"},{"GTA","REVSTEALER"},{"GHOST","Ghost Network"},{"DRV","Driver classificato come malevolo"},{"NER","Cheat manomesso · NerestPC"},{"ELY","Cheat manomesso · Elysium"},
  {"DL","Downloader iniziale"},{"BOT","Bot Blitz"},{"OLD","Versione precedente di Blitz"},{"XMR","XMRig · uso anche legittimo"}
 };
 static readonly Dictionary<string,string> index=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
 static Db(){
  using(var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Indicators.txt"))){
   string line;
   while((line=r.ReadLine())!=null){
    var a=line.Split('|');
    if(a.Length!=2||a[0].Length!=64||!a[0].All(Uri.IsHexDigit)||!groups.ContainsKey(a[1]))throw new InvalidDataException("IOC");
    index.Add(a[0],a[1]);
   }
  }
  if(index.Count!=417||index.Values.Count(x=>x=="DRV")!=319)throw new InvalidDataException("IOC");
  using(var r=new StreamReader(typeof(Db).Assembly.GetManifestResourceStream("Community.txt"))){
   string line;
   while((line=r.ReadLine())!=null){
    var a=line.Split('|');
    if(a.Length!=7||a[0].Length!=64||!a[0].All(Uri.IsHexDigit)||!a[1].StartsWith("CA")||!a[3].StartsWith("https://clubhouseac.com/research/")||a[5]!="UNVERIFIED")throw new InvalidDataException("Community");
    index.Add(a[0],a[1]);groups.Add(a[1],a[2]);community.Add(a[1],a[3]);
   }
  }
  if(community.Count!=20)throw new InvalidDataException("Community count");

 }
 public static int Count {get{return index.Count+Local;}}
 public static string Lookup(string hash){string code;return hash!=null&&index.TryGetValue(hash,out code)?code:hash!=null&&extra.Contains(hash)?"LOCAL":null;}
 public static string Source(string code){return Community(code)?"Clubhouse AC · UNVERIFIED": code=="FM32"?"Triage · 250405-dg7e5sytax": code.StartsWith("EU")?"Triage · 241010-vc8wvawcna": code=="LOCAL"?L.T("Lista locale"):code=="PC"?"ThreatLocker":code=="GTA"?"Huntress":code=="GHOST"?"Check Point Research":code=="DRV"?"LOLDrivers":"Unit 42 · Blitz";}
 public static string Label(string code){return code=="LOCAL"?L.T("Fonte non verificata"):L.T(groups[code]);}
 public static string Url(string code){return Community(code)?community[code]: code=="FM32"?Links[6]: code.StartsWith("EU")?Links[5]: code=="LOCAL"?ListId:code=="PC"?Links[2]:code=="GTA"?Links[3]:code=="GHOST"?Links[4]:code=="DRV"?Drivers:Blitz;}
 public static string Note(string code){return code==null?"":"\nIOC · "+Source(code)+" · "+Label(code)+"\n"+L.T("Corrispondenza SHA-256 esatta")+(code.StartsWith("EU")?" · "+L.T("Origine non verificata"):"")+" · "+Snapshot;}
 public static int Checked(Session s){return s.Items.Count(x=>x.Hash!=null);}
 public static int Unhashed(Session s){return s.Items.Count(x=>x.Hash==null&&x.MissingFile);}
 public static int Hits(Session s){return s.Items.Count(x=>x.Match!=null);}
 public static string Summary(Session s){
  return "IOC "+Snapshot+"   ·   "+Count+" "+L.T("impronte")+"   ·   "+Checked(s)+" "+L.T("file confrontati")+"   ·   "+Hits(s)+" "+L.T("riscontri")+" · "+Unhashed(s)+" "+L.T("file non verificati")+" · "+L.T("Lista locale")+" "+Local;
 }
 public static object Meta(Session s){
  return new {Snapshot,Count,Compared=Checked(s),Matches=Hits(s),Scope=L.T(Caveat),Sources=Links,Imported=Local,ImportedListSHA256=ListId,Unhashed=Unhashed(s)};
 }
 public static object Evidence(string code){
  if(code==null)return null;
  return new {Code=code,Category=Label(code),Publisher=Source(code),Reference=Url(code)};
 }
 public static void Explain(Window window,Session s){
  MessageBox.Show(window,(s==null?"IOC "+Snapshot+"   ·   "+Count+" "+L.T("impronte"):Summary(s))+
  "\n\nLOLDrivers   /   319 SHA-256\n"+L.T(community.Count==0?"Driver classificati come malevoli. Sono esclusi quelli segnalati soltanto come vulnerabili.":"Il catalogo dei driver vulnerabili è separato dagli indicatori di malware.")+
  "\n\nPalo Alto Networks Unit 42   /   78 SHA-256\n"+L.T("Campagna Blitz. 56 cheat manomessi e 22 file associati alla campagna, incluso XMRig.")+
  "\n\n"+String.Join("\n",Credits.Skip(2))+(community.Count==0?"":"\nClubhouse AC · "+community.Count+" SHA-256 · UNVERIFIED\nFPGA · "+PublicData.Models.Count+"   /   LOLDrivers · "+PublicData.Drivers.Count+"   /   YARA-X · 26")+"\n"+L.T("Lista locale")+" · "+Local+"\n\n"+L.T(Caveat)+"\n\n"+L.T("Il confronto è locale. Le fonti sono nella guida e nei report."),"Veyra   /   "+L.T("Archivio indicatori"));
 }

}
