using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

static class PciComparison {
 static string T(string s){return L.T(s);}
 static readonly Regex path=new Regex(@"\APCIROOT\([0-9A-F]{1,8}\)(?:#PCI\([0-9A-F]{4}\)){1,24}\z",RegexOptions.CultureInvariant);
 public static string Position(string raw){
  if(String.IsNullOrEmpty(raw)||raw.Length>300)return "";
  var value=raw.ToUpperInvariant();
  return path.IsMatch(value)?value:"";
 }
 public static string DeviceClass(string raw){
  var m=Regex.Match(raw??"",@"(?i)\APCI\\CC_([0-9A-F]{6})\z");
  return m.Success?m.Groups[1].Value.ToUpperInvariant():"";
 }
 static Map[] Nodes(Map report){return report.Rows("hardware").Where(x=>x.S("group")=="PCIe").ToArray();}
 public static bool Legacy(Map report){return !Nodes(report).Any(x=>x.ContainsKey("position"));}
 public static string Policy(string code){
  switch(code){case "0":return "0";case "1":return "1";case "2":return "2";case "3":return T("Proprietà assente");default:return T("Dato non leggibile");}
 }
 public static string Description(Map r){
  return (r.S("position")==""?T("Posizione non disponibile"):r.S("position"))+"   /   PCI class "+(r.S("class")==""?"—":r.S("class"));
 }
 public static Map Reference(Map report){
  var rows=report.Rows("hardware").Where(r=>r.S("group")=="PCIe"||r.S("name")=="Criteri DMA").Select(r=>{
   var copy=new Map(r);
   if(r.S("group")=="PCIe")copy.Remove("detail");
   return copy;
  }).ToArray();
  return new Map{{"version","WIP"},{"at",((Map)report["meta"]).S("start")},{"hardware",rows}};
 }
 static Dictionary<string,Map> Index(Map report,out int skipped){
  var nodes=Nodes(report);
  foreach(var n in nodes){
   if(!n.ContainsKey("position")||Position(n.S("position"))!=n.S("position")||
    !Regex.IsMatch(n.S("class"),@"\A(?:[A-F0-9]{6})?\z")||
    !Regex.IsMatch(n.S("policy"),@"\A[0-4]\z"))throw new InvalidDataException();
  }
  var index=nodes.Where(x=>x.S("position")!="").GroupBy(x=>x.S("position")).Where(g=>g.Count()==1).ToDictionary(g=>g.Key,g=>g.Single());
  skipped=nodes.Length-index.Count;return index;
 }
 public static string[] Diff(Map previous,Map current){
  if(Legacy(previous)||Legacy(current))return new string[0];
  int x,y;var a=Index(previous,out x);var b=Index(current,out y);
  var output=new List<string>();
  if(x+y>0)output.Add("INCOMPLETE · "+T("Posizioni assenti o ambigue")+"   "+x+" → "+y);
  foreach(var key in a.Keys.Union(b.Keys).OrderBy(k=>k)){
   Map p,q;a.TryGetValue(key,out p);b.TryGetValue(key,out q);
   if(p==null||q==null){
    if(x+y==0)output.Add(key+"   /   "+(p==null?"—":p.S("name"))+" → "+(q==null?"—":q.S("name")));
    continue;
   }
   var delta=new List<string>();
   if(p.S("name")!=q.S("name"))delta.Add(p.S("name")+" → "+q.S("name"));
   if(p.S("class")!=q.S("class"))delta.Add("PCI class "+(p.S("class")==""?"—":p.S("class"))+" → "+(q.S("class")==""?"—":q.S("class")));
   if(p.S("policy")!=q.S("policy"))delta.Add("DMA "+Policy(p.S("policy"))+" → "+Policy(q.S("policy")));
   if(delta.Count>0)output.Add(key+"   /   "+String.Join("   ·   ",delta));
  }
  return output.ToArray();
 }

}
public partial class Engine {
 readonly Dictionary<string,Entry> presentPci=new Dictionary<string,Entry>(StringComparer.OrdinalIgnoreCase);
 readonly Dictionary<string,int[]> eventTotals=new Dictionary<string,int[]>(StringComparer.OrdinalIgnoreCase);
 void PciHistory(string id,int type){
  if(String.IsNullOrEmpty(id)||!presentPci.ContainsKey(id))return;
  int i=Array.IndexOf(new[]{400,410,411,420},type);if(i<0)return;
  int[] n;if(!eventTotals.TryGetValue(id,out n))eventTotals[id]=n=new int[4];
  n[i]++;
 }
 void FinishPciHistory(){
  foreach(var pair in eventTotals){
   var item=presentPci[pair.Key];var n=pair.Value;
   item.Detail+=" · PnP (30 d) · #400 ×"+n[0]+" · #410 ×"+n[1]+" · #411 ×"+n[2]+" · #420 ×"+n[3];
  }
  presentPci.Clear();eventTotals.Clear();
 }

}
