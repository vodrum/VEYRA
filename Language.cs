using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Web.Script.Serialization;

static class L {
 public static readonly string[] Codes={"it","es","en","fr"};
 public static int Index;
 static Dictionary<string,string[]> words=new Dictionary<string,string[]>();
 static Regex parts;
 static L(){
  using(var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Languages.txt"))){
   string line;
   while((line=r.ReadLine())!=null){
    if(line=="")continue;
    var row=line.Replace("\\n","\n").Split('|');
    if(row.Length!=3)throw new FormatException(line);
    words.Add(row[0],new[]{row[0],row[1],row[2],row[2]});
   }
  }
  using(var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("UI.txt"))){
   string line;while((line=r.ReadLine())!=null){if(line=="")continue;var row=line.Split('|');if(row.Length!=4)throw new FormatException(line);words[row[0]]=row;}
  }
  var keys=words.Keys.Where(k=>!k.Contains("\n")&&k!="Mouse"&&k!="Input"&&k!="Dato"&&k!="Locale"&&k!="Report").OrderByDescending(k=>k.Length).Select(Regex.Escape);
  parts=new Regex(@"(?<![\w.])(?:"+String.Join("|",keys)+@")(?!\w)",RegexOptions.CultureInvariant);
 }
 public static string T(string s){
  string[] row;
  return Index!=0&&s!=null&&words.TryGetValue(s,out row)?row[Index]:s;
 }
 public static string Fragments(string s){
  if(Index==0||String.IsNullOrEmpty(s))return s;
  if(words.ContainsKey(s))return T(s);
  return parts.Replace(s,m=>T(m.Value));
 }
 public static string Name(Entry x){
  if(x.Area=="GTA / FiveM"&&x.Hash!=null||x.Area=="File"||x.Hash!=null||x.Name.StartsWith("PCI · ")||x.Name.StartsWith("USB · ")||x.Name.StartsWith("DMA · "))return x.Name;
  if(x.Name.StartsWith("MOUSE · "))return (Index==1?"RATÓN":"MOUSE")+x.Name.Substring(5);
  if(x.Name.StartsWith("Inventario ")||x.Name.StartsWith("TPM · "))return Fragments(x.Name);
  return T(x.Name);
 }
 public static string Detail(Entry x){
  var s=x.Detail??"";
  if(Index==0||x.Name=="Processo"&&x.State=="Dato")return s;
  if(x.Hash!=null&&s.Contains(" · ")){
   int p=s.IndexOf(" · ")+3;return s.Substring(0,p)+Fragments(s.Substring(p));
  }
  if(x.Name.Contains("  #")){
   var segments=s.Split(new[]{" · "},StringSplitOptions.None);
   for(int i=0;i<segments.Length;i++)if(i<2||i==segments.Length-1)segments[i]=Fragments(segments[i]);
   return String.Join(" · ",segments);
  }
  if(x.Name.StartsWith("PCI · ")||x.Name.StartsWith("MOUSE · ")||x.Name.StartsWith("USB · ")||x.Name.StartsWith("TPM · ")){
   int p=s.LastIndexOf(" · ")+3;if(p>=3)return s.Substring(0,p)+Fragments(s.Substring(p));
  }
  if(x.Name=="Firmware dichiarato"&&s!="Assente")return s;
  return Fragments(s);
 }
 public static string Json(Session s){
  var view=new {Version="Veyra 2.0",FiveMSummary=FiveM.Summary(s),Database=Db.Meta(s),Language=Codes[Index],s.Start,s.End,s.OS,s.Id,Mode=T(s.Mode),
   Items=s.Items.Select(x=>new {Area=T(x.Area),State=x.Status,Name=x.Title,Detail=Detail(x),x.Hash,x.Rule,x.MetadataIncomplete,x.MissingFile,x.Reference,x.Link,x.Allowed,Indicator=Db.Evidence(x.Match)}).ToArray()};
  return new JavaScriptSerializer{MaxJsonLength=16000000}.Serialize(view);
 }
 public static Session Import(Session s){
  if(s==null||s.Version=="VEYRA 1.0")return s;
  int lang=Array.IndexOf(Codes,s.Language);
  if(lang<0||(s.Version!="VEYRA 1.1"&&s.Version!="VEYRA 1.2"&&s.Version!="VEYRA 1.3"&&s.Version!="VEYRA 1.4"&&s.Version!="VEYRA 1.5"&&s.Version!="Veyra 2.0")||s.Items==null)throw new InvalidDataException();
  s.Version="VEYRA 1.0";
  if(lang==0)return s;
  foreach(string key in new[]{"Panoramica","Kernel e driver","EFI e avvio","PCIe e DMA","Mouse e USB","Processo","Test mouse"})
   if(s.Mode==words[key][lang]){s.Mode=key;break;}
  foreach(var x in s.Items){
   if(x==null||x.Name==null||x.Detail==null)throw new InvalidDataException();
   foreach(string key in new[]{"Input","Processo","Confronto"})if(x.Area==words[key][lang])x.Area=key;
   if(x.Area=="Input"&&x.Name.StartsWith("RATÓN · "))x.Name="MOUSE"+x.Name.Substring(5);
   if(x.Area=="Processo"&&x.Name==words["Processo"][lang])x.Name="Processo";
   if(x.Area=="Input"||x.Area=="PCIe"){
    int p=x.Detail.LastIndexOf(" · ")+3;if(p<3)p=0;
    string end=x.Detail.Substring(p);
    foreach(string key in new[]{"Nessun problema PnP","Codice PnP","Stato PnP assente"})
     if(end.StartsWith(words[key][lang]))x.Detail=x.Detail.Substring(0,p)+key+end.Substring(words[key][lang].Length);
   }
  }
  return s;
 }
}
partial class App {
 Button[] lang=new Button[4];
 ContextMenu menu;
 bool admin;
 static string T(string s){return L.T(s);}
 void LanguageBar(){
  for(int j=0;j<4;j++){
   int i=j;var b=lang[j]=new Button{Content=L.Codes[j].ToUpperInvariant(),ToolTip=new[]{"Italiano","Español","English","Français"}[j],Padding=new Thickness(10,6,10,6),FontSize=12};
   b.Click+=delegate{if(L.Index!=i)Language(i);};
   Get<StackPanel>("languages").Children.Add(b);
  }
 }
 void Language(int index){
  L.Index=index;
  for(int j=0;j<4;j++){
   lang[j].Background=j==index?(Brush)w.Resources["Accent"]:Brushes.Transparent;
   lang[j].Foreground=j==index?Color("#10141C"):Color("#BCCADB");
  }

  for(int j=0;j<filters.Length;j++)((MenuItem)menu.Items[j]).Header=T(filters[j]);
  w.Title=Offline?"VEYRA": "VEYRA";

  Text("rights",T(admin?"Sessione amministratore":"Sessione standard"));
  Options();B("db").Content="IOC  /  "+Db.Count;B("db").ToolTip=T("Archivio indicatori");Text("find",T("Cerca"));B("help").Content=T("Guida e riservatezza");Get<CheckBox>("mouse").Content=T("Test mouse")+" · 10 s";
  B("html").Content=T("Salva HTML");B("compare").Content=T("Confronta");B("compare").ToolTip=T("Scegli un JSON Veyra della stessa modalità");
  Get<TextBox>("search").ToolTip=T("Cerca nei risultati");
  if(engine==null)Choose();
  else{Busy(false);Refresh();Animate("pane");}
 }
 bool motion=true;
 void Animate(string name){
  if(!motion||!SystemParameters.ClientAreaAnimation)return;
  var el=Get<FrameworkElement>(name);var tr=new TranslateTransform();el.RenderTransform=tr;
  var ease=new CubicEase{EasingMode=EasingMode.EaseOut};
  tr.BeginAnimation(TranslateTransform.YProperty,new DoubleAnimation(8,0,TimeSpan.FromMilliseconds(245)){EasingFunction=ease});
  el.BeginAnimation(UIElement.OpacityProperty,new DoubleAnimation(.35,1,TimeSpan.FromMilliseconds(210)){EasingFunction=ease});
 }
}
