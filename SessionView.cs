using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Linq;
using System.Diagnostics;
using System.Windows.Threading;

partial class App {
 class Candidate {
  public string Name; public int Id; public long Started;
  public override string ToString(){return Name+"     ·     "+new DateTime(Started,DateTimeKind.Utc).ToLocalTime().ToString("HH:mm:ss");}
 }
 Candidate target;
 int areaIndex;
 static readonly string[] Areas={"","Kernel","EFI","PCIe","Input","Processo","GTA / FiveM","YARA-X","Server","File","Confronto"};
 static readonly string[] Names={"Tutte le aree","Kernel e driver","EFI e avvio","PCIe e DMA","Mouse e USB","Processo","GTA / FiveM","YARA-X","Server","File","Confronto"};
 static readonly string[] States={"Dato","Esaminare","Limite","Saltato"};
 static readonly string[] Colors={"#60E2CA","#FFBC78","#BBADFF","#B0BCD1"};

 static List<Candidate> Candidates(){
  var data=new List<Candidate>();
  foreach(var p in Process.GetProcesses()){
   using(p)try{
    if(p.Id>0)data.Add(new Candidate{Name=p.ProcessName,Id=p.Id,Started=p.StartTime.ToUniversalTime().Ticks});
   }catch(System.ComponentModel.Win32Exception){}catch(InvalidOperationException){}catch(NotSupportedException){}
  }
  return data.OrderBy(p=>p.Name,StringComparer.CurrentCultureIgnoreCase).ThenByDescending(p=>p.Started).ToList();
 }
 void SelectArea(int a,int f){
  areaIndex=a;filter=f;Get<TextBox>("search").Clear();Refresh();Animate("rows");
 }
 TextBlock Line(string value,double size,string color,bool bold=false){
  return new TextBlock{Text=value,FontSize=size,Foreground=Color(color),FontWeight=bold?FontWeights.SemiBold:FontWeights.Normal,TextTrimming=TextTrimming.CharacterEllipsis,Margin=new Thickness(0,1,0,1)};
 }
 void Recap(){
  var s=engine.S;var data=s.Items;
  Text("recap","Riepilogo");
  Text("stamp",s.Id+"   /   "+DateTimeOffset.Parse(s.End).ToLocalTime().ToString("dd MMM yyyy   HH:mm:ss",new System.Globalization.CultureInfo(L.Codes[L.Index]))+"   /   "+data.Count(x=>x.Hash!=null)+" SHA-256");
  B("restart").Content=T("Nuova sessione");
  var counts=Get<StackPanel>("counts");counts.Children.Clear();
  for(int j=0;j<States.Length;j++){
   int f=Array.IndexOf(filters,States[j]);int total=data.Count(x=>x.State==States[j]);string plural=new[]{"dati","da esaminare","limiti","saltati"}[j];var b=new Button{Foreground=Color(Colors[j]),Content=total+"   "+T(total==1?States[j]:plural),Margin=new Thickness(0,0,8,0),Padding=new Thickness(13,9,13,9)};
   b.Click+=delegate{SelectArea(0,f);};counts.Children.Add(b);
  }
  var summary=new Button{Content="IOC   "+Db.Hits(s)+" / "+Db.Checked(s),ToolTip=Db.Summary(s)+"\n"+T(Db.Caveat),Foreground=Color(Db.Hits(s)>0?"#FFBC78":"#C5D6EB"),Padding=new Thickness(13,9,13,9)};
  summary.Click+=delegate{if(Db.Hits(s)>0)SelectArea(0,5);else Db.Explain(w,s);};counts.Children.Add(summary);
  int fmHits=data.Count(x=>x.Rule!=null||(x.Match!=null&&x.Match.StartsWith("EU")));var fm=new Button{Content="FiveM · "+(FiveM.Examined(s)==0&&fmHits==0?"—":fmHits.ToString()),ToolTip=FiveM.Summary(s),Margin=new Thickness(8,0,0,0)};
  fm.Click+=delegate{if(fmHits==0)MessageBox.Show(w,FiveM.Summary(s)+"\n"+T("Scegli file o processo per i controlli nominali FiveM."),"FiveM");else SelectArea(0,7);};counts.Children.Add(fm);
  if(data.Any(x=>x.Area=="File")){
   var files=new Button{Content=T("File scelti")+" · "+data.Count(x=>x.Area=="File"),Margin=new Thickness(8,0,0,0)};
   files.Click+=delegate{SelectArea(0,6);};counts.Children.Add(files);
  }
  var cells=Get<System.Windows.Controls.Primitives.UniformGrid>("areas");cells.Children.Clear();
  for(int j=0;j<7;j++){
   int a=j;var sub=data.Where(x=>j==0||x.Area==Areas[j]).ToList();
   int check=sub.Count(x=>x.State==Engine.Check),limits=sub.Count(x=>x.State==Engine.Miss);
   var panel=new StackPanel();var label=j==1?"Kernel":j==6?"GTA / FiveM":T(Names[j]);
   panel.Children.Add(Line(label,13,"#EDF3FF",true));
   string caption=sub.Count==0||sub.All(x=>x.State=="Saltato")?T("Saltato"):sub.Count.ToString();
   panel.Children.Add(Line(caption,20,"#E7EFFC",true));
   string meta=check+" "+T("da verificare")+"  ·  "+limits+" "+T(limits==1?"Limite":"limiti");
   if(j==5&&target!=null)meta=target.Name;
   if(j==5&&target==null)meta=T("Non incluso");
   if(j==4)meta=T(sub.Any(x=>x.State=="Saltato")?"Test saltato":"Test eseguito")+" · "+check+" "+T("da verificare");
   var notes=Line(meta,11,check>0?Colors[1]:"#B5C4D8");notes.TextWrapping=TextWrapping.Wrap;notes.MaxHeight=32;panel.Children.Add(notes);
   var cell=new Button{Margin=new Thickness(4,0,4,0),Padding=new Thickness(10,6,10,6),Content=panel,HorizontalContentAlignment=HorizontalAlignment.Stretch,Background=j==areaIndex?Color("#2D4056"):Color("#181F2B"),ToolTip=label+" · "+meta};
   cell.Click+=delegate{SelectArea(a,0);};cells.Children.Add(cell);
  }
 }
 void SetPage(bool results){
  Show("optional",!results&&cancel==null);Show("summary",results);Show("intro",!results);Show("tools",!results);Show("exports",results);Show("filters",results);
 }
}
