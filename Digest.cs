using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Map=System.Collections.Generic.Dictionary<string,object>;
partial class Reader {
 static int Severity(Map x){
  int i=Array.IndexOf(levels,x.S("level"));return i<0?2:i;
 }
 static string PlainTitle(Map x){
  string rule=x.S("rule"),n=x.S("name");
  if(rule=="PCI-HISTORY-01")return T("Cambio di periferica sullo stesso percorso PCIe");
  if(rule=="PCI-START-02")return T("Avvio della periferica fallito più volte");
  if(n=="Kernel-Power #41")return T("Arresto imprevisto di Windows");
  if(rule.StartsWith("FM-"))return rule.Substring(3)+"   ·   "+T("Corrispondenza del nome");
  if(n=="PCI · stato PnP + DMA")return T("Errore di una periferica PCIe");
  if(rule.StartsWith("CAP-")&&rule.EndsWith("-BIT"))return T("File firmware")+"   ·   "+n.Replace(" · BIT","");
  return n;
 }
 static string Reason(Map x){
  string r=x.S("rule"),n=x.S("name"),d=x.S("detail");
  if(r=="PCI-HISTORY-01")return T("Windows ha registrato due modelli diversi nella stessa posizione.");
  if(r=="PCI-START-02")return T("Almeno due errori di avvio in 90 giorni.");
  if(n=="Kernel-Power #41")return T("Il sistema è ripartito dopo uno spegnimento anomalo.");
  if(n=="PCI · stato PnP + DMA")return d.Split('|')[0];
  if(x.S("area")=="YARA-X"&&d.StartsWith("Veyra_FiveM_"))return T("Stringhe corrispondenti alla regola")+" "+d.Substring(12).Replace("_"," ");
  if(r.StartsWith("CAP-")&&r.EndsWith("-BIT"))return d+"   ·   "+T("Nome del file e chip dichiarato nell’intestazione.");
  var t=x.S("criterion");if(t=="")t=d;
  int i=t.IndexOf(". ",StringComparison.Ordinal);if(i>10)t=t.Substring(0,i+1);
  return L.Fragments(t.Length>160?t.Substring(0,157)+"…":t);
 }
 void Render(Map data){
  code=data.S("code");
  var meta=(Map)data["meta"];var rows=data.Rows("items").ToArray();
  var missing=rows.Where(x=>Severity(x)==5).ToArray();
  var findings=rows.Where(x=>Severity(x)<=2).OrderBy(Severity).ThenByDescending(Engine.Focus).ToArray();
  var notes=data.Rows("notes").ToArray();
  bool gap=missing.Length>0||rows.Length==0;
  int level=findings.Length>0?Severity(findings[0]):gap?5:4;
  string title=new[]{"Riscontri confermati","Attività sospetta","Indizi da verificare","","Nessun riscontro rilevante","Analisi incompleta"}[level];
  Start(title);((TextBlock)page.Children[0]).Foreground=Ink(colors[level]);
  var begin=DateTimeOffset.Parse(meta.S("start"));var end=DateTimeOffset.Parse(meta.S("end"));
  Label(page,code+"     ·     "+begin.ToLocalTime().ToString("dd/MM/yyyy   HH:mm")+"     ·     "+(end-begin).ToString(@"hh\:mm\:ss"),15,Muted);
  var nav=Row(page);
  Go(nav,"Dettagli tecnici",()=>Technical(data));
  if(!local&&data.ContainsKey("hardware"))Go(nav,"Hardware",()=>Hardware(data));
  if(local)Go(nav,"Revisione",()=>Evidence(data));
  else Go(nav,"Revisione",()=>Notes(data));
  if(gap){
   Go(nav,"Controlli incompleti",()=>Technical(data)).Foreground=Ink(colors[2]);
  }
  var groups=findings.GroupBy(x=>new {rank=Severity(x),area=x.S("rule").StartsWith("FM-")?"FiveM":x.S("area"),key=x.S("rule")==""?x.S("name"):x.S("rule")}).OrderBy(g=>g.Key.rank).ThenByDescending(g=>g.Select(x=>x.S("area")).Distinct().Count()).ThenByDescending(g=>g.Any(x=>x.S("area")=="FPGA"||x.S("area")=="YARA-X")).ThenBy(g=>g.First().S("name")=="Kernel-Power #41").ToArray();
  var filtered=groups;
  TextBox search=null;
  if(groups.Length>6){var filters=Row(page);Label(filters,"Cerca",15,Blue);search=Field(filters,"","",320);}
  int shown=0;var stack=new StackPanel();page.Children.Add(stack);
  Button more=null;
  Action append=delegate{
   foreach(var group in filtered.Skip(shown).Take(6)){
    shown++;
    var first=group.First();var card=Tile(stack);var rank=group.Key.rank;
    string tag=new[]{"Confermato","Sospetto","Da verificare"}[rank];
    var line=new DockPanel();
    var toggle=new Button{Content=line,HorizontalContentAlignment=HorizontalAlignment.Stretch,Background=Ink("#102331"),BorderThickness=new Thickness(0),Padding=new Thickness(12,5,12,5)};
    card.Children.Add(toggle);
    var mark=Label(line,"＋",19,Blue);DockPanel.SetDock(mark,Dock.Right);
    var badge=Label(line,tag,14,colors[rank]);badge.Width=122;DockPanel.SetDock(badge,Dock.Right);
    var area=Label(line,group.Key.area,14,Blue);area.Width=125;
    var heading=new StackPanel();line.Children.Add(heading);
    var names=group.Select(PlainTitle).Distinct().ToArray();
    Label(heading,string.Join("  ·  ",names.Take(2))+(names.Length>2?"   +"+(names.Length-2):""),17,White);
    string why=group.Key.key.StartsWith("FM-")?T("Fonti")+"   ·   "+string.Join("   +   ",group.Select(x=>x.S("area")).Distinct()):Reason(first);
    if(why=="")why=first.S("detail");
    if(why!="")Label(heading,why,14,Muted);
    var detail=new StackPanel();
    detail.Visibility=Visibility.Collapsed;
    toggle.Click+=delegate{
     bool open=detail.Visibility!=Visibility.Visible;
     detail.Visibility=open?Visibility.Visible:Visibility.Collapsed;mark.Text=open?"−":"＋";
     if(detail.Children.Count>0)return;
     foreach(var x in group){
      Label(detail,x.S("name")+"   "+x.S("context"),16,White);
      if(x.S("detail")!="")Label(detail,L.Fragments(x.S("detail")));
      if(x.S("criterion")!="")Label(detail,T(x.S("criterion")));
      if(x.S("rule")!="")Label(detail,x.S("rule")+"   "+x.S("source"),13,Blue);
      if(x.S("hash")!="")Label(detail,"SHA-256    "+x.S("hash"),13);
      if(x.S("alternative")!="")Label(detail,T(x.S("alternative")));
      if(x.S("next")!="")Label(detail,T(x.S("next")),14,White);
     }
    };
    card.Children.Add(detail);
   }
   more.Visibility=shown<filtered.Length?Visibility.Visible:Visibility.Collapsed;
  };
  more=Go(page,"Mostra altri risultati",()=>append());append();
  if(search!=null)search.TextChanged+=delegate{
   var q=search.Text.Trim();
   filtered=groups.Where(g=>g.Any(x=>(g.Key.area+" "+PlainTitle(x)+" "+Reason(x)+" "+x.S("detail")+" "+x.S("rule")).IndexOf(q,StringComparison.OrdinalIgnoreCase)>=0)).ToArray();
   shown=0;stack.Children.Clear();append();if(filtered.Length==0)Label(stack,"Nessun risultato");
  };
  if(notes.Length>0&&!local)Label(Tile(page),notes[0].S("name")+"    ·    "+notes[0].S("text"),16,White);
 }
 void Notes(Map data){
  Start("Revisione");Go(page,"Report",()=>Render(data));
  string id=data.S("code");
  if(write){
   var field=Field(page,"Decisione e motivazione","",480);field.MaxLength=2000;
   Btn(page,"Aggiungi nota",async()=>{await Call(new {action="note",code=id,text=field.Text});await Load(id);},true);
  }
  foreach(var x in data.Rows("notes"))Label(Tile(page),Time(x["at"])+"    /    "+x.S("name")+"    ·    "+x.S("text"),15,White);
 }
}
