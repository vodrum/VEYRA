using System;
using System.IO;
using System.Linq;
using System.Globalization;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using Map=System.Collections.Generic.Dictionary<string,object>;

static class Analysis {
 static string T(string s){return L.T(s);}
 public static string Summary(Map[] items){
  var hits=items.Where(x=>x.S("area")!="Automatico").ToArray();
  int unique=hits.Where(x=>x.S("hash")!="").Select(x=>x.S("hash")).Distinct(StringComparer.OrdinalIgnoreCase).Count();
  return T("Segnalazioni")+"  "+hits.Length+"   /   "+T("Impronte distinte")+"  "+unique+"   /   "+T("Voci senza impronta")+"  "+hits.Count(x=>x.S("hash")=="");
 }
 public static string DiskSummary(Engine.Counts c){
  return T("Accesso negato")+" "+c.denied+" · "+T("File occupati")+" "+c.busy+" · "+T("Percorsi lunghi")+" "+c.longPath+" · "+T("Non più presenti")+" "+c.gone+" · "+T("Altri errori")+" "+c.other;
 }
 public static void Enrich(Map[] items,Session s){
  foreach(var x in items){
   string name=x.S("name"),area=x.S("area");
   if(area=="Automatico"){
    var c=s.Volumes.FirstOrDefault(v=>v.volume==name);
    if(c!=null){
     x["criterion"]=DiskSummary(c);
     x["alternative"]=T("Un errore può riguardare un’intera cartella. I file sopra 128 MiB restano verificabili tramite impronta.");
    }else if(x.S("state")=="Saltato")x["alternative"]=T("Controllo facoltativo non eseguito.");
    else if(name=="Copertura · Processo"&&s.Items.Any(a=>a.Area=="Processo"&&a.Name=="Ricerca FiveM e GTA"&&a.Detail.StartsWith("0 ")))
     x["alternative"]=T("Gioco non rilevato. Ripetere con FiveM aperto per verificare i moduli.");
    else if(name=="Copertura · YARA-X"){
     var entry=s.Items.FirstOrDefault(a=>a.Area=="YARA-X"&&a.Name=="FiveM · automatico");
     if(entry!=null)x["criterion"]=entry.Detail;
    }
    continue;
   }
   if(x.S("hash")!="")continue;
   if(area=="PCIe"&&name.EndsWith("#17"))x["alternative"]=T("Errore hardware corretto. Verificare driver e collegamenti. L’evento non identifica una scheda DMA.");
   if(area=="EFI"&&name=="Secure Boot")x["alternative"]=T("Configurazione di avvio segnalata da Windows. Non dimostra l’esecuzione di un cheat.");
   if(area=="EFI"&&name=="PCR7 · DMA")x["alternative"]=T("Il dato riguarda la protezione all’avvio. Non identifica periferiche o trasferimenti.");
   if(area=="Kernel"&&name.Contains("CodeIntegrity"))x["next"]=T("Controllare l’orario e la firma del componente indicato. Un evento storico non prova un caricamento attuale.");
  }
 }
 public static DateTimeOffset? EventTime(Map item){
  if(!new[]{"Kernel","PnP","EFI","PCIe","Monitor","Sysmon","Defender","DMA","Security","Registro"}.Contains(item.S("area")))return null;
  var d=item.S("detail");if(!d.StartsWith("Ultimo "))return null;
  var raw=d.Substring(7).Split('·')[0].Trim();
  DateTime dt;
  if(DateTime.TryParseExact(raw,"u",CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out dt))return new DateTimeOffset(dt);
  if(DateTime.TryParseExact(raw,"dd/MM/yyyy HH:mm",CultureInfo.InvariantCulture,DateTimeStyles.None,out dt)&&!TimeZoneInfo.Local.IsInvalidTime(dt)&&!TimeZoneInfo.Local.IsAmbiguousTime(dt))return new DateTimeOffset(dt);
  return null;
 }
 public static string Key(Map item,int index){
  if(Engine.ExecutionArea(item.S("area")))return "NAME/"+item.S("rule");
  return item.S("hash")!=""?"SHA256/"+item.S("hash").ToUpperInvariant():"ITEM/"+index;
 }
 public static IGrouping<string,Map>[] Groups(Map[] items){
  return items.Select((x,i)=>new{key=Key(x,i),row=x}).Where(a=>a.row.S("area")!="Automatico")
   .GroupBy(a=>a.key,a=>a.row).OrderByDescending(g=>g.Any(x=>x.S("level")=="SUSPICIOUS")).ThenByDescending(g=>g.Count()).ToArray();
 }

}

partial class Reader {
 readonly Dictionary<string,Map> reviews=new Dictionary<string,Map>();
 bool unsavedReview;
 Map Reviewed(Map report){
  var copy=new Map(report);copy["reviews"]=reviews.Values.ToArray();return copy;
 }
 void PrintReview(FlowDocument doc,Map report){
  doc.Blocks.Add(new Paragraph(new Run(Analysis.Summary(report.Rows("items").ToArray()))));
  foreach(var r in reviews.Values)doc.Blocks.Add(new Paragraph(new Run(r.S("name")+" · "+r.S("key")+"\n"+r.S("at")+" · "+r.S("decision")+"\n"+r.S("reason"))));
 }
 void LocalTimeline(Panel list,Map[] items){
  Label(list,"Ultima occorrenza per gruppo di eventi, in ora locale.",15,Blue);
  var events=items.Select(x=>new{item=x,when=Analysis.EventTime(x)}).Where(e=>e.when.HasValue).OrderByDescending(e=>e.when.Value).ToArray();
  if(events.Length==0)Label(list,"Nessun evento databile tra le segnalazioni.");
  foreach(var ev in events){
   var box=Tile(list);Label(box,ev.when.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm zzz")+"    /    "+ev.item.S("name"),16,White);
   Label(box,L.Fragments(ev.item.S("detail")));
  }
 }

 public void Evidence(Map report){
  Start("Evidenze");
  var items=report.Rows("items").ToArray();var groups=Analysis.Groups(items);
  Label(page,Analysis.Summary(items),16,Blue);
  Label(page,"Le righe con SHA-256 identico sono raggruppate. Più regole sullo stesso contenuto non provano l’utilizzo.");
  var staffNotes=local?new Map[0]:report.Rows("notes").Where(n=>n.S("text").StartsWith("SHA256/")||n.S("text").StartsWith("NAME/")||n.S("text").StartsWith("ITEM/")).ToArray();
  if(local)Label(page,"Le revisioni restano separate. Esporta JSON prima di chiudere per conservarle.");
  var actions=Row(page);if(!local)Go(actions,"Report",()=>Render(report));int offset=0;var content=new StackPanel();page.Children.Add(content);
  Action refresh=delegate{
   content.Children.Clear();
   Label(content,(groups.Length==0?0:offset+1)+" – "+Math.Min(groups.Length,offset+12)+" / "+groups.Length+"     ·     "+T("Revisioni")+" "+(local?reviews.Count:staffNotes.Length),14,Blue);
   foreach(var group in groups.Skip(offset).Take(12)){
    string key=group.Key;Map existing;reviews.TryGetValue(key,out existing);
    var first=group.First();var body=new StackPanel{Margin=new Thickness(10)};
    if(first.S("hash")!="")Label(body,key,13,Blue);
    foreach(var item in group){
     Label(body,item.S("area")+" · "+item.S("name")+" · "+item.S("level"),15,White);
     Label(body,item.S("source")+"    "+L.Fragments(item.S("detail"))+" "+item.S("context"));
     Label(body,item.S("criterion"));
     Label(body,item.S("alternative"));
     Label(body,item.S("next"));
    }
    foreach(var n in staffNotes.Where(x=>x.S("text").StartsWith(key+" · ")))Label(body,Time(n["at"])+" · "+n.S("name")+" · "+n.S("text").Substring(key.Length+3),14,Blue);
    if(local||write)Label(body,"Motivazione",14,Blue);var form=Row(body);var choices=new[]{"Da approfondire","Falso positivo","Riscontro pertinente"};
    var decision=new ComboBox{ItemsSource=choices.Select(T).ToArray(),SelectedIndex=existing==null?0:Convert.ToInt32(existing["index"]),Padding=new Thickness(9),Margin=new Thickness(0,2,8,6)};
    form.Children.Add(decision);var note=Field(form,"",existing.S("reason"),320);note.MaxLength=600;note.ToolTip=T("Motivazione");
    var exp=new Expander{IsExpanded=content.Children.Count==1,Content=body,Background=Ink(Card),Foreground=Ink(White),Padding=new Thickness(12),Margin=new Thickness(0,3,6,3)};
    string title=first.S("name")+"   /   "+first.S("level")+"   /   "+T("Segnalazioni")+" "+group.Count();
    exp.Header=title+(existing==null?"":"   ·   "+existing.S("decision"));
    if(!local){
     if(!write){body.Children.Remove(form);}
     else Btn(form,"Salva revisione",async()=>{
      var reason=note.Text.Trim();
      if(reason.Length<4){status.Text=T("Inserisci una motivazione di almeno quattro caratteri.");return;}
      await Call(new {action="note",code,text=key.Substring(0,Math.Min(512,key.Length))+" · "+decision.SelectedItem+" · "+reason});
      await Load(code);
     },true);
    }else Go(form,"Salva revisione",()=>{
     string reason=note.Text.Trim();
     if(reason.Length<4){status.Text=T("Inserisci una motivazione di almeno quattro caratteri.");return;}
     reviews[key]=new Map{{"name",first.S("name")},{"key",key},{"reason",reason},{"at",DateTimeOffset.Now.ToString("o")},{"index",decision.SelectedIndex},{"decision",decision.SelectedItem.ToString()}};
     unsavedReview=true;status.Text=T("Revisione registrata in memoria.");exp.Header=title+"   ·   "+decision.SelectedItem;
     ((TextBlock)content.Children[0]).Text=(offset+1)+" – "+Math.Min(groups.Length,offset+12)+" / "+groups.Length+"     ·     "+T("Revisioni")+" "+reviews.Count;
    });
    content.Children.Add(exp);
   }
  };
  Go(actions,"‹",()=>{offset=Math.Max(offset-12,0);refresh();});
  Go(actions,"›",()=>{if(offset+12<groups.Length){offset+=12;refresh();}});
  refresh();
 }
}
