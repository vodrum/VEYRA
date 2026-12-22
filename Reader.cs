using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media.Animation;
using System.Threading.Tasks;
using System.Collections.Generic;
using Microsoft.Win32;
using Map=System.Collections.Generic.Dictionary<string,object>;
using System.Reflection;
using System.Windows.Markup;
using System.Windows.Media.Imaging;

partial class Reader {
 Window w;
 StackPanel side,page;
 TextBlock status;
 string url=Api.Endpoint,token="",role="",org="",name="",code="";

 bool manage{get{return role=="ADMIN"||role=="SUPER ADMIN";}}
 bool root{get{return role=="SUPER ADMIN";}}
 bool write{get{return role!="VIEWER";}}
 static string T(string s){return L.T(s);}
 static Brush Ink(string s){return (Brush)new BrushConverter().ConvertFromString(s);}
 const string Blue="#41E7FA",White="#ECF4FF",Muted="#A3B8D0",Card="#0E1E2C";
 static string[] levels={"CONFIRMED","SUSPICIOUS","UNVERIFIED","INFORMATIONAL","CLEAN","INCOMPLETE"};
 static string[] colors={"#FF6979","#FFAE66","#FFDE70",Blue,"#71E6AE","#A4B1C3"};
 static string Time(object n){return DateTimeOffset.FromUnixTimeSeconds(Convert.ToInt64(n)).ToLocalTime().ToString("dd/MM/yyyy HH:mm");}
 TextBlock Label(Panel p,string s,int size=14,string color=Muted){
  var el=new TextBlock{Text=T(s),Foreground=Ink(color),FontSize=size,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,5,0,6),FontWeight=size>=18?FontWeights.SemiBold:FontWeights.Normal};
  p.Children.Add(el);return el;
 }
 WrapPanel Row(Panel p){var row=new WrapPanel{Margin=new Thickness(0,5,0,7)};p.Children.Add(row);return row;}
 StackPanel Tile(Panel p,int width=0){
  var box=new StackPanel();
  var border=new Border{Background=Ink(Card),CornerRadius=new CornerRadius(10),Padding=new Thickness(17,12,17,12),Child=box,Margin=new Thickness(0,4,10,5)};
  if(width>0)border.Width=width;p.Children.Add(border);return box;
 }
 TextBox Field(Panel p,string title,string value="",int width=380){
  if(title!="")Label(p,title);
  var el=new TextBox{Text=value,Width=width,HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,2,9,6),Padding=new Thickness(12,10,12,10)};
  p.Children.Add(el);return el;
 }
 PasswordBox Secret(Panel p,string title){
  Label(p,title);
  var el=new PasswordBox{Width=380,HorizontalAlignment=HorizontalAlignment.Left,Background=Ink("#0A1421"),Foreground=Brushes.White,CaretBrush=Brushes.White,Padding=new Thickness(12,10,12,10),BorderBrush=Ink("#2A415A"),Margin=new Thickness(0,2,0,6)};
  p.Children.Add(el);return el;
 }
 async Task Act(Func<Task> fn){

  var host=(FrameworkElement)w.Content;
  host.IsEnabled=false;status.Text="…";
  try{await fn();if(status.Text=="…")status.Text="";}
  catch(Exception e){var ex=e as System.Net.WebException;var res=ex==null?null:ex.Response as System.Net.HttpWebResponse;bool loggedOut=res!=null&&(int)res.StatusCode==401&&token!="";status.Text=e is System.Security.Cryptography.CryptographicException?T("Genera l’impronta nella Dashboard."):Api.Error(e);if(loggedOut){token="";Login();status.Text=T("Accesso o invito scaduto. Verifica le credenziali.");}}
  finally{host.IsEnabled=true;}
 }
 Button Btn(Panel p,string title,Func<Task> fn,bool accent=false){
  var b=new Button{Content=T(title),Margin=new Thickness(0,3,7,5),Padding=new Thickness(15,11,15,11),Background=Ink(accent?Blue:p==side?"#102331":"#193348"),Foreground=Ink(accent?"#061421":White)};
  b.Click+=async delegate{await Act(fn);};p.Children.Add(b);return b;
 }
 Button Go(Panel p,string title,Action fn,bool accent=false){return Btn(p,title,()=>{fn();return Task.FromResult(true);},accent);}
 void Start(string title){
  showingHistory=false;
  page.HorizontalAlignment=HorizontalAlignment.Stretch;page.VerticalAlignment=VerticalAlignment.Top;page.Children.Clear();status.Text="";((ScrollViewer)w.FindName("scrollBody")).ScrollToTop();
  page.MaxWidth=1050;
  Label(page,title,32,White);
  if(SystemParameters.ClientAreaAnimation&&w.IsVisible)page.BeginAnimation(UIElement.OpacityProperty,new DoubleAnimation(.35,1,TimeSpan.FromMilliseconds(180)));
 }
 void Navigation(){
  side.Children.Clear();
  if(token!=""){
   Go(side,"Report",Home);
   if(manage)Btn(side,"Storico",History);
   Go(side,"Impostazioni",Settings);
   if(manage)Go(side,"Amministrazione",Admin);
   Btn(side,"Esci",async()=>{try{await Call(new {action="logout"});}finally{token=code=name=role=org="";Login();}});
  }else Languages(side);

 }
 void Languages(Panel p){
  var row=Row(p);
  for(int j=0;j<4;j++){int k=j;Go(row,L.Codes[j].ToUpperInvariant(),()=>{L.Index=k;Navigation();if(token=="")Login();else Settings();},k==L.Index).Padding=new Thickness(9,7,9,7);}
 }
 void Login(){token=code=name=role=org="";Navigation();Credentials(false);}
 void Settings(){Start("Impostazioni");Label(page,org+"    /    "+name+"    /    "+role);var controls=Row(page);Go(controls,"Account",()=>Credentials(true));Btn(controls,"Database cheat",Catalog);if(manage)KeyPanel();Languages(page);Label(page,url);}
 void Credentials(bool change){
  Start(change?"Cambia password":"Accesso operatori");
  page.HorizontalAlignment=HorizontalAlignment.Center;page.VerticalAlignment=VerticalAlignment.Center;
  var card=Tile(page,450);var endpoint=change?null:Field(card,"Server HTTPS",url);
  var user=change?null:Field(card,"Account");
  var pass=Secret(card,"Password");var otp=Field(card,"TOTP · Admin");
  var next=Secret(card,change?"Nuova password":"Nuova password · primo accesso");
  Label(card,"Minimo 12 caratteri");
  Btn(card,change?"Cambia password":"Accedi",async()=>{
   if(!change)url=Api.Address(endpoint.Text);
   var m=await Call(new {action=change?"password":"login",name=change?name:user.Text.Trim().ToLowerInvariant(),password=pass.Password,otp=otp.Text.Trim(),next=next.Password});
   token=m.S("token");role=m.S("role");name=m.S("name");org=m.S("org");
   Navigation();Home();
  },true).IsDefault=true;
 }
 void SearchForm(){
  var form=Tile(page);var row=Row(form);var field=Field(row,"",code,340);
  Btn(row,"Apri report",()=>Load(field.Text.Trim().ToUpperInvariant()),true).IsDefault=true;
  Label(form,"RNG-XXXX-XXXX-XXXX-XXXX",13);
 }
 void Search(){Start("Ricerca report");SearchForm();}
 void Home(){
  Start(manage?"Ricerca report":"Dashboard");if(manage){SearchForm();}
  if(write){
   var card=Tile(page);Label(card,"Nuova scansione",19,White);
   Label(card,"Invia l’invito al giocatore tramite un canale privato. Scade dopo un’ora.");
   var row=Row(card);var output=Field(row,"","",420);output.IsReadOnly=true;
   Btn(row,"Genera invito",async()=>{var res=await Call(new {action="invite"});output.Text=url+"#"+res.S("ticket");},true);
   Go(row,"Copia",()=>{if(output.Text!=""){Clipboard.SetText(output.Text);status.Text=T("Copiato");}});
  }


 }
 bool showingHistory;
 async Task History(){
  var scans=await Call(new {action="list"});var viewed=await Call(new {action="history"});
  Start("Storico");showingHistory=true;
  foreach(var list in new[]{scans,viewed}){
   Label(page,list==scans?"Scansioni":"Consultazioni",19,White);
   foreach(var x in list.Rows("rows")){
    var row=Row(page);Btn(row,x.S("code"),()=>Load(x.S("code")));
    Label(row,Time(x[list==scans?"created":"at"])+"    "+x.S("event")+(list==scans?"    /    "+T("Scadenza")+"  "+Time(x["until"]):""));
   }
  }
 }
 async Task Catalog(){
  var data=await Call(new {action="catalog"});var rules=(Map)data["rules"];
  Start("Database cheat");Label(page,"DB "+Db.Snapshot+"   /   r"+data.S("rev")+"   /   "+Db.Count+" + "+rules.Rows("hashes").Count()+" SHA-256",16,Blue);
  var row=Row(page);
  if(root){
   Go(row,"JSON",()=>Save("rules.json",rules));
   Btn(row,"Pubblica JSON",async()=>{
    var d=new OpenFileDialog{Filter="JSON|*.json"};if(d.ShowDialog(w)!=true)return;
    if(new FileInfo(d.FileName).Length>1000000)throw new IOException();
    var next=Api.Json().DeserializeObject(File.ReadAllText(d.FileName));
    if(Confirm("Pubblica JSON")){await Call(new {action="publish",rules=next});await Catalog();}
   });
   Btn(row,"Rollback",async()=>{if(Confirm("Rollback")){await Call(new {action="rollback"});await Catalog();}});
  }
  foreach(var x in rules.Rows("catalog").Concat(data.ContainsKey("builtins")?data.Rows("builtins"):Enumerable.Empty<Map>())){
   var pane=Tile(page);Label(pane,x.S("family")+"    /    "+x.S("category"),18,White);
   Label(pane,String.Join("    ·    ",new[]{"id","aliases","status","confidence","verified","version","obsolete"}.Select(k=>x.S(k)).Where(t=>t!="")),13,Blue);
   Label(pane,x.S("description")+"    /    "+x.S("falsePositive"));Label(pane,x.S("source"),12);
  }
  foreach(string link in Db.Links)Label(page,link,12);
 }
 bool Confirm(string s){return MessageBox.Show(w,T(s)+"?","VEYRA",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;}
 void Save(string filename,object data){
  var d=new SaveFileDialog{FileName=filename,Filter="JSON|*.json"};if(d.ShowDialog(w)==true){File.WriteAllText(d.FileName,Api.Json().Serialize(data),new UTF8Encoding(false));if(local)unsavedReview=false;}
 }
 static Session ComparisonInput(Map data){
  var s=new Session{Mode="Panoramica"};
  foreach(var x in data.Rows("items").Where(x=>x.S("area")!="Confronto")){
   var digest=x.S("hash");
   s.Items.Add(new Entry{Area=x.S("area"),Name=x.S("name"),State=x.S("state"),Detail=x.S("detail"),Hash=digest==""?null:digest,MissingFile=x.S("context").Contains("File non letto")});
  }
  return s;
 }
 static Entry[] Differences(Map current,Map previous){
  if(new[]{current,previous}.Any(data=>new[]{"3.4","3.10","3.11","3.12","3.13","3.14","3.15","3.16","WIP"}.Contains(((Map)data["meta"]).S("scanner")))){
   Func<Map,IEnumerable<string>> hits=data=>data.Rows("items").Where(i=>i.S("level")=="SUSPICIOUS"||i.S("level")=="UNVERIFIED"||i.S("level")=="CONFIRMED").Select(i=>i.S("area")+" · "+i.S("name")+" "+i.S("hash"));
   var prior=hits(previous).ToArray();var now=hits(current).ToArray();
   return new[]{new Entry{Area="Confronto",Name="Segnalazioni",State="Dato",Detail="Confronto dei soli riscontri. Non dimostra la rimozione di un file."}}
    .Concat(now.Except(prior).Select(v=>new Entry{Area="Confronto",Name=v,State="Dato",Detail="Segnalato solo ora"}))
    .Concat(prior.Except(now).Select(v=>new Entry{Area="Confronto",Name=v,State="Dato",Detail="Segnalato solo prima"})).ToArray();
  }
  var original=ComparisonInput(previous);var e=new Engine{S=ComparisonInput(current)};
  e.Compare(original);
  Func<Session,string[]> paths=s=>s.Items.Where(x=>x.Area=="Monitor"&&x.Name.StartsWith("DisplayConfig · ")&&x.Name!="DisplayConfig · topologia"&&x.State=="Dato").Select(x=>x.Detail).OrderBy(x=>x,StringComparer.Ordinal).ToArray();
  var a=paths(original);var b=paths(e.S);
  if(a.Length+b.Length>0){
   bool missing=a.Length==0||b.Length==0||new[]{original,e.S}.Any(s=>s.Items.Any(x=>x.Name.StartsWith("DisplayConfig")&&x.State=="Limite"));
   string message=missing?"Copertura insufficiente per il confronto video.":a.SequenceEqual(b)?"Profili video invariati. Dispositivi diversi possono esporre gli stessi dati.":"Profili video cambiati. Verificare porta, dock e frequenza. La variazione non prova un fuser.";
   e.S.Items.Add(new Entry{Area="Confronto",Name="DisplayConfig",State=missing?"Limite":"Dato",Detail=message+"\n"+String.Join(" / ",a)+" → "+String.Join(" / ",b)});
  }
  return e.S.Items.Where(x=>x.Area=="Confronto").ToArray();
 }
 async Task Load(string id){
  var data=await Call(new {action="report",code=id});Render(data);
 }
 void Technical(Map data){
  code=data.S("code");var m=(Map)data["meta"];bool modern=local||m.S("scanner")=="3.10"||m.S("scanner")=="3.11"||m.S("scanner")=="3.12"||m.S("scanner")=="3.13"||m.S("scanner")=="3.14"||m.S("scanner")=="3.15"||m.S("scanner")=="3.16"||m.S("scanner")=="WIP";var items=data.Rows("items").ToArray();
  Start("Dettagli tecnici");Go(page,"Report",()=>Render(data),true);
  var begin=DateTimeOffset.Parse(m.S("start"));var end=DateTimeOffset.Parse(m.S("end"));
  Label(page,begin.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss")+"    /    "+(end-begin).ToString(@"hh\:mm\:ss")+"    /    VEYRA "+m.S("scanner")+"    /    DB "+m.S("db")+(local?"":" + "+m.S("rev"))+"    /    "+m.S("os"));
  int missing=items.Count(x=>x.S("level")=="INCOMPLETE");
  Label(page,(local?T("Analisi locale"):T("Sessione valida · Integrità verificata"))+"    /    "+(missing>0?"INCOMPLETE":"OK")+"    /    "+(items.Length-missing)+" / "+items.Length+" "+T("voci disponibili"),14,Blue);
  Label(page,"Dati dichiarati dal client. Nessun verdetto automatico.");
  var access=items.FirstOrDefault(x=>x.S("name")=="Copertura · Token");
  if(modern)Label(page,Analysis.Summary(items)+(access==null?"":"   /   "+access.S("detail")),16,Blue);
  else if(m.S("scanner")=="3.4")Label(page,items.Count(x=>x.S("area")!="Automatico")+"  ·  "+T("Segnalazioni")+"    /    "+T("I file senza riscontri restano sul PC."),16,Blue);
  var totals=Row(page);var tools=Row(page);Label(tools,"Cerca").Margin=new Thickness(0,12,10,0);var query=Field(tools,"","",190);query.ToolTip=T("Cerca");
  var sections=new ComboBox{Width=150,Margin=new Thickness(0,3,7,5),Padding=new Thickness(8),ItemsSource=new[]{T("Tutte le aree")}.Concat(items.Select(a=>a.S("area")).Distinct()).ToArray(),SelectedIndex=0};
  tools.Children.Add(sections);
  string focus="";string level="";bool ascending=false;int offset=0;
  var list=new StackPanel();page.Children.Add(list);
  Action update=delegate{
   list.Children.Clear();
   var matches=items.Where(x=>(!modern&&m.S("scanner")!="3.4"||focus=="Coverage"||level!=""||sections.SelectedIndex>0||x.S("area")!="Automatico")&&(focus==""||(focus=="Priorità"?Engine.Focus(x):focus=="Eventi"?x.S("rule")=="PCI-HISTORY-01"||global::History.EventArea(x.S("area"))||x.S("detail").StartsWith("Ultimo "):focus=="DMA"?x.S("context").Contains("PCI ")||x.S("detail").Contains("ImagePath · PCI ")||x.S("area")=="FPGA"||x.S("area")=="DMA"||x.S("area")=="PCIe"||x.S("name").Contains("DMA")||x.S("area")=="PnP"&&x.S("name").Contains("PCI"):focus=="Coverage"?x.S("area")=="Automatico"||x.S("name")=="FiveM · automatico"||x.S("name").StartsWith("Ricerca "):new[]{"FiveM","File","GTA / FiveM","YARA-X","Processo","Prefetch","Security","Process list","Sysmon","Registro","Defender"}.Contains(x.S("area"))))&&(level==""||x.S("level")==level)&&(sections.SelectedIndex==0||x.S("area")==sections.SelectedItem.ToString())&&String.Join(" ",x.Values).IndexOf(query.Text.Trim(),StringComparison.OrdinalIgnoreCase)>=0);
   var found=(ascending?matches.OrderBy(x=>x.S("name")):matches.OrderBy(x=>Array.IndexOf(levels,x.S("level"))).ThenByDescending(Engine.Focus)).ToArray();
   Label(list,(focus==""?"":(focus=="Coverage"?T("Copertura"):focus)+"  /  ")+(level==""?T("Tutti"):level)+"     /     "+found.Length+"     ·     "+(found.Length==0?0:offset+1)+" – "+Math.Min(found.Length,offset+25));
   if(found.Length==0&&(modern||m.S("scanner")=="3.4"))Label(list,"Nessun riscontro in questa vista. Controlla Copertura per limiti ed esclusioni.",16,Blue);
   foreach(var x in found.Skip(offset).Take(25)){
    var body=new StackPanel{Margin=new Thickness(24,7,10,9)};
    Label(body,L.Fragments(x.S("detail"))+"    "+x.S("context"),14,White);
    if(x.S("hash")!="")Label(body,"SHA-256    "+x.S("hash"),13,Blue);
    if(x.S("criterion")!=""){Label(body,"Criterio",15,White);Label(body,T(x.S("criterion")));}
    Label(body,x.S("confidence")+"    /    "+x.S("source"),13,Blue);Label(body,"Perché è qui",15,White);Label(body,T(x.S("alternative")));if(x.S("next")!=""){Label(body,"Cosa verificare",15,White);Label(body,T(x.S("next")));}
    var header=new TextBlock{Text=x.S("level")+"     /     "+x.S("area")+"     ·     "+x.S("name"),Foreground=Ink(colors[Array.IndexOf(levels,x.S("level"))]),TextWrapping=TextWrapping.Wrap,FontSize=15};
    list.Children.Add(new Expander{IsExpanded=list.Children.Count==1,Header=header,Content=body,Background=Ink(Card),BorderThickness=new Thickness(0),Padding=new Thickness(14,11,14,11),Margin=new Thickness(0,3,8,3)});
   }
  };
  Action reset=()=>{offset=0;update();};
  for(int j=0;j<levels.Length;j++){
   var l=levels[j];var b=Go(totals,items.Count(x=>x.S("level")==l)+"   "+l,()=>{level=level==l?"":l;reset();});
   var stat=new StackPanel{Width=113};var number=Brand.Text(items.Count(x=>x.S("level")==l).ToString(),24,colors[j]);stat.Children.Add(number);stat.Children.Add(Brand.Text(l,11,colors[j]));b.Content=stat;b.Background=Ink(Card);b.Padding=new Thickness(7,9,7,9);
  }
  query.TextChanged+=delegate{reset();};sections.SelectionChanged+=delegate{reset();};
  Go(tools,"Tutti",()=>{focus="";level="";sections.SelectedIndex=0;query.Clear();reset();});
  Go(tools,"A–Z",()=>{ascending=!ascending;reset();});
  Go(tools,"‹",()=>{offset=Math.Max(offset-25,0);update();});
  Go(tools,"›",()=>{if(list.Children.Count==26){offset+=25;update();if(list.Children.Count==1){offset-=25;update();}}});
  var actions=Row(page);page.Children.Remove(actions);page.Children.Insert(page.Children.IndexOf(list),actions);
  if(m.S("scanner")=="3.15"||m.S("scanner")=="3.16"||m.S("scanner")=="WIP")Go(actions,T("Priorità")+" · "+items.Count(Engine.Focus),()=>{focus=focus=="Priorità"?"":"Priorità";level="";sections.SelectedIndex=0;query.Clear();reset();});
  foreach(var mode in modern?new[]{"Coverage","DMA","FiveM","Eventi"}:new[]{"Coverage","DMA","FiveM"}){
   var f=mode;Go(actions,f=="Coverage"?"Copertura":f,()=>{focus=focus==f?"":f;level="";query.Clear();sections.SelectedIndex=0;reset();});
  }
  if(modern&&!local){Go(actions,"Hardware",()=>Hardware(data));Go(actions,"Evidenze",()=>Evidence(data));}
  if(!local)Go(actions,"Confronta",()=>{
   list.Children.Clear();Label(list,"Inserisci il codice di una scansione precedente dello stesso PC.");
   var row=Row(list);var other=Field(row,"","",300);
   var diff=new StackPanel();list.Children.Add(diff);
   Btn(row,"Confronta",async()=>{
    string prior=other.Text.Trim().ToUpperInvariant();
    if(prior==code)throw new InvalidDataException();
    var before=await Call(new {action="report",code=prior});
    var delta=await Task.Run(()=>Differences(data,before));
    diff.Children.Clear();Label(diff,prior+"    →    "+code,16,Blue);
    if(modern&&before.ContainsKey("hardware")){
     try{foreach(var line in Changes(before,data).Take(200))Label(diff,line,14,Blue);}
     catch(InvalidDataException){Label(diff,"Inventario PCIe incompleto.");}
    }
    foreach(var item in delta.Take(200))Label(diff,item.Title+"   /   "+item.Body,14,item.Ink);
    if(delta.Length>200)Label(diff,"200 / "+delta.Length);
   },true);
  });
  Go(actions,"Timeline",()=>{
   list.Children.Clear();Label(list,T("Avvio")+"   "+m.S("start")+"    →    "+m.S("end"));
   if(modern){LocalTimeline(list,items);if(!local)Label(list,"Server    "+Time(data["created"]),15,Blue);return;}
   foreach(var x in items.Where(x=>x.S("detail").StartsWith("Ultimo ")||x.S("area")=="Server"&&x.S("context")!=""))Label(list,x.S("name")+"    "+x.S("detail"));
   if(!local)Label(list,"Server    "+Time(data["created"]),15,Blue);
  });
  if(!local)Go(actions,"Revisione",()=>{
   list.Children.Clear();
   if(write){
    Label(list,"Decisione e motivazione");var note=Field(list,"","",480);note.MaxLength=2000;
    Btn(list,"Aggiungi nota",async()=>{await Call(new {action="note",code,text=note.Text});await Load(code);},true);
   }
   foreach(var x in data.Rows("notes"))Label(list,Time(x["at"])+"    /    "+x.S("name")+"    ·    "+x.S("text"),15,White);
  });
  if(manage)Btn(actions,"Elimina",async()=>{if(Confirm("Elimina")){await Call(new {action="delete",code});code="";Home();}});
  update();
 }
 void Print(Map data){
  var dialog=new PrintDialog();if(dialog.ShowDialog()!=true)return;
  var doc=new FlowDocument{FontFamily=new FontFamily("Segoe UI"),FontSize=11,ColumnWidth=10000,PagePadding=new Thickness(46),PageWidth=dialog.PrintableAreaWidth,PageHeight=dialog.PrintableAreaHeight};
  doc.Blocks.Add(new Paragraph(new Run("VEYRA     "+code)){FontSize=21,Foreground=Ink("#135D91")});
  var meta=(Map)data["meta"];
  doc.Blocks.Add(new Paragraph(new Run(meta.S("start")+"   /   "+meta.S("os")+"   /   DB "+meta.S("db")+" + "+meta.S("rev")+"\n"+T("Dati dichiarati dal client. Nessun verdetto automatico."))));
  foreach(var x in data.Rows("items").OrderBy(x=>Array.IndexOf(levels,x.S("level")))){
   var p=new Paragraph{KeepTogether=true};p.Inlines.Add(new Bold(new Run(x.S("level")+"    /    "+x.S("area")+"    ·    "+x.S("name"))));
   p.Inlines.Add(new Run("\n"+x.S("detail")+" "+x.S("context")+" "+x.S("hash")+"\n"+x.S("source")+"   /   "+x.S("criterion")+"\n"+x.S("alternative")+"\n"+x.S("next")));doc.Blocks.Add(p);
  }
  if(local)PrintReview(doc,data);else foreach(var row in data.Rows("notes"))doc.Blocks.Add(new Paragraph(new Run(Time(row["at"])+" · "+row.S("name")+" · "+row.S("text"))));
  if(data.ContainsKey("hardware"))foreach(var r in data.Rows("hardware"))doc.Blocks.Add(new Paragraph(new Run(r.S("status")+" · "+r.S("name")+" · "+r.S("detail"))));

  dialog.PrintDocument(((IDocumentPaginatorSource)doc).DocumentPaginator,code);
 }
 private const string Audience = "Per tutti, ma probabilmente, per nessuno che abbia voglia di finirlo";
 void Admin(){
  Start("Amministrazione");
  var row=Row(page);var tenant=Field(row,"",org,200);tenant.IsReadOnly=!root;
  var output=new StackPanel();
  if(root){
   var days=Field(row,"","30",65);days.ToolTip=T("Conservazione in giorni");
   Btn(row,"Salva organizzazione",async()=>{if(Confirm("Salva organizzazione")){await Call(new {action="org",org=tenant.Text,days=int.Parse(days.Text)});status.Text="OK";}});
  }
  foreach(var key in new[]{"users","audit"}){
   Btn(row,key=="users"?"Account":"Audit",async()=>{
    var res=await Call(new {action=key,org=tenant.Text});output.Children.Clear();
    foreach(var x in res.Rows("rows"))Label(output,String.Join("    /    ",x.Select(k=>k.Key+"  "+(new[]{"seen","expires","at"}.Contains(k.Key)&&x.S(k.Key)!="0"?Time(k.Value):x.S(k.Key)))));
   });
  }
  Label(page,"Account",18,White);
  var form=Row(page);var who=Field(form,"","",215);who.ToolTip="Account";
  var roles=new ComboBox{ItemsSource=new[]{"VIEWER","OPERATOR","ADMIN","SUPER ADMIN"}.Take(root?4:2).ToArray(),SelectedIndex=0,Width=155,Padding=new Thickness(8),Margin=new Thickness(0,3,8,6)};form.Children.Add(roles);
  Label(page,T("Scadenza")+"   ·   yyyy-MM-dd   UTC");var until=Field(page,"","",200);
  var buttons=Row(page);
  string[] titles={"Crea","Modifica","Sospendi","Riattiva","Revoca sessioni","Recupero"};
  int j=0;
  foreach(var action in new[]{"create","edit","disable","enable","revoke","reset"}){
   var title=titles[j++];
   Btn(buttons,title,async()=>{
    if(!Confirm(T(title)+"  "+who.Text))return;
    var expiration=until.Text==""?0:new DateTimeOffset(DateTime.ParseExact(until.Text,"yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture),TimeSpan.Zero).ToUnixTimeSeconds();
    var res=await Call(new {action,org=tenant.Text,name=who.Text.Trim().ToLowerInvariant(),role=roles.SelectedItem.ToString(),canexport=false,expires=expiration});
    output.Children.Clear();Label(output,"OK",18,Blue);
    if(res.S("temporary")!=""){Field(output,"Password · 30 min",res.S("temporary"),570).IsReadOnly=true;if(res.S("seed")!="")Field(output,"TOTP · SHA1 · 30s",res.S("seed")).IsReadOnly=true;}
   });
  }
  page.Children.Add(output);
 }

 readonly bool local;
 public void Open(Window owner){w.Owner=owner;w.ShowDialog();}
 public Reader():this(null){}
 public Reader(Map report){
  using(var s=Assembly.GetExecutingAssembly().GetManifestResourceStream("App.xaml"))w=(Window)XamlReader.Load(s);
  w.Title="VEYRA Reader";w.Width=Math.Min(1440,SystemParameters.WorkArea.Width);w.Height=Math.Min(900,SystemParameters.WorkArea.Height);
  var dock=new DockPanel{Background=Ink("#060C15")};w.Content=dock;
  side=new StackPanel{Orientation=Orientation.Horizontal,VerticalAlignment=VerticalAlignment.Center};
  var header=new DockPanel{LastChildFill=false,Background=Ink("#0A1723")};DockPanel.SetDock(header,Dock.Top);dock.Children.Add(header);
  Label(header,"V E Y R A",21,"#FFA15F").Margin=new Thickness(30,18,16,16);
  Label(header,"READER",13,Blue).Margin=new Thickness(0,24,10,16);
  DockPanel.SetDock(side,Dock.Right);side.Margin=new Thickness(0,6,16,4);header.Children.Add(side);
  status=new TextBlock{Foreground=Ink("#FFB572"),Margin=new Thickness(36,9,10,14),TextWrapping=TextWrapping.Wrap};DockPanel.SetDock(status,Dock.Bottom);dock.Children.Add(status);
  page=new StackPanel{Margin=new Thickness(36,26,22,10)};
  var scroll=new ScrollViewer{Content=page,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};w.RegisterName("scrollBody",scroll);dock.Children.Add(scroll);
  local=report!=null;
  if(local){
   w.Closing+=(o,args)=>{if(unsavedReview&&!Confirm("Chiudere senza esportare le revisioni in JSON"))args.Cancel=true;};

   Go(side,"Report",()=>Render(report));Go(side,"Hardware",()=>Hardware(report));
   Go(side,"JSON",()=>Save(code+".json",Reviewed(report)));Go(side,"PDF",()=>Print(report));
   Go(side,"Chiudi report",()=>w.Close());Render(report);return;
  }
  var timeout=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(15)};
  timeout.Tick+=delegate{if(token!=""&&dock.IsEnabled)CheckSession();};
  timeout.Start();w.Closed+=delegate{timeout.Stop();};Login();
  Brand.Welcome(w,"",k=>{L.Index=k;Login();});

 }
 async void CheckSession(){
  var current=token;
  try{await Call(new {action=manage&&(showingHistory||code!="")?"access":"me"});}
  catch{if(current==token&&((FrameworkElement)w.Content).IsEnabled){token=code="";Login();}}
 }

 [STAThread] public static int Main(string[] args){
  try{
   var app=new Application();var r=new Reader();

   return app.Run(r.w);
  }catch(Exception e){
   MessageBox.Show(e.Message,"VEYRA");

   return 1;}
 }
}
