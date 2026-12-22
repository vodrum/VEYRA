using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Markup;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using System.Security.Principal;
using System.Reflection;
[assembly:AssemblyTitle("Veyra")]
[assembly:AssemblyVersion("0.1.0.0")]

partial class App {
 Window w;int filter;Engine engine;CancellationTokenSource cancel;
 DispatcherTimer timer;
 string[] filters={"Tutti","Esaminare","Limite","Dato","Saltato","Riscontri IOC","File scelti","FiveM","GTA / FiveM","YARA-X","Server","Modificato","Invariato","Nuovo","Confronto"};
 T Get<T>(string n)where T:class{return w.FindName(n) as T;}
 Button B(string n){return Get<Button>(n);}
 void Text(string n,string s){Get<TextBlock>(n).Text=T(s);}
 void Show(string n,bool on){Get<UIElement>(n).Visibility=on?Visibility.Visible:Visibility.Collapsed;}
 double speed;
 void Rotate(double seconds){
  if(speed==seconds)return;
  speed=seconds;var tr=Get<RotateTransform>("turn");var from=tr.Angle;
  if(!SystemParameters.ClientAreaAnimation||!motion){tr.BeginAnimation(RotateTransform.AngleProperty,null);return;}
  tr.BeginAnimation(RotateTransform.AngleProperty,new DoubleAnimation(from%360,from%360+360,TimeSpan.FromSeconds(seconds)){RepeatBehavior=RepeatBehavior.Forever});
 }
 static Brush Color(string s){return (Brush)new BrushConverter().ConvertFromString(s);}
 public App(){
  using(var s=Assembly.GetExecutingAssembly().GetManifestResourceStream("App.xaml"))w=(Window)XamlReader.Load(s);
  w.Width=Math.Min(w.Width,SystemParameters.WorkArea.Width);w.Height=Math.Min(w.Height,SystemParameters.WorkArea.Height);
  Text("os",Engine.OS());
  admin=new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
  if(Offline)LocalStart();else Cloud();
  menu=new ContextMenu{PlacementTarget=B("filter"),Placement=System.Windows.Controls.Primitives.PlacementMode.Bottom};
  for(int j=0;j<filters.Length;j++){
   int index=j;var item=new MenuItem{Header=filters[j],Padding=new Thickness(10,6,10,6)};
   item.Click+=delegate{filter=index;Refresh();};menu.Items.Add(item);
  }
  B("filter").Click+=delegate{menu.IsOpen=true;};
  Get<TextBox>("search").TextChanged+=delegate{Refresh();};
  B("clear").Click+=delegate{ClearOptions();};
  B("db").Click+=delegate{Db.Explain(w,null);};
  
  B("restart").Click+=delegate{if(MessageBox.Show(w,T("Avvia una nuova sessione? I risultati non esportati andranno persi."),"Veyra",MessageBoxButton.YesNo)==MessageBoxResult.Yes){target=null;ClearOptions();Get<CheckBox>("mouse").IsChecked=false;Choose();}};
  B("compare").Click+=delegate{Compare();};
  B("json").Click+=delegate{Export(true);};B("html").Click+=delegate{Export(false);};

  w.Closed+=delegate{if(cancel!=null)cancel.Cancel();if(timer!=null)timer.Stop();};
  Get<Border>("identity").Child=Brand.Badge(238,"");
  Extra();LanguageBar();Compact();Language(0);Rotate(16);
  Brand.Welcome(w,"",Language);

 }
 string[] selectedFiles=new string[0];
 void ClearOptions(){game=server=yara=baseline=allow=null;selectedFiles=new string[0];Db.Clear();FiveM.Clear();Options();}
 void Options(){
  ExtraLabels();
  B("clear").Content=T("Azzera");Show("clear",Db.Local+FiveM.Count+selectedFiles.Length>0||game!=null||server!=null||yara!=null||baseline!=null||allow!=null);B("db").Content="IOC  /  "+Db.Count;
 }
 void Choose(){
  areaIndex=0;engine=null;filter=0;Get<TextBox>("search").Clear();SetPage(false);
  LayoutHome();Animate("pane");
 }
 void Busy(bool on){
  Get<StackPanel>("languages").IsEnabled=!on;Show("working",on);Show("rows",!on);
  var bar=Get<ProgressBar>("progress");bar.IsIndeterminate=false;bar.BeginAnimation(ProgressBar.ValueProperty,null);bar.Value=0;if(on)MoveBar(0);
  Show("inviteLabel",!on&&!Offline);Show("invite",!on&&!Offline);if(on){Text("heading","Analisi in corso…");Text("desc",Offline?"Analisi locale":host);Text("clock","00:00");Text("progressText","In attesa di dati…");Text("foot","Analisi in corso…");}else Animate("rows");
  Get<CheckBox>("mouse").IsEnabled=!on;
  SetPage(!on&&engine!=null);
  ScanLook(on);Rotate(on?2:16);B("start").Content=T(on?"Annulla":"Avvia scansione");
 }
 const bool AutomaticMode=true;

 async void Run(){
  var chosen=target;bool mouse=Get<CheckBox>("mouse").IsChecked==true;
  Choose();cancel=new CancellationTokenSource();var e=new Engine{Stop=cancel.Token};e.S.Filters=diskFilter;
  Busy(true);Get<ListBox>("rows").ItemsSource=null;Text("title","Analisi in corso…");
  e.Stage=n=>w.Dispatcher.BeginInvoke(new Action(()=>{if(cancel!=null&&engine==null&&timer==null)MoveBar(mouse?n*.9:Math.Min(99,n));}));
  e.Progress=s=>{};
  try{
   await Task.Run(()=>{e.Run(0,chosen==null?0:chosen.Id,chosen==null?0:chosen.Started,chosen==null?null:chosen.Name,AutomaticMode);e.Stage(65);e.Selected(selectedFiles);Review(e);});
   e.Stop.ThrowIfCancellationRequested();
   if(mouse)await MouseTest(e);else SkipMouse(e);
   B("start").IsEnabled=false;MoveBar(100);await Task.Delay(350);e.S.End=DateTimeOffset.Now.ToString("o");
   if(Offline){watch.Stop();elapsed.Stop();var report=await Task.Run(()=>LocalReport(e.S));if(w.IsVisible)LocalDone(report);}else await Finish(e.S);

  }catch(OperationCanceledException){Choose();Text("foot","Scansione annullata. Dati parziali scartati.");}
  catch(Exception ex){Choose();Text("foot",T("Errore")+" · "+ex.GetType().Name);}
  finally{B("start").IsEnabled=true;cancel.Dispose();cancel=null;if(pending==null&&code==null&&finished==null){elapsed.Stop();string msg=Get<TextBlock>("foot").Text;Busy(false);Get<TextBlock>("foot").Text=msg;}}
 }
 static void SkipMouse(Engine e){e.S.Items.Add(new Entry{Area="Input",Name="Test mouse",Detail="Non selezionato per questa sessione.",State="Saltato"});}
 Task MouseTest(Engine e){
  var done=new TaskCompletionSource<bool>();
  B("start").Content=T("Salta test");Text("title","Sposta il mouse dentro la finestra");Text("foot","Sposta il mouse dentro la finestra");
  var watch=System.Diagnostics.Stopwatch.StartNew();int count=0;double length=0;Point prev=new Point();
  System.Windows.Input.MouseEventHandler move=(o,a)=>{var pt=a.GetPosition(w);if(count++>0)length+=(pt-prev).Length;prev=pt;};
  w.MouseMove+=move;timer=new DispatcherTimer{Interval=TimeSpan.FromMilliseconds(100)};
  timer.Tick+=delegate{
   MoveBar(Math.Min(100,90+watch.Elapsed.TotalSeconds));Text("progressText",Math.Max(0,10-watch.Elapsed.TotalSeconds).ToString("F1")+" s   /   "+count+" "+T("movimenti"));
   if(watch.Elapsed.TotalSeconds<10&&!cancel.IsCancellationRequested)return;
   timer.Stop();w.MouseMove-=move;
   if(!cancel.IsCancellationRequested){
    e.S.Items.Add(new Entry{Area="Input",Name="Test locale di 10 secondi",Detail=count+" eventi WPF · "+length.ToString("F0")+" unità logiche percorse. Valori aggregati, nessun dato esterno alla finestra.",State=count==0?"Limite":"Dato"});
    e.S.Items.Add(new Entry{Area="Input",Name="Portata",Detail="Non misura il polling USB né riconosce aimbot.",State="Limite"});
   }else SkipMouse(e);
   timer=null;done.SetResult(true);
  };timer.Start();return done.Task;
 }
 void Refresh(){
  if(engine==null)return;var items=engine.S.Items;string query=Get<TextBox>("search").Text.Trim();
  Recap();var found=items.Where(x=>(areaIndex==0||x.Area==Areas[areaIndex])&&(filter==0||(filter>=8?(x.Area==filters[filter]||x.Reference==filters[filter]):filter==5?x.Match!=null:filter==6?x.Area=="File":filter==7?(x.Rule!=null||(x.Match!=null&&x.Match.StartsWith("EU"))):x.State==filters[filter]))&&(x.Title+" "+x.Body).IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0).OrderBy(x=>x.Match!=null?-1:x.State=="Esaminare"?0:x.State=="Limite"?1:2).ToList();
  B("filter").Content=T(filters[filter])+"  ▾";B("compare").IsEnabled=items.Count>0&&!items.Any(x=>x.Area=="Confronto");
  Text("title",T("Risultati")+"   "+found.Count+" / "+items.Count);
  Text("foot","Seleziona una scheda per filtrare. I numeri indicano voci del report, non cheat.");
  if(found.Count==0)Text("foot","Nessun risultato per questi filtri");
  var l=Get<ListBox>("rows");l.ItemsSource=found;if(found.Count>0)l.ScrollIntoView(found[0]);
 }
 static JavaScriptSerializer Serializer(){return new JavaScriptSerializer{MaxJsonLength=16000000,RecursionLimit=20};}
 static string Encode(string data){return System.Net.WebUtility.HtmlEncode(data);}
 static string Html(Session s){
  var h=new StringBuilder("<!doctype html><html lang='"+L.Codes[L.Index]+"'><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>Veyra · "+T("Report")+"</title><style>body{background:#10141c;color:#eaf1fa;max-width:980px;margin:36px auto;padding:0 20px;font:15px/1.5 Segoe UI,sans-serif}h1{color:#81f4cf;font-weight:600}article{padding:14px 0;border-top:1px solid #49515d;break-inside:avoid;overflow-wrap:anywhere}span{float:right}small{white-space:pre-wrap;color:#b1bbcf} @media print{body,small,span{background:white!important;color:black!important}}</style><h1>VEYRA</h1>");
  h.Append("<h2>"+Encode(T(s.Mode))+" · "+s.Id+"</h2>"+Encode(s.OS)+"<br>"+s.Start+" — "+s.End+"<p>"+s.Items.Count(x=>x.State=="Esaminare")+" "+T("da esaminare")+" · "+s.Items.Count(x=>x.State=="Limite")+" "+T("limiti")+" · "+s.Items.Count(x=>x.State=="Dato")+" "+T("dati")+" · "+s.Items.Count(x=>x.State=="Saltato")+" "+T("saltati")+"</p><p>"+"</p>");
  h.Append("<h2>"+T("Archivio indicatori")+"</h2><p>"+Encode(Db.Summary(s))+"</p><p>"+Encode(T(Db.Caveat))+"</p>");
  for(int j=0;j<Db.Links.Length;j++)h.Append("<a style='color:#90c7ff' href='"+Db.Links[j]+"'>"+Encode(Db.Credits[j])+"</a><br>");
  h.Append("<p>"+Encode(FiveM.Summary(s))+" · "+T("Origine non verificata")+"</p>");
  if(Db.Local>0)h.Append("<p>"+T("Lista locale")+" SHA-256 · "+Db.ListId+"</p>");
  if(s.Items.Any(x=>x.Area=="File"))h.Append("<p>"+T("File scelti")+" · "+s.Items.Count(x=>x.Area=="File")+" · "+T("Il contenuto degli archivi non viene estratto.")+"</p>");
  h.Append("<h2>"+T("Riepilogo")+"</h2>");
  for(int j=1;j<Areas.Length;j++){
   var group=s.Items.Where(x=>x.Area==Areas[j]);
   h.Append("<p><b>"+T(Names[j])+"</b> · "+String.Join(" · ",States.Select(z=>T(z)+" "+group.Count(x=>x.State==z)))+"</p>");
  }
  foreach(var x in s.Items.OrderBy(x=>x.Match!=null?-1:x.State=="Esaminare"?0:x.State=="Limite"?1:2))h.Append("<article><span style='color:"+x.Ink+"'>"+Encode(x.Status)+"</span><b>"+Encode(x.Title)+"</b><br><small>"+Encode(x.Body)+"</small></article>");
  return h.ToString()+"</html>";
 }
 void Export(bool json){
  var d=new SaveFileDialog{FileName="Veyra-"+engine.S.Id,Filter=json?"JSON|*.json":"HTML|*.html",AddExtension=true};
  if(d.ShowDialog(w)!=true)return;
  try{File.WriteAllText(d.FileName,json?L.Json(engine.S):Html(engine.S),new UTF8Encoding(false));Text("foot",T("Report salvato")+" · "+engine.S.Id);}
  catch(Exception ex){MessageBox.Show(w,ex.Message);}
 }
 private const string TimeLeft = "Ci stavo provando, ma il tempo a disposizione Ã¨ fottutamente troppo poco";
 void Compare(){
  var d=new OpenFileDialog{Filter="Veyra JSON|*.json"};if(d.ShowDialog(w)!=true)return;
  try{if(new FileInfo(d.FileName).Length>16000000)throw new InvalidDataException();engine.Compare(L.Import(Serializer().Deserialize<Session>(File.ReadAllText(d.FileName))));SelectArea(0,0);}
  catch{MessageBox.Show(w,T("Usa un report JSON Veyra valido della stessa modalità, fino a 16 MB."));}
 }
 void Capture(string path,int width=1110,int height=730){
  var r=(FrameworkElement)w.Content;r.Measure(new Size(width,height));r.Arrange(new Rect(0,0,width,height));r.UpdateLayout();
  var bmp=new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);bmp.Render(r);
  var enc=new PngBitmapEncoder();enc.Frames.Add(BitmapFrame.Create(bmp));using(var f=File.Create(path))enc.Save(f);
 }
 [STAThread] public static int Main(string[] args){
  try{
   var app=new Application();var ui=new App();

   return app.Run(ui.w);
  }catch(Exception ex){if(args.Length==0)MessageBox.Show(ex.Message,"Veyra");else {Console.Error.WriteLine(ex.ToString());

}return 1;}
 }
}
