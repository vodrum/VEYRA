using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using System.Threading.Tasks;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

partial class App {
 ScanFilter diskFilter=new ScanFilter();
 string ticket,host,code;
 int revision;
 long expires;
 byte[] pending;
 bool sending;
 readonly DispatcherTimer elapsed=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
 readonly System.Diagnostics.Stopwatch watch=new System.Diagnostics.Stopwatch();
 void Cloud(){
  Get<PasswordBox>("invite").PasswordChanged+=delegate{Get<TextBlock>("inviteLabel").Opacity=Get<PasswordBox>("invite").SecurePassword.Length==0?1:0;};
  B("start").Click+=async delegate{
   if(sending)return;
   if(cancel!=null){cancel.Cancel();return;}
   if(code!=null){try{Clipboard.SetText(code);Text("foot","Copiato");}catch{Text("foot",code);}return;}
   if(pending!=null){await Upload();return;}
   var input=Get<PasswordBox>("invite");
   sending=true;center.IsEnabled=false;Get<StackPanel>("languages").IsEnabled=false;
   try{
    string[] pair=input.Password.Trim().Split('#');
    if(pair.Length!=2||!Regex.IsMatch(pair[1],"^[a-f0-9]{64}$"))throw new InvalidDataException();
    host=Api.Address(pair[0]);ticket=pair[1];
    Text("tag","Connessione…");
    var info=await Api.Call(host,ticket,new {action="prepare",scanner="WIP"});
    diskFilter=new ScanFilter(info,ticket);
    revision=Convert.ToInt32(info["rev"]);expires=Convert.ToInt64(info["until"]);
    Text("tag",info.S("org"));
    if(!w.IsVisible)return;
    input.Clear();watch.Restart();elapsed.Start();Run();Text("tag",info.S("org"));
   }catch(Exception e){Text("tag","OFFLINE");Text("foot",Api.Error(e));}
   finally{sending=false;center.IsEnabled=true;Get<StackPanel>("languages").IsEnabled=cancel==null;}
  };
  B("again").Click+=delegate{
   if(pending!=null&&MessageBox.Show(w,T("Eliminare il report in attesa?"),"VEYRA",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
   elapsed.Stop();pending=null;ticket=code=null;target=null;ClearOptions();Get<CheckBox>("mouse").IsChecked=false;Choose();
  };
  elapsed.Tick+=delegate{
   if(pending!=null&&DateTimeOffset.UtcNow.ToUnixTimeSeconds()>=expires&&!sending){
    pending=null;ticket=null;Choose();Text("foot","Invito scaduto");elapsed.Stop();
   }else if(cancel!=null)Text("clock",watch.Elapsed.ToString(@"mm\:ss"));
  };
  w.Closing+=(o,a)=>{if((pending!=null||sending)&&MessageBox.Show(w,T("Eliminare il report in attesa?"),"VEYRA",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)a.Cancel=true;};
 }
 void LayoutHome(){CompactHome();}
 async Task Finish(Session session){
  watch.Stop();Busy(false);MoveBar(100);
  foreach(var n in new[]{"mouse","autoBadge","inviteLabel","invite","optional","tools","rows"})Show(n,false);
  Show("again",true);B("again").Content=T("Nuova sessione");
  Get<ListBox>("rows").ItemsSource=null;
  var bytes=Encoding.UTF8.GetBytes(Api.Json().Serialize(Api.Report(session,revision)));
  try{
   var block=new byte[(bytes.Length+15)/16*16];
   Buffer.BlockCopy(bytes,0,block,0,bytes.Length);
   ProtectedMemory.Protect(block,MemoryProtectionScope.SameProcess);pending=block;
  }finally{Array.Clear(bytes,0,bytes.Length);}
  await Upload();
 }
 async Task Upload(){
  sending=true;B("again").IsEnabled=B("start").IsEnabled=false;Get<StackPanel>("languages").IsEnabled=false;
  Get<StackPanel>("languages").IsEnabled=false;Text("heading","Invio report…");Text("title","Report");Text("desc","");Text("foot","");
  UploadLook();Text("progressText","Invio report…");Text("clock",watch.Elapsed.ToString(@"mm\:ss"));
  B("start").Content=T("Invio report…");
  try{
   var raw=(byte[])pending.Clone();ProtectedMemory.Unprotect(raw,MemoryProtectionScope.SameProcess);
   object report;
   try{report=Api.Json().DeserializeObject(Encoding.UTF8.GetString(raw).TrimEnd('\0'));}finally{Array.Clear(raw,0,raw.Length);}
   var result=await Api.Call(host,ticket,new {action="upload",report});
   if(!Regex.IsMatch(result.S("code"),"^RNG(-[A-HJ-NP-Z2-9]{4}){4}$")||result.S("digest").Length!=64)throw new InvalidDataException();
   code=result.S("code");pending=null;ticket=null;elapsed.Stop();
   MoveBar(100);Text("tag","Report archiviato");Text("heading",code);Text("desc","Condividi il codice con lo staff.");
   CloudDone();
  }catch(Exception e){
   Text("tag","VEYRA  /  WIP");Text("heading","Invio non confermato");Text("desc",Api.Error(e));B("start").Content=T("Riprova");
   Text("progressText","Mantieni aperta la finestra per riprovare. La copia temporanea scade con l’invito.");
  }finally{sending=false;B("again").IsEnabled=B("start").IsEnabled=true;}
 }
}
