using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Map=System.Collections.Generic.Dictionary<string,object>;

partial class App {
 Map finished;
 StackPanel center;
 TextBlock[] phases=new TextBlock[3];
 double lastPercent;
 FrameworkElement Take(string name,Panel parent){
  var e=Get<FrameworkElement>(name);
  var p=e.Parent as Panel;if(p!=null)p.Children.Remove(e);
  var b=e.Parent as Border;if(b!=null)b.Child=null;
  parent.Children.Add(e);return e;
 }
 void Compact(){
  w.MinHeight=485;w.MinWidth=610;w.Width=810;w.Height=620;
  var original=(Grid)w.Content;
  foreach(UIElement child in original.Children)child.Visibility=Visibility.Collapsed;
  var surface=new Grid{Background=new RadialGradientBrush(System.Windows.Media.Color.FromRgb(14,48,66),System.Windows.Media.Color.FromRgb(6,12,23)){Center=new Point(.5,.31),GradientOrigin=new Point(.5,.31),RadiusX=.56,RadiusY=.68}};
  Grid.SetColumnSpan(surface,2);original.Children.Add(surface);
  var content=new Grid{Width=762,Height=550};
  surface.Children.Add(new Viewbox{StretchDirection=StretchDirection.DownOnly,Child=content});
  var art=new Canvas{Width=762,Height=550,IsHitTestVisible=false};content.Children.Add(art);
  var rng=new Random(16);
  for(int i=0;i<220;i++){
   double x=rng.Next(762),y=rng.Next(535);
   if(Math.Abs(x-381)<255&&y>240)continue;
   var dot=new System.Windows.Shapes.Ellipse{Width=i%8==0?3:1.6,Height=i%8==0?3:1.6,Fill=Brand.Paint("#56D6F5"),Opacity=.12+rng.NextDouble()*.35};
   if(i%5==0&&SystemParameters.ClientAreaAnimation)dot.BeginAnimation(UIElement.OpacityProperty,new DoubleAnimation(.1,.68,TimeSpan.FromSeconds(1.3+rng.NextDouble()*2)){AutoReverse=true,RepeatBehavior=RepeatBehavior.Forever});
   Canvas.SetLeft(dot,x);Canvas.SetTop(dot,y);art.Children.Add(dot);
  }
  var badge=Brand.Badge(192,"");badge.VerticalAlignment=VerticalAlignment.Top;badge.Margin=new Thickness(0,27,0,0);content.Children.Add(badge);
  var languages=Take("languages",content);languages.VerticalAlignment=VerticalAlignment.Top;languages.HorizontalAlignment=HorizontalAlignment.Right;
  var tag=(TextBlock)Take("tag",content);tag.VerticalAlignment=VerticalAlignment.Top;tag.Margin=new Thickness(10,12,0,0);
  center=new StackPanel{Width=580,VerticalAlignment=VerticalAlignment.Top,Margin=new Thickness(0,238,0,0)};content.Children.Add(center);
  var heading=Get<TextBlock>("heading");var hb=(Viewbox)heading.Parent;((Panel)hb.Parent).Children.Remove(hb);center.Children.Add(hb);hb.HorizontalAlignment=HorizontalAlignment.Center;heading.FontSize=29;
  var desc=(TextBlock)Take("desc",center);desc.TextAlignment=TextAlignment.Center;desc.Margin=new Thickness(0,8,0,16);desc.TextWrapping=TextWrapping.Wrap;
  var entry=new Grid{MaxWidth=438};center.Children.Add(entry);Take("invite",entry).Height=46;Take("inviteLabel",entry);
  var working=(StackPanel)Take("working",center);working.Width=485;
  var track=new Grid{Margin=new Thickness(0,0,0,14)};
  for(int j=0;j<3;j++){
   var l=Brand.Text("",15,"#7595AB");phases[j]=l;l.HorizontalAlignment=j==0?HorizontalAlignment.Left:j==1?HorizontalAlignment.Center:HorizontalAlignment.Right;track.Children.Add(l);
  }
  working.Children.Insert(0,track);
  var numbers=new Grid{Margin=new Thickness(0,7,0,0)};
  var pc=(TextBlock)Take("percent",numbers);pc.FontSize=18;pc.HorizontalAlignment=HorizontalAlignment.Right;
  var clock=(TextBlock)Take("clock",numbers);clock.HorizontalAlignment=HorizontalAlignment.Left;clock.Foreground=Brand.Paint("#A6C3D7");working.Children.Add(numbers);
  var actions=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Center,Margin=new Thickness(0,15,0,0)};center.Children.Add(actions);
  Take("start",actions).Height=46;Take("again",actions).Height=46;
  var footer=new StackPanel{VerticalAlignment=VerticalAlignment.Bottom};content.Children.Add(footer);
  var opts=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Center};footer.Children.Add(opts);
  Take("optional",opts);
  var foot=(TextBlock)Take("foot",footer);foot.TextAlignment=TextAlignment.Center;foot.Margin=new Thickness(12,6,12,2);
  Get<TextBlock>("tag").MaxWidth=290;Get<TextBlock>("tag").HorizontalAlignment=HorizontalAlignment.Left;Get<TextBlock>("tag").TextTrimming=TextTrimming.CharacterEllipsis;
  Show("os",false);Show("progressText",false);
  Get<PasswordBox>("invite").PasswordChanged+=delegate{
   if(cancel!=null||Offline)return;
   try{Text("tag",Api.Address(Get<PasswordBox>("invite").Password.Split('#')[0]));}
   catch{Text("tag","VEYRA  /  WIP");}
  };
 }
 void CompactHome(){
  Get<StackPanel>("languages").IsEnabled=true;
  Show("working",false);Show("again",false);Show("optional",Offline);Show("invite",!Offline);Show("inviteLabel",!Offline);
  Get<TextBlock>("heading").Foreground=Brushes.White;var d=Get<TextBlock>("desc");d.FontFamily=new FontFamily("Segoe UI");d.FontSize=15;d.Margin=new Thickness(0,8,0,16);d.Foreground=Brand.Paint("#B4CBDA");
  Text("inviteLabel","Incolla invito");Text("tag","VEYRA  /  WIP");
  if(!Offline)try{Text("tag",Api.Address(Get<PasswordBox>("invite").Password.Split('#')[0]));}catch{}
  Text("heading",Offline?"Analisi locale":"Scansione FiveM");
  Text("desc","");
  Text("foot","");B("start").Content=T("Avvia scansione");
  B("start").Background=Brand.Paint("#45E5F8");B("start").Foreground=Brand.Paint("#041621");
 }
 void ScanLook(bool on){
  Show("working",on); Show("optional",!on&&Offline); Show("progressText",false);
  if(!on){CompactHome();return;}
  lastPercent=0;Text("desc","");Text("foot","");
  B("start").Background=Brand.Paint("#172838");B("start").Foreground=Brushes.White;
  Phase(0);
 }
 void Phase(double value){
  if(phases[0]==null)return;
  string[] names={"Preparazione","Analisi","Report"};
  int k=value<3?0:value<90?1:2;
  for(int j=0;j<3;j++){
   phases[j].Text=(j<k?"✓  ":"")+T(names[j]);
   phases[j].Foreground=Brand.Paint(j<k?"#70DCBC":j==k?"#50E9FC":"#8098B0");
  }
 }
 void UploadLook(){
  Show("working",false);Show("invite",false);Show("inviteLabel",false);Show("optional",false);
  Get<TextBlock>("heading").Foreground=Brushes.White;
  B("start").Background=Brand.Paint("#45E5F8");B("start").Foreground=Brand.Paint("#041621");
 }
 void CloudDone(){
  UploadLook();
  Text("tag","VEYRA  /  WIP");
  Text("heading","✓   "+T("Scansione completata")+"   ·   "+watch.Elapsed.ToString(@"hh\:mm\:ss"));
  Get<TextBlock>("heading").Foreground=Brand.Paint("#71E6AE");
  var d=Get<TextBlock>("desc");d.Text=code;d.FontFamily=new FontFamily("Consolas");d.FontSize=26;
  d.Foreground=Brushes.White;d.Margin=new Thickness(0,19,0,9);
  B("start").Content=T("Copia codice");Text("foot","Report archiviato");
 }
 void LocalDone(Map report){
  finished=report;engine=null;Show("working",false);Show("optional",false);Show("again",true);
  Text("heading","Scansione completata");Text("desc","");Text("foot","");
  Get<StackPanel>("languages").IsEnabled=false;
  B("start").Background=Brand.Paint("#45E5F8");B("start").Foreground=Brand.Paint("#041621");
  B("start").Content=T("Apri report");B("again").Content=T("Nuova sessione");
 }
}
