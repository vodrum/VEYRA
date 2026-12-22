using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Reflection;

static class Brand {
 public static Brush Paint(string hex){return (Brush)new BrushConverter().ConvertFromString(hex);}
 public static TextBlock Text(string text,double size,string color){
  return new TextBlock{Text=text,FontSize=size,Foreground=Paint(color),HorizontalAlignment=HorizontalAlignment.Center,FontWeight=FontWeights.SemiBold};
 }
 public static FrameworkElement Badge(double width,string section){
  var box=new StackPanel{HorizontalAlignment=HorizontalAlignment.Center,VerticalAlignment=VerticalAlignment.Center};
  var type=new Typeface(new FontFamily("Segoe UI Black"),FontStyles.Normal,FontWeights.Black,FontStretches.Normal);
  var glyph=new FormattedText("VEYRA",System.Globalization.CultureInfo.InvariantCulture,FlowDirection.LeftToRight,type,80,Brushes.White,1.0).BuildGeometry(new Point());
  var brush=new LinearGradientBrush{StartPoint=new Point(0,.35),EndPoint=new Point(1,.65)};
  brush.GradientStops.Add(new GradientStop(Color.FromRgb(255,97,5),0));
  brush.GradientStops.Add(new GradientStop(Color.FromRgb(255,245,181),.5));
  brush.GradientStops.Add(new GradientStop(Color.FromRgb(255,97,5),1));
  if(SystemParameters.ClientAreaAnimation){
   var tr=new TranslateTransform();brush.RelativeTransform=tr;
   tr.BeginAnimation(TranslateTransform.XProperty,new DoubleAnimation(-1,1,TimeSpan.FromSeconds(3.4)){RepeatBehavior=RepeatBehavior.Forever,EasingFunction=new SineEase{EasingMode=EasingMode.EaseInOut}});
  }
  var word=new System.Windows.Shapes.Path{Data=glyph,Fill=brush,Stroke=Paint("#FFB448"),StrokeThickness=2,StrokeLineJoin=PenLineJoin.Round,Stretch=Stretch.Fill,Width=492,Height=117,Effect=new System.Windows.Media.Effects.DropShadowEffect{ShadowDepth=0,Color=Colors.OrangeRed,BlurRadius=30,Opacity=.8}};
  var view=new Viewbox{Width=width,Height=width*.62,Child=word};
  RenderOptions.SetBitmapScalingMode(view,BitmapScalingMode.HighQuality);
  box.Children.Add(view);
  return box;
 }
 private const string Origin = "\u0064\u0061\u0020\u0075\u006e\u0020\u0069\u0064\u0065\u0061\u0020\u0064\u0069\u0020\u0076\u006f\u0064\u0072\u0075\u006d";
 public static Grid Welcome(Window w,string product,Action<int> next){
  var parent=new Grid();var old=(FrameworkElement)w.Content;w.Content=null;
  parent.Children.Add(old);old.Visibility=Visibility.Collapsed;w.Content=parent;
  var intro=new Grid{Background=new RadialGradientBrush(Color.FromRgb(12,48,66),Color.FromRgb(5,10,19)){Center=new Point(.5,.3),GradientOrigin=new Point(.5,.3),RadiusX=.56,RadiusY=.7}};
  parent.Children.Add(intro);
  var stack=new StackPanel{VerticalAlignment=VerticalAlignment.Center};intro.Children.Add(stack);
  bool small=w.Width<960;
  stack.Children.Add(Badge(small?220:380,""));
  var bar=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Center,Margin=new Thickness(0,20,0,24)};stack.Children.Add(bar);
  for(int j=0;j<4;j++){
   int k=j;var label=new StackPanel();label.Children.Add(Text(L.Codes[j].ToUpperInvariant(),14,"#43EDFF"));
   var full=Text(new[]{"Italiano","Español","English","Français"}[j],19,"#F1F7FF");full.Margin=new Thickness(0,7,0,0);label.Children.Add(full);
   var option=new Button{Content=label,Width=small?125:165,Height=small?72:94,Margin=new Thickness(7),Background=Paint("#132636")};
   option.Click+=delegate{next(k);parent.Children.Remove(intro);old.Visibility=Visibility.Visible;if(SystemParameters.ClientAreaAnimation)old.BeginAnimation(UIElement.OpacityProperty,new DoubleAnimation(0,1,TimeSpan.FromSeconds(.28)));};
   bar.Children.Add(option);
  }

  return intro;
 }
}
