using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 readonly Dictionary<string,Entry> firmware=new Dictionary<string,Entry>();
 static readonly Regex captain=new Regex(@"(?<![a-z0-9])captain[\W_]*dma(?=$|[\W_]|35t|75t|100t)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
 static readonly Regex sizes=new Regex(@"(?<![a-z0-9])(?:xc)?(?:7a)?(35|75|100)t(?![a-z0-9])",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
 static readonly Regex part=new Regex(@"\A(?:xc)?7a(35|75|100)t(?:[a-z]{2,5}[0-9]{2,4}(?:-[0-9][a-z]?)?)?\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
 static int U16(BinaryReader r){return (r.ReadByte()<<8)|r.ReadByte();}
 static string Target(Stream input){
  using(var r=new BinaryReader(input,Encoding.ASCII,true)){
   if(U16(r)!=9||!r.ReadBytes(9).SequenceEqual(new byte[]{15,240,15,240,15,240,15,240,0})||U16(r)!=1)return "";
   string device="";
   foreach(char tag in "abcd"){
    if(r.ReadByte()!=tag)return "";
    int n=U16(r);
    if(n<2||n>(tag=='a'?2048:96))return "";
    var buf=r.ReadBytes(n);
    if(buf.Length!=n||buf[n-1]!=0)return "";
    if(tag=='b'){
     var m=part.Match(Encoding.ASCII.GetString(buf,0,n-1));
     if(!m.Success)return "";
     device=m.Groups[1].Value+"T";
    }
   }
   if(r.ReadByte()!='e')return "";
   long length=((long)U16(r)<<16)| (uint)U16(r);
   return length>0&&input.Length-input.Position==length?device:"";
  }
 }
 static string FirmwareLabel(string name,Func<Stream> open){
  var stem=Path.GetFileNameWithoutExtension(name);
  if(stem.Length>255)return "";
  var id=captain.Match(stem);
  if(!id.Success)return "";
  var models=sizes.Matches(stem.Remove(id.Index,id.Length).Insert(id.Index," ")).Cast<Match>().Select(m=>m.Groups[1].Value+"T").Distinct().ToArray();
  if(models.Length>1)return "";
  if(name.EndsWith(".bit",StringComparison.OrdinalIgnoreCase)){
   using(var stream=open()){
    var chip=Target(stream);
    if(chip==""||models.Length==1&&models[0]!=chip)return "";
    return chip+" · BIT";
   }
  }
  if(models.Length!=1)return "";
  if(name.EndsWith(".bin",StringComparison.OrdinalIgnoreCase))return models[0]+" · BIN";
  return archive.Contains(Path.GetExtension(name).ToLowerInvariant())&&Regex.IsMatch(stem,@"(?i)(?<![a-z0-9])(?:firmware|bitstream|fw)(?![a-z0-9])",RegexOptions.CultureInvariant)?models[0]+" · ARCHIVE":"";
 }
 void FirmwareFile(string path,string source){
  string label=FirmwareLabel(Path.GetFileName(path),()=>new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read));
  if(label=="")return;
  string key=source+" · "+label;
  if(firmware.ContainsKey(key))return;
  var row=new Entry{Area="FPGA",Name="CaptainDMA "+label,Detail=source,Rule="CAP-"+label.Replace(" · ","-"),State=Check};
  firmware.Add(key,row);S.Items.Add(row);
 }
 public static void FirmwareExplain(Map x){
  bool bit=x.S("name").EndsWith(" · BIT");
  x["level"]="UNVERIFIED";x["confidence"]="LOW";
  x["source"]=bit?"VEYRA · Xilinx .bit · FPGA FAQ 0026":"VEYRA · CaptainDMA · "+x.S("rule");
  x["criterion"]=L.T(bit?"Nome CaptainDMA e chip Artix-7 dichiarato nel campo b del file .bit.":"Nome del file compatibile con CaptainDMA e modello indicato. Contenuto non verificato.");
  x["alternative"]=L.T("Possibile progetto di laboratorio o copia inattiva. Non prova hardware collegato o firmware installato.");
  x["next"]=L.T("Verifica origine del file e inventario PCIe separatamente.");
 }

}
