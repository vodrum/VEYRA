using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using Map=System.Collections.Generic.Dictionary<string,object>;

public partial class Engine {
 [DllImport("setupapi.dll",EntryPoint="SetupDiGetDevicePropertyW",ExactSpelling=true,SetLastError=true)]
 static extern bool ReadDeviceTime(IntPtr h,ref Dev d,ref Key key,out uint type,out long value,uint size,out uint required,uint flags);
 static string FirstInstall(IntPtr h,Dev d){
  var key=new Key{fmt=new Guid("83DA6326-97A6-4088-9453-A1923F573B29"),id=101};
  uint type,size;long v;
  if(!ReadDeviceTime(h,ref d,ref key,out type,out v,8,out size,0)||type!=16||size!=8||v<=0||v>DateTime.UtcNow.ToFileTimeUtc())return "N/A";
  return DateTime.FromFileTimeUtc(v).ToString("yyyy-MM-dd HH:mm:ss'Z'",System.Globalization.CultureInfo.InvariantCulture);
 }
 sealed class SeenSlot{
  public string Position,Model,Class,At;
  public bool Present;public PnpTrace Trace;
 }
 static Entry Difference(SeenSlot old,SeenSlot current){
  if(old.Present||!current.Present||current.Position!=old.Position||old.Position==""||
    current.Class==""||old.Class==""||current.Model==""||old.Model==""||old.Model==current.Model||old.Class.Substring(0,4)==current.Class.Substring(0,4))return null;
  return new Entry{Area="PCIe",Name="PnP · PCI history",State=Check,Rule="PCI-HISTORY-01",
   Detail=current.Position+" | "+old.Model+" "+old.Class+" "+old.At+" | "+current.Model+" "+current.Class+" "+current.At};
 }
 public void SlotHistory(){
  area="PCIe";
  var slots=new List<SeenSlot>();int unknown=0,absent=0,matches=0;
  if(presentPci.Count==0){Add("PCI history","N/A",Miss);return;}
  var h=SetupDiGetClassDevs(IntPtr.Zero,"PCI",IntPtr.Zero,4);
  if(h==new IntPtr(-1))throw new IOException();
  try{
   var d=new Dev{size=Marshal.SizeOf(typeof(Dev))};
   for(int i=0;;i++){
    Stop.ThrowIfCancellationRequested();
    if(!SetupDiEnumDeviceInfo(h,i,ref d)){
     if(Marshal.GetLastWin32Error()!=259)throw new IOException();
     break;
    }
    var id=new StringBuilder(512);int needed;
    if(!SetupDiGetDeviceInstanceIdW(h,ref d,id,id.Capacity,out needed)){unknown++;continue;}
    var path=ReadPci(h,d,35,PciComparison.Position);
    if(path==""){unknown++;continue;}
    if(path.IndexOf("#PCI(",StringComparison.Ordinal)==path.LastIndexOf("#PCI(",StringComparison.Ordinal))continue;
    var model=Regex.Match(id.ToString(),@"(?i)^PCI\\(VEN_[A-F0-9]{4}&DEV_[A-F0-9]{4})").Groups[1].Value.ToUpperInvariant();
    string cls=ReadPci(h,d,2,PciComparison.DeviceClass);
    if(model==""||cls==""){unknown++;continue;}
    bool present=presentPci.ContainsKey(id.ToString());
    if(!present)absent++;
    RecordTrace(id.ToString(),path,Prop(h,d,4),present);
    slots.Add(new SeenSlot{Trace=traces[id.ToString()],Position=path,Present=present,Model=model,Class=cls,At=FirstInstall(h,d)});
   }
  }finally{SetupDiDestroyDeviceInfoList(h);}
  foreach(var g in slots.GroupBy(x=>x.Position)){
   var live=g.Where(x=>x.Present).ToArray();
   if(live.Length!=1){if(live.Length>1)unknown++;continue;}
   foreach(var old in g.Where(x=>!x.Present)){
    var entry=Difference(old,live[0]);if(entry==null)continue;
    if(matches>=128){unknown++;break;}
    S.Items.Add(entry);paired.Add(Tuple.Create(entry,old.Trace,live[0].Trace));matches++;
   }
  }
  Add("PCI history","PnP · "+slots.Count+" · offline "+absent+" · Δ "+matches+" · N/A "+unknown,unknown>0||slots.Count==0?Miss:Info);
 }
 public static void SlotExplain(Map item){
  item["level"]="UNVERIFIED";item["confidence"]="LOW";item["source"]="Windows SetupAPI · DEVPKEY_Device_LocationPaths / FirstInstallDate";
  item["criterion"]=L.T("Stesso percorso PCIe con modello e classe differenti. Prima istanza assente, seconda presente. Date di prima installazione UTC.");
  item["alternative"]=L.T("Sostituzione hardware, aggiornamento BIOS o nuova enumerazione. Il percorso non identifica la stessa scheda fisica.");
  item["next"]=L.T("Confrontare con un inventario noto. Nessuna prova del modello, di trasferimenti DMA o di cheating.");
 }

}
