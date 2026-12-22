using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Security.Cryptography;

public partial class Engine {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct FileInfoW{public int size;public string path;public IntPtr handle,subject;}
 [StructLayout(LayoutKind.Sequential)]struct Data{public int size;public IntPtr policy,sip;public int ui,revoke,choice;public IntPtr file;public int action;public IntPtr state,url;public int flags,context;public IntPtr sig;}
 [DllImport("wintrust.dll",ExactSpelling=true)]static extern int WinVerifyTrust(IntPtr hwnd,ref Guid action,ref Data d);
 static int Verify(string path){
  var g=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
  var f=new FileInfoW{size=Marshal.SizeOf(typeof(FileInfoW)),path=path};
  var p=Marshal.AllocHGlobal(f.size);
  try{
   Marshal.StructureToPtr(f,p,false);
   var d=new Data{size=Marshal.SizeOf(typeof(Data)),ui=2,choice=1,file=p,flags=0x1010};
   return WinVerifyTrust(new IntPtr(-1),ref g,ref d);
  }finally{Marshal.DestroyStructure(p,typeof(FileInfoW));Marshal.FreeHGlobal(p);}
 }
 [DllImport("kernel32",SetLastError=true)]static extern bool GetFirmwareType(out int kind);
 void Firmware(){
  int n;bool ok=GetFirmwareType(out n);
  Add("Avvio del sistema",ok&&n==2?"UEFI":ok&&n==1?"BIOS legacy":"Sconosciuto",ok&&n>0?Info:Miss);
  string k=@"HARDWARE\DESCRIPTION\System\BIOS";
  string bios=(Reg(k,"BIOSVendor")+"  "+Reg(k,"BIOSVersion")+"  "+Reg(k,"BIOSReleaseDate")).Trim();
  Add("Firmware dichiarato",bios.Length==0?"Assente":bios,bios.Length==0?Miss:Info);
  string sb=Reg(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State","UEFISecureBootEnabled");
  Add("Secure Boot",sb=="1"?"Attivo secondo Windows":sb=="0"?"Disattivato secondo Windows · verificare la configurazione":"Stato non esposto",sb=="1"?Info:sb=="0"?Check:Miss);
 }
 [DllImport("tbs.dll")]static extern uint Tbsi_GetDeviceInfo(uint size,[In,Out]uint[] info);
 [DllImport("tbs.dll")]static extern uint Tbsi_Get_TCG_Log_Ex(uint type,[Out]byte[] bytes,ref uint size);
 void Tpm(){
  uint[] info=new uint[]{2,0,0,0};uint rc=Tbsi_GetDeviceInfo(16,info);
  Add("TPM",rc!=0?"TBS · 0x"+rc.ToString("X8"):info[1]==2?"TPM 2.0":info[1]==1?"TPM 1.2":"Versione non disponibile",rc==0&&info[1]!=0?Info:Miss);
 }
 void Boot(){
  uint n=0,rc=Tbsi_Get_TCG_Log_Ex(2,null,ref n);
  if(n<32||n>16777216){Add("Registro TCG","Non disponibile · TBS 0x"+rc.ToString("X8"),Miss);return;}
  byte[] bytes=new byte[n];rc=Tbsi_Get_TCG_Log_Ex(2,bytes,ref n);
  if(rc!=0){Add("Registro TCG","TBS 0x"+rc.ToString("X8"),Miss);return;}
  ParseBoot(bytes,(int)n);
 }
 public void ParseBoot(byte[] bytes,int n){
  using(var b=new BinaryReader(new MemoryStream(bytes,0,n,false))){
   var m=b.BaseStream;int events=0,efi=0,pcr7=0;bool agile=false,dma=false;
   var sizes=new Dictionary<int,int>();
   while(m.Position<n){
    if(n-m.Position<12)throw new InvalidDataException();
    uint p=b.ReadUInt32(),kind=b.ReadUInt32();
    if(agile){
     uint count=b.ReadUInt32();if(count>64||count==0)throw new InvalidDataException();
     for(int i=0;i<count;i++){int id=b.ReadUInt16();if(!sizes.ContainsKey(id))throw new InvalidDataException();m.Position+=sizes[id];}
    }else m.Position+=20;
    uint len=b.ReadUInt32();if(len>n-m.Position)throw new InvalidDataException();
    var value=b.ReadBytes((int)len);
    if(events==0&&kind==3&&len>=29&&Encoding.ASCII.GetString(value,0,15)=="Spec ID Event03"){
     agile=true;uint alg=BitConverter.ToUInt32(value,24);
     if(alg>64||28+4*alg>len)throw new InvalidDataException();
     for(int j=0;j<alg;j++)sizes.Add(BitConverter.ToUInt16(value,28+4*j),BitConverter.ToUInt16(value,30+4*j));
    }
    if(kind==0x80000004||kind==0x80000005)efi++;
    if(p==7){pcr7++;if(kind==0x80000007&&Encoding.ASCII.GetString(value).TrimEnd('\0')=="DMA Protection Disabled")dma=true;}
    events++;
   }
   if(events==0)throw new InvalidDataException();
   Add("Measured Boot",events+" eventi · "+efi+" driver EFI · "+pcr7+" record PCR7. Registro locale senza attestazione.");
   Add("PCR7 · DMA",dma?"Il firmware ha registrato DMA Protection Disabled":"Nessun marcatore di disattivazione trovato. Stato effettivo non deducibile.",dma?Check:Info);
  }
 }
 void Guard(){
  using(var s=new ManagementObjectSearcher(@"root\Microsoft\Windows\DeviceGuard","SELECT SecurityServicesRunning,VirtualizationBasedSecurityStatus,AvailableSecurityProperties FROM Win32_DeviceGuard"))
  using(var list=s.Get()){
   if(list.Count==0)throw new InvalidDataException();
   foreach(ManagementObject x in list){
    var a=x["SecurityServicesRunning"] as uint[];var b=x["AvailableSecurityProperties"] as uint[];
    Add("Integrità memoria",a==null?"Stato sconosciuto":a.Contains(2u)?"HVCI in esecuzione":"HVCI non in esecuzione",a==null?Miss:Info);
    Add("VBS",Convert.ToString(x["VirtualizationBasedSecurityStatus"])=="2"?"In esecuzione":"Non confermata in esecuzione");
    Add("Protezione DMA hardware",b!=null&&b.Contains(3u)?"Disponibile · attivazione non verificata":"Disponibilità non confermata",b==null?Miss:Info);
   }
  }
 }
 [StructLayout(LayoutKind.Sequential)]struct Dev{public int size;public Guid guid;public int inst;public IntPtr reserved;}
 [DllImport("setupapi",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr SetupDiGetClassDevs(IntPtr c,string bus,IntPtr h,uint flags);
 [DllImport("setupapi",SetLastError=true)]static extern bool SetupDiEnumDeviceInfo(IntPtr h,int j,ref Dev d);
 [DllImport("setupapi",CharSet=CharSet.Unicode)]static extern bool SetupDiGetDeviceRegistryProperty(IntPtr h,ref Dev d,int p,out int t,[Out]byte[] b,int n,out int req);
 [DllImport("setupapi")]static extern bool SetupDiDestroyDeviceInfoList(IntPtr h);
 [DllImport("cfgmgr32")]static extern int CM_Get_DevNode_Status(out uint s,out uint problem,int inst,uint flags);
 static string Prop(IntPtr h,Dev d,int key){
  int t,n;var b=new byte[8192];
  return SetupDiGetDeviceRegistryProperty(h,ref d,key,out t,b,b.Length,out n)?Encoding.Unicode.GetString(b,0,n).Split('\0')[0]:"";
 }
 void Devices(string bus){
  var h=SetupDiGetClassDevs(IntPtr.Zero,bus=="MOUSE"||bus=="TPM"?null:bus,IntPtr.Zero,6);
  if(h==new IntPtr(-1))throw new System.ComponentModel.Win32Exception();
  int seen=0;
  try{
   Dev d=new Dev{size=Marshal.SizeOf(typeof(Dev))};
   for(int j=0;;j++){
    Stop.ThrowIfCancellationRequested();
    if(!SetupDiEnumDeviceInfo(h,j,ref d)){if(Marshal.GetLastWin32Error()!=259)throw new System.ComponentModel.Win32Exception();break;}
    if(bus=="MOUSE"&&d.guid!=new Guid("4d36e96f-e325-11ce-bfc1-08002be10318"))continue;
    if(bus=="TPM"&&!System.Text.RegularExpressions.Regex.IsMatch(Prop(h,d,1),@"(?i)MSFT0101|PNP0C31"))continue;
    string name=Prop(h,d,12);if(name=="")name=Prop(h,d,0);
    uint status,problem;bool ok=CM_Get_DevNode_Status(out status,out problem,d.inst,0)==0;
    var id=Prop(h,d,1);var service=Prop(h,d,4);string location=Prop(h,d,13);
    Add((bus=="TPM"?"TPM · dispositivo PnP":bus)+" · "+name,String.Join(" · ",new[]{id,location,service,ok?(problem==0?"Nessun problema PnP":"Codice PnP "+problem):"Stato PnP assente"}.Where(z=>z!="")),!ok?Miss:problem==0?Info:Check);
    seen++;
   }
  }finally{SetupDiDestroyDeviceInfoList(h);}
  Add("Inventario "+bus,seen+(seen==1?" dispositivo presente":" dispositivi presenti"),seen==0?Miss:Info);
 }
 void Dma(){
  int total=0,known=0;
  using(var s=new ManagementObjectSearcher(@"root\cimv2",@"SELECT * FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'PCI\\%' AND Present=True"))
  using(var results=s.Get()){
   foreach(ManagementObject d in results){
    Stop.ThrowIfCancellationRequested();total++;
    try{
    using(var args=d.GetMethodParameters("GetDeviceProperties")){
     args["devicePropertyKeys"]=new[]{"DEVPKEY_Device_DmaRemappingPolicy"};
     using(var result=d.InvokeMethod("GetDeviceProperties",args,null)){
      var props=result["deviceProperties"] as ManagementBaseObject[];
      if(props==null||props.Length==0||props[0].Properties["Data"]==null)continue;
      string v=Convert.ToString(props[0]["Data"]);if(v!="0"&&v!="1"&&v!="2")continue;
      Policy(Convert.ToString(d["PNPDeviceID"]),Convert.ToString(d["Name"]),v,Convert.ToString(d["ConfigManagerErrorCode"]));known++;
     }
    }
    }catch(ManagementException){}catch(UnauthorizedAccessException){}catch(System.Runtime.InteropServices.COMException){}
   }
  }
  Add("Criteri DMA",known+" proprietà leggibili su "+total+" dispositivi WMI · capacità dichiarata, non attività DMA.",known==0||known<total?Miss:Info);
 }
}
