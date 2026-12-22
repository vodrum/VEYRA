using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Map=System.Collections.Generic.Dictionary<string,object>;

partial class Reader {
 static string Fingerprint(byte[] bytes){
  using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
 }
 static string KeyId(string endpoint,string tenant,string user){
  return "VEYRA.Reader."+Fingerprint(Encoding.UTF8.GetBytes(endpoint+"\n"+tenant+"\n"+user));
 }
 static CngKey OpenKey(string id,bool create){
  if(CngKey.Exists(id)||!create)return CngKey.Open(id);
  var p=new CngKeyCreationParameters{ExportPolicy=CngExportPolicies.None,KeyUsage=CngKeyUsages.Signing};
  p.Parameters.Add(new CngProperty("Length",BitConverter.GetBytes(3072),CngPropertyOptions.None));
  return CngKey.Create(CngAlgorithm.Rsa,id,p);
 }
 static string Identify(string id){
  using(var k=OpenKey(id,true))using(var rsa=new RSACng(k))return Fingerprint(rsa.ExportParameters(false).Modulus);
 }
 static object SignRequest(string id,string session,string action,string body){
  using(var k=OpenKey(id,false))using(var rsa=new RSACng(k)){
   long time=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
   string nonce=Guid.NewGuid().ToString("N");
   string msg=String.Join("\n","VEYRA-Reader-1",Fingerprint(Encoding.UTF8.GetBytes(session)),time.ToString(System.Globalization.CultureInfo.InvariantCulture),nonce,body);
   var sig=rsa.SignData(Encoding.UTF8.GetBytes(msg),HashAlgorithmName.SHA256,RSASignaturePadding.Pss);
   return new {action,body,time,nonce,modulus=Convert.ToBase64String(rsa.ExportParameters(false).Modulus),signature=Convert.ToBase64String(sig)};
  }
 }
 async Task<Map> Call(object data){
  string endpoint=url,session=token;
  string action=(string)data.GetType().GetProperty("action").GetValue(data,null);
  if(Array.IndexOf(new[]{"report","note","delete","history","list","access"},action)>=0){
   var id=KeyId(endpoint,org,name);
   var body=Api.Json().Serialize(data);
   data=await Task.Run(()=>SignRequest(id,session,action,body));
  }
  var result=await Api.Call(endpoint,session,data);
  if(session!=token)throw new OperationCanceledException();
  return result;
 }
 void KeyPanel(){
  var card=Tile(page);
  Label(card,"Chiave Reader",18,White);
  Label(card,"Invia solo l’impronta al gestore del server per l’approvazione.");
  var row=Row(card);var fp=Field(row,"","",530);fp.IsReadOnly=true;
  Btn(row,"Impronta",async()=>{
   var id=KeyId(url,org,name);
   fp.Text=await Task.Run(()=>Identify(id));
  });
  Go(row,"Copia",()=>{if(fp.Text!="")System.Windows.Clipboard.SetText(fp.Text);});
  Btn(card,"Verifica chiave",async()=>{await Call(new {action="access"});status.Text=T("Chiave attiva");});
 }

}

