using System;
using System.IO;
using System.Linq;
using System.Net;
using System.IO.Compression;
using System.Text;
using System.Web.Script.Serialization;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

static class Api {
 public static JavaScriptSerializer Json(){return new JavaScriptSerializer{MaxJsonLength=32000000,RecursionLimit=20};}
 public static string Address(string value){
  Uri uri;
  if(!Uri.TryCreate(value.Trim(),UriKind.Absolute,out uri)||uri.Scheme!="https"||uri.AbsolutePath!="/"||uri.Query!=""||uri.Fragment!=""||uri.UserInfo!="")throw new InvalidDataException("HTTPS");
  return uri.GetLeftPart(UriPartial.Authority);
 }
 public static string Endpoint="";
 public static Task<Map> Call(string url,string token,object data){
  throw new NotSupportedException("VEYRA WIP · Offline");
 }
 public static string S(this Map m,string key){return m!=null&&m.ContainsKey(key)?Convert.ToString(m[key]):"";}
 public static IEnumerable<Map> Rows(this Map m,string key){return ((System.Collections.IEnumerable)m[key]).Cast<Map>();}
 public static string Error(Exception e){
  var we=e as WebException;var res=we==null?null:we.Response as HttpWebResponse;
  int status=res==null?0:(int)res.StatusCode;if(res!=null)res.Close();
  return L.T(status==401?"Accesso o invito scaduto. Verifica le credenziali.":status==403?"Operazione non autorizzata":status==404?"Report non disponibile":status==429?"Attendi un minuto e riprova":status==409?"Dati già registrati":status==413?"Report troppo grande":status==400?"Verifica i dati inseriti":we!=null?"Connessione non riuscita. Verifica rete e HTTPS.":"Verifica i dati inseriti");
 }
 public static object Report(Session s,int rev){
  return new {schema=2,scanner="WIP",hardware=Engine.HardwareRows(s),volumes=s.Volumes,rev,db=Db.Snapshot,os=s.OS,start=s.Start,end=s.End,
   items=s.Filters.Output(s).Select(x=>new {area=x.Area,state=x.Area=="Automatico"?x.State:Engine.Check,name=x.Area=="Automatico"?x.Name:x.Name.Split('\\','/').Last(),detail=x.Area=="Server"&&x.Link!=null?x.Detail.Split(' ')[0]:x.Detail,hash=x.Hash,rule=x.Rule??"",local=x.Match=="LOCAL",context=String.Join(" · ",new[]{x.Reference,x.Link,x.MetadataIncomplete?"Metadati non leggibili":null,x.MissingFile?"File non letto":null,x.Allowed?"Eccezione locale":null}.Where(z=>z!=null))}).ToArray()};
 }
}
