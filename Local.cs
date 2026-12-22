using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Map=System.Collections.Generic.Dictionary<string,object>;

partial class App {
#if LOCAL
 static readonly bool Offline=true;
#else
 static readonly bool Offline=false;
#endif
 void LocalStart(){
  B("again").Click+=delegate{finished=null;Choose();};
  elapsed.Tick+=delegate{Text("clock",watch.Elapsed.ToString(@"hh\:mm\:ss"));};
  B("start").Click+=delegate{
   if(cancel!=null){cancel.Cancel();return;}
   if(finished!=null){new Reader(finished).Open(w);return;}
   watch.Restart();elapsed.Start();Run();
  };
 }
 private const string Motivation = "Un pÃ² per noia, un pÃ² perchÃ¨ serve";
 internal static Map LocalReport(Session session){
  var meta=Api.Json().Deserialize<Map>(Api.Json().Serialize(Api.Report(session,0)));
  meta.Remove("hardware");meta.Remove("volumes");
  var items=meta.Rows("items").ToArray();meta.Remove("items");
  foreach(var x in items){
   string area=x.S("area"),rule=x.S("rule"),match=Db.Lookup(x.S("hash"));
   bool coverage=area=="Automatico",signature=area=="YARA-X",known=match!=null&&match!="LOCAL";
   bool display=area.Contains("Monitor")||area.Contains("Display")||x.S("name").Contains("monitor");
   bool hardware=display||area=="PCIe"||area=="PnP"||x.S("name").Contains("DMA");
   x["level"]=coverage?(x.S("state")==Engine.Miss||x.S("state")=="Saltato"?"INCOMPLETE":"INFORMATIONAL"):known&&!Db.Community(match)&&match!="FM32"?"SUSPICIOUS":"UNVERIFIED";
   x["confidence"]=coverage?"—":known?"SHA-256":signature?"YARA-X":T("Da verificare");
   x["source"]=match!=null?Db.Source(match)+" · "+Db.Label(match):signature?(x.S("detail").Contains("_Static")?"YARA-X · D3compiler / FiveM":"YARA-X · FiveM"):rule!=""?rule:"Windows · "+area;
   x["criterion"]=match!=null?T("Impronta presente nel database.")+" "+match:rule!=""?rule+" · "+T("Indizio nominale, identità non verificata"):signature?T("Intestazione MZ, testo FiveM e stringhe della regola nello stesso file."):"";
   x["alternative"]=T(coverage?"Conteggi del controllo, senza nomi dei file esclusi.":match=="DRV"?"Un campione su disco può appartenere a un archivio di ricerca.":signature?"Le stringhe rilevate possono comparire anche in strumenti di analisi.":display?"Dock, adattatori o cambi di porta possono creare più istanze dello stesso monitor.":hardware?"Un dispositivo legittimo o una reinstallazione possono produrre questi eventi.":rule!=""?"Indizio nominale, identità non verificata":"La presenza di un file o di un evento non dimostra l’uso di cheat.");
   if(!coverage&&match==null&&rule==""&&!signature){
    x["criterion"]=T(display?"Windows conserva lo storico delle configurazioni dei monitor.":area=="PnP"?"L’evento 411 segnala un problema di avvio della periferica.":area=="PCIe"?"Stato PCI e proprietà del driver riportati da Windows.":area=="Kernel"?"Controllo dei driver e degli eventi di integrità di Windows.":area=="EFI"?"Controllo di avvio, TPM e firmware tramite Windows.":"Riscontro tecnico da verificare.");
   }
   x["next"]=coverage?"":T(hardware?"Verifica periferiche collegate, cambi di porta e orari degli eventi.":"Controlla origine, firma del produttore e riscontri indipendenti prima di decidere.");
  }
  var readings=Engine.HardwareRows(session);
  foreach(var x in items.Where(x=>x.S("name")=="Copertura · Monitor"&&readings.Any(r=>r.S("name")=="SetupAPI / DisplayConfig"))){
   x["level"]="INCOMPLETE";x["alternative"]=T("Percorso video attivo senza monitor presente in SetupAPI. Le due fonti non coincidono.");
  }
  Analysis.Enrich(items,session);
  History.Explain(items,session);
  foreach(var row in items){
   if(row.S("rule").StartsWith("FM-")&&row.S("rule")!="FM-EULEN"&&row.S("rule")!="FM-GHOST"&&!Engine.ExecutionArea(row.S("area")))row["source"]="VEYRA · FiveM · "+row.S("rule");
   if(Engine.ExecutionArea(row.S("area")))Engine.ExecutionExplain(row);
   if(row.S("rule")=="PCI-HISTORY-01")Engine.SlotExplain(row);
   Engine.ExplainLinks(row);
   if(row.S("name")=="ZIP · SHA-256")Engine.ArchiveExplain(row);
   if(row.S("name")=="Copertura · Archivio")row["criterion"]=String.Join(" · ",session.Items.Where(v=>v.Area=="Archivio").Select(v=>v.Detail));
  }
  foreach(var x in items.Where(row=>row.S("area")=="FPGA"))Engine.FirmwareExplain(x);
  return new Map{{"volumes",session.Volumes},{"hardware",readings},{"meta",meta},{"items",items},{"code","VEYRA-"+Guid.NewGuid().ToString("N").Substring(0,12).ToUpperInvariant()},{"notes",new Map[0]}};
 }
}
