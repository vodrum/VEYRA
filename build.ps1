$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$required=@("Context314.txt","DriverAdvisory.txt","FpgaModels.txt","Community.txt","Extra.yar","FeedSources.txt","Indicators.txt","FiveM.yar")
$checks=Get-Content -LiteralPath DataChecksums.txt
if($checks.Count -ne $required.Count){throw 'Missing database manifest entry'}
foreach($entry in $required){
 $expected=(Get-FileHash -LiteralPath $entry).Hash+"  "+$entry
 if($expected -cnotin $checks){throw "Database checksum mismatch for $entry"}
}
$fw="$env:windir\Microsoft.NET\Framework64\v4.0.30319"
$config='/define:LOCAL'
$opt='/optimize+'
$out='VEYRA.exe'
$main='App'
if(!(Test-Path yr.exe)){throw 'yr.exe'}
$resources=@()
 if($main -eq 'App' -and (Test-Path yr.exe)){
  if((Get-FileHash yr.exe).Hash -ne '0BCBC58048BEF61B7A6A37602D68FDF2D23780BC1CF35ABC25AAA3E4678979EC'){throw 'YARA-X SHA256'}
  $resources=@('/resource:yr.exe','/resource:LICENSE-YARA-X.txt')
 }
 if($main -eq 'App'){
  $resources+='/win32manifest:Scanner.manifest'
   [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'LocalRules.generated'),([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'FiveM.yar')) + [Environment]::NewLine + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Extra.yar'))))
   $resources+=@('/resource:LocalRules.generated,FiveM.yar')

 }
 $resources+=@('/resource:DriverAdvisory.txt','/resource:FpgaModels.txt','/resource:FeedSources.txt','/resource:Community.txt')

 & "$fw\csc.exe" @resources /main:$main "/out:$out" /resource:Context314.txt /resource:UI.txt /r:System.Security.dll /r:"$fw\WPF\ReachFramework.dll" /r:"$fw\WPF\System.Printing.dll" /nologo $config /codepage:65001  $opt /target:winexe /platform:x64  /resource:Languages.txt /resource:App.xaml /resource:Indicators.txt /resource:NOTICE.txt /resource:LICENSE-LOLDrivers.txt /r:"$fw\WPF\PresentationFramework.dll" /r:"$fw\WPF\PresentationCore.dll" /r:"$fw\WPF\WindowsBase.dll" /r:System.Windows.Forms.dll /r:System.Xaml.dll /r:System.Web.Extensions.dll /r:System.Management.dll /r:System.ServiceProcess.dll /r:System.IO.Compression.dll Correlations.cs Execution.cs SlotHistory.cs Archive.cs LinkWatch.cs Live.cs Firmware.cs PublicData.cs PciComparison.cs History.cs Analysis.cs Hardware.cs Local.cs Brand.cs Signals.cs Topology.cs Automatic.cs DiskScan.cs Filter.cs Api.cs Compact.cs Digest.cs Cloud.cs ReaderKey.cs Reader.cs App.cs Scan.cs Windows.cs Catalog.cs Language.cs SessionView.cs Database.cs FiveM.cs Review.cs Echoes.cs
if($LASTEXITCODE){exit $LASTEXITCODE}
