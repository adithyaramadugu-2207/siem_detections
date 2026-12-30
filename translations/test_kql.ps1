$ErrorActionPreference = 'Stop'
$archive = 'https://api.nuget.org/v3-flatcontainer/microsoft.azure.kusto.language/12.4.1/microsoft.azure.kusto.language.12.4.1.nupkg'
$expected = '154C176AC9C1C4AE9CF0BC53B74354C9D35798FF587F81FE6E0005028A0A1961'
$dir = Join-Path ([IO.Path]::GetTempPath()) ('kusto-' + [guid]::NewGuid())
[void](New-Item -ItemType Directory -Path $dir)
$zip = Join-Path $dir 'language.zip'
Invoke-WebRequest -Uri $archive -OutFile $zip
if ((Get-FileHash $zip).Hash -ne $expected) { throw 'Unexpected Kusto package digest' }
Expand-Archive -LiteralPath $zip -DestinationPath $dir
Add-Type -Path (Join-Path $dir 'lib/net6.0/Kusto.Language.dll')

# Minimal table contracts for the fields used by the generated KQL.
$common = 'Timestamp:datetime, DeviceId:string, DeviceName:string, ReportId:long, ActionType:string, InitiatingProcessAccountName:string, InitiatingProcessAccountSid:string, InitiatingProcessFolderPath:string, InitiatingProcessFileName:string, InitiatingProcessCommandLine:string'
$tables = @{
    DeviceProcessEvents = "$common, AccountSid:string, AccountName:string, ProcessCommandLine:string, FolderPath:string, FileName:string"
    DeviceFileEvents = "$common, PreviousFolderPath:string, PreviousFileName:string, FolderPath:string, FileName:string"
    DeviceNetworkEvents = "$common, RemoteIP:string, RemotePort:int"
    DeviceRegistryEvents = "$common, RegistryKey:string"
    DeviceEvents = "$common, FolderPath:string, FileName:string"
    DetectionEvents_CL = 'TimeGenerated:datetime, SourceKey:string, EventJson:string'
}
$failed = 0
$queries = Get-ChildItem -Path 'sentinel-kql','mde-kql','translations/native/sentinel-kql' -Filter '*.kql' -File -Recurse
foreach ($file in $queries) {
    $body = [IO.File]::ReadAllText($file.FullName)
    $prefix = ''
    foreach ($key in $tables.Keys) {
        if ($body.Contains($key)) {
            $prefix += "let $key = datatable($($tables[$key]))[]; "
        }
    }
    $code = [Kusto.Language.KustoCode]::ParseAndAnalyze($prefix + $body)
    foreach ($problem in $code.GetDiagnostics()) {
        if ($problem.Severity -eq 'Error') {
            if ($failed -lt 8) { Write-Output "$($file.Name) $($problem.Message)" }
            $failed++
        }
    }
}
if ($failed -or !$queries.Count) { throw "$failed KQL errors in $($queries.Count) queries" }
Write-Output "$($queries.Count) KQL queries passed Kusto syntax and table checks"
