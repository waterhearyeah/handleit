<#
  handleit: turn on the Windows logging that handleit's Wazuh rules need, on THIS PC.
  Run once in PowerShell as Administrator, on each Windows PC that has the Wazuh agent:

      powershell -ExecutionPolicy Bypass -File .\setup-windows-agent.ps1

  If the agent has no manager address yet, add: -ManagerAddress <IP of the Docker PC>
  Safe to run again: it skips what is already done.

  1. Backs up the agent's ossec.conf.
  2. Checks the agent knows where the manager is.
  3. Turns on Windows logging: new processes with command line (rule 100361),
     PowerShell script blocks (100350) and scheduled tasks (100340).
  4. Adds the Defender, PowerShell and (if installed) Sysmon logs to the agent.
  5. Restarts the agent. If it will not start, puts the backup back.
#>
param([ValidatePattern('^[A-Za-z0-9.:-]+$')][string]$ManagerAddress)

$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this in PowerShell as Administrator.' }
if (-not (Test-Path $conf)) { throw "Wazuh agent config not found: $conf" }

# 1. Backup
$backup = "$conf.handleit-backup-$(Get-Date -Format yyyyMMdd-HHmmss)"
Copy-Item $conf $backup
Write-Host "1. Backed up ossec.conf to $backup"
$xml = [IO.File]::ReadAllText($conf)
$before = $xml

# 2. Manager address
if ($ManagerAddress) {
    $xml = ([regex]'<address>[^<]*</address>').Replace($xml, "<address>$ManagerAddress</address>", 1)
}
$address = [regex]::Match($xml, '<address>\s*([^<]*?)\s*</address>').Groups[1].Value
if (-not $address) { throw 'The agent has no manager address. Run again with -ManagerAddress <IP of the PC running Docker>.' }
Write-Host "2. Agent sends to manager: $address"

# 3. Windows logging (subcategory GUIDs work on any Windows language)
$processCreation, $otherObjectAccess = '{0CCE922B-69AE-11D9-BED3-505054503030}', '{0CCE9227-69AE-11D9-BED3-505054503030}'
foreach ($subcategory in $processCreation, $otherObjectAccess) {  # events 4688 and 4698
    auditpol /set /subcategory:$subcategory /success:enable | Out-Null
    if ($LASTEXITCODE) { throw "auditpol failed for $subcategory." }
}
function Set-RegistryOn([string]$key, [string]$name) {
    if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
    Set-ItemProperty $key -Name $name -Value 1 -Type DWord
}
Set-RegistryOn 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
Set-RegistryOn 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
Write-Host '3. Windows logging on: process creation + command line, PowerShell script blocks, scheduled tasks'

# 4. Extra logs for the agent to read
$channels = @('Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-PowerShell/Operational')
if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
    $channels += 'Microsoft-Windows-Sysmon/Operational'
} else {
    Write-Host '   Sysmon is not installed: skipped (process auditing above covers the same attack).'
}
$new = @($channels | Where-Object { $xml -notmatch "<location>\s*$([regex]::Escape($_))\s*</location>" })
if ($new) {
    $blocks = $new | ForEach-Object {
        "  <localfile>`r`n    <location>$_</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n"
    }
    $at = $xml.LastIndexOf('</ossec_config>')
    $xml = $xml.Insert($at, "  <!-- added by handleit setup-windows-agent.ps1 -->`r`n" + ($blocks -join ''))
}
Write-Host "4. Logs added to the agent: $(if ($new) { $new -join ', ' } else { 'none, all there already' })"

# 5. Save and restart the agent
if ($xml -ne $before) { [IO.File]::WriteAllText($conf, $xml) }  # UTF-8 without BOM, like the original
Restart-Service WazuhSvc
Start-Sleep 5
if ((Get-Service WazuhSvc).Status -ne 'Running') {
    Copy-Item $backup $conf -Force
    Restart-Service WazuhSvc
    throw 'The agent did not start with the new config, so the backup was put back.'
}
Write-Host '5. Wazuh agent restarted and running. Done.'
