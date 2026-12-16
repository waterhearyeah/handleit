# Wazuh detection rules for handleit

Out of the box, Wazuh rates most attacks on a home PC as low or medium, and some it
does not flag at all. These rules make the real attack steps show up in handleit as
**high**. Severity comes only from the Wazuh rule level
(`backend/app/severity.py`): level 6 or below is low, 7 to 11 medium, 12 or above high.

## Files

| File | What it is |
|---|---|
| `setup-windows-agent.ps1` | Step 1: run on each Windows PC that has the Wazuh agent |
| `install-rules.ps1` | Step 2: run on the PC where Docker runs |
| `handleit_rules.xml` | The rules. `install-rules.ps1` puts them in the manager |
| `rule-tests.py` | 22 sample attacks that `install-rules.ps1` uses to test the rules |
| `original/` | Your first version, kept for reference. Safe to delete |

## Step 1: Windows PC (PowerShell **as Administrator**)

```powershell
cd C:\Users\hohs\Adegree\FYP\handleit\deploy\wazuh
powershell -ExecutionPolicy Bypass -File .\setup-windows-agent.ps1
```

This backs up the agent config, turns on the Windows logging the rules need, adds
the Defender and PowerShell logs to the agent, and restarts the agent. If the agent has
no manager address, it stops and tells you to add `-ManagerAddress <IP>`.

## Step 2: Docker PC (normal PowerShell)

```powershell
cd C:\Users\hohs\Adegree\FYP\handleit\deploy\wazuh
.\install-rules.ps1
```

1. It tests the rules in a throwaway manager first (about a minute). Your real one is
   not touched. You should see `22 of 22 tests passed.`
2. It asks `Install ... (y/N)`. Type `y`. It copies the rules in as
   `/var/ossec/etc/rules/handleit_rules.xml`, checks them, and restarts the Wazuh
   services inside the container. Your own `local_rules.xml` is left alone.

To only test, use `-TestOnly`. To remove the rules again, use `-Uninstall`.

## Step 3: check it works

On the Windows PC, run this harmless command. It only decodes the word "hi", but it
looks like an attack to rule 100350:

```powershell
powershell -NoProfile -Command "[Convert]::FromBase64String('aGk=')"
```

Within a minute a **high** "Suspicious PowerShell" alert appears in handleit for that
PC. Choose "Keep watching" on it, so it doesn't stay red.

## What it detects

| Rule | Attack step | Severity |
|---|---|---|
| 100300 | Brute force that **succeeded**: 8+ failed logons, then a logon from the same IP | High |
| 100310 | Security log cleared (hiding tracks) | High |
| 100320 | New Windows service (how PsExec and many payloads get full control) | High |
| 100330 | New local user account | Medium |
| 100331 | User added to Remote Desktop Users | High |
| 100340 | Scheduled task created (survives reboot) | Medium |
| 100350 | Suspicious PowerShell: encoded, downloading, AMSI bypass, Mimikatz | High |
| 100360 / 100361 | A server (PaperCut, web, database) started a shell: CVE-2023-27350 style | High |
| 100370 | Microsoft Defender protection turned off | High |

Already high in Wazuh by itself (tested too): added to Administrators (60154), a service
run from the Windows folder (92650), and Defender found malware (62123).

## Good to know

- **What changed from the first version.** It never fired, for two reasons. Rule 100300
  had `frequency="1"`, which Wazuh refuses, and that stops the manager loading *any*
  rule file. The other rules had no parent rule. Wazuh tries a parent's child rules in
  order and takes the first match, and its own rules always caught the events first.
  Each rule now hangs under the built-in rule the event really reaches.
  `rule-tests.py` proves it: the first version passes 0 of its 10 rules, this one all.
- **Sysmon is optional.** Rule 100361 already catches the PaperCut-style attack from
  Windows process auditing. If you install Sysmon later, run step 1 again and rule
  100360 starts working too.
- **Too noisy?** Don't edit a rule. Add a child rule with `level="0"` for the harmless
  case to `handleit_rules.xml`, then run step 2 again:

  ```xml
  <rule id="100900" level="0">
    <if_sid>100340</if_sid>
    <field name="win.eventdata.taskName" type="pcre2">(?i)\\Microsoft\\Windows\\</field>
    <description>Windows' own scheduled tasks</description>
  </rule>
  ```
