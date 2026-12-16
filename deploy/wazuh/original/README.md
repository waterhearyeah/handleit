# Wazuh detection rules for the host slot

Custom Wazuh rules and agent log-channel additions for the Windows machine(s)
monitored by handleit. Out of the box, Wazuh is tuned for enterprise networks:
most of its "attack" rules sit at **level ~10 (medium on handleit)**, and the
host-level detections that catch a targeted attack **do not ship enabled**.
This bundle closes those gaps so real home-network attacks surface as
**high (level >= 12)** instead of being missed or under-rated — i.e. it
**reduces false negatives**.

Severity on handleit comes only from the Wazuh rule level
(`backend/app/severity.py`): `level <= 6` low, `7-11` medium, `>= 12` high.

## Files

| File | Goes on | Purpose |
|---|---|---|
| `agent-additions.conf` | each Windows **agent** | extra `<localfile>` channels (Defender, PowerShell, Sysmon) |
| `local_rules.xml`      | the Wazuh **manager** | the custom detection rules |

## What it detects

| Rule | Detects | Level | Severity | Data source | Extra setup? |
|---|---|---|---|---|---|
| 100300 | **Brute-force success** (4625 burst -> 4624 success, same IP) | 12 | High | Security | none |
| 100310 | **Security log cleared** (1102) | 13 | High | Security | none |
| 100320 | **New service installed** (7045) | 12 | High | System | none |
| 100330 | New local user account (4720) | 10 | Medium | Security | none |
| 100331 | **Added to privileged group** (4732/4728) | 12 | High | Security | none |
| 100340 | Scheduled task created (4698) | 10 | Medium | Security | audit policy* |
| 100350 | **Suspicious PowerShell** (4104) | 12 | High | PowerShell/Operational | channel + logging |
| 100360 | **Service spawned a shell** via Sysmon — *CVE-2023-27350* | 12 | High | Sysmon/Operational | Sysmon |
| 100361 | Same, via Windows 4688 | 12 | High | Security | audit policy* |
| 100370 | **Defender disabled/tampered** (5001) | 12 | High | Defender/Operational | channel |
| *(built-in 62123)* | **Defender malware detected** (1116) | 12 | High | Defender/Operational | channel only |

`*` see "Turn on the telemetry" below.

## Apply

**1. Agent** — add the blocks from `agent-additions.conf` to the agent's
`ossec.conf` (`C:\Program Files (x86)\ossec-agent\ossec.conf`), add only the
channels you want, then (PowerShell, as Administrator):

```powershell
Restart-Service -Name WazuhSvc
```

> In the config you shared, `<server><address>` was **blank** — set it to your
> manager's IP first, or the agent sends nothing.

**2. Manager** — append the contents of `local_rules.xml` into
`/var/ossec/etc/rules/local_rules.xml`, then:

```
sudo systemctl restart wazuh-manager
```

**3. Verify every rule with `wazuh-logtest`** (this is the real test, not the
comments in the XML — field names and built-in rule IDs can shift by version):

```
sudo /var/ossec/bin/wazuh-logtest
```

Paste a captured raw event (copy one from an `ssl`/archives log or Event
Viewer XML). logtest prints the rule it matched and the level. If a rule does
not fire, logtest shows which fields *were* decoded — adjust the
`win.eventdata.*` name to match, or `<if_sid>` off the built-in rule it lists.

## Turn on the telemetry (so the events actually exist)

Several rules need Windows to *generate* the event first. Run as Administrator.

**Process visibility (rules 100361 / 100360)** — pick one:
- *Sysmon (recommended):* install Sysmon with a known config, e.g.
  SwiftOnSecurity's `sysmonconfig-export.xml`, then add the Sysmon channel
  (block 3 in `agent-additions.conf`). Gives rule 100360 plus far more.
- *Native 4688:* no install, but enable auditing + command line:
  ```powershell
  auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
  reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
  ```

**PowerShell visibility (rule 100350)**:
```powershell
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```
then add the PowerShell channel (block 2).

**Scheduled-task visibility (rule 100340)** — on a workstation:
```powershell
auditpol /set /subcategory:"Other Object Access Events" /success:enable
```

**Brute-force demo (rule 100300)** — enable RDP on the VM and reach it from
Kali. Logon failure/success auditing is on by default in Windows 10/11.

## Why these rules — the false-negative story

Each rule closes a gap where default Wazuh would stay quiet (or only whisper)
during a real attack:

- **Brute-force success (100300).** Default Wazuh flags the *failures*
  (rule 60204, ~level 10 = medium) but does not reliably correlate a *success*
  from the same attacker — so the actual break-in is missed. This rule makes
  the break-in the high alert, which is the correct severity.
- **Log cleared / new service / privileged-group add (100310/100320/100331).**
  The post-exploitation moves — anti-forensics, SYSTEM via a service (PsExec,
  Meterpreter), and privilege escalation — that turn a foothold into a full
  compromise. Built-in rules exist but often at medium; here they are high.
- **Suspicious PowerShell (100350).** Modern attacks are *fileless* — they run
  in memory and touch no file, so FIM (syscheck) never sees them. Script-block
  logging + this rule is the main way to catch them on a home host.
- **Service-spawns-shell (100360/100361).** The direct signature of
  CVE-2023-27350 and web-shell RCE. Nothing in the default ruleset flags a
  print/app server launching a command shell.
- **Defender tamper (100370).** Attackers disable AV before dropping a payload;
  this catches the evasion step even when the payload itself is unknown.

## Tuning (keep false positives down)

If one of these gets noisy on your network, **do not edit the rule** — add a
child rule in `local_rules.xml` that matches the benign case and sets
`level="0"`:

```xml
<rule id="100900" level="0">
  <if_sid>100340</if_sid>
  <field name="win.eventdata.taskName" type="pcre2">(?i)\\Microsoft\\Windows\\</field>
  <description>Benign built-in scheduled task (home lab)</description>
</rule>
```

handleit also damps alert fatigue at the dashboard: a reviewed/hidden rule
pattern stays hidden until it spikes or a new **level 12+** alert arrives
(`backend/README.md`, "Reviewing alerts") — so tuning Wazuh down and the
dashboard's review flow work together, and a genuine high is never suppressed.
