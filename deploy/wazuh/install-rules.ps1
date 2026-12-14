<#
  handleit: test, then install, the Wazuh rules into the Wazuh manager container.
  Run in PowerShell, on the PC where Docker runs:

      .\install-rules.ps1              test, ask you, then install
      .\install-rules.ps1 -TestOnly    only test (changes nothing)
      .\install-rules.ps1 -Uninstall   remove the rules again

  1. TEST: starts a throwaway Wazuh manager from the same image as yours (no network),
     loads handleit_rules.xml there and sends it the sample attacks in rule-tests.py.
     Your real manager is not touched by this step.
  2. INSTALL (only if every test passed, and only after you answer y): copies the rules
     into your manager as /var/ossec/etc/rules/handleit_rules.xml (your own
     local_rules.xml is left alone), checks the config, then restarts the Wazuh
     services inside the container. The container itself keeps running.
     If the manager rejects the file, the file is removed again.
#>
param(
    [string]$Container = 'wazuh-wazuh.manager-1',
    [switch]$TestOnly,
    [switch]$Uninstall,
    [switch]$Yes
)

$rules = Join-Path $PSScriptRoot 'handleit_rules.xml'
$tests = Join-Path $PSScriptRoot 'rule-tests.py'
$target = '/var/ossec/etc/rules/handleit_rules.xml'

function Invoke-Docker {
    docker @args
    if ($LASTEXITCODE) { throw "This failed: docker $($args -join ' ')" }
}

function Wait-Manager([string]$name) {
    foreach ($i in 1..60) {
        if ((docker exec $name /var/ossec/bin/wazuh-control status 2>$null) -match 'wazuh-analysisd is running') {
            Start-Sleep 5  # let it finish loading
            return
        }
        Start-Sleep 2
    }
    throw "Wazuh did not start in $name."
}

function Restart-Manager([string]$name) {
    docker exec $name /var/ossec/bin/wazuh-control restart *> $null
    if ($LASTEXITCODE) { throw "Could not restart Wazuh in $name." }
    Wait-Manager $name
}

$image = docker inspect -f '{{.Config.Image}}' $Container
if ($LASTEXITCODE) { throw "No container called $Container. Is Wazuh running? Check with: docker ps" }

if ($Uninstall) {
    Invoke-Docker exec $Container rm -f $target
    Restart-Manager $Container
    Write-Host "Removed the handleit rules from $Container."
    return
}

# 1. Test in a throwaway manager
$test = "handleit-ruletest-$PID"
Write-Host "1. Testing the rules in a throwaway manager ($image, no network). About a minute..."
Invoke-Docker run -d --rm --network none --name $test $image | Out-Null
try {
    Wait-Manager $test
    Invoke-Docker cp $rules "${test}:$target"
    Invoke-Docker cp $tests "${test}:/tmp/rule-tests.py"
    Invoke-Docker exec $test chown wazuh:wazuh $target
    Restart-Manager $test
    docker exec -e HANDLEIT_THROWAWAY=1 $test /var/ossec/framework/python/bin/python3 /tmp/rule-tests.py
    $passed = $LASTEXITCODE -eq 0
}
finally {
    docker rm -f $test | Out-Null
}
if (-not $passed) { throw 'Some tests failed, so nothing was installed.' }
if ($TestOnly) { Write-Host 'Test only: nothing was installed.'; return }

# 2. Install into the real manager
if (-not $Yes) {
    $answer = Read-Host "2. Install into $Container and restart its Wazuh services? (y/N)"
    if ($answer -ne 'y') { Write-Host 'Nothing was installed.'; return }
}
Invoke-Docker cp $rules "${Container}:$target"
Invoke-Docker exec $Container chown wazuh:wazuh $target
Invoke-Docker exec $Container chmod 660 $target
docker exec $Container /var/ossec/bin/wazuh-analysisd -t
if ($LASTEXITCODE) {
    docker exec $Container rm -f $target
    throw 'The manager rejected the rules, so they were removed again. Nothing else changed.'
}
Restart-Manager $Container
Write-Host "Done: the handleit rules are live in $Container."
