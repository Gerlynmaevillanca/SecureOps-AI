<# SecureOps AI collector — Windows Server 2019 compatible (PS 5.1).
   Read-only audit. Never changes system state. Run as Administrator for full data.
   Usage: powershell -ExecutionPolicy Bypass -File Collect-SecureOpsAudit.ps1 -OutFile audit.json
#>
param([string]$OutFile = "audit.json", [int]$EventDays = 7)

$ErrorActionPreference = "Continue"

function Safe-Invoke([scriptblock]$sb) { try { & $sb } catch { $null } }

$hostname = $env:COMPUTERNAME
$os = Safe-Invoke { Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, LastBootUpTime, OSArchitecture }
$hotfixes = Safe-Invoke { Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 HotFixID, InstalledOn, Description }

# --- Event logs (Security logon activity) ---
$start = (Get-Date).AddDays(-$EventDays)
$events = @()
$ids = @(4624, 4625, 4634, 4647, 4720, 4732, 4740)
foreach ($id in $ids) {
    $logs = Safe-Invoke { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$start} -MaxEvents 500 -ErrorAction SilentlyContinue }
    foreach ($e in $logs) {
        $x = [xml]$e.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        $events += [pscustomobject]@{
            event_id   = $id
            time       = $e.TimeCreated.ToString("o")
            account    = if ($d['TargetUserName']) { $d['TargetUserName'] } elseif ($d['TargetAccountName']) { $d['TargetAccountName'] } else { "" }
            source_ip  = if ($d['IpAddress']) { $d['IpAddress'] } else { "" }
            logon_type = if ($d['LogonType']) { $d['LogonType'] } else { "" }
        }
    }
}

# --- Firewall (Defender) ---
$fw = Safe-Invoke { Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction }
if (-not $fw) { $fw = @() }

# --- Password / lockout policy ---
$netAccounts = Safe-Invoke { net accounts } 
$passwd = @{ raw = ($netAccounts -join "`n") }

# --- Local users + privileged groups ---
$users = Safe-Invoke { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires }
$groups = @()
foreach ($g in @("Administrators", "Remote Desktop Users")) {
    $m = Safe-Invoke { Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass, PrincipalSource }
    if ($m) { $groups += [pscustomobject]@{ group = $g; members = @($m | ForEach-Object { $_.Name }) } }
}

$audit = [ordered]@{
    hostname       = $hostname
    collected_at   = (Get-Date).ToString("o")
    os             = $os
    hotfixes       = $hotfixes
    firewall       = $fw
    password_policy= $passwd
    users          = $users
    groups         = $groups
    events         = $events
}

$json = $audit | ConvertTo-Json -Depth 6
# UTF-8 without BOM for Python compatibility (PS 5.1 Out-File writes BOM by default)
[IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding $false))
Write-Host "SecureOps audit written to $OutFile ($($events.Count) events)"
