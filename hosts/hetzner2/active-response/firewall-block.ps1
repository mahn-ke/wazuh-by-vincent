# Wazuh active response: blocks an attacking IP in Windows Firewall for the timeout the manager sets.
#
# Never blocks: the address der.rechner.von.vincent.mahn.ke resolves to right now (home, DynDNS; for
# IPv6 its whole /64), loopback, private ranges, or this server's own addresses. If the home name
# doesn't resolve, nothing is blocked, so a DNS outage can't lock you out.
#
# Protocol (wazuh-execd): the first stdin line is the alert with command "add" or "delete". For "add",
# print a check_keys message naming the IP and read "continue" or "abort" back; without that message
# execd never schedules the "delete", and the block would stay forever.
$ErrorActionPreference = 'Stop'
$HomeHost = 'der.rechner.von.vincent.mahn.ke'
$RuleGroup = 'Wazuh active response'
$Log = Join-Path (Split-Path $PSScriptRoot -Parent) 'active-responses.log'

function Write-Log($message) {
    Add-Content -Path $Log -Value ("{0:yyyy/MM/dd HH:mm:ss} firewall-block: {1}" -f (Get-Date), $message)
}

function Get-RuleName($ip) { "Wazuh AR block $ip" }

# execd forgets its timeouts when the agent restarts; drop blocks whose expiry has passed
function Remove-ExpiredBlocks {
    $now = [DateTime]::UtcNow
    Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Description -match 'expires (\S+)' -and [DateTime]::Parse($Matches[1]).ToUniversalTime() -lt $now) {
            $_ | Remove-NetFirewallRule
            Write-Log "removed expired $($_.DisplayName)"
        }
    }
}

function Get-ExclusionReason([ipaddress]$address) {
    if ([ipaddress]::IsLoopback($address)) { return 'loopback' }
    $bytes = $address.GetAddressBytes()
    if ($address.AddressFamily -eq 'InterNetwork') {
        if ($bytes[0] -eq 10 -or ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
            ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or
            ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127)) { return 'private range' }
    } elseif ($address.IsIPv6LinkLocal -or $address.IsIPv6SiteLocal -or ($bytes[0] -band 0xfe) -eq 0xfc) {
        return 'private range'
    }
    if (Get-NetIPAddress | Where-Object { $_.IPAddress -eq $address.ToString() }) { return 'own address' }

    try {
        $homeAddresses = @(Resolve-DnsName -Name $HomeHost -DnsOnly -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { [ipaddress]$_.IPAddress })
    } catch { $homeAddresses = @() }
    if ($homeAddresses.Count -eq 0) { return "unresolvable $HomeHost (blocking nothing to be safe)" }
    foreach ($homeAddress in $homeAddresses) {
        if ($homeAddress.Equals($address)) { return "home ($HomeHost)" }
        if ($homeAddress.AddressFamily -eq 'InterNetworkV6' -and $address.AddressFamily -eq 'InterNetworkV6') {
            $h = $homeAddress.GetAddressBytes()
            if (-not (Compare-Object $h[0..7] $bytes[0..7])) { return "home /64 ($HomeHost)" }
        }
    }
    return $null
}

$stdin = [Console]::In
$message = $stdin.ReadLine() | ConvertFrom-Json
$command = $message.command
$alert = $message.parameters.alert

# The source: decoded srcip (NGINX), Windows logon events, or the OpenSSH message ("... 1.2.3.4 port 5")
$ip = $alert.data.srcip
if (-not $ip) { $ip = $alert.data.win.eventdata.ipAddress }
if (-not $ip -and "$($alert.data.win.eventdata.payload)" -match '(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+) port \d+') {
    $ip = $Matches[1]
}
$address = $null
if (-not $ip -or -not [ipaddress]::TryParse($ip, [ref]$address)) {
    Write-Log "$command for rule $($alert.rule.id): no usable source IP"
    exit 0
}
if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
$ip = $address.ToString()

try { Remove-ExpiredBlocks } catch { Write-Log "cleanup failed: $_" }

if ($command -eq 'add') {
    $reason = Get-ExclusionReason $address
    if ($reason) {
        # No check_keys message: execd then schedules no delete, and nothing was blocked
        Write-Log "not blocking $ip for rule $($alert.rule.id): $reason"
        exit 0
    }
    $keys = @{ version = 1; origin = @{ name = 'firewall-block'; module = 'active-response' }
               command = 'check_keys'; parameters = @{ keys = @($ip) } } | ConvertTo-Json -Compress -Depth 5
    [Console]::Out.WriteLine($keys)
    [Console]::Out.Flush()
    $answer = $stdin.ReadLine() | ConvertFrom-Json
    if ($answer.command -ne 'continue') { exit 0 }   # already blocked; execd extended the timeout

    # execd removes the block when the timeout ends; this expiry only matters if the agent restarts
    # first. It covers the longest timeout in ossec.conf (1 hour) plus a margin.
    $expires = [DateTime]::UtcNow.AddMinutes(65).ToString('o')
    New-NetFirewallRule -DisplayName (Get-RuleName $ip) -Group $RuleGroup -Direction Inbound -Action Block `
        -RemoteAddress $ip -Profile Any -Description "Rule $($alert.rule.id): $($alert.rule.description); expires $expires" | Out-Null
    Write-Log "blocked $ip for rule $($alert.rule.id) ($($alert.rule.description))"
} elseif ($command -eq 'delete') {
    Get-NetFirewallRule -DisplayName (Get-RuleName $ip) -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Log "unblocked $ip"
}
