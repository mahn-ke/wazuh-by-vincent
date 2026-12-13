# Wazuh active response: blocks an attacking IP in Windows Firewall for the timeout the manager sets.
#
# Never blocks: the address der.rechner.von.vincent.mahn.ke resolves to right now (home, DynDNS; for
# IPv6 its whole /64), loopback, private ranges, or this server's own addresses. If the home name
# doesn't resolve, nothing is blocked, so a DNS outage can't lock you out.
#
# Repeat web scanners: a source blocked for a web scan again within 24 hours is blocked for 24 hours
# instead of the manager's timeout ("escalated"), unless most of its recent requests in NGINX's
# access log succeeded: then it is a real client with a burst of errors ("tolerated").
#
# Protocol (wazuh-execd): the first stdin line is the alert with command "add" or "delete". For "add",
# print a check_keys message naming the IP and read "continue" or "abort" back; without that message
# execd never schedules the "delete", and the block would stay forever.
#
# Every log line is "<date> <time> firewall-block: <action> <ip> ..."; the manager's local decoder
# "firewall-block" reads action and srcip from it, and rule 100151 sends "escalated" to Gotify.
$ErrorActionPreference = 'Stop'
$HomeHost = 'der.rechner.von.vincent.mahn.ke'
$RuleGroup = 'Wazuh active response'
$ArFolder = Split-Path $PSScriptRoot -Parent
$Log = Join-Path $ArFolder 'active-responses.log'
# Outside bin\, which file integrity monitoring watches
$HistoryFile = Join-Path $ArFolder 'firewall-block-history.json'
$AccessLog = 'C:\Users\vm\Desktop\nginx\nginx\logs\access.log'
# Web scan rules: 100140 is 31151 with its level lowered, so the manager only notifies about repeats
$EscalateRules = @('100140', '31151')
$RepeatWindowHours = 24
$RepeatBlockHours = 24

function Write-Log($message) {
    # The agent keeps this file open, so Add-Content's exclusive open fails; share it instead. A failed
    # log line must never stop a block, so this doesn't throw.
    try {
        $stream = [IO.File]::Open($Log, 'Append', 'Write', 'ReadWrite, Delete')
        try {
            $line = "{0:yyyy/MM/dd HH:mm:ss} firewall-block: {1}`r`n" -f (Get-Date), $message
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($line)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
    } catch { }
}

function Get-RuleName($ip) { "Wazuh AR block $ip" }

function Get-Expiry($rule) {
    if ($rule.Description -match 'expires (\S+)') { return [DateTime]::Parse($Matches[1]).ToUniversalTime() }
    return $null
}

# execd forgets its timeouts when the agent restarts, and escalated blocks outlive them on purpose;
# drop blocks whose expiry has passed
function Remove-ExpiredBlocks {
    $now = [DateTime]::UtcNow
    Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue | ForEach-Object {
        $expiry = Get-Expiry $_
        if ($expiry -and $expiry -lt $now) {
            $_ | Remove-NetFirewallRule
            Write-Log "expired $($_.DisplayName -replace '^Wazuh AR block ', '')"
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

# Records this block and returns how many blocks of the IP (this one included) fall in the window.
# A machine-wide mutex keeps parallel runs from losing each other's entries.
function Add-BlockToHistory($ip) {
    $mutex = [Threading.Mutex]::new($false, 'Global\wazuh-firewall-block-history')
    [void]$mutex.WaitOne(10000)
    try {
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $cutoff = $now - $RepeatWindowHours * 3600
        $history = @{}
        if (Test-Path $HistoryFile) {
            try {
                (Get-Content $HistoryFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object {
                    $recent = @($_.Value | Where-Object { $_ -ge $cutoff })
                    if ($recent.Count) { $history[$_.Name] = $recent }
                }
            } catch { $history = @{} }
        }
        $history[$ip] = @($history[$ip]) + $now | Where-Object { $_ }
        $history | ConvertTo-Json -Compress | Set-Content -Path $HistoryFile -Encoding ASCII
        return @($history[$ip]).Count
    } finally { $mutex.ReleaseMutex(); $mutex.Dispose() }
}

# Share of the IP's requests in the current access log (it rotates, so roughly the last hours) that
# got a 2xx or 3xx. Scanners get almost only 4xx; a real client mostly gets answers.
function Get-RecentRequests($ip) {
    $total = 0; $succeeded = 0
    if (-not (Test-Path $AccessLog)) { return @{ Total = 0; Succeeded = 0 } }
    $stream = [IO.File]::Open($AccessLog, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $length = [Math]::Min($stream.Length, 32MB)
        [void]$stream.Seek(-$length, 'End')
        $buffer = New-Object byte[] $length
        $read = 0
        while ($read -lt $length) { $n = $stream.Read($buffer, $read, $length - $read); if ($n -le 0) { break }; $read += $n }
    } finally { $stream.Dispose() }
    # "main" format: <ip> - <user> [<time>]  <status> "<request>" ...
    $pattern = '^' + [regex]::Escape($ip) + ' \S+ \S+ \[[^\]]+\]  (\d)\d\d '
    foreach ($line in [Text.Encoding]::UTF8.GetString($buffer, 0, $read) -split "`n") {
        if ($line -match $pattern) {
            $total++
            if ($Matches[1] -in '2', '3') { $succeeded++ }
        }
    }
    return @{ Total = $total; Succeeded = $succeeded }
}

function Invoke-FirewallBlock {
    $stdin = [Console]::In
    $message = $stdin.ReadLine() | ConvertFrom-Json
    $command = $message.command
    $alert = $message.parameters.alert
    $ruleId = "$($alert.rule.id)"

    # The source: decoded srcip (NGINX), Windows logon events, or the OpenSSH message ("... 1.2.3.4 port 5")
    $ip = $alert.data.srcip
    if (-not $ip) { $ip = $alert.data.win.eventdata.ipAddress }
    if (-not $ip -and "$($alert.data.win.eventdata.payload)" -match '(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+) port \d+') {
        $ip = $Matches[1]
    }
    $address = $null
    if (-not $ip -or -not [ipaddress]::TryParse($ip, [ref]$address)) {
        Write-Log "error - $command for rule ${ruleId}: no usable source IP"
        exit 0
    }
    if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
    $ip = $address.ToString()

    try { Remove-ExpiredBlocks } catch { Write-Log "error - cleanup failed: $_" }

    if ($command -eq 'add') {
        $reason = Get-ExclusionReason $address
        if ($reason) {
            # No check_keys message: execd then schedules no delete, and nothing was blocked
            Write-Log "skipped $ip for rule ${ruleId}: $reason"
            exit 0
        }
        $keys = @{ version = 1; origin = @{ name = 'firewall-block'; module = 'active-response' }
                   command = 'check_keys'; parameters = @{ keys = @($ip) } } | ConvertTo-Json -Compress -Depth 5
        [Console]::Out.WriteLine($keys)
        [Console]::Out.Flush()
        $answer = $stdin.ReadLine() | ConvertFrom-Json
        if ($answer.command -ne 'continue') { exit 0 }   # already blocked; execd extended the timeout

        # The fallback expiry only matters if the agent restarts before execd's delete. It covers the
        # longest timeout in ossec.conf (1 hour) plus a margin.
        $expires = [DateTime]::UtcNow.AddMinutes(65)
        $note = ''
        $logLine = "blocked $ip for rule $ruleId ($($alert.rule.description))"
        if ($ruleId -in $EscalateRules) {
            $count = Add-BlockToHistory $ip
            if ($count -ge 2) {
                $requests = Get-RecentRequests $ip
                if ($requests.Total -gt 0 -and $requests.Succeeded * 2 -ge $requests.Total) {
                    $logLine = "tolerated $ip for rule ${ruleId}: blocked $count times in $RepeatWindowHours h, but $($requests.Succeeded) of $($requests.Total) recent requests succeeded; blocking for the usual timeout only"
                } else {
                    $expires = [DateTime]::UtcNow.AddHours($RepeatBlockHours)
                    $note = 'repeat offender; '
                    $logLine = "escalated $ip for rule ${ruleId}: blocked $count times in $RepeatWindowHours h, $($requests.Succeeded) of $($requests.Total) recent requests succeeded; blocking for $RepeatBlockHours h"
                }
            }
        }
        # An escalated block execd has already forgotten may still stand: keep whichever lasts longer
        $existing = @(Get-NetFirewallRule -DisplayName (Get-RuleName $ip) -ErrorAction SilentlyContinue)
        $longest = $existing | Sort-Object { Get-Expiry $_ } -Descending | Select-Object -First 1
        if ($longest -and (Get-Expiry $longest) -gt $expires) {
            Write-Log "kept $ip until $((Get-Expiry $longest).ToString('u')) (already blocked longer)"
            return
        }
        $existing | ForEach-Object { $_ | Remove-NetFirewallRule }
        New-NetFirewallRule -DisplayName (Get-RuleName $ip) -Group $RuleGroup -Direction Inbound -Action Block `
            -RemoteAddress $ip -Profile Any `
            -Description "Rule ${ruleId}: $($alert.rule.description); ${note}expires $($expires.ToString('o'))" | Out-Null
        Write-Log $logLine
    } elseif ($command -eq 'delete') {
        $rules = @(Get-NetFirewallRule -DisplayName (Get-RuleName $ip) -ErrorAction SilentlyContinue)
        $kept = $rules | Where-Object { $_.Description -match 'repeat offender' -and (Get-Expiry $_) -gt [DateTime]::UtcNow } |
            Select-Object -First 1
        if ($kept) {
            # Escalated: outlives execd's timeout; Remove-ExpiredBlocks drops it once the expiry passes
            Write-Log "kept $ip until $((Get-Expiry $kept).ToString('u')) (repeat offender)"
        } else {
            $rules | ForEach-Object { $_ | Remove-NetFirewallRule }
            Write-Log "unblocked $ip"
        }
    }
}

# Dot-sourcing (". .\firewall-block.ps1") loads the functions without running, for testing
if ($MyInvocation.InvocationName -ne '.') { Invoke-FirewallBlock }
