# Host health checks for hetzner2, replacing Pulseway's monitors. The Wazuh agent runs this every
# minute as SYSTEM (localfile "command" with alias health-check in the agent's own ossec.conf) and
# forwards each output line; the manager's decoder "health-check" and rules 100170-100172 handle them.
#
# Prints only changes, one line each:
#   problem <check>: <detail>     a check has been failing for its grace period (again every 12 h)
#   recovered <check>: <detail>   it passes again
#   changed <check>: <detail>     something that has no good or bad state changed (the IP addresses)
# Nothing is printed while everything stays the same.
#
# Not here: the canary's bait over HTTP (Uptime Kuma checks canarytokens.by.vincent.mahn.ke/healthz), host offline (the manager runs on this host; Uptime Kuma watches the services from
# outside), *.by.vincent.mahn.ke availability (Uptime Kuma), shutdowns (System event log, rules
# 100173/100174).
$ErrorActionPreference = 'Stop'
$StateFile = Join-Path $PSScriptRoot 'state.json'
$ReminderHours = 12

$DiskMinFreePercent = 15        # C:
$MemoryMinFreePercent = 10
$CpuMaxPercent = 90             # without Folding@home, which uses all idle CPU on purpose
$CpuIgnoredProcesses = '^(_total|idle|fahclient|fahcore.*)(#\d+)?$'
$Ports = @(@{ Name = 'RDP'; Port = 3389 })   # Paperless has an Uptime Kuma check
$Services = @('actions.runner.mahn-ke.hetzner2', 'actions.runner.ViMaSter-gdqreminder-backend.hetzner2.mahn.ke')
$Processes = @(@{ Name = 'FAHClient'; Path = 'C:\Program Files\FAHClient\FAHClient.exe' })
$Urls = @(@{ Name = 'Jellyfin'; Url = 'http://jellyfin.vincent.mahn.ke/' })   # not a by.vincent subdomain, so no Uptime Kuma check

# Each check: name, grace in seconds before it counts as a problem, and a script block returning
# @{ Ok = $bool; Detail = 'text' }
$checks = [System.Collections.Generic.List[object]]::new()

$checks.Add(@{ Name = 'disk-C'; Grace = 0; Test = {
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    $free = 100 * $disk.FreeSpace / $disk.Size
    @{ Ok = $free -ge $DiskMinFreePercent; Detail = ('{0:N1}% free ({1:N0} GB), threshold {2}%' -f $free, ($disk.FreeSpace / 1GB), $DiskMinFreePercent) }
} })

$checks.Add(@{ Name = 'memory'; Grace = 60; Test = {
    $os = Get-CimInstance Win32_OperatingSystem
    $free = 100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize
    @{ Ok = $free -ge $MemoryMinFreePercent; Detail = ('{0:N1}% free, threshold {1}%' -f $free, $MemoryMinFreePercent) }
} })

$checks.Add(@{ Name = 'cpu'; Grace = 300; Test = {
    # A process that exits while it is sampled makes Get-Counter fail ("The data in one of the
    # performance counter samples is not valid") about one run in four: take the valid samples instead
    $samples = @((Get-Counter '\Process(*)\% Processor Time' -SampleInterval 2 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples |
        Where-Object { $_.Status -eq 0 })
    if (-not $samples) { throw 'no valid CPU samples' }
    $busy = ($samples | Where-Object { $_.InstanceName -notmatch $CpuIgnoredProcesses } | Measure-Object CookedValue -Sum).Sum /
        [Environment]::ProcessorCount
    @{ Ok = $busy -le $CpuMaxPercent; Detail = ('{0:N0}% busy without Folding@home, threshold {1}%' -f $busy, $CpuMaxPercent) }
} })

$checks.Add(@{ Name = 'reboot-required'; Grace = 0; Test = {
    $pending = @(
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { 'Windows Update' }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { 'component servicing' }
    )
    @{ Ok = $pending.Count -eq 0; Detail = $(if ($pending) { "pending for $($pending -join ', ')" } else { 'none pending' }) }
} })

foreach ($p in $Ports) {
    $checks.Add(@{ Name = "port-tcp-$($p.Port)"; Grace = 60; Port = $p; Test = {
        param($check)
        $listening = [bool](Get-NetTCPConnection -State Listen -LocalPort $check.Port.Port -ErrorAction SilentlyContinue)
        @{ Ok = $listening; Detail = "$($check.Port.Name) (tcp/$($check.Port.Port)) $(if ($listening) { 'listening' } else { 'not listening' })" }
    } })
}

foreach ($s in $Services) {
    $checks.Add(@{ Name = "service-$s"; Grace = 60; Service = $s; Test = {
        param($check)
        $service = Get-Service -Name $check.Service -ErrorAction SilentlyContinue
        $status = if ($service) { "$($service.Status)" } else { 'missing' }
        @{ Ok = $status -eq 'Running'; Detail = "$($check.Service) is $($status.ToLower())" }
    } })
}

foreach ($p in $Processes) {
    $checks.Add(@{ Name = "process-$($p.Name)"; Grace = 60; Process = $p; Test = {
        param($check)
        # The path from WMI: the agent may start a 32-bit PowerShell, whose Get-Process can't read the
        # path of 64-bit processes and would report them as not running
        $ids = @(Get-CimInstance Win32_Process -Filter "Name = '$($check.Process.Name).exe'" |
            Where-Object { $_.ExecutablePath -eq $check.Process.Path } | ForEach-Object ProcessId)
        $running = @($ids | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
        if (-not $running) { return @{ Ok = $false; Detail = "$($check.Process.Name) is not running" } }
        # Responding is only meaningful for processes with a window; a hung one stops pumping messages
        $hung = @($running | Where-Object { $_.MainWindowHandle -ne 0 -and -not $_.Responding })
        if ($hung) { return @{ Ok = $false; Detail = "$($check.Process.Name) is not responding" } }
        @{ Ok = $true; Detail = "$($check.Process.Name) is running" }
    } })
}

# The SMTP canary (canarytokens-by-vincent) end to end: NGINX's stream proxy on 587, then the container.
# Only reads the greeting; no login, so the canary reports nothing.
$checks.Add(@{ Name = 'smtp-canary'; Grace = 120; Test = {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        if (-not $client.ConnectAsync('127.0.0.1', 587).Wait(5000)) { return @{ Ok = $false; Detail = 'port 587 does not accept connections' } }
        $stream = $client.GetStream(); $stream.ReadTimeout = 5000
        $greeting = [IO.StreamReader]::new($stream).ReadLine()
        $stream.Write([Text.Encoding]::ASCII.GetBytes("QUIT`r`n"), 0, 6)
        @{ Ok = "$greeting".StartsWith('220 '); Detail = "port 587 greets with: $greeting" }
    } catch {
        $reason = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        @{ Ok = $false; Detail = "port 587: $reason" }
    } finally { $client.Dispose() }
} })

foreach ($u in $Urls) {
    $checks.Add(@{ Name = "url-$($u.Name)"; Grace = 300; Url = $u; Test = {
        param($check)
        try {
            $response = Invoke-WebRequest -Uri $check.Url.Url -UseBasicParsing -TimeoutSec 20 -MaximumRedirection 5
            @{ Ok = $response.StatusCode -lt 400; Detail = "$($check.Url.Url) answered $($response.StatusCode)" }
        } catch {
            $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { $_.Exception.Message }
            @{ Ok = $false; Detail = "$($check.Url.Url) failed: $code" }
        }
    } })
}

# State: per check since when it fails and when it was last reported; plus the last IP addresses
$state = @{}
if (Test-Path $StateFile) {
    try { (Get-Content $StateFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $state[$_.Name] = $_.Value } } catch { }
}
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$newState = @{}

foreach ($check in $checks) {
    try { $result = & $check.Test $check } catch { $result = @{ Ok = $false; Detail = "check failed: $($_.Exception.Message)" } }
    $previous = $state[$check.Name]
    $entry = @{ FailingSince = $null; Reported = $null }
    if ($previous) { $entry.FailingSince = $previous.FailingSince; $entry.Reported = $previous.Reported }

    if ($result.Ok) {
        if ($entry.Reported) { "recovered $($check.Name): $($result.Detail)" }
        $entry = @{ FailingSince = $null; Reported = $null }
    } else {
        if (-not $entry.FailingSince) { $entry.FailingSince = $now }
        $due = $now - $entry.FailingSince -ge $check.Grace -and
            (-not $entry.Reported -or $now - $entry.Reported -ge $ReminderHours * 3600)
        if ($due) {
            "problem $($check.Name): $($result.Detail)"
            $entry.Reported = $now
        }
    }
    $newState[$check.Name] = $entry
}

# The public addresses (Pulseway's "IP changed"); Hetzner assigns them statically
$addresses = (@(Get-NetIPAddress -InterfaceAlias 'Ethernet' -ErrorAction SilentlyContinue |
    Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike 'fe80*' } |
    ForEach-Object IPAddress) | Sort-Object) -join ', '
if ($state['ip'] -and $state['ip'].Addresses -ne $addresses) { "changed ip: $($state['ip'].Addresses) -> $addresses" }
$newState['ip'] = @{ Addresses = $addresses }

$newState | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $StateFile -Encoding ASCII
