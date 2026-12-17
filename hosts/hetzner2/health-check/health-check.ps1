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

# The Docker Desktop VM (WSL 2). It froze on 2026-12-17 at its memory cap with nothing left to show
# which container grew: Prometheus, the Wazuh manager and Gotify all run inside it.
$WslConfig = 'C:\Users\vm\.wslconfig'         # memory=<n>GB caps the VM; WSL's default is half the RAM
$VmMemoryMaxPercent = 85                       # what containers use (docker stats, without page cache) of that cap
$VmPingUrl = 'http://127.0.0.1:9090/ping'      # oauth2-proxy of prometheus-by-vincent, answers without a login
$Docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
$DockerHost = 'npipe:////./pipe/dockerDesktopLinuxEngine'   # SYSTEM has full access to this pipe
$DockerTimeoutSec = 15
$FlightDir = 'C:\ProgramData\docker-vm-flight' # the flight recorder's CSV files, see the end of this script
$FlightKeepDays = 14

$Invariant = [Globalization.CultureInfo]::InvariantCulture

function Invoke-Docker([string[]]$Arguments) {
    $psi = [Diagnostics.ProcessStartInfo]::new($Docker)
    $psi.Arguments = (@('-H', $DockerHost) + $Arguments) -join ' '
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($psi)
    $stdout = $process.StandardOutput.ReadToEndAsync(); $null = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($DockerTimeoutSec * 1000)) {
        try { $process.Kill() } catch { }
        throw "docker $($Arguments[0]) did not answer within $DockerTimeoutSec s"
    }
    if ($process.ExitCode -ne 0) { throw "docker $($Arguments[0]) failed with exit code $($process.ExitCode)" }
    $stdout.Result
}

# "1.5GiB", "300MiB", "0B" as docker stats prints them
function ConvertFrom-DockerSize([string]$Text) {
    if ($Text -notmatch '^\s*([\d.]+)\s*([KMGT]?i?B)\s*$') { return 0 }
    $n = [double]::Parse($Matches[1], $Invariant)
    switch -Regex ($Matches[2]) { '^Ki?B$' { $n * 1KB } '^Mi?B$' { $n * 1MB } '^Gi?B$' { $n * 1GB } '^Ti?B$' { $n * 1TB } default { $n } }
}

function Get-VmMemory {
    # vmmem is the WSL 2 VM, Docker Desktop's engine included; its working set includes the VM's page cache
    $bytes = (@(Get-CimInstance Win32_Process -Filter "Name LIKE 'vmmem%'") | Measure-Object WorkingSetSize -Sum).Sum
    $cap = $null
    if (Test-Path $WslConfig) {
        $m = Select-String -Path $WslConfig -Pattern '^\s*memory\s*=\s*(\d+)\s*(GB|MB)\s*$' | Select-Object -First 1
        if ($m) { $n = [double]$m.Matches[0].Groups[1].Value; $cap = if ($m.Matches[0].Groups[2].Value -eq 'GB') { $n * 1GB } else { $n * 1MB } }
    }
    if (-not $cap) { $cap = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 2 }
    @{ Bytes = [double]$bytes; CapBytes = [double]$cap }
}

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

# The Docker VM: memory the containers use of its cap (an early warning; at the cap it stalls instead of
# killing a process), and whether a service inside it still answers at all
$checks.Add(@{ Name = 'docker-vm-memory'; Grace = 120; Test = {
    $script:vmMemory = Get-VmMemory
    $script:containers = @((Invoke-Docker @('stats', '--no-stream', '--format', '{{.Name}};{{.MemUsage}};{{.CPUPerc}}')) -split "`r?`n" |
        Where-Object { $_ } | ForEach-Object {
            $name, $memory, $cpu = $_ -split ';'
            [pscustomobject]@{ Name = $name; Bytes = ConvertFrom-DockerSize -Text (($memory -split '/')[0]); Cpu = "$cpu".Trim() }
        })
    $used = ($script:containers | Measure-Object Bytes -Sum).Sum
    $percent = 100 * $used / $script:vmMemory.CapBytes
    $largest = ($script:containers | Sort-Object Bytes -Descending | Select-Object -First 3 |
        ForEach-Object { '{0} {1:N1} GB' -f $_.Name, ($_.Bytes / 1GB) }) -join ', '
    @{ Ok = $percent -lt $VmMemoryMaxPercent
       Detail = ('containers use {0:N1} of {1:N0} GB ({2:N0}%), threshold {3}%; largest: {4}' -f ($used / 1GB), ($script:vmMemory.CapBytes / 1GB), $percent, $VmMemoryMaxPercent, $largest) }
} })

$checks.Add(@{ Name = 'docker-vm-responding'; Grace = 120; Test = {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $response = Invoke-WebRequest -Uri $VmPingUrl -UseBasicParsing -TimeoutSec 10
        $script:vmPing = @{ Ok = $response.StatusCode -eq 200; Ms = $watch.ElapsedMilliseconds }
        @{ Ok = $script:vmPing.Ok; Detail = "$VmPingUrl answered $($response.StatusCode) after $($watch.ElapsedMilliseconds) ms" }
    } catch {
        $script:vmPing = @{ Ok = $false; Ms = $watch.ElapsedMilliseconds }
        @{ Ok = $false; Detail = "$VmPingUrl failed after $($watch.ElapsedMilliseconds) ms: $($_.Exception.Message)" }
    }
} })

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

# Flight recorder: every minute one line about the Docker VM (vm-<date>.csv, UTC) and one per container
# (containers-<date>.csv), on the Windows disk, so the minutes before the VM freezes survive it and a
# restart. Empty columns: docker did not answer. Prints nothing; a failure here never hides the checks.
try {
    New-Item -ItemType Directory -Force -Path $FlightDir | Out-Null
    $utc = [DateTime]::UtcNow
    $stamp = $utc.ToString('yyyy-MM-ddTHH:mm:ssZ', $Invariant); $day = $utc.ToString('yyyy-MM-dd', $Invariant)
    if (-not $script:vmMemory) { $script:vmMemory = Get-VmMemory }
    $os = Get-CimInstance Win32_OperatingSystem
    $containersMb = if ($script:containers) { [math]::Round(($script:containers | Measure-Object Bytes -Sum).Sum / 1MB) } else { '' }

    $vmFile = Join-Path $FlightDir "vm-$day.csv"
    if (-not (Test-Path $vmFile)) { 'utc,vmmem_mb,vm_cap_mb,host_free_mb,containers_mb,ping_ok,ping_ms' | Set-Content -Path $vmFile -Encoding ASCII }
    [string]::Format($Invariant, '{0},{1},{2},{3},{4},{5},{6}', $stamp, [math]::Round($script:vmMemory.Bytes / 1MB),
        [math]::Round($script:vmMemory.CapBytes / 1MB), [math]::Round($os.FreePhysicalMemory / 1KB), $containersMb,
        $(if ($script:vmPing) { $script:vmPing.Ok } else { '' }), $(if ($script:vmPing) { $script:vmPing.Ms } else { '' })) |
        Add-Content -Path $vmFile -Encoding ASCII

    if ($script:containers) {
        $containerFile = Join-Path $FlightDir "containers-$day.csv"
        if (-not (Test-Path $containerFile)) { 'utc,container,mem_mb,cpu' | Set-Content -Path $containerFile -Encoding ASCII }
        $script:containers | ForEach-Object { [string]::Format($Invariant, '{0},{1},{2:0.0},{3}', $stamp, $_.Name, $_.Bytes / 1MB, $_.Cpu) } |
            Add-Content -Path $containerFile -Encoding ASCII
    }

    Get-ChildItem -Path $FlightDir -Filter '*.csv' | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$FlightKeepDays) } | Remove-Item -Force
} catch { }
