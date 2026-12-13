# Adds "$host" after the status in nginx.conf's "main" log_format (see README, Agents), so Wazuh's
# web alerts show which service was targeted (data.http_host). Backs up nginx.conf, tests the new
# config and only then reloads NGINX. Safe to run again (it then just tests and reloads). Run it through log-host.sh.
$ErrorActionPreference = 'Stop'
$nginx = 'C:\Users\vm\Desktop\nginx\nginx'
$conf = Join-Path $nginx 'conf\nginx.conf'
$old = "    '`"`$request`" `$body_bytes_sent `"`$http_referer`" '"
$new = "    '`"`$host`" `"`$request`" `$body_bytes_sent `"`$http_referer`" '"

# nginx writes its messages to stderr, which Windows PowerShell turns into errors under 'Stop'
function Invoke-Nginx([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & .\nginx.exe @Arguments 2>&1 | ForEach-Object { Write-Host "$_" }
    return $LASTEXITCODE
}

$text = [IO.File]::ReadAllText($conf)
$backup = $null
if ($text.Contains($new)) {
    Write-Host 'nginx.conf already logs $host; testing and reloading anyway'
} elseif ($text.Contains($old)) {
    $backup = "$conf.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
    Copy-Item $conf $backup
    [IO.File]::WriteAllText($conf, $text.Replace($old, $new))
    Write-Host "Changed $conf (backup: $backup)"
} else {
    throw "the expected log_format line was not found in $conf"
}

Push-Location $nginx
try {
    if ((Invoke-Nginx '-t') -ne 0) {
        if ($backup) { Copy-Item $backup $conf -Force; throw 'nginx -t failed; restored the backup, NGINX was not reloaded' }
        throw 'nginx -t failed; NGINX was not reloaded'
    }
    if ((Invoke-Nginx '-s', 'reload') -ne 0) { throw 'nginx -s reload failed' }
} finally { Pop-Location }

Write-Host 'Reloaded. Newest access.log lines:'
Start-Sleep -Seconds 5
Get-Content (Join-Path $nginx 'logs\access.log') -Tail 3
