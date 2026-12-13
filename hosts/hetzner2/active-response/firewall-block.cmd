@echo off
rem Wazuh active response "firewall-block": runs firewall-block.ps1 with the agent's stdin and stdout.
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0firewall-block.ps1"
