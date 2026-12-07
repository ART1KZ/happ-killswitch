<#
  uninstall.ps1 - полностью убирает Happ kill switch с этого компьютера.

  Запуск:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1

  Удаляет фильтры WFP, папку C:\ProgramData\HappKillSwitch и команду killswitch из профиля PowerShell 7.
  Исключения Windhawk не трогает: они безвредны и защищают Happ от падений.
#>
param([switch]$Elevated)

$ErrorActionPreference = 'Stop'

$InstallDir = Join-Path $env:ProgramData 'HappKillSwitch'
$Target     = Join-Path $InstallDir 'happ-killswitch.ps1'
$Local      = Join-Path $PSScriptRoot 'happ-killswitch.ps1'
$Ps51       = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Test-Admin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Remove-ProfileCommand {
  $profilePath = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell\profile.ps1'
  if (-not (Test-Path -LiteralPath $profilePath)) { return }
  $text = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8
  $pattern = '(?s)(\r?\n)?# >>> happ-killswitch >>>.*?# <<< happ-killswitch <<<(\r?\n)?'
  if ($text -match $pattern) {
    Set-Content -LiteralPath $profilePath -Value ([regex]::Replace($text, $pattern, '')) -NoNewline -Encoding UTF8
    Write-Host "[OK] Команда killswitch убрана из $profilePath"
  } elseif ($text -match '(?m)^\s*function\s+killswitch\b') {
    Write-Host "[!!] В $profilePath есть function killswitch без маркеров, удали её вручную."
  }
}

if (-not $Elevated) {
  Remove-ProfileCommand
  if (-not (Test-Admin)) {
    Start-Process -FilePath $Ps51 -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Elevated"
    Write-Host 'Дальше удаление идёт в окне администратора (подтверди UAC).'
    return
  }
}

$script = if (Test-Path -LiteralPath $Target) { $Target } elseif (Test-Path -LiteralPath $Local) { $Local } else { $null }
if ($script) {
  # Reset first: an installed copy older than the exit-code change never calls exit, leaving $LASTEXITCODE $null.
  $LASTEXITCODE = 0
  & $script off
  if ($LASTEXITCODE -ne 0) {
    # Keep the folder: without the script the filters could not be removed later.
    Write-Host "[XX] Фильтры удалить не удалось, папку $InstallDir оставляю. Исправь ошибку выше и запусти uninstall.ps1 снова." -ForegroundColor Red
    return
  }
} else {
  # Without the script the filters stay, and the internet may still be closed: do not report success.
  Write-Host "[XX] Скрипт не найден ни в $InstallDir, ни рядом с uninstall.ps1: фильтры удалить нечем. Запусти uninstall.ps1 из папки репозитория." -ForegroundColor Red
  return
}

if (Test-Path -LiteralPath $InstallDir) {
  Remove-Item -LiteralPath $InstallDir -Recurse -Force
  Write-Host "[OK] Папка $InstallDir удалена."
}
Write-Host 'Готово: kill switch удалён, интернет работает и без VPN.'
