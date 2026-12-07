<#
  uninstall.ps1 - полностью убирает Happ kill switch с этого компьютера.

  Запуск:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1

  Удаляет фильтры WFP, папку C:\Program Files\HappKillSwitch (и старую C:\ProgramData\HappKillSwitch)
  и команду killswitch из профиля PowerShell 7.
  Исключения Windhawk не трогает: они безвредны и защищают Happ от падений.
#>
param([switch]$Elevated)

$ErrorActionPreference = 'Stop'
# Elevated runs must not load modules or take paths from the user's environment: a module in the user's
# Documents\WindowsPowerShell\Modules would shadow Get-NetAdapter, and %SystemRoot% etc. come from HKCU.
$env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'

$InstallDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HappKillSwitch'
$OldDir     = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HappKillSwitch'
$Target     = Join-Path $InstallDir 'happ-killswitch.ps1'
$Local      = Join-Path $PSScriptRoot 'happ-killswitch.ps1'
$Ps51       = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'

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
# Old versions lived in ProgramData. Remove only our files and the folder itself, non-recursively.
if (Test-Path -LiteralPath $OldDir) {
  if ((Get-Item -LiteralPath $OldDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($OldDir, $false) }
  else {
    foreach ($f in 'happ-killswitch.ps1', 'install.log') { $p = Join-Path $OldDir $f; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } }
    try { [IO.Directory]::Delete($OldDir, $false); Write-Host "[OK] Старая папка $OldDir удалена." }
    catch { Write-Host "[!!] В $OldDir остались чужие файлы, папку не удаляю." }
  }
}
Write-Host 'Готово: kill switch удалён, интернет работает и без VPN.'
