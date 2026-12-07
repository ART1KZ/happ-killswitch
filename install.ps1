<#
  install.ps1 - ставит Happ kill switch на этот компьютер.

  Запуск (Happ должен быть подключён):
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1

  Что делает:
    1. Добавляет команду killswitch в профиль PowerShell 7 текущего пользователя.
    2. Запрашивает UAC и копирует скрипт в C:\ProgramData\HappKillSwitch (менять могут только администраторы).
    3. Включает kill switch и проверяет, что интернет через туннель работает (если нет, сообщает об ошибке, но защиту не снимает).
    4. Если исключения Windhawk поменялись, предлагает перезапустить Windhawk.
  Лог установки: C:\ProgramData\HappKillSwitch\install.log

  Ключи:
    -NoEnable    только установить, kill switch не включать
    -NoProfile   не трогать профиль PowerShell
#>
param(
  [switch]$NoEnable,
  [switch]$NoProfile,
  [switch]$Elevated
)

$ErrorActionPreference = 'Stop'

$Src         = Join-Path $PSScriptRoot 'happ-killswitch.ps1'
$InstallDir  = Join-Path $env:ProgramData 'HappKillSwitch'
$Target      = Join-Path $InstallDir 'happ-killswitch.ps1'
$Ps51        = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MarkBegin   = '# >>> happ-killswitch >>>'
$MarkEnd     = '# <<< happ-killswitch <<<'
$WindhawkKey = 'HKLM:\SOFTWARE\Windhawk\Engine\Settings'

function Test-Admin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-ProfileCommand {
  $profilePath = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell\profile.ps1'
  $text = if (Test-Path -LiteralPath $profilePath) { Get-Content -LiteralPath $profilePath -Raw } else { '' }
  if ($text -match '(?m)^\s*function\s+killswitch\b') {
    Write-Host "[OK] Команда killswitch уже есть в $profilePath"
    return
  }
  $block = @"

$MarkBegin
# killswitch [status|on|off|simulate]; on/off/simulate ask for admin rights (UAC)
function killswitch {
    param(
        [Parameter(Position = 0)]
        [ValidateSet('status', 'on', 'off', 'simulate')]
        [string]`$Command = 'status'
    )
    & "`$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File '$Target' `$Command
}
$MarkEnd
"@
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $profilePath) | Out-Null
  Add-Content -LiteralPath $profilePath -Value $block
  Write-Host "[OK] Команда killswitch добавлена в $profilePath (работает в новых окнах PowerShell 7)."
}

function Get-WindhawkExclude {
  [string](Get-ItemProperty -Path $WindhawkKey -Name Exclude -ErrorAction SilentlyContinue).Exclude
}

if (-not (Test-Path -LiteralPath $Src)) { throw "Рядом с install.ps1 нет happ-killswitch.ps1 ($Src)." }

# --- 1. Профиль (от имени текущего пользователя, до повышения прав) ---
if (-not $Elevated) {
  if (-not $NoProfile) { Add-ProfileCommand }
  if (-not (Test-Admin)) {
    $a = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Elevated"
    if ($NoEnable) { $a += ' -NoEnable' }
    Start-Process -FilePath $Ps51 -Verb RunAs -ArgumentList $a
    Write-Host 'Дальше установка идёт в окне администратора (подтверди UAC).'
    return
  }
}

# --- 2. Права администратора: копирование, права на папку, включение ---
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Start-Transcript -Path (Join-Path $InstallDir 'install.log') -Force | Out-Null
try {
  Copy-Item -LiteralPath $Src -Destination $Target -Force
  & icacls.exe $InstallDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
  & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /C /Q | Out-Null
  & icacls.exe (Join-Path $InstallDir '*') /reset /T /C /Q | Out-Null
  Write-Host "[OK] Скрипт установлен: $Target"

  if ($NoEnable) {
    Write-Host 'Kill switch не включён (-NoEnable). Включить: killswitch on'
    return
  }

  $whBefore = Get-WindhawkExclude
  $LASTEXITCODE = 0
  & $Target on
  if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host '[XX] Включение не прошло (сообщения [XX] выше). Скрипт установлен, но работу kill switch проверь: killswitch' -ForegroundColor Red
    return
  }
  $whAfter = Get-WindhawkExclude

  $wh = Get-Service -Name Windhawk -ErrorAction SilentlyContinue
  if ($wh -and $wh.Status -eq 'Running' -and $whAfter -ne $whBefore) {
    Write-Host ''
    Write-Host 'Windhawk применит новые исключения только после перезапуска. При перезапуске xray может упасть:'
    Write-Host 'kill switch закроет интернет, а Happ надо будет переподключить.'
    $ans = Read-Host 'Перезапустить Windhawk сейчас? [Y/n]'
    if ($ans -notmatch '^(n|N|н|Н)') {
      Restart-Service -Name Windhawk -Force
      Write-Host '[OK] Windhawk перезапущен. Если VPN отвалился, подключись в Happ.'
    }
  }
  Write-Host ''
  Write-Host 'Готово. Команды в новом окне PowerShell 7: killswitch | killswitch on | killswitch off | killswitch simulate'
} finally {
  Stop-Transcript | Out-Null
}
