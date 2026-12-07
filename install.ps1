<#
  install.ps1 - ставит Happ kill switch на этот компьютер.

  Запуск (Happ должен быть подключён):
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1

  Что делает:
    1. Добавляет команду killswitch в профиль PowerShell 7 текущего пользователя.
    2. Запрашивает UAC и копирует скрипт в C:\Program Files\HappKillSwitch (менять могут только администраторы).
       Старую папку C:\ProgramData\HappKillSwitch от прошлых версий удаляет.
    3. Включает kill switch и проверяет, что интернет через туннель работает (если нет, сообщает об ошибке, но защиту не снимает).
    4. Если исключения Windhawk поменялись, предлагает перезапустить Windhawk.
  Лог установки: C:\Program Files\HappKillSwitch\install.log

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
# Elevated runs must not load modules or take paths from the user's environment: a module in the user's
# Documents\WindowsPowerShell\Modules would shadow Get-NetAdapter, and %SystemRoot% etc. come from HKCU.
$env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'

$Src         = Join-Path $PSScriptRoot 'happ-killswitch.ps1'
# Program Files: a non-admin cannot create this folder in advance (in ProgramData they could, with their own ACL).
$InstallDir  = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HappKillSwitch'
$OldDir      = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HappKillSwitch'
$Target      = Join-Path $InstallDir 'happ-killswitch.ps1'
$Ps51        = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$MarkBegin   = '# >>> happ-killswitch >>>'
$MarkEnd     = '# <<< happ-killswitch <<<'
$WindhawkKey = 'HKLM:\SOFTWARE\Windhawk\Engine\Settings'

function Test-Admin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Returns the profile text with our marked block replaced (or appended); $null if the user has their own
# unmarked killswitch function, which we leave alone. Older versions pointed the block at C:\ProgramData.
function Set-KillswitchBlock([string]$text, [string]$block) {
  $pattern = '(?s)# >>> happ-killswitch >>>.*?# <<< happ-killswitch <<<'
  if ($text -match $pattern) { return [regex]::Replace($text, $pattern, { param($m) $block }) }
  if ($text -match '(?m)^\s*function\s+killswitch\b') { return $null }
  $text.TrimEnd() + "`r`n`r`n" + $block + "`r`n"
}

function Add-ProfileCommand {
  $profilePath = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell\profile.ps1'
  $text = if (Test-Path -LiteralPath $profilePath) { [string](Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8) } else { '' }
  $block = @"
$MarkBegin
# killswitch [status|on|off|simulate]; on/off/simulate ask for admin rights (UAC)
function killswitch {
    param(
        [Parameter(Position = 0)]
        [ValidateSet('status', 'on', 'off', 'simulate')]
        [string]`$Command = 'status'
    )
    & '$Ps51' -NoProfile -ExecutionPolicy Bypass -File '$Target' `$Command
}
$MarkEnd
"@
  $new = Set-KillswitchBlock $text $block
  if ($null -eq $new) {
    Write-Host "[!!] В $profilePath есть своя function killswitch без маркеров, не трогаю. Она должна вызывать $Target."
    return
  }
  if ($new -ceq $text) { Write-Host "[OK] Команда killswitch уже есть в $profilePath"; return }
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $profilePath) | Out-Null
  Set-Content -LiteralPath $profilePath -Value $new -NoNewline -Encoding UTF8
  Write-Host "[OK] Команда killswitch записана в $profilePath (работает в новых окнах PowerShell 7)."
}

# Old versions installed to C:\ProgramData\HappKillSwitch. Remove only our own files and then the folder
# itself, non-recursively: never follow a junction or delete whatever else someone put there.
function Remove-OldInstallDir {
  if (-not (Test-Path -LiteralPath $OldDir)) { return }
  $item = Get-Item -LiteralPath $OldDir -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    [IO.Directory]::Delete($OldDir, $false)   # removes the link itself, not its target
    Write-Host "[OK] Убрана ссылка $OldDir."
    return
  }
  foreach ($f in 'happ-killswitch.ps1', 'install.log') {
    $p = Join-Path $OldDir $f
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
  }
  try { [IO.Directory]::Delete($OldDir, $false); Write-Host "[OK] Старая папка $OldDir удалена." }
  catch { Write-Host "[!!] В $OldDir остались чужие файлы, папку не удаляю. Скрипт оттуда больше не используется." }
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
# The folder inherits the Program Files ACL: only administrators, SYSTEM and TrustedInstaller may write.
if ((Test-Path -LiteralPath $InstallDir) -and
    ((Get-Item -LiteralPath $InstallDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  throw "$InstallDir - ссылка, а не папка. Удали её вручную и запусти установку снова."
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Start-Transcript -Path (Join-Path $InstallDir 'install.log') -Force | Out-Null
try {
  Copy-Item -LiteralPath $Src -Destination $Target -Force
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
    Write-Host '[XX] Есть ошибки (сообщения [XX] выше). Если фильтры поставились, kill switch включён и без VPN интернета нет. Проверь: killswitch' -ForegroundColor Red
    Remove-OldInstallDir
    return
  }
  Remove-OldInstallDir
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
