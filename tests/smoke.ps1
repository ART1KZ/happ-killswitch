<#
  tests/smoke.ps1 - проверки без прав администратора.
  Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\smoke.ps1
  Код выхода 0 - всё прошло, 1 - есть провалы.
#>
$ErrorActionPreference = 'Stop'
$root   = Split-Path -Parent $PSScriptRoot
$script = Join-Path $root 'happ-killswitch.ps1'
$fails  = 0
function Check([bool]$ok, [string]$what) {
  if ($ok) { Write-Host "PASS $what" } else { Write-Host "FAIL $what" -ForegroundColor Red; $script:fails++ }
}

# 1. Скрипт разбирается без ошибок.
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errs)
Check ($errs.Count -eq 0) "parse happ-killswitch.ps1 ($($errs.Count) errors)"

function Get-Assigned([string]$name) {
  $a = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
      $n.Left.Extent.Text -eq "`$$name" }, $true) | Select-Object -First 1
  if (-not $a) { return $null }
  , @($a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) |
      ForEach-Object { $_.Value })
}

# 2. Белый список разделён: ядра только под SYSTEM, окно и утилиты под любым пользователем.
$sys  = Get-Assigned 'SystemAppRel'
$user = Get-Assigned 'UserAppRel'
Check ($null -ne $sys -and $null -ne $user) 'SystemAppRel and UserAppRel defined'
$wantSys  = 'happd.exe', 'core\xray.exe', 'tun\sing-box.exe', 'tun2\tun2proxy-bin.exe'
$wantUser = 'Happ.exe', 'happ-tcping.exe', 'happ-diag.exe'
Check ($null -ne $sys -and -not (Compare-Object @($sys) $wantSys)) "SystemAppRel = $($wantSys -join ', ')"
Check ($null -ne $user -and -not (Compare-Object @($user) $wantUser)) "UserAppRel = $($wantUser -join ', ')"

# 3. C# компилируется, раскладка структур верна, план фильтров правильный.
$csAst = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left.Extent.Text -eq '$cs' }, $true) | Select-Object -First 1
$cs = $csAst.Right.Expression.Value
$job = Start-Job -ArgumentList $cs -ScriptBlock {
  param($cs)
  Add-Type -TypeDefinition $cs -Language CSharp
  [HappKs.KillSwitch]::LayoutCheck()
  $sd = [HappKs.KillSwitch]::BuildSd('D:(A;;CC;;;SY)')
  $back = (New-Object System.Security.AccessControl.RawSecurityDescriptor ([byte[]]$sd), 0).GetSddlForm('All')
  [pscustomobject]@{
    Sddl = $back
    Plan = [HappKs.KillSwitch]::Plan(1, 1)
    PlanNoSystem = [HappKs.KillSwitch]::Plan(1, 0)
  }
}
$r = $null
try { $r = Receive-Job (Wait-Job $job -Timeout 120) -ErrorAction Stop } catch { Write-Host $_ -ForegroundColor Red }
Remove-Job $job -Force
Check ($null -ne $r) 'C# compiles, LayoutCheck passes'
if ($r) {
  Check ($r.Sddl -eq 'D:(A;;CC;;;SY)') "SYSTEM-only SD round-trips (got '$($r.Sddl)')"
  $plan = @($r.Plan)
  Check ($plan.Count -eq 25) "25 filters planned (got $($plan.Count))"
  Check (@($plan | Where-Object { $_ -like '*permit DHCP*' }).Count -eq 1) 'exactly one DHCP filter'
  Check (@($plan | Where-Object { $_ -like 'in v4|permit DHCP*' }).Count -eq 1) 'DHCP filter is inbound IPv4 only'
  Check (@($plan | Where-Object { $_ -like '*permit Happ services (SYSTEM only)*|user=SYSTEM*' }).Count -eq 4) 'SYSTEM-only permit on all 4 layers, with user condition'
  Check (@($plan | Where-Object { $_ -like '*permit Happ programs (any user)*' -and $_ -notlike '*user=*' }).Count -eq 4) 'any-user permit on all 4 layers, no user condition'
  Check (@($plan | Where-Object { $_ -like '*block everything else*' }).Count -eq 4) 'block on all 4 layers'
  Check (@($r.PlanNoSystem | Where-Object { $_ -like '*SYSTEM only*' }).Count -eq 0) 'empty system list adds no SYSTEM filter'
}

# 4. Статус без прав администратора не выдаёт непроверенное за "ВКЛЮЧЁН".
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script status 2>&1 | Out-String
$code = $LASTEXITCODE
# 1 is legitimate only for a reported problem, e.g. filters left by another version of the script.
$mismatch = $out -match 'от другой версии'
Check ($code -eq 0 -or ($code -eq 1 -and $mismatch)) "status exits 0, or 1 with a reported mismatch (got $code)"
if (-not $isAdmin) {
  if ($out -match 'ВЫКЛЮЧЕН') { Write-Host 'SKIP status wording: kill switch is off on this machine' }
  else {
    Check ($out -notmatch 'Kill switch ВКЛЮЧЁН') 'non-admin status does not claim verified ON'
    Check ($out -match 'только администратору' -or $mismatch) 'non-admin status says verification needs admin (or reports a mismatch)'
  }
}

# 5. uninstall без скрипта не обещает рабочий интернет.
$un = Get-Content (Join-Path $root 'uninstall.ps1') -Raw -Encoding UTF8
$notFound = [regex]::Match($un, "(?s)else \{[^}]*Скрипт не найден[^}]*\}").Value
Check ($notFound -match 'return') 'uninstall stops when the script is missing'

# 6. Повышение прав запускает powershell.exe по полному системному пути.
$raw = Get-Content $script -Raw -Encoding UTF8
Check ($raw -notmatch "Start-Process -FilePath powershell\.exe") 'elevation uses full powershell path'

if ($fails) { Write-Host "$fails FAILED" -ForegroundColor Red; exit 1 } else { Write-Host 'ALL PASSED' -ForegroundColor Green; exit 0 }
