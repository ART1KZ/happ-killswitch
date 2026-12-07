# Close kill switch bypass holes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Non-admin programs can no longer leave the machine through allowlisted Happ cores or the DHCP rule. Status no longer overstates protection. Happ keeps working as before.

**Architecture:**
- The embedded C# `HappKs.KillSwitch` builds WFP filters per ALE layer.
- The Happ allowlist splits into two permit filters:
  - user apps, matched by app ID only;
  - SYSTEM cores, matched by app ID AND `ALE_USER_ID`.
- The DHCP permit stays only on the recv-accept v4 layer.
- `CountFilters` counts access-denied filters separately, so status can say "unverified".

**Tech Stack:** Windows PowerShell 5.1 + Add-Type C#, WFP (fwpuclnt.dll), advapi32 for SDDL.

**Spec:** `docs/superpowers/specs/2026-12-08-close-bypass-holes-design.md`

## Global Constraints

- WFP constants:
  - `FWPM_CONDITION_ALE_USER_ID` = `af043a0a-b34d-4f86-979c-c90371af6e66`;
  - `FWP_SECURITY_DESCRIPTOR_TYPE` = 14, the value is a pointer to an `FWP_BYTE_BLOB` over a self-relative SD;
  - `FWP_ACTRL_MATCH_FILTER` = 1 (SDDL `CC`).
- SDDL for SYSTEM only: `D:(A;;CC;;;SY)`.
- SYSTEM-only apps: `happd.exe`, `core\xray.exe`, `tun\sing-box.exe`, `tun2\tun2proxy-bin.exe`.
- Any-user apps: `Happ.exe`, `happ-tcping.exe`, `happ-diag.exe`.
- Filter weights inside the sublayer:
  - loopback 15
  - user apps 14
  - system apps 14
  - tunnel 13
  - DHCP-in 12
  - LAN 11
  - block 0
- No test harness exists. Verification is a non-admin compile + status run, then an elevated `install.ps1` run by the user.

## Review Focus

- `sing-box` / `tun2proxy` TUN modes: if Happ ever launches them as the user, they lose direct access. Spec accepts this: `happd` spawns cores. README must mention `killswitch off` as recovery.
- A missing optional binary, for example no `tun2`: the system filter must still be built from the cores that exist, and `xray` is required.
- A non-admin `killswitch` while filters exist must not print "ВКЛЮЧЁН" as verified.
- `uninstall` with no script must not claim the internet works.
- Filter count changes from 24 to 25. README must not keep the old number.

---

### Task 1: Split allowlist, SYSTEM-only cores, inbound-only DHCP

**Files:** Modify `happ-killswitch.ps1` (C# block, `$AppRel`, `Get-HappApps`, `Invoke-On`, header comment).

**Interfaces:**
- `int KillSwitch.Install(string[] userApps, string[] systemApps)`.
- PowerShell `Get-HappApps` returns `[pscustomobject]@{ User = [string[]]; System = [string[]] }`.

- [ ] Add `CondUserId` GUID, `FWP_SECURITY_DESCRIPTOR_TYPE = 14`, and P/Invoke `ConvertStringSecurityDescriptorToSecurityDescriptorW` / `LocalFree`.
- [ ] Build the SYSTEM SD blob once per Install, freed in Dispose.
- [ ] In `AddLayer`:
  - add "permit Happ programs (any user)" and "permit Happ services (SYSTEM only)", the latter with app conditions OR'ed plus the user-id condition;
  - skip an empty list;
  - add DHCP only when `dir == "in" && !v6`, with UDP, local 68 and remote 67.
- [ ] Split `$AppRel` into `$UserAppRel` and `$SystemAppRel`. `Get-HappApps` keeps the xray check. Update the `Invoke-On` message and the header comment.
- [ ] Verify (non-admin):

  ```
  powershell -NoProfile -File .\happ-killswitch.ps1 status
  ```

  Expected: compiles, no layout error.
- [ ] Commit.

### Task 2: Honest status and small fixes

**Files:** `happ-killswitch.ps1` (`CountFilters`, `Get-FilterState`, `Show-Status`, elevation relaunch), `uninstall.ps1`.

- [ ] `CountFilters` sets a new `public int UnreadableFilters` for access-denied keys. `Get-FilterState` returns `Unreadable`.
- [ ] `Show-Status`, when `Unreadable -gt 0`: `Warn "Фильтры на месте ($n), но отключила ли их Windows, видно только администратору: killswitch on или status из окна администратора."`.
- [ ] Relaunch uses `Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'`.
- [ ] `uninstall.ps1`: if no script is found, print a red `[XX]`, keep the folder, `return` before the success line.
- [ ] Verify non-admin status prints the new warning. Commit.

### Task 3: README and end-to-end check

- [ ] README:
  - update the table (two app rows, DHCP inbound only);
  - change the count to 25;
  - make the WSL/Docker line a plain statement that the traffic goes around the kill switch;
  - add a warning that an open LAN allows a LAN proxy in foreign networks;
  - add that `tcping`/`diag` stay user-runnable.
- [ ] Final review by a fresh reviewer agent. Fix findings.
- [ ] User runs `install.ps1` (UAC). Check:
  - the self-test passes;
  - reconnecting Happ works;
  - server pings in the UI work;
  - a user-launched `xray.exe` with a freedom config cannot reach 1.1.1.1.
