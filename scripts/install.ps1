# Cài FyberPass: hai dịch vụ Windows, thư mục két khóa quyền, lối tắt Start menu.
# Chạy lại để cập nhật; két hiện có được giữ nguyên.
$ErrorActionPreference = 'Stop'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit $p.ExitCode
}

$dist = Join-Path (Split-Path $PSScriptRoot) 'dist'
$app = Join-Path $env:ProgramFiles 'FyberPass'
$data = 'C:\ProgramData\FyberPass'
$files = 'FyberPass.exe', 'fyberpass-ui.exe', 'fyberpass-service.exe', 'fyberpass-bridge.exe', 'native-host.json', 'icon.ico'
$hosts = 'HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.fyberpass.bridge',
    'HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.fyberpass.bridge'
$vault = 'FyberPassVault'
$launcher = 'FyberPassLauncher'
# Nhóm audit "File System" và "Kernel Object" của Windows.
$auditGroups = '{0CCE921D-69AE-11D9-BED3-505054503030}', '{0CCE921F-69AE-11D9-BED3-505054503030}'
$reg = 'HKLM:\SOFTWARE\FyberPass'
# Windows Home không ghi các lần truy cập bị từ chối dù đã bật audit (thử trên
# Windows 11 Home), nên ở đó không bật gì cả.
$auditable = (Get-CimInstance Win32_OperatingSystem).Caption -notmatch 'Home'

# Một cú bấm chuột vào cửa sổ này không được làm nó dừng lại (QuickEdit).
Add-Type -Name Console -Namespace FyberPass -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int h);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out int m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, int m);
'@
$stdin = [FyberPass.Console]::GetStdHandle(-10); $mode = 0
if ([FyberPass.Console]::GetConsoleMode($stdin, [ref]$mode)) {
    [void][FyberPass.Console]::SetConsoleMode($stdin, ($mode -band -bnot 0x40) -bor 0x80)
}

function Invoke-Auditpol {
    $out = & auditpol.exe @args
    if ($LASTEXITCODE -ne 0) { throw "auditpol.exe $($args -join ' '): $out" }
}

$log = Join-Path $env:TEMP 'FyberPass-install.log'
$warnings = @()

# Thay danh sách audit (SACL) của một thư mục; file bên trong thừa hưởng nó.
function Set-AuditList($path, $sddl) {
    $sd = Get-Acl $path -Audit
    $sd.SetSecurityDescriptorSddlForm($sddl, [Security.AccessControl.AccessControlSections]::Audit)
    (Get-Item $path).SetAccessControl($sd)
}

function Invoke-Sc {
    $out = & sc.exe @args
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $($args -join ' '): $out" }
}

try {
    foreach ($f in $files) {
        if (-not (Test-Path (Join-Path $dist $f))) { throw "Thiếu dist\$f. Hãy chạy scripts\build.ps1 trước." }
    }

    # ProgramData cho mọi user tạo thư mục con. Nếu ai đó đã tạo sẵn thư mục này
    # thì họ là chủ và sửa lại được quyền, nên không dùng.
    if (Test-Path $data) {
        $item = Get-Item $data -Force
        $owner = (Get-Acl $data).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $owner -notin 'S-1-5-32-544', 'S-1-5-18') {
            throw "$data đã tồn tại nhưng không do FyberPass tạo (chủ: $owner). Hãy kiểm tra, đổi tên nó rồi cài lại."
        }
    }

    foreach ($s in $launcher, $vault) {
        if (Get-Service $s -ErrorAction SilentlyContinue) { Stop-Service $s -Force }
    }
    Get-Process fyberpass-ui, fyberpass-bridge -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -like (Join-Path $app '*') } | Stop-Process -Force
    Start-Sleep -Seconds 1

    # Program Files chỉ cho admin ghi, nên app khác không thay được file exe.
    New-Item -ItemType Directory -Force $app | Out-Null
    foreach ($f in $files) { Copy-Item (Join-Path $dist $f) $app -Force }
    $ext = Join-Path $app 'extension'
    if (Test-Path $ext) { Remove-Item $ext -Recurse -Force }
    Copy-Item (Join-Path $dist 'extension') $ext -Recurse
    # Cho Chrome và Edge biết chương trình mà extension được phép gọi.
    foreach ($k in $hosts) {
        New-Item $k -Force | Out-Null
        Set-Item $k (Join-Path $app 'native-host.json')
    }

    $exe = Join-Path $app 'fyberpass-service.exe'
    if (-not (Get-Service $vault -ErrorAction SilentlyContinue)) {
        New-Service $vault -BinaryPathName "`"$exe`" vault" -DisplayName 'FyberPass Vault' -StartupType Automatic `
            -Description 'Giữ két mật khẩu FyberPass trong một tài khoản riêng.' | Out-Null
    }
    if (-not (Get-Service $launcher -ErrorAction SilentlyContinue)) {
        New-Service $launcher -BinaryPathName "`"$exe`" launcher" -DisplayName 'FyberPass Launcher' `
            -StartupType Automatic -DependsOn $vault `
            -Description 'Mở cửa sổ FyberPass tách khỏi các ứng dụng khác.' | Out-Null
    }
    # Vault: tài khoản ảo riêng, bỏ mọi đặc quyền. Launcher: chỉ giữ những gì
    # cần để mở giao diện trong phiên của người dùng.
    Invoke-Sc sidtype $vault unrestricted
    Invoke-Sc config $vault obj= "NT SERVICE\$vault"
    Invoke-Sc privs $vault SeChangeNotifyPrivilege
    # SeSecurityPrivilege: gắn danh sách audit lên tiến trình FyberPass và đọc Security log.
    $privs = 'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege/SeChangeNotifyPrivilege'
    if ($auditable) { $privs += '/SeSecurityPrivilege' }
    Invoke-Sc privs $launcher $privs
    foreach ($s in $vault, $launcher) {
        Invoke-Sc failure $s reset= 86400 actions= restart/5000/restart/5000/restart/30000
    }

    # Chỉ SYSTEM, Administrators và dịch vụ vault. Không kế thừa gì từ ProgramData.
    $sid = (New-Object Security.Principal.NTAccount "NT SERVICE\$vault").Translate(
        [Security.Principal.SecurityIdentifier]).Value
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm(
        "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$sid)")
    if (Test-Path $data) { Set-Acl $data $acl } else { [void][IO.Directory]::CreateDirectory($data, $acl) }

    # Nhật ký bảo vệ. Lỗi ở đây chỉ làm nhật ký thiếu, không chặn việc cài.
    if (-not $auditable) {
        try {
            # Trả về như trước khi FyberPass bật audit, nếu một bản cũ đã bật.
            Set-AuditList $data 'S:'
            Set-AuditList $app 'S:'
            if (Test-Path $reg) {
                foreach ($g in $auditGroups) {
                    $before = (Get-ItemProperty $reg -Name "AuditBefore$g" -ErrorAction SilentlyContinue)."AuditBefore$g"
                    if ($null -ne $before -and -not ($before -band 2)) {
                        Invoke-Auditpol /set "/subcategory:$g" /failure:disable
                    }
                }
                # Chỉ còn hai con số ghi nhớ; có máy không cho xóa khóa này, khi đó để lại.
                try { Remove-Item $reg -Recurse -ErrorAction Stop } catch { & reg.exe delete 'HKLM\SOFTWARE\FyberPass' /f 2>&1 | Out-Null }
            }
        } catch {
            $warnings += "Chưa trả được cài đặt audit về như cũ: $_"
        }
    } else {
    try {
        # Mỗi lần một chương trình bị từ chối khi mở thư mục két, file trong đó
        # hay file chương trình, Windows ghi lại tên nó. Không ghi lần được phép.
        Set-AuditList $data 'S:(AU;OICIFA;0xf017f;;;WD)'
        Set-AuditList $app 'S:(AU;OICIFA;0xd0156;;;WD)'
        # Bật ghi các lần truy cập bị từ chối vào Security log. Nhớ cài đặt cũ để
        # gỡ FyberPass trả lại đúng như vậy.
        if (-not (Test-Path $reg)) { New-Item $reg -Force | Out-Null }
        $csv = Join-Path $env:TEMP "fyberpass-audit-$PID.csv"
        Invoke-Auditpol /backup "/file:$csv"
        $policy = Get-Content $csv
        Remove-Item $csv
        foreach ($g in $auditGroups) {
            $name = "AuditBefore$g"
            if ($null -eq (Get-ItemProperty $reg -Name $name -ErrorAction SilentlyContinue)) {
                $before = 0
                $row = $policy | Where-Object { $_ -match [regex]::Escape($g) } | Select-Object -First 1
                if ($row -and (($row -split ',')[-1] -match '^\d+$')) { $before = [int](($row -split ',')[-1]) }
                New-ItemProperty $reg -Name $name -Value $before -PropertyType DWord | Out-Null
            }
            Invoke-Auditpol /set "/subcategory:$g" /failure:enable
        }
    } catch {
        $warnings += "Chưa bật được nhật ký bảo vệ: $_"
    }
    }

    # Khi có sự cố, Windows không ghi bộ nhớ của FyberPass vào báo cáo lỗi.
    $wer = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
    if (-not (Test-Path $wer)) { New-Item $wer -Force | Out-Null }
    foreach ($f in 'fyberpass-service.exe', 'fyberpass-ui.exe', 'fyberpass-bridge.exe') {
        New-ItemProperty $wer -Name $f -Value 1 -PropertyType DWord -Force | Out-Null
    }

    Start-Service $vault
    Start-Service $launcher

    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\FyberPass.lnk'))
    $lnk.TargetPath = Join-Path $app 'FyberPass.exe'
    $lnk.IconLocation = Join-Path $app 'icon.ico'
    $lnk.Save()

    $state = foreach ($g in $auditGroups) { (& auditpol.exe /get "/subcategory:$g" /r | Select-Object -Last 1) }
    (@($warnings) + "audit bật: $auditable" + $state) -join "`r`n" | Out-File $log -Encoding utf8
    foreach ($w in $warnings) { Write-Host $w -ForegroundColor Yellow }
    Write-Host 'Đã cài xong. Mở FyberPass từ Start menu.' -ForegroundColor Green
    Start-Sleep -Seconds 2
    exit 0
} catch {
    "Cài đặt thất bại: $_`r`n$($_.ScriptStackTrace)" | Out-File $log -Encoding utf8
    Write-Host "Cài đặt thất bại: $_" -ForegroundColor Red
    Read-Host 'Nhấn Enter để đóng'
    exit 1
}
