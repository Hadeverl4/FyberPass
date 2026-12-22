# Gỡ FyberPass. Két được giữ lại, trừ khi chạy với -DeleteVault và xác nhận.
param([switch]$DeleteVault)
$ErrorActionPreference = 'Stop'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    $more = if ($DeleteVault) { ' -DeleteVault' } else { '' }
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"$more"
    exit $p.ExitCode
}

$app = Join-Path $env:ProgramFiles 'FyberPass'
$data = 'C:\ProgramData\FyberPass'
try {
    foreach ($s in 'FyberPassLauncher', 'FyberPassVault') {
        if (Get-Service $s -ErrorAction SilentlyContinue) {
            Stop-Service $s -Force
            & sc.exe delete $s | Out-Null
        }
    }
    Get-Process fyberpass-ui, fyberpass-bridge -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -like (Join-Path $app '*') } | Stop-Process -Force
    Start-Sleep -Seconds 1
    if (Test-Path $app) { Remove-Item $app -Recurse -Force }
    Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\FyberPass.lnk') -ErrorAction SilentlyContinue
    $wer = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
    foreach ($k in 'Google\Chrome', 'Microsoft\Edge') {
        $key = "HKLM:\SOFTWARE\$k\NativeMessagingHosts\com.fyberpass.bridge"
        if (Test-Path $key) { Remove-Item $key -Recurse }
    }
    foreach ($f in 'fyberpass-service.exe', 'fyberpass-ui.exe', 'fyberpass-bridge.exe') {
        Remove-ItemProperty $wer -Name $f -ErrorAction SilentlyContinue
    }
    # Trả chính sách audit của Windows về như trước khi cài.
    $reg = 'HKLM:\SOFTWARE\FyberPass'
    if (Test-Path $reg) {
        foreach ($g in '{0CCE921D-69AE-11D9-BED3-505054503030}', '{0CCE921F-69AE-11D9-BED3-505054503030}') {
            $before = (Get-ItemProperty $reg -Name "AuditBefore$g" -ErrorAction SilentlyContinue)."AuditBefore$g"
            if ($null -ne $before -and -not ($before -band 2)) {
                & auditpol.exe /set "/subcategory:$g" /failure:disable | Out-Null
            }
        }
        # Chỉ còn hai con số ghi nhớ; có máy không cho xóa khóa này, khi đó để lại.
        try { Remove-Item $reg -Recurse -ErrorAction Stop } catch { & reg.exe delete 'HKLM\SOFTWARE\FyberPass' /f 2>&1 | Out-Null }
    }

    if ($DeleteVault -and (Test-Path $data)) {
        Write-Host "Sắp xóa vĩnh viễn mọi két trong $data, của tất cả người dùng trên máy này." -ForegroundColor Yellow
        if ((Read-Host 'Gõ XOA để xác nhận') -ceq 'XOA') {
            Remove-Item $data -Recurse -Force
            Write-Host 'Đã xóa két.'
        } else {
            Write-Host 'Giữ lại két.'
        }
    } elseif (Test-Path $data) {
        Write-Host "Két vẫn còn ở $data. Cài lại FyberPass là dùng tiếp được."
    }
    Write-Host 'Đã gỡ FyberPass.' -ForegroundColor Green
    Start-Sleep -Seconds 3
    exit 0
} catch {
    Write-Host "Gỡ cài đặt thất bại: $_" -ForegroundColor Red
    Read-Host 'Nhấn Enter để đóng'
    exit 1
}
