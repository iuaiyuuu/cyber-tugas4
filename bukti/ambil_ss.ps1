# Menjalankan perintah di jendela PowerShell sungguhan, lalu memotret jendela itu saja.
# Contoh: .\ambil_ss.ps1 -Perintah 'docker compose ps' -Keluar 02-lab\01-status.png
param(
  [Parameter(Mandatory)][string]$Perintah,
  [Parameter(Mandatory)][string]$Keluar,
  [string]$Folder,
  [int]$Kolom = 130, [int]$Baris = 36, [int]$BatasDetik = 60
)
$ErrorActionPreference = 'Stop'
if (-not $Folder) { $Folder = Join-Path $PSScriptRoot '..\lab' }
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Layar {
  public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
}
'@
[void][Layar]::SetProcessDPIAware()
$tanda = Join-Path $env:TEMP ("ss-" + [guid]::NewGuid().ToString('N'))
$Folder = (Resolve-Path $Folder).Path
$isi = @"
`$Host.UI.RawUI.WindowTitle = 'Bukti Tugas 4'
cmd /c "mode con cols=$Kolom lines=$Baris"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location -LiteralPath '$($Folder.Replace("'","''"))'
Clear-Host
Write-Host (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') -ForegroundColor DarkGray
Write-Host "PS `$(Get-Location)>" -NoNewline -ForegroundColor Cyan
Write-Host @'
 $Perintah
'@
$Perintah
`$w = Add-Type -Name W -Namespace K -PassThru -MemberDefinition '[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();'
[IO.File]::WriteAllText('$tanda', `$w::GetConsoleWindow().ToInt64())
Start-Sleep 600
"@
$kode = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($isi))
$p = Start-Process conhost.exe "powershell.exe -NoProfile -EncodedCommand $kode" -PassThru
try {
  $akhir = (Get-Date).AddSeconds($BatasDetik)
  while (-not (Test-Path $tanda)) {
    if ((Get-Date) -gt $akhir) { throw "Perintah belum selesai dalam $BatasDetik detik" }
    Start-Sleep -Milliseconds 300
  }
  Start-Sleep -Milliseconds 700
  $jendela = [IntPtr][int64](Get-Content $tanda)
  $r = New-Object Layar+RECT
  if ($jendela -eq 0 -or -not [Layar]::GetWindowRect($jendela, [ref]$r)) { throw 'Jendela terminal tidak ditemukan' }
  $gambar = New-Object Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
  $g = [Drawing.Graphics]::FromImage($gambar)
  $dc = $g.GetHdc(); $ok = [Layar]::PrintWindow($jendela, $dc, 2); $g.ReleaseHdc($dc)
  if (-not $ok) { throw 'Gagal memotret jendela' }
  $tujuan = Join-Path $PSScriptRoot $Keluar
  $gambar.Save($tujuan, [Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $gambar.Dispose()
  "tersimpan: $Keluar"
} finally {
  Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  Remove-Item $tanda -ErrorAction SilentlyContinue
}
