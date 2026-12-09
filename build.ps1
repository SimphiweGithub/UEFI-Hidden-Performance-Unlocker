$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$binDir = Join-Path $root "bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

# Locate Zig 0.16+
$zig = (Get-Command zig -ErrorAction SilentlyContinue).Source
if (-not $zig) {
    $cand = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\zig.zig*" -Recurse -Filter "zig.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    if ($cand) { $zig = $cand }
}
if (-not $zig) {
    Write-Error "Zig compiler not found on PATH or WinGet packages."
    exit 1
}
Write-Host "Using Zig: $zig"

$efiOut = Join-Path $binDir "uefi-perf-audit.efi"
$exeOut = Join-Path $binDir "uefi-perf-tool.exe"
$guiOut = Join-Path $binDir "uefi-perf-gui.exe"

Write-Host "Compiling bin\uefi-perf-audit.efi (x86_64-uefi)..."
& $zig cc -target x86_64-uefi -nostdlib -std=c11 -O2 -Wall -Wextra -mno-stack-arg-probe `
    (Join-Path $root "src\uefi\uefi_perf_audit.c") -o $efiOut
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$efiSha = (Get-FileHash $efiOut -Algorithm SHA256).Hash
$efiLen = (Get-Item $efiOut).Length
Write-Host "  OK -> $efiOut ($efiLen bytes, SHA-256: $efiSha)"

# Verify PE32+ EFI_APPLICATION headers
$bytes = [System.IO.File]::ReadAllBytes($efiOut)
$peOff = [BitConverter]::ToUInt32($bytes, 0x3C)
$machine = [BitConverter]::ToUInt16($bytes, $peOff + 4)
$optMagic = [BitConverter]::ToUInt16($bytes, $peOff + 24)
$subsystem = [BitConverter]::ToUInt16($bytes, $peOff + 24 + 68)
if ($machine -ne 0x8664 -or $optMagic -ne 0x20B -or $subsystem -ne 10) {
    Write-Error ("Invalid EFI PE headers: machine=0x{0:X} magic=0x{1:X} subsystem={2}" -f $machine, $optMagic, $subsystem)
    exit 1
}
Write-Host ("  [PASS] PE32+ Header Verified: Machine=0x{0:X4}, Magic=0x{1:X4}, Subsystem={2} (EFI_APPLICATION)" -f $machine, $optMagic, $subsystem)

Write-Host "Compiling bin\uefi-perf-tool.exe (x86_64-windows-gnu)..."
& $zig cc -target x86_64-windows-gnu -std=c11 -O2 -s -Wall -Wextra `
    (Join-Path $root "src\win\uefi_perf_tool.c") -o $exeOut -ladvapi32 -lkernel32 -lshell32
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exeSha = (Get-FileHash $exeOut -Algorithm SHA256).Hash
$exeLen = (Get-Item $exeOut).Length
Write-Host "  OK -> $exeOut ($exeLen bytes, SHA-256: $exeSha)"

Write-Host "Compiling bin\uefi-perf-gui.exe (x86_64-windows-gnu GUI)..."
& $zig cc -target x86_64-windows-gnu -std=c11 -O2 -s -Wall -Wextra "-Wl,--subsystem,windows" `
    (Join-Path $root "src\win\uefi_perf_gui.c") -o $guiOut -lcomctl32 -lcomdlg32 -luser32 -lgdi32 -ladvapi32 -lkernel32 -lshell32
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$guiBytes = [System.IO.File]::ReadAllBytes($guiOut)
$guiPe = [BitConverter]::ToUInt32($guiBytes, 0x3C)
$guiSub = [BitConverter]::ToUInt16($guiBytes, $guiPe + 24 + 68)
if ($guiSub -ne 2) {
    Write-Error "Expected WINDOWS_GUI subsystem (2), got $guiSub"
    exit 1
}

$guiSha = (Get-FileHash $guiOut -Algorithm SHA256).Hash
$guiLen = (Get-Item $guiOut).Length
Write-Host "  OK -> $guiOut ($guiLen bytes, SHA-256: $guiSha)"

$manifestOut = Join-Path $binDir "uefi-perf-gui.exe.manifest"
$manifestXml = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.1.0" processorArchitecture="amd64" name="UefiPerfUnlocker.GUI" type="win32"/>
  <description>UEFI Hidden Performance Unlocker</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
                        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
'@
Set-Content -Path $manifestOut -Value $manifestXml -Encoding UTF8
Write-Host "  OK -> $manifestOut (ComCtl32 v6 + PerMonitorV2)"

Write-Host "`n=== Running Read-Only Verification Suite ==="
& $exeOut --help
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $exeOut status
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$setupBody = if ($env:UEFI_SETUP_BODY) { $env:UEFI_SETUP_BODY } else { Join-Path $env:USERPROFILE "Downloads\ifrextractor_1.6.0_win32\Section_PE32_image_Setup_Setup_body.efi" }
if (Test-Path $setupBody) {
    $parseOut = (& $exeOut parse-hii $setupBody) -join "`n"
    if ($LASTEXITCODE -ne 0) { Write-Error "parse-hii failed!"; exit 1 }
    Write-Host $parseOut

    # Assert all 29 verified BIOS 1.38.0 offsets are discovered dynamically
    $expected = @(
        "Above 4GB MMIO BIOS assignment\s+\|\s+above-4g\s+\|\s+SaSetup\s+\[0x0FA\]",
        "Memory profile\s+\|\s+mem-profile\s+\|\s+SaSetup\s+\[0x134\]",
        "SA GV\s+\|\s+sagv\s+\|\s+SaSetup\s+\[0x14B\]",
        "tCL\s+\|\s+tcl\s+\|\s+SaSetup\s+\[0x010\]",
        "tRCD/tRP\s+\|\s+trcd-trp\s+\|\s+SaSetup\s+\[0x016\]",
        "tRAS\s+\|\s+tras\s+\|\s+SaSetup\s+\[0x014\]",
        "tRFC\s+\|\s+trfc\s+\|\s+SaSetup\s+\[0x019\]",
        "NMode\s+\|\s+nmode\s+\|\s+SaSetup\s+\[0x023\]",
        "DMI Link ASPM Control\s+\|\s+dmi-aspm-sa\s+\|\s+SaSetup\s+\[0x123\]",
        "DMI Link ASPM Control\s+\|\s+dmi-aspm-pch\s+\|\s+PchSetup\s+\[0x4F6\]",
        "PEG0 Max Payload size\s+\|\s+peg0-mps\s+\|\s+SaSetup\s+\[0x07D\]",
        "CFG Lock\s+\|\s+cfg-lock\s+\|\s+CpuSetup\s+\[0x03E\]",
        "Overclocking Lock\s+\|\s+oc-lock\s+\|\s+CpuSetup\s+\[0x0DA\]",
        "Tcc Activation Offset\s+\|\s+tcc-offset\s+\|\s+CpuSetup\s+\[0x07A\]",
        "PEG0 ASPM\s+\|\s+peg0-aspm\s+\|\s+SaSetup\s+\[0x055\]",
        "Native ASPM\s+\|\s+native-aspm\s+\|\s+Setup\s+\[0x012\]",
        "PCI Express Clock Gating\s+\|\s+pcie-clock-gating\s+\|\s+PchSetup\s+\[0x0D0\]",
        "Package C State Limit\s+\|\s+pkg-cstate-limit\s+\|\s+CpuSetup\s+\[0x046\]",
        "Enhanced C-states\s+\|\s+c1e\s+\|\s+CpuSetup\s+\[0x010\]",
        "C6DRAM\s+\|\s+c6dram\s+\|\s+CpuSetup\s+\[0x0DF\]",
        "Energy Efficient Turbo\s+\|\s+ee-turbo\s+\|\s+CpuSetup\s+\[0x1AF\]",
        "Race To Halt \(RTH\)\s+\|\s+rth\s+\|\s+CpuSetup\s+\[0x00A\]",
        "Ring Down Bin\s+\|\s+ring-down-bin\s+\|\s+CpuSetup\s+\[0x1C5\]",
        "Realtime Memory Timing\s+\|\s+rt-mem-timing\s+\|\s+SaSetup\s+\[0x206\]",
        "tREFI\s+\|\s+trefi\s+\|\s+SaSetup\s+\[0x017\]",
        "tFAW\s+\|\s+tfaw\s+\|\s+SaSetup\s+\[0x012\]",
        "tRRD_L\s+\|\s+trrd-l\s+\|\s+SaSetup\s+\[0x01C\]",
        "tRRD_S\s+\|\s+trrd-s\s+\|\s+SaSetup\s+\[0x01D\]",
        "tWR\s+\|\s+twr\s+\|\s+SaSetup\s+\[0x01F\]"
    )
    foreach ($pat in $expected) {
        if ($parseOut -notmatch $pat) {
            Write-Error "Missing expected BIOS 1.38.0 IFR knob match: $pat"
            exit 1
        }
    }
    Write-Host "`n[PASS] Dynamic HII/IFR parser matched ALL 29 verified Dell G15 5510 BIOS 1.38.0 offsets!"

    & $exeOut nvram cache-hii $setupBody
    if ($LASTEXITCODE -ne 0) { Write-Error "nvram cache-hii failed!"; exit 1 }
} else {
    Write-Warning "Skipping offline Setup_body.efi IFR test (file not present at $setupBody)."
}
