# STRIKA-1.0 Hyper-V Windows Server Lab Fleet Runner (WS2019 / WS2022 / WS2025)
#
# Runs standalone zero-DLL static Rust `strika-vectors.exe` (+crt-static) inside each
# real Hyper-V Gen2 Windows Server guest kernel via Setup\CmdLine boot hook, verifies
# all KDF/envelope/negative conformance vectors, seals a live per-VM 0x0501 envelope
# with real OS caption/build/hostname, resets SetupType=0, and restores all VMs running.
#
# Uses a guaranteed-unused drive letter (never touches Z:). Zero production VMs touched.

$ErrorActionPreference = "Stop"

$LabDir = "D:\windows-vm-lab"
$StrikaRoot = "D:\strika_crypto"
$StaticExe = "$StrikaRoot\core\rust\target\release\strika-vectors.exe"
$OutJson = "$StrikaRoot\benchmarks\windows_vm_fleet_results.json"

if (-not (Test-Path $StaticExe)) {
    throw "Static strika-vectors.exe missing at $StaticExe"
}

# Pick an unused drive letter cleanly (never Z:)
$used = (Get-PSDrive -PSProvider FileSystem).Name
$MountLetter = @("V","W","Y","X","T","S","R","Q","P") | Where-Object { $used -notcontains $_ } | Select-Object -First 1
if (-not $MountLetter) { throw "No free drive letter found for VHDX mount" }
Write-Host "Using free mount letter: ${MountLetter}:"

# Deterministic per-VM 0x0501 device keys (derived independently; no K_MASTER in guests!)
$vmTargets = @(
    @{ Name = "exultia-ws2019"; SenderId = "hv-ws2019-rust"; KDevHex = "1111111111111111111111111111111111111111111111111111111111112019"; Label = "Windows Server 2019 Datacenter" },
    @{ Name = "exultia-ws2022"; SenderId = "hv-ws2022-rust"; KDevHex = "2222222222222222222222222222222222222222222222222222222222222022"; Label = "Windows Server 2022 Datacenter" },
    @{ Name = "exultia-ws2025"; SenderId = "hv-ws2025-rust"; KDevHex = "3333333333333333333333333333333333333333333333333333333333332025"; Label = "Windows Server 2025 Datacenter" }
)

# 1. Stage static binary, vectors, and guest runner into each VHDX
foreach ($vmCfg in $vmTargets) {
    $vmName = $vmCfg.Name
    $diffVhd = "$LabDir\$vmName.vhdx"
    Write-Host "[$vmName] Staging static strika-vectors.exe & test vectors..."

    Stop-VM -Name $vmName -TurnOff -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1

    $mounted = Mount-VHD -Path $diffVhd -PassThru
    $disk = $mounted | Get-Disk
    $part = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.Size -gt 1GB } | Select-Object -First 1
    $part | Set-Partition -NewDriveLetter $MountLetter -ErrorAction Stop
    Start-Sleep -Seconds 1

    $guestDir = "${MountLetter}:\ProgramData\strika_lab"
    New-Item -ItemType Directory -Force -Path "$guestDir\vectors" | Out-Null
    Copy-Item $StaticExe "$guestDir\strika-vectors.exe" -Force
    Copy-Item "$StrikaRoot\vectors\*.json" "$guestDir\vectors\" -Force
    Remove-Item "$guestDir\strika_guest_report.json" -Force -ErrorAction SilentlyContinue

    $guestScript = @"
`$ErrorActionPreference = "Continue"
`$Dir = "C:\ProgramData\strika_lab"
`$Bin = "`$Dir\strika-vectors.exe"
`$osInfo = Get-CimInstance Win32_OperatingSystem
`$kdfOut = (& `$Bin verify-kdf "`$Dir\vectors\kdf_vectors.json" 2>&1) -join "`n"
`$kdfRc = `$LASTEXITCODE
`$envOut = (& `$Bin verify-envelopes "`$Dir\vectors\envelope_vectors.json" 2>&1) -join "`n"
`$envRc = `$LASTEXITCODE
`$negOut = (& `$Bin verify-negative "`$Dir\vectors\negative_tests.json" 2>&1) -join "`n"
`$negRc = `$LASTEXITCODE

`$msgStr = "vm=$($vmName)|host=`$(`$env:COMPUTERNAME)|os=`$(`$osInfo.Caption)|build=`$(`$osInfo.BuildNumber)"
`$msgHex = ([System.Text.Encoding]::UTF8.GetBytes(`$msgStr) | ForEach-Object { `$_.ToString("x2") }) -join ""
`$sealJson = (& `$Bin iot-seal "$($vmCfg.SenderId)" "1" "1" "$($vmCfg.KDevHex)" `$msgHex 2>&1) -join ""
`$sealRc = `$LASTEXITCODE
`$sealObj = `$null
try { `$sealObj = `$sealJson | ConvertFrom-Json } catch {}

`$report = @{
    vmName = "$($vmName)"
    label = "$($vmCfg.Label)"
    senderId = "$($vmCfg.SenderId)"
    kDevHex = "$($vmCfg.KDevHex)"
    guestHostname = `$env:COMPUTERNAME
    osCaption = `$osInfo.Caption
    osBuild = `$osInfo.BuildNumber
    kdfOutput = `$kdfOut.Trim()
    envOutput = `$envOut.Trim()
    negOutput = `$negOut.Trim()
    iotEnvelopeHex = if (`$sealObj) { `$sealObj.envelope_hex } else { "" }
    iotSessionStructBytes = if (`$sealObj) { `$sealObj.iot_session_struct_bytes } else { 0 }
    completedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    passed = (`$kdfRc -eq 0 -and `$envRc -eq 0 -and `$negRc -eq 0 -and `$sealRc -eq 0 -and `$null -ne `$sealObj)
}
`$report | ConvertTo-Json -Depth 5 | Set-Content -Path "`$Dir\strika_guest_report.json" -Encoding UTF8
Write-VolumeCache -DriveLetter C -ErrorAction SilentlyContinue
Stop-Computer -Force
"@

    Set-Content -Path "$guestDir\run_strika_guest.ps1" -Value $guestScript -Encoding UTF8
    Set-Content -Path "$guestDir\run_strika_guest.cmd" -Value "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\strika_lab\run_strika_guest.ps1`r`n" -Encoding ASCII

    reg.exe load HKLM\GuestSys "${MountLetter}:\Windows\System32\config\SYSTEM" | Out-Null
    reg.exe add "HKLM\GuestSys\Setup" /v CmdLine /t REG_SZ /d "cmd.exe /c C:\ProgramData\strika_lab\run_strika_guest.cmd" /f | Out-Null
    reg.exe add "HKLM\GuestSys\Setup" /v SetupType /t REG_DWORD /d 2 /f | Out-Null
    [gc]::Collect()
    Start-Sleep -Milliseconds 500
    reg.exe unload HKLM\GuestSys | Out-Null

    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath "${MountLetter}:\" -ErrorAction SilentlyContinue
    Dismount-VHD -Path $diffVhd
}

# 2. Boot all 3 Windows Server Hyper-V VMs in parallel!
Write-Host "Booting exultia-ws2019, exultia-ws2022, exultia-ws2025 in parallel..."
foreach ($vmCfg in $vmTargets) {
    Start-VM -Name $vmCfg.Name
}

# Wait up to 90s for all 3 guests to execute STRIKA verification and cleanly power off
for ($w = 0; $w -lt 45; $w++) {
    $running = (Get-VM -Name "exultia-ws*" | Where-Object { $_.State -eq "Running" }).Count
    if ($running -eq 0) {
        Write-Host "All 3 Windows Server guest VMs finished and powered off in $($w * 2)s."
        break
    }
    Start-Sleep -Seconds 2
}

# 3. Harvest guest reports, reset SetupType=0, and restore all 3 VMs to Running
$results = @{
    testedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    nodes = @()
}

foreach ($vmCfg in $vmTargets) {
    $vmName = $vmCfg.Name
    $diffVhd = "$LabDir\$vmName.vhdx"

    Stop-VM -Name $vmName -TurnOff -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1

    $mounted = Mount-VHD -Path $diffVhd -PassThru
    $disk = $mounted | Get-Disk
    $part = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.Size -gt 1GB } | Select-Object -First 1
    $part | Set-Partition -NewDriveLetter $MountLetter -ErrorAction Stop
    Start-Sleep -Seconds 1

    $guestJson = "${MountLetter}:\ProgramData\strika_lab\strika_guest_report.json"
    if (Test-Path $guestJson) {
        $data = Get-Content $guestJson -Raw | ConvertFrom-Json
        $results.nodes += $data
        Write-Host "[$vmName] HARVESTED OK: $($data.osCaption) (Build $($data.osBuild)) passed=$($data.passed)"
    } else {
        Write-Host "[$vmName] WARNING: strika_guest_report.json not found!"
        $results.nodes += @{
            vmName = $vmName
            label = $vmCfg.Label
            senderId = $vmCfg.SenderId
            kDevHex = $vmCfg.KDevHex
            passed = $false
        }
    }

    reg.exe load HKLM\GuestSys "${MountLetter}:\Windows\System32\config\SYSTEM" | Out-Null
    reg.exe add "HKLM\GuestSys\Setup" /v SetupType /t REG_DWORD /d 0 /f | Out-Null
    [gc]::Collect()
    Start-Sleep -Milliseconds 500
    reg.exe unload HKLM\GuestSys | Out-Null

    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath "${MountLetter}:\" -ErrorAction SilentlyContinue
    Dismount-VHD -Path $diffVhd

    Start-VM -Name $vmName
}

New-Item -ItemType Directory -Force -Path (Split-Path $OutJson) | Out-Null
$results | ConvertTo-Json -Depth 6 | Set-Content -Path $OutJson -Encoding UTF8
Write-Host "Wrote Windows Server fleet results to $OutJson"
