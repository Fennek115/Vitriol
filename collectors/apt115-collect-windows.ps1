<#
============================================================================
 apt115-collect-windows.ps1 — Colector forense (Windows) para APT115
============================================================================

 QUÉ HACE (y qué NO hace)
 ------------------------
 Este script SOLO RECOLECTA. No parsea, no interpreta, no analiza nada: copia
 los artefactos forenses de un sistema Windows vivo a una carpeta de staging con
 un layout que mapea 1:1 a las tools del grupo "Forensics" de APT115
 (https://fennek.org/apt115/). El análisis lo hace APT115 en el navegador,
 100% offline: abrís la tool, arrastrás el archivo recolectado y listo.

 Cada subcarpeta de la salida lleva el NOMBRE de la tool que la consume:

     apt115-loot-<host>-<UTC>\
       MANIFEST.txt      -> inventario (origen, tamaño, sha256, tool destino, admin?)
       sqlitef\          -> *.sqlite / DBs de navegador (History, Cookies...) + -wal/-journal/-shm
       jumplist\         -> *.automaticDestinations-ms + *.customDestinations-ms
       mft\              -> $MFT extraído del volumen NTFS
       regf\             -> SYSTEM, SOFTWARE, SAM, SECURITY + NTUSER.DAT por usuario
       evtx\             -> *.evtx (Event Logs)

 Se genera además apt115-loot-*.zip y SE CONSERVA la carpeta (para arrastrar
 los archivos sin descomprimir).

 ALCANCE / ÉTICA
 ---------------
 Herramienta DEFENSIVA para respuesta a incidentes / triage forense sobre
 sistemas PROPIOS o con autorización explícita. Es transparente: el MANIFEST
 lista exactamente qué se copió y de dónde. No oculta nada, no cifra, no
 transmite nada. La salida queda en disco local; moverla es decisión (manual)
 del analista.

 EL DESAFÍO — ARCHIVOS BLOQUEADOS EN CALIENTE
 --------------------------------------------
 En un sistema vivo, el SO mantiene ABIERTOS varios de estos artefactos, así que
 una copia normal falla. Vías DFIR estándar usadas aquí, de menos a más privilegio:
   * Hives del registro (SYSTEM/SOFTWARE/SAM/SECURITY): `reg save` (lee el hive
     cargado, no el archivo bloqueado). Requiere admin (SeBackupPrivilege).
   * NTUSER.DAT del usuario LOGUEADO: `reg save HKCU` (idem, sin tocar el archivo).
     NTUSER.DAT de usuarios DESLOGUEADOS: copia directa (no está bloqueado).
   * Event Logs (.evtx): `wevtutil epl` exporta sin necesitar acceso al archivo
     bloqueado (la mayoría de los canales sin admin; Security SÍ necesita admin).
   * $MFT: NO se puede abrir como archivo -> lectura RAW del volumen (`\\.\C:`),
     que requiere admin. Se prefiere un snapshot VSS (consistente); si no, raw live.
   * Jump Lists / SQLite en uso: se abren con FileShare ReadWrite+Delete (permite
     leer un archivo que otro proceso tiene abierto). Para SQLite se copian además
     los -wal/-journal/-shm (el -wal puede tener escrituras no volcadas al principal;
     APT115 hoy lee SOLO el principal, pero el WAL se conserva para no perder datos).

 El script usa la VÍA MENOS PRIVILEGIADA que funcione y AVISA cuando algo necesita
 admin y no lo tiene (se saltea, no falla).

 BASES OSS (se porta la LÓGICA DE RUTAS, no el código)
 -----------------------------------------------------
   * KAPE Targets (Eric Zimmerman, comunidad): rutas canónicas de artefactos Windows.
   * CyLR — Live Response Collector (Apache-2.0): patrón staging + VSS + raw $MFT.
 Aquí no se copia código: solo el conocimiento de DÓNDE viven los artefactos
 (verificado además contra APT115 HANDOFF §2) y el patrón de recolección.

 USO
 ---
   powershell -ExecutionPolicy Bypass -File apt115-collect-windows.ps1 [-Out DIR] [-NoArchive] [-NoVSS]
     -Out DIR     carpeta donde crear el staging (default: directorio actual)
     -NoArchive   no generar el .zip (solo la carpeta)
     -NoVSS       no intentar Volume Shadow Copy (usa reg save + raw live directo)
   Ejecutá en una consola ELEVADA (como administrador) para el set completo.

============================================================================
#>

[CmdletBinding()]
param(
    [string]$Out = (Get-Location).Path,
    [switch]$NoArchive,
    [switch]$NoVSS
)

$ErrorActionPreference = 'Continue'
Set-StrictMode -Version 2

# ----------------------------- estado global -------------------------------
$script:WarnCount = 0
$script:Manifest  = $null

function Write-Log  { param($m) Write-Host "[*] $m" }
function Write-Ok   { param($m) Write-Host "[+] $m" -ForegroundColor Green }
function Write-Warn { param($m) Write-Host "[!] $m" -ForegroundColor Yellow; $script:WarnCount++ }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltinRole]::Administrator)
}

# ----------------------------- inicialización ------------------------------
$Host_       = $env:COMPUTERNAME
$Stamp       = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$LootName    = "apt115-loot-$Host_-$Stamp"
$Loot        = Join-Path $Out $LootName
$ManifestPath= Join-Path $Loot 'MANIFEST.txt'
$IsAdmin     = Test-Admin

New-Item -ItemType Directory -Path $Loot -Force | Out-Null

@(
    "APT115 - colector forense (Windows)"
    "Host:      $Host_"
    "SO:        $([Environment]::OSVersion.VersionString)"
    "Fecha UTC: $Stamp"
    "Operador:  $([Environment]::UserName)  (admin: $IsAdmin)"
    "Marco:     respuesta a incidentes / triage autorizado (defensivo)."
    "Nota:      cada carpeta = tool de APT115. Arrastra el archivo a esa tool."
    "           Los sidecar -wal/-journal acompanan al SQLite (APT115 lee el principal)."
    ""
    ("{0,-10} | {1,12} | {2,-64} | {3}" -f "TOOL","SIZE(B)","SHA256","ORIGEN")
    ("-" * 111)
) | Set-Content -Path $ManifestPath -Encoding UTF8

if (-not $IsAdmin) {
    Write-Warn "NO estas elevado: hives del sistema, `$MFT y el log Security se saltearan."
    Write-Warn "    Reejecuta la consola 'Como administrador' para el set completo."
}

# --------------------------- helpers de registro ---------------------------
# Anota una fila en el MANIFEST y (si el archivo existe) calcula su sha256.
function Add-Manifest {
    param([string]$Tool, [string]$Origin, [string]$DestFile, [string]$Label = "")
    $size = "?"; $hash = "-"
    if ($DestFile -and (Test-Path -LiteralPath $DestFile)) {
        $fi = Get-Item -LiteralPath $DestFile
        $size = $fi.Length
        try { $hash = (Get-FileHash -LiteralPath $DestFile -Algorithm SHA256).Hash.ToLower() } catch {}
    }
    $lbl = if ($Label) { "  [$Label]" } else { "" }
    ("{0,-10} | {1,12} | {2,-64} | {3}{4}" -f $Tool, $size, $hash, $Origin, $lbl) |
        Add-Content -Path $ManifestPath -Encoding UTF8
}

# Copia un archivo posiblemente BLOQUEADO usando FileShare ReadWrite+Delete.
function Copy-Locked {
    param([string]$Src, [string]$Dst)
    $in = $null; $out = $null
    try {
        $in  = [System.IO.File]::Open($Src, [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    [System.IO.FileShare]'ReadWrite, Delete')
        $out = [System.IO.File]::Create($Dst)
        $in.CopyTo($out)
        return $true
    } catch { return $false }
    finally {
        if ($out) { $out.Dispose() }
        if ($in)  { $in.Dispose() }
    }
}

# Recolecta un archivo -> carpeta de la tool, con nombre aplanado (evita colisiones
# entre perfiles/usuarios). Devuelve la ruta destino o $null.
function Get-Artifact {
    param([string]$Src, [string]$Tool, [string]$Label = "", [string]$NameHint = "")
    if (-not (Test-Path -LiteralPath $Src)) { return $null }
    $destDir = Join-Path $Loot $Tool
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    $flat = if ($NameHint) { $NameHint } else {
        ($Src -replace '^[A-Za-z]:\\','' -replace '[\\/]','-')
    }
    $dest = Join-Path $destDir $flat
    $ok = $false
    try { Copy-Item -LiteralPath $Src -Destination $dest -Force -ErrorAction Stop; $ok = $true }
    catch { $ok = Copy-Locked -Src $Src -Dst $dest }   # fallback: archivo bloqueado
    if ($ok -and (Test-Path -LiteralPath $dest)) {
        Add-Manifest -Tool $Tool -Origin $Src -DestFile $dest -Label $Label
        Write-Ok "$Tool  <-  $Src"
        return $dest
    } else {
        Write-Warn "no se pudo copiar: $Src"
        Add-Manifest -Tool $Tool -Origin $Src -DestFile "" -Label "FALLO"
        return $null
    }
}

# ------------------------------ VSS (snapshot) -----------------------------
# Crea un Volume Shadow Copy de C:\ para leer artefactos bloqueados de forma
# CONSISTENTE. Devuelve el DeviceObject (\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN)
# o $null. Requiere admin.
$script:ShadowId = $null
function New-Shadow {
    if ($NoVSS -or -not $IsAdmin) { return $null }
    try {
        $cls = [wmiclass]"root\cimv2:Win32_ShadowCopy"
        $res = $cls.Create("$env:SystemDrive\", "ClientAccessible")
        if ($res.ReturnValue -ne 0) { Write-Warn "VSS Create devolvio $($res.ReturnValue)"; return $null }
        $script:ShadowId = $res.ShadowID
        $sc = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $res.ShadowID }
        if ($sc) { Write-Ok "VSS creado: $($sc.DeviceObject)"; return $sc.DeviceObject }
    } catch { Write-Warn "VSS no disponible: $($_.Exception.Message)" }
    return $null
}
function Remove-Shadow {
    if ($script:ShadowId) {
        try {
            Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $script:ShadowId } |
                Remove-CimInstance -ErrorAction Stop
            Write-Log "VSS eliminado."
        } catch { Write-Warn "no se pudo eliminar el VSS ($($script:ShadowId)); borralo con: vssadmin delete shadows" }
    }
}

# ======================================================================
#  Extractor de $MFT por lectura RAW del volumen NTFS.
#  Portado de la spec NTFS (BPB + registros FILE + data runs del atributo
#  $DATA 0x80 no residente). Referencia conceptual: RawCopy / MFTECmd / dfir_ntfs.
#  'VolumePath' es "\\.\C:" (raw live) o el DeviceObject de un VSS.
# ======================================================================
function Read-Aligned {
    param([System.IO.FileStream]$fs, [long]$offset, [int]$length, [int]$sector)
    # Las lecturas raw deben ser multiplo del tamano de sector y estar alineadas.
    $start = [long][math]::Floor($offset / $sector) * $sector
    $end   = [long][math]::Ceiling(($offset + $length) / [double]$sector) * $sector
    $span  = [int]($end - $start)
    $buf   = New-Object byte[] $span
    $null  = $fs.Seek($start, [System.IO.SeekOrigin]::Begin)
    $read  = 0
    while ($read -lt $span) {
        $n = $fs.Read($buf, $read, $span - $read)
        if ($n -le 0) { break }
        $read += $n
    }
    $out = New-Object byte[] $length
    [Array]::Copy($buf, [int]($offset - $start), $out, 0, $length)
    return $out
}

function Invoke-ApplyFixup {
    param([byte[]]$rec, [int]$sector)
    # Update Sequence Array: los ultimos 2 B de cada sector se reemplazan por los
    # valores originales guardados en la USA (spec NTFS de registros FILE/INDX).
    $usaOff = [BitConverter]::ToUInt16($rec, 4)
    $usaCnt = [BitConverter]::ToUInt16($rec, 6)
    if ($usaCnt -lt 1) { return }
    for ($i = 1; $i -lt $usaCnt; $i++) {
        $pos = ($i * $sector) - 2
        if ($pos + 1 -ge $rec.Length) { break }
        $rec[$pos]     = $rec[$usaOff + ($i * 2)]
        $rec[$pos + 1] = $rec[$usaOff + ($i * 2) + 1]
    }
}

function Export-MFT {
    param([string]$VolumePath, [string]$Label)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($VolumePath, [System.IO.FileMode]::Open,
                  [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    } catch {
        Write-Warn "no se pudo abrir el volumen $VolumePath ($($_.Exception.Message)) -- se necesita admin."
        return $null
    }
    try {
        # --- BPB (BIOS Parameter Block) del boot sector NTFS ---
        $boot        = Read-Aligned -fs $fs -offset 0 -length 512 -sector 512
        $bytesPerSec = [BitConverter]::ToUInt16($boot, 0x0B)
        $secPerClus  = $boot[0x0D]
        if ($bytesPerSec -eq 0 -or $secPerClus -eq 0) { Write-Warn "BPB invalido en $VolumePath"; return $null }
        $clusterSize = [long]$bytesPerSec * $secPerClus
        $mftCluster  = [BitConverter]::ToUInt64($boot, 0x30)
        $rawFrs      = [int]$boot[0x40]     # clusters/registro; si <0 => 2^abs bytes
        if ($rawFrs -gt 127) { $rawFrs = $rawFrs - 256 }   # byte con signo (0xF6 = -10)
        $frs         = if ($rawFrs -lt 0) { [int][math]::Pow(2, [math]::Abs($rawFrs)) }
                       else { [int]($rawFrs * $clusterSize) }
        if ($frs -le 0) { $frs = 1024 }
        $mftByteOff  = [long]$mftCluster * $clusterSize

        # --- registro 0 = el propio $MFT ---
        $rec = Read-Aligned -fs $fs -offset $mftByteOff -length $frs -sector $bytesPerSec
        if ([System.Text.Encoding]::ASCII.GetString($rec, 0, 4) -ne 'FILE') {
            Write-Warn "el registro 0 no es un FILE record (¿volumen no-NTFS?)"; return $null
        }
        Invoke-ApplyFixup -rec $rec -sector $bytesPerSec

        # --- recorrer atributos hasta el $DATA (0x80) no residente ---
        $attrOff = [BitConverter]::ToUInt16($rec, 0x14)
        $runs = $null; $mftRealSize = 0L
        while ($attrOff -lt $rec.Length - 4) {
            $type = [BitConverter]::ToUInt32($rec, $attrOff)
            if ($type -eq 0xFFFFFFFF) { break }
            $len  = [BitConverter]::ToUInt32($rec, $attrOff + 4)
            if ($len -eq 0) { break }
            if ($type -eq 0x80) {
                $nonResident = $rec[$attrOff + 8]
                if ($nonResident -eq 1) {
                    $mftRealSize = [BitConverter]::ToInt64($rec, $attrOff + 0x30)
                    $runOff = [BitConverter]::ToUInt16($rec, $attrOff + 0x20)
                    $runs   = $attrOff + $runOff
                }
                break
            }
            $attrOff += $len
        }
        if ($null -eq $runs) { Write-Warn "no se hallo `$DATA no residente del `$MFT"; return $null }

        # --- parsear los data runs y volcar cada extent al archivo de salida ---
        $destDir = Join-Path $Loot 'mft'
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
        $destFile = Join-Path $destDir '$MFT'
        $outFs = [System.IO.File]::Create($destFile)
        $written = 0L; $prevLcn = 0L; $p = $runs
        try {
            while ($p -lt $rec.Length) {
                $hdr = $rec[$p]; $p++
                if ($hdr -eq 0) { break }
                $lenBytes = $hdr -band 0x0F
                $offBytes = ($hdr -shr 4) -band 0x0F
                if ($lenBytes -eq 0) { break }
                # longitud del run (LE, sin signo)
                $runLen = 0L
                for ($i = 0; $i -lt $lenBytes; $i++) { $runLen = $runLen -bor ([long]$rec[$p + $i] -shl (8 * $i)) }
                $p += $lenBytes
                # delta de offset (LE, con signo)
                $delta = 0L
                if ($offBytes -gt 0) {
                    for ($i = 0; $i -lt $offBytes; $i++) { $delta = $delta -bor ([long]$rec[$p + $i] -shl (8 * $i)) }
                    $signBit = 1L -shl (8 * $offBytes - 1)
                    if ($delta -band $signBit) { $delta = $delta - (1L -shl (8 * $offBytes)) }  # extender signo
                    $p += $offBytes
                    $prevLcn += $delta
                } else {
                    # run disperso (sparse) — no deberia darse en $MFT; se saltea
                    $p += $offBytes
                    continue
                }
                # leer los clusters de este extent y volcarlos
                $extentOff = $prevLcn * $clusterSize
                $extentLen = $runLen * $clusterSize
                $chunk = 4L * 1024 * 1024   # 4 MiB por lectura
                $doneEx = 0L
                while ($doneEx -lt $extentLen) {
                    $this = [int][math]::Min($chunk, $extentLen - $doneEx)
                    $data = Read-Aligned -fs $fs -offset ($extentOff + $doneEx) -length $this -sector $bytesPerSec
                    $outFs.Write($data, 0, $this)
                    $doneEx += $this; $written += $this
                }
            }
        } finally { $outFs.Dispose() }

        # truncar al tamano real declarado por $DATA (los runs redondean a cluster)
        if ($mftRealSize -gt 0 -and $mftRealSize -lt $written) {
            $tr = [System.IO.File]::Open($destFile, 'Open', 'Write')
            $tr.SetLength($mftRealSize); $tr.Dispose()
        }
        Add-Manifest -Tool 'mft' -Origin "$VolumePath (`$MFT raw)" -DestFile $destFile -Label $Label
        Write-Ok "mft  <-  `$MFT extraido de $VolumePath ($([math]::Round((Get-Item -LiteralPath $destFile).Length/1MB,1)) MB)"
        return $destFile
    } catch {
        Write-Warn "fallo la extraccion del `$MFT: $($_.Exception.Message)"
        return $null
    } finally { if ($fs) { $fs.Dispose() } }
}

# ============================================================================
#                              RECOLECCIÓN
# ============================================================================
$shadow = New-Shadow   # $null si -NoVSS / sin admin / no disponible

# --- helper: ruta equivalente dentro del snapshot VSS, o la ruta viva ---
function Resolve-Source {
    param([string]$LivePath)   # p.ej. C:\Windows\System32\config\SYSTEM
    if ($shadow) {
        $rel = $LivePath -replace '^[A-Za-z]:\\',''
        $cand = "$shadow\$rel"
        if (Test-Path -LiteralPath $cand) { return $cand }
    }
    return $LivePath
}

# =============================== regf (hives) ================================
# Origen (APT115 HANDOFF §2, tool `regf`):
#   %SystemRoot%\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY}  (bloqueados)
#   NTUSER.DAT por usuario (C:\Users\<u>\NTUSER.DAT)             (el logueado, bloqueado)
Write-Log "Recolectando hives del registro (regf) ..."
$regfDir = Join-Path $Loot 'regf'; New-Item -ItemType Directory -Path $regfDir -Force | Out-Null
$sysHives = @('SYSTEM','SOFTWARE','SAM','SECURITY')
if ($IsAdmin) {
    foreach ($h in $sysHives) {
        $dest = Join-Path $regfDir $h
        # `reg save` lee el hive CARGADO (no el archivo bloqueado). Necesita SeBackupPrivilege (admin).
        & reg.exe save "HKLM\$h" "$dest" /y 2>$null | Out-Null
        if (Test-Path -LiteralPath $dest) {
            Add-Manifest -Tool 'regf' -Origin "HKLM\$h (reg save)" -DestFile $dest -Label 'hive-sistema'
            Write-Ok "regf  <-  HKLM\$h"
        } else {
            # fallback: copiar el archivo via VSS si el reg save fallo
            $src = Resolve-Source "$env:SystemRoot\System32\config\$h"
            Get-Artifact -Src $src -Tool 'regf' -Label 'hive-sistema' -NameHint $h | Out-Null
        }
    }
} else {
    Write-Warn "sin admin: se omiten SYSTEM/SOFTWARE/SAM/SECURITY (necesitan reg save elevado o VSS)."
}

# NTUSER.DAT por usuario. El del usuario ACTUAL: `reg save HKCU` (sin lock).
# Los de otros usuarios: copia directa si estan deslogueados; VSS si estan cargados.
$curNt = Join-Path $regfDir 'NTUSER.DAT_CURRENT'
& reg.exe save 'HKCU' "$curNt" /y 2>$null | Out-Null
if (Test-Path -LiteralPath $curNt) {
    Add-Manifest -Tool 'regf' -Origin "HKCU (reg save; usuario $env:UserName)" -DestFile $curNt -Label 'ntuser-actual'
    Write-Ok "regf  <-  HKCU (NTUSER.DAT del usuario actual)"
}
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $nt = Join-Path $_.FullName 'NTUSER.DAT'
    if (Test-Path -LiteralPath $nt) {
        $src = Resolve-Source $nt
        Get-Artifact -Src $src -Tool 'regf' -Label "ntuser-$($_.Name)" -NameHint "NTUSER.DAT_$($_.Name)" | Out-Null
    }
}

# ================================== evtx ====================================
# Origen (APT115 HANDOFF §2, tool `evtx`): %SystemRoot%\System32\winevt\Logs\*.evtx
# `wevtutil epl` exporta un canal a un .evtx sin necesitar acceso al archivo
# bloqueado (la mayoria sin admin; Security necesita admin).
Write-Log "Recolectando Event Logs (evtx) ..."
$evtxDir = Join-Path $Loot 'evtx'; New-Item -ItemType Directory -Path $evtxDir -Force | Out-Null
$channels = @('Security','System','Application',
              'Microsoft-Windows-Sysmon/Operational',
              'Microsoft-Windows-PowerShell/Operational',
              'Windows PowerShell',
              'Microsoft-Windows-TaskScheduler/Operational',
              'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
              'Microsoft-Windows-Windows Defender/Operational')
foreach ($ch in $channels) {
    $safe = ($ch -replace '[\\/ ]','_') + '.evtx'
    $dest = Join-Path $evtxDir $safe
    & wevtutil.exe epl "$ch" "$dest" /ow:true 2>$null | Out-Null
    if (Test-Path -LiteralPath $dest) {
        Add-Manifest -Tool 'evtx' -Origin "$ch (wevtutil epl)" -DestFile $dest -Label 'evtx'
        Write-Ok "evtx  <-  $ch"
    } else {
        if ($ch -eq 'Security' -and -not $IsAdmin) { Write-Warn "canal Security necesita admin -- omitido." }
    }
}

# ================================ jumplist ==================================
# Origen (APT115 HANDOFF §2, tool `jumplist`):
#   %AppData%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms
#   %AppData%\Microsoft\Windows\Recent\CustomDestinations\*.customDestinations-ms
# Se recorren TODOS los perfiles de usuario. Bloqueados por Explorer -> Copy-Locked/VSS.
Write-Log "Recolectando Jump Lists (jumplist) ..."
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $u = $_.Name
    foreach ($sub in @('AutomaticDestinations','CustomDestinations')) {
        $dir = Join-Path $_.FullName "AppData\Roaming\Microsoft\Windows\Recent\$sub"
        $srcDir = Resolve-Source $dir
        if (Test-Path -LiteralPath $srcDir) {
            Get-ChildItem -LiteralPath $srcDir -File -ErrorAction SilentlyContinue | ForEach-Object {
                Get-Artifact -Src $_.FullName -Tool 'jumplist' -Label "$u/$sub" -NameHint "$u-$($_.Name)" | Out-Null
            }
        }
    }
}

# ================================= sqlitef ==================================
# Origen (APT115 HANDOFF §2, tool `sqlitef`): perfiles de navegador y DBs de apps.
# Chromium-family: DBs sin extension (History, Cookies, Web Data, Login Data...).
# Firefox: *.sqlite. Se copian ademas los hermanos -wal/-journal/-shm.
Write-Log "Recolectando SQLite (sqlitef) ..."
function Get-Sqlite {
    param([string]$Db, [string]$Label)
    $main = Get-Artifact -Src (Resolve-Source $Db) -Tool 'sqlitef' -Label $Label `
                -NameHint (($Db -replace '^[A-Za-z]:\\','' -replace '[\\/]','-'))
    if ($main) {
        foreach ($ext in @('-wal','-journal','-shm')) {
            $sib = "$Db$ext"
            if (Test-Path -LiteralPath (Resolve-Source $sib)) {
                Get-Artifact -Src (Resolve-Source $sib) -Tool 'sqlitef' -Label 'sidecar-WAL' `
                    -NameHint ((("$sib") -replace '^[A-Za-z]:\\','' -replace '[\\/]','-')) | Out-Null
            }
        }
    }
}
$chromiumDbs = @('History','Cookies','Web Data','Login Data','Favicons','Top Sites','Shortcuts')
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $up = $_.FullName
    $chromiumBases = @(
        "$up\AppData\Local\Google\Chrome\User Data",
        "$up\AppData\Local\Chromium\User Data",
        "$up\AppData\Local\BraveSoftware\Brave-Browser\User Data",
        "$up\AppData\Local\Microsoft\Edge\User Data",
        "$up\AppData\Local\Vivaldi\User Data",
        "$up\AppData\Roaming\Opera Software\Opera Stable"
    )
    foreach ($base in $chromiumBases) {
        if (-not (Test-Path -LiteralPath $base)) { continue }
        Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' } | ForEach-Object {
                foreach ($d in $chromiumDbs) {
                    $db = Join-Path $_.FullName $d
                    if (Test-Path -LiteralPath $db) { Get-Sqlite -Db $db -Label "chromium-$($_.Name)" }
                }
                $netCookies = Join-Path $_.FullName 'Network\Cookies'
                if (Test-Path -LiteralPath $netCookies) { Get-Sqlite -Db $netCookies -Label 'chromium-net' }
            }
    }
    # Firefox
    $ff = "$up\AppData\Roaming\Mozilla\Firefox\Profiles"
    if (Test-Path -LiteralPath $ff) {
        Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -Filter '*.sqlite' -File -ErrorAction SilentlyContinue |
                ForEach-Object { Get-Sqlite -Db $_.FullName -Label 'firefox' }
        }
    }
}

# ==================================== mft ===================================
# Origen (APT115 HANDOFF §2, tool `mft`): raiz del volumen NTFS -> lectura RAW.
# Se prefiere el snapshot VSS (consistente); si no hay, lectura raw del volumen vivo.
Write-Log "Extrayendo `$MFT (mft) ..."
if ($shadow) {
    Export-MFT -VolumePath $shadow -Label 'via-VSS' | Out-Null
} elseif ($IsAdmin) {
    $drive = ($env:SystemDrive)   # p.ej. "C:"
    Export-MFT -VolumePath "\\.\$drive" -Label 'raw-live' | Out-Null
} else {
    Write-Warn "sin admin y sin VSS: se omite `$MFT (necesita lectura raw del volumen)."
}

# ================================== cierre ==================================
Remove-Shadow

$total = (Get-ChildItem -LiteralPath $Loot -Recurse -File |
          Where-Object { $_.Name -ne 'MANIFEST.txt' }).Count
@("", "Total de artefactos recolectados: $total", "Avisos (permisos/omisiones): $($script:WarnCount)") |
    Add-Content -Path $ManifestPath -Encoding UTF8

if (-not $NoArchive) {
    Write-Log "Empaquetando ..."
    $zip = Join-Path $Out "$LootName.zip"
    try {
        Compress-Archive -Path $Loot -DestinationPath $zip -Force -ErrorAction Stop
        Write-Ok "archivo: $zip"
    } catch { Write-Warn "no se pudo comprimir: $($_.Exception.Message)" }
}

Write-Host ""
Write-Ok "Listo. $total artefactos en:"
Write-Host "    $Loot"
if ($script:WarnCount -gt 0) { Write-Warn "$($script:WarnCount) avisos -- revisa el MANIFEST y/o reejecuta elevado." }
Write-Host ""
Write-Host "Siguiente paso: abri https://fennek.org/apt115/  ->  grupo 'Forensics'."
Write-Host "Cada carpeta lleva el nombre de su tool: arrastra el archivo a esa tool."
