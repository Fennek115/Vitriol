# Colectores forenses de APT115

Scripts que **recolectan** artefactos forenses de un sistema vivo a una carpeta
de staging, lista para arrastrar a las tools del grupo **🔬 Forensics** de
[APT115](https://fennek.org/apt115/).

> **Los scripts NO parsean nada.** El análisis lo hace APT115 en el navegador,
> 100 % offline. Estos colectores solo resuelven la parte previa —localizar y
> copiar los artefactos, incluidos los que el SO mantiene **bloqueados en
> caliente**— y los dejan en carpetas cuyo nombre coincide con la tool que los
> consume.

## Uso

**Linux** (bash):

```bash
bash apt115-collect-linux.sh                 # como usuario: lo legible
sudo bash apt115-collect-linux.sh            # set completo (btmp, journals de sistema)
sudo bash apt115-collect-linux.sh -u all     # SQLite de todos los /home
#   -o DIR   carpeta de salida (default: actual)   --no-archive  sin tar.gz
```

**Windows** (PowerShell, consola **como administrador** para el set completo):

```powershell
powershell -ExecutionPolicy Bypass -File apt115-collect-windows.ps1
#   -Out DIR     carpeta de salida (default: actual)
#   -NoArchive   sin .zip        -NoVSS   sin Volume Shadow Copy
```

## Salida

```
apt115-loot-<host>-<UTC>/
  MANIFEST.txt      inventario: origen, tamaño, sha256, tool destino, ¿admin?
  sqlitef/          SQLite de navegador/apps (+ hermanos -wal/-journal/-shm)
  utmp/             utmp, wtmp, btmp (+ rotados)                     [Linux]
  journald/         *.journal de todos los machine-id               [Linux]
  jumplist/         *.automaticDestinations-ms / *.customDestinations-ms  [Windows]
  mft/              $MFT extraído del volumen NTFS                   [Windows]
  regf/             SYSTEM, SOFTWARE, SAM, SECURITY + NTUSER.DAT     [Windows]
  evtx/             *.evtx (Event Logs)                             [Windows]
```

Cada subcarpeta lleva el **nombre de la tool** de APT115. Se genera además un
`apt115-loot-*.tar.gz` (Linux) / `.zip` (Windows) y **se conserva la carpeta**
para arrastrar los archivos sin descomprimir.

| Carpeta / tool | Artefacto | Origen |
|---|---|---|
| `sqlitef` | DBs SQLite (historial, cookies, form data) | perfiles de Chrome/Firefox/Edge/Brave, `~/.config`, `%LocalAppData%` |
| `utmp` | utmp / wtmp / btmp | `/var/run/utmp`, `/var/log/wtmp`, `/var/log/btmp` |
| `journald` | journald | `/var/log/journal/<machine-id>/*.journal`, `/run/log/journal` |
| `jumplist` | Jump Lists | `%AppData%\Microsoft\Windows\Recent\{Automatic,Custom}Destinations\` |
| `mft` | `$MFT` (NTFS) | raíz del volumen NTFS (lectura raw / VSS) |
| `regf` | hives del registro | `%SystemRoot%\System32\config\` + `NTUSER.DAT` por usuario |
| `evtx` | Event Logs | `%SystemRoot%\System32\winevt\Logs\*.evtx` |

## El desafío: archivos bloqueados en caliente

En un sistema vivo el SO mantiene abiertos varios de estos artefactos, así que
una copia normal falla. Vías DFIR estándar, de **menos a más privilegio**:

- **Hives del registro** (SYSTEM/SOFTWARE/SAM/SECURITY) → `reg save` (lee el hive
  cargado, no el archivo). Requiere admin (SeBackupPrivilege).
- **NTUSER.DAT** del usuario logueado → `reg save HKCU`; los de usuarios
  deslogueados → copia directa; los cargados de otros usuarios → VSS.
- **Event Logs** (`.evtx`) → `wevtutil epl` (sin admin en la mayoría de canales;
  Security sí requiere admin).
- **`$MFT`** → no se puede abrir como archivo: **lectura raw** del volumen
  (`\\.\C:`, requiere admin) o, mejor, sobre un **snapshot VSS** consistente.
- **Jump Lists / SQLite en uso** → apertura con FileShare `ReadWrite+Delete`
  (permite leer lo que otro proceso tiene abierto). Para SQLite se copian además
  los `-wal`/`-journal`/`-shm`.

Cada script usa la vía **menos privilegiada que funcione** y **avisa** cuando algo
necesita admin y no lo tiene (lo saltea, no falla).

### Nota sobre SQLite en uso (WAL)

Con el navegador abierto, escrituras recientes pueden vivir en el archivo
`-wal` (write-ahead log) y no en el `.db` principal. APT115 `sqlitef` hoy lee
**solo el principal**, pero el colector copia el `-wal`/`-journal`/`-shm` para no
perder esos datos (checkpoint/análisis futuro).

## Alcance y ética

Herramientas **defensivas** para respuesta a incidentes / triage forense sobre
sistemas **propios o con autorización explícita**. Son **transparentes**: el
`MANIFEST.txt` lista exactamente qué se copió y de dónde (con sha256). No ocultan
nada, no cifran, no transmiten nada a ninguna parte. La salida queda en disco
local; moverla es decisión (manual) del analista.

## Bases OSS

Se porta la **lógica de rutas y el patrón de recolección**, no código con licencia
incompatible (verificado además contra `HANDOFF.md §2`):

- **[UAC](https://github.com/tclahr/uac)** — Unix-like Artifacts Collector (Apache-2.0): rutas de logs y perfiles en Linux.
- **[CyLR](https://github.com/orlikoski/CyLR)** — Live Response Collector (Apache-2.0): patrón staging + VSS + `$MFT` raw.
- **[KAPE Targets](https://github.com/EricZimmerman/KapeFiles)** (comunidad): rutas canónicas de artefactos Windows.
