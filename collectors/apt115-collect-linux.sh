#!/usr/bin/env bash
#
# apt115-collect-linux.sh — Colector forense (Linux) para APT115
# ============================================================================
#
# QUÉ HACE (y qué NO hace)
# ------------------------
# Este script SOLO RECOLECTA. No parsea, no interpreta, no analiza nada: copia
# los artefactos forenses de un sistema vivo a una carpeta de staging con un
# layout que mapea 1:1 a las tools del grupo "Forensics" de APT115
# (https://fennek.org/apt115/). El análisis lo hace APT115 en el navegador,
# 100% offline: abrís la tool, arrastrás el archivo recolectado y listo.
#
# Cada subcarpeta de la salida tiene el NOMBRE de la tool que la consume:
#
#     apt115-loot-<host>-<UTC>/
#       MANIFEST.txt      -> inventario (origen, tamaño, sha256, tool destino)
#       sqlitef/          -> *.sqlite / *.db de navegadores y apps (+ -wal/-journal/-shm)
#       utmp/             -> utmp, wtmp, btmp (+ rotados)
#       journald/         -> *.journal de todos los machine-id (persistente + volátil)
#
# Se genera además apt115-loot-*.tar.gz y SE CONSERVA la carpeta (para arrastrar
# los archivos sin descomprimir).
#
# ALCANCE / ÉTICA
# ---------------
# Herramienta DEFENSIVA para respuesta a incidentes / triage forense sobre
# sistemas PROPIOS o con autorización explícita. Es transparente: el MANIFEST
# lista exactamente qué se copió y de dónde. No oculta nada, no cifra, no
# transmite nada a ninguna parte. La salida queda en disco local; moverla es
# decisión (manual) del analista.
#
# PRIVILEGIO MÍNIMO
# -----------------
# Corre como usuario normal y recoge lo que sea legible (utmp, wtmp world-readable,
# journals de tu propio usuario si estás en el grupo systemd-journal, SQLite de
# TU perfil). Con `sudo` agrega btmp (600 root), los journals de sistema y los
# perfiles de otros usuarios. El script avisa qué se saltó por falta de permisos.
#
# BASES OSS (se porta la LÓGICA DE RUTAS, no el código)
# -----------------------------------------------------
#   - UAC  — Unix-like Artifacts Collector (Apache-2.0): rutas de logs y perfiles.
#   - CyLR — Live Response Collector (Apache-2.0): patrón carpeta-de-staging + manifest.
# Ambas licencias permisivas; aquí no se copia código, solo el conocimiento de
# DÓNDE viven los artefactos (verificado además contra APT115 HANDOFF §2).
#
# USO
# ---
#   bash apt115-collect-linux.sh [-o DIR_SALIDA] [-u USUARIO] [--no-archive]
#     -o DIR      carpeta donde crear el staging (default: directorio actual)
#     -u USUARIO  recolectar SQLite/journals de este usuario (default: el actual;
#                 con sudo, usar el usuario objetivo o "all" para todos los /home)
#     --no-archive  no generar el tar.gz (solo la carpeta)
#
# ============================================================================

set -u
IFS=$'\n\t'

# ------------------------------- parámetros --------------------------------
OUT_BASE="$PWD"
TARGET_USER=""
MAKE_ARCHIVE=1

while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT_BASE="${2:-}"; shift 2 ;;
    -u) TARGET_USER="${2:-}"; shift 2 ;;
    --no-archive) MAKE_ARCHIVE=0; shift ;;
    -h|--help) grep -E '^#( |$)' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Argumento no reconocido: $1" >&2; exit 2 ;;
  esac
done

# ------------------------------- utilidades --------------------------------
HOST="$(hostname 2>/dev/null || echo host)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOOT="$OUT_BASE/apt115-loot-${HOST}-${STAMP}"
MANIFEST="$LOOT/MANIFEST.txt"
EUID_NUM="$(id -u)"
WARN_COUNT=0

log()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; WARN_COUNT=$((WARN_COUNT+1)); }

# sha256 portátil (sha256sum en la mayoría; shasum -a 256 en macOS-like)
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else echo "n/a"; fi
}

# collect SRC TOOL_DIR [ETIQUETA]
#   copia SRC (si existe y es legible) a $LOOT/TOOL_DIR/, preservando metadatos,
#   y registra la fila en el MANIFEST. Nombre destino aplanado (ruta -> guiones)
#   para evitar colisiones entre perfiles/usuarios distintos.
collect() {
  local src="$1" tool="$2" label="${3:-}"
  [ -e "$src" ] || return 1
  if [ ! -r "$src" ]; then
    warn "sin permiso de lectura: $src  (probá con sudo)"
    printf '%-10s | %-6s | %-64s | %s\n' "$tool" "DENEG" "-" "$src" >>"$MANIFEST"
    return 1
  fi
  local destdir="$LOOT/$tool"
  mkdir -p "$destdir"
  # nombre aplanado: /var/log/wtmp -> var-log-wtmp ; perfiles homónimos no chocan
  local flat; flat="$(printf '%s' "${src#/}" | tr '/' '-')"
  local dest="$destdir/$flat"
  if cp -p --preserve=all -- "$src" "$dest" 2>/dev/null; then
    local size; size="$(stat -c '%s' "$dest" 2>/dev/null || echo '?')"
    local hash; hash="$(sha256 "$dest")"
    printf '%-10s | %10s | %-64s | %s%s\n' \
      "$tool" "$size" "$hash" "$src" "${label:+  [$label]}" >>"$MANIFEST"
    ok "$tool  <-  $src  (${size} B)"
    return 0
  else
    warn "falló la copia: $src"
    return 1
  fi
}

# collect_sqlite DB TOOL_DIR — copia el DB y sus hermanos de journaling (WAL, etc.)
# APT115 sqlitef hoy lee SOLO el archivo principal, pero el -wal puede contener
# escrituras aún no volcadas al principal; se copian para no perder datos.
collect_sqlite() {
  local db="$1"
  collect "$db" "sqlitef" "db" || return 1
  local sib
  for sib in "${db}-wal" "${db}-journal" "${db}-shm"; do
    [ -e "$sib" ] && collect "$sib" "sqlitef" "sidecar-WAL"
  done
  return 0
}

# ------------------------------- arranque ----------------------------------
if [ "$EUID_NUM" -ne 0 ]; then
  warn "corriendo como usuario normal (uid $EUID_NUM): btmp, journals de sistema"
  warn "    y perfiles de otros usuarios pueden quedar fuera. Reintentá con sudo."
fi

mkdir -p "$LOOT" || { echo "No se pudo crear $LOOT" >&2; exit 1; }
{
  echo "APT115 — colector forense (Linux)"
  echo "Host:      $HOST"
  echo "Kernel:    $(uname -srm 2>/dev/null)"
  echo "Fecha UTC: $STAMP"
  echo "Operador:  $(id -un) (uid $EUID_NUM)"
  echo "Marco:     respuesta a incidentes / triage autorizado (defensivo)."
  echo "Nota:      cada carpeta = tool de APT115. Arrastrá el archivo a esa tool."
  echo "           Los sidecar -wal/-journal acompañan al SQLite (APT115 lee el principal)."
  echo
  printf '%-10s | %10s | %-64s | %s\n' "TOOL" "SIZE(B)" "SHA256" "ORIGEN"
  printf '%s\n' "-----------------------------------------------------------------------------------------------------------------"
} >"$MANIFEST"

# =========================== utmp / wtmp / btmp ============================
# Origen (APT115 HANDOFF §2, tool `utmp`):
#   /var/run/utmp (o /run/utmp) — sesiones actuales
#   /var/log/wtmp — histórico de logins/reboots (append-only)
#   /var/log/btmp — intentos de login FALLIDOS (típicamente 600 root)
# Se incluyen los rotados (wtmp.1, btmp.1, wtmp-YYYYMMDD, comprimidos NO: el
# parser lee el struct crudo de 384 B, no maneja gzip — se avisa si aparecen).
log "Recolectando utmp / wtmp / btmp ..."
for f in /var/run/utmp /run/utmp; do collect "$f" "utmp" "sesiones-actuales" && break; done
collect /var/log/wtmp "utmp" "logins-historico"
collect /var/log/btmp "utmp" "logins-fallidos"
for rot in /var/log/wtmp.[0-9]* /var/log/btmp.[0-9]* /var/log/wtmp-* /var/log/btmp-*; do
  [ -e "$rot" ] || continue
  case "$rot" in
    *.gz|*.xz|*.bz2|*.zst) warn "rotado comprimido (descomprimí antes): $rot" ;;
    *) collect "$rot" "utmp" "rotado" ;;
  esac
done

# ================================ journald =================================
# Origen (APT115 HANDOFF §2, tool `journald`):
#   /var/log/journal/<machine-id>/*.journal  — persistente
#   /run/log/journal/<machine-id>/*.journal  — volátil (en RAM, se pierde al reboot)
# Se juntan TODOS los *.journal (incluye rotados system@*.journal y user-UID@*),
# de todos los machine-id. journald puede rotar/archivar; el parser lee cada
# archivo por separado, así que se copian todos.
log "Recolectando journald (*.journal) ..."
JCOUNT=0
for base in /var/log/journal /run/log/journal; do
  [ -d "$base" ] || continue
  while IFS= read -r -d '' jf; do
    if collect "$jf" "journald" "journal"; then JCOUNT=$((JCOUNT+1)); fi
  done < <(find "$base" -type f -name '*.journal' -print0 2>/dev/null)
done
[ "$JCOUNT" -eq 0 ] && warn "no se recolectó ningún .journal (¿sin permiso? probá sudo, o estás fuera del grupo systemd-journal)"

# ================================= sqlitef =================================
# Origen (APT115 HANDOFF §2, tool `sqlitef`): perfiles de navegador y DBs de apps
# bajo el home del usuario. Se recorren los usuarios objetivo:
#   - default: el usuario que corre el script (su $HOME)
#   - -u USUARIO: ese usuario ; -u all (con sudo): todos los /home/* + /root
log "Recolectando SQLite (sqlitef) ..."

# --- resolver la lista de homes a recorrer ---
declare -a HOMES=()
resolve_home() {  # imprime el home de un usuario
  getent passwd "$1" 2>/dev/null | cut -d: -f6
}
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "all" ]; then
  h="$(resolve_home "$TARGET_USER")"; [ -n "$h" ] && HOMES+=("$h") || warn "usuario desconocido: $TARGET_USER"
elif [ "$TARGET_USER" = "all" ]; then
  if [ "$EUID_NUM" -ne 0 ]; then warn "'-u all' necesita sudo para leer otros homes"; fi
  for h in /home/* /root; do [ -d "$h" ] && HOMES+=("$h"); done
else
  HOMES+=("${HOME:-$(resolve_home "$(id -un)")}")
fi

# --- patrones de DB por navegador/app (rutas relativas al home) ---
# Chromium-family (Chrome, Chromium, Brave, Edge, Vivaldi, Opera) guardan los DBs
# sin extensión (History, Cookies, Web Data, Login Data, ...). Firefox usa *.sqlite.
scan_home_sqlite() {
  local home="$1"
  [ -d "$home" ] || return 0
  # Chromium-family: <base>/<Profile>/<DB>
  local chromium_bases=(
    ".config/google-chrome" ".config/google-chrome-beta" ".config/chromium"
    ".config/BraveSoftware/Brave-Browser" ".config/microsoft-edge"
    ".config/vivaldi" ".config/opera" ".config/google-chrome-for-testing"
  )
  local chromium_dbs=("History" "Cookies" "Web Data" "Login Data" "Favicons"
                      "Top Sites" "Shortcuts" "Network/Cookies")
  local b p d
  for b in "${chromium_bases[@]}"; do
    [ -d "$home/$b" ] || continue
    # perfiles: Default, Profile 1, Profile 2, ... (y el propio base para algunos)
    while IFS= read -r -d '' p; do
      for d in "${chromium_dbs[@]}"; do
        [ -f "$p/$d" ] && collect_sqlite "$p/$d"
      done
    done < <(find "$home/$b" -maxdepth 1 -type d -print0 2>/dev/null)
  done
  # Firefox: .mozilla/firefox/<profile>/*.sqlite
  for b in ".mozilla/firefox" ".thunderbird"; do
    [ -d "$home/$b" ] || continue
    while IFS= read -r -d '' f; do collect_sqlite "$f"; done \
      < <(find "$home/$b" -maxdepth 2 -type f -name '*.sqlite' -print0 2>/dev/null)
  done
  # Otras apps comunes con SQLite (best-effort, no exhaustivo)
  while IFS= read -r -d '' f; do collect_sqlite "$f"; done \
    < <(find "$home/.config" "$home/.local/share" -maxdepth 4 -type f \
          \( -name '*.sqlite' -o -name '*.db' \) -print0 2>/dev/null)
}
for h in "${HOMES[@]}"; do
  log "  perfil: $h"
  scan_home_sqlite "$h"
done

# ================================ cierre ===================================
FILES_TOTAL="$(find "$LOOT" -type f ! -name MANIFEST.txt | wc -l | tr -d ' ')"
{
  echo
  echo "Total de artefactos recolectados: $FILES_TOTAL"
  echo "Avisos (permisos/omisiones): $WARN_COUNT"
} >>"$MANIFEST"

if [ "$MAKE_ARCHIVE" -eq 1 ] && command -v tar >/dev/null 2>&1; then
  log "Empaquetando ..."
  ( cd "$OUT_BASE" && tar -czf "apt115-loot-${HOST}-${STAMP}.tar.gz" "$(basename "$LOOT")" ) \
    && ok "archivo: $OUT_BASE/apt115-loot-${HOST}-${STAMP}.tar.gz"
fi

echo
ok "Listo. $FILES_TOTAL artefactos en:"
echo "    $LOOT"
[ "$WARN_COUNT" -gt 0 ] && warn "$WARN_COUNT avisos — revisá el MANIFEST y/o reintentá con sudo."
echo
echo "Siguiente paso: abrí https://fennek.org/apt115/  ->  grupo 'Forensics'."
echo "Cada carpeta lleva el nombre de su tool: arrastrá el archivo a esa tool."
