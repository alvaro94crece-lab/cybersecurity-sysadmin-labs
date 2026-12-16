#!/usr/bin/env bash
#
# triage_auth.sh - resumen rapido de un auth.log para empezar una investigacion
#
# Uso:
#   ./triage_auth.sh <auth.log> [top]
#
#   top  -> cuantas filas mostrar en los rankings (por defecto 10)
#
# Lee el fichero tal cual, no toca nada del sistema. Funciona con auth.log
# de Debian/Ubuntu (formato syslog clasico). Si el log esta rotado y
# comprimido, pasale antes un zcat: zcat auth.log.2.gz > /tmp/auth2.log
#
# Autor: Alvaro Blanco Garay

set -euo pipefail

LOG="${1:-}"
TOP="${2:-10}"

if [[ -z "$LOG" || ! -r "$LOG" ]]; then
    echo "uso: $0 <auth.log> [top]" >&2
    exit 1
fi

seccion() {
    printf '\n== %s ==\n' "$1"
}

# --- 1. que periodo cubre el log -------------------------------------------
seccion "Periodo cubierto"
echo "primera linea: $(head -n1 "$LOG" | cut -c1-15)"
echo "ultima linea : $(tail -n1 "$LOG" | cut -c1-15)"
echo "lineas       : $(wc -l < "$LOG")"

# --- 2. intentos fallidos por IP --------------------------------------------
# "Failed password for root from X" y "Failed password for invalid user foo from X"
# El campo de la IP cambia de posicion segun el caso, asi que la buscamos
# como la palabra que va justo despues de "from".
seccion "IPs con mas contrasenas fallidas"
grep 'Failed password' "$LOG" \
    | awk '{for (i=1;i<=NF;i++) if ($i=="from") print $(i+1)}' \
    | sort | uniq -c | sort -rn | head -n "$TOP"

# --- 3. usuarios probados ---------------------------------------------------
seccion "Usuarios mas probados (los que no existen van marcados con *)"
grep 'Failed password' "$LOG" \
    | awk '{
        for (i=1;i<=NF;i++) if ($i=="for") {
            if ($(i+1)=="invalid") print $(i+3)"*"; else print $(i+1)
            break
        }
      }' \
    | sort | uniq -c | sort -rn | head -n "$TOP"

# --- 4. accesos que SI han entrado -----------------------------------------
seccion "Logins aceptados (usuario / metodo / IP)"
grep 'Accepted ' "$LOG" \
    | awk '{
        for (i=1;i<=NF;i++) {
            if ($i=="Accepted") metodo=$(i+1)
            if ($i=="for")      usuario=$(i+1)
            if ($i=="from")     ip=$(i+1)
        }
        print usuario, metodo, ip
      }' \
    | sort | uniq -c | sort -rn

# --- 5. lo importante: IPs que fallan Y luego entran -----------------------
# Una IP que tiene fallos y ademas algun "Accepted" es lo primero que hay
# que mirar a mano. No significa que la fuerza bruta funcionara (puede ser
# alguien que se equivoco al teclear), pero hay que descartarlo.
seccion "IPs con fallos que tambien consiguieron entrar"
fallos=$(mktemp); exitos=$(mktemp)
trap 'rm -f "$fallos" "$exitos"' EXIT

grep 'Failed password' "$LOG" \
    | awk '{for (i=1;i<=NF;i++) if ($i=="from") print $(i+1)}' | sort -u > "$fallos"
grep 'Accepted ' "$LOG" \
    | awk '{for (i=1;i<=NF;i++) if ($i=="from") print $(i+1)}' | sort -u > "$exitos"

sospechosas=$(comm -12 "$fallos" "$exitos")
if [[ -z "$sospechosas" ]]; then
    echo "(ninguna)"
else
    for ip in $sospechosas; do
        nf=$(grep 'Failed password' "$LOG" | grep -c -- " $ip ")
        echo ">> $ip  ($nf fallos)"
        grep 'Accepted ' "$LOG" | grep -- " $ip " | sed 's/^/   /'
    done
fi

# --- 6. sudo ----------------------------------------------------------------
seccion "Intentos de sudo denegados"
grep -E 'sudo: .*(NOT in sudoers|incorrect password|authentication failure)' "$LOG" \
    | sed 's/^/   /' || echo "(ninguno)"

seccion "Comandos ejecutados con sudo (resumen por usuario)"
grep -E 'sudo: +[a-z_][a-z0-9_-]* : TTY' "$LOG" \
    | grep -v 'NOT in sudoers' \
    | awk '{
        usuario=$6
        sub(/.*COMMAND=/, "")
        print usuario" -> "$0
      }' \
    | sort | uniq -c | sort -rn | head -n "$TOP" || echo "(ninguno)"
