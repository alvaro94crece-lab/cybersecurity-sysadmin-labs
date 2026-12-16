#!/usr/bin/env python3
"""
reconstruir_exfil.py - recompone lo que se saco por DNS

Las consultas de la exfiltracion tienen esta forma:

    <trozo en base32>.<numero de secuencia>.<id de sesion>.<dominio>

Este script recibe los nombres consultados por la entrada estandar, se
queda con los del dominio indicado, los ordena por numero de secuencia,
une los trozos y decodifica el base32.

  tshark -r captura.pcap -Y 'dns.flags.response==0 && dns.qry.name contains "cdnlog"' \\
         -T fields -e dns.qry.name \\
    | python3 reconstruir_exfil.py cdnlog.example.org

Autor: Alvaro Blanco Garay
"""
import sys
import base64

if len(sys.argv) != 2:
    sys.exit("uso: reconstruir_exfil.py <dominio>")
dominio = sys.argv[1].lower().strip(".")

trozos = {}
for linea in sys.stdin:
    nombre = linea.strip().lower().rstrip(".")
    if not nombre.endswith("." + dominio):
        continue
    resto = nombre[: -len(dominio) - 1].split(".")
    if len(resto) < 3:
        continue
    trozo, seq, sesion = resto[0], resto[1], resto[2]
    # la misma consulta puede aparecer repetida (reintentos); nos vale una
    trozos[(sesion, int(seq))] = trozo

if not trozos:
    sys.exit("no hay consultas de ese dominio")

sesiones = sorted({s for s, _ in trozos})
for sesion in sesiones:
    secuencias = sorted(n for s, n in trozos if s == sesion)
    faltan = set(range(secuencias[-1] + 1)) - set(secuencias)
    datos = "".join(trozos[(sesion, n)] for n in secuencias).upper()
    datos += "=" * (-len(datos) % 8)   # base32 necesita relleno a multiplo de 8
    print(f"# sesion {sesion}: {len(secuencias)} trozos", end="")
    print(f", FALTAN {sorted(faltan)}" if faltan else "")
    try:
        print(base64.b32decode(datos).decode(errors="replace"))
    except Exception as e:
        print(f"no se pudo decodificar: {e}")
