#!/usr/bin/env python3
"""
dns_sospechoso.py - resumen de consultas DNS agrupadas por dominio

Lee nombres consultados (uno por linea) de la entrada estandar:

  tshark -r captura.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name \\
    | python3 dns_sospechoso.py

Para cada dominio base cuenta cuantas consultas hay, cuantos subdominios
distintos, la longitud media del nombre y la entropia de los subdominios.

La entropia (de Shannon) mide lo "aleatorio" que es un texto: "www" o
"login" tienen poca; algo como "mzxw6ytboi4dmnbr..." tiene mucha. Muchos
subdominios distintos, largos y con entropia alta es la firma tipica de
datos metidos dentro de consultas DNS (tunel o exfiltracion).

Autor: Alvaro Blanco Garay
"""
import sys
import math
from collections import Counter, defaultdict

# sufijos de dos niveles, para que "sede.agenciatributaria.gob.es" se
# agrupe como agenciatributaria.gob.es y no como gob.es
SUFIJOS_DOBLES = {"gob.es", "co.uk", "com.es", "org.es", "com.ar", "com.mx"}


def dominio_base(nombre):
    partes = nombre.rstrip(".").lower().split(".")
    if len(partes) >= 3 and ".".join(partes[-2:]) in SUFIJOS_DOBLES:
        return ".".join(partes[-3:]), ".".join(partes[:-3])
    return ".".join(partes[-2:]), ".".join(partes[:-2])


def entropia(texto):
    if not texto:
        return 0.0
    cuenta = Counter(texto)
    n = len(texto)
    return -sum(c / n * math.log2(c / n) for c in cuenta.values())


datos = defaultdict(list)
for linea in sys.stdin:
    nombre = linea.strip()
    if nombre:
        base, sub = dominio_base(nombre)
        datos[base].append((nombre, sub))

filas = []
for base, consultas in datos.items():
    subs = {s for _, s in consultas}
    largo = sum(len(n) for n, _ in consultas) / len(consultas)
    ent = sum(entropia(s.replace(".", "")) for s in subs) / len(subs)
    filas.append((len(subs), base, len(consultas), largo, ent))

filas.sort(reverse=True)
print(f"{'dominio':<30} {'consultas':>9} {'subdom.':>7} {'long.media':>10} {'entropia':>8}")
print("-" * 70)
for nsubs, base, n, largo, ent in filas:
    marca = "  <-- revisar" if nsubs > 10 and largo > 40 else ""
    print(f"{base:<30} {n:>9} {nsubs:>7} {largo:>10.1f} {ent:>8.2f}{marca}")
