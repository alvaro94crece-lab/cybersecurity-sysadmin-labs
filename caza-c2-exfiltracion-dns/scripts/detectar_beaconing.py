#!/usr/bin/env python3
"""
detectar_beaconing.py - busca conexiones que se repiten a intervalos regulares

Un malware que "llama a casa" (beaconing) suele conectarse a su servidor
cada X segundos, con un poco de variacion aleatoria (jitter) para no ser
tan obvio. Una persona navegando no hace eso: sus conexiones son irregulares.

Lee de la entrada estandar lineas con:  tiempo  ip_origen  ip_destino  puerto
(una por cada conexion nueva, es decir, cada SYN). Lo normal es sacarlas
con tshark:

  tshark -r captura.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \\
         -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport \\
    | python3 detectar_beaconing.py

Para cada pareja origen -> destino:puerto calcula el intervalo medio entre
conexiones y cuanto varia (coeficiente de variacion = desviacion / media).
Cuanto mas cerca de 0, mas regular, y mas sospechoso.

Autor: Alvaro Blanco Garay
"""
import sys
import statistics
from collections import defaultdict

MIN_CONEXIONES = 8      # con menos no hay estadistica que valga
UMBRAL_CV = 0.25        # por debajo de esto lo marcamos

conexiones = defaultdict(list)
for linea in sys.stdin:
    campos = linea.split()
    if len(campos) != 4:
        continue
    t, src, dst, puerto = campos
    conexiones[(src, dst, puerto)].append(float(t))

filas = []
for (src, dst, puerto), tiempos in conexiones.items():
    if len(tiempos) < MIN_CONEXIONES:
        continue
    tiempos.sort()
    intervalos = [b - a for a, b in zip(tiempos, tiempos[1:])]
    media = statistics.mean(intervalos)
    desv = statistics.pstdev(intervalos)
    cv = desv / media if media else 0
    filas.append((cv, src, dst, puerto, len(tiempos), media, desv))

filas.sort()
print(f"{'origen':<15} {'destino':<16} {'puerto':>6} {'conex':>5} {'media(s)':>9} {'desv(s)':>8} {'CV':>5}")
print("-" * 72)
for cv, src, dst, puerto, n, media, desv in filas:
    marca = "  <-- regular" if cv < UMBRAL_CV else ""
    print(f"{src:<15} {dst:<16} {puerto:>6} {n:>5} {media:>9.1f} {desv:>8.1f} {cv:>5.2f}{marca}")

if not filas:
    print(f"(ninguna pareja con {MIN_CONEXIONES} conexiones o mas)")
