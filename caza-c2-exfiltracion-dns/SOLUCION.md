# Solución

Haz antes tu versión siguiendo el [README](README.md).

## Resumen

El puesto `10.20.0.37` está infectado con un malware que consulta cada 60 segundos (± jitter) a un servidor de mando y control en `198.51.100.66` (`msupdate-cdn.example.net`) por HTTP en claro. Durante la captura recibió dos órdenes: escanear la red interna, que hizo en 6 segundos y que dejó localizados el servidor de ficheros, el de contabilidad y el SSH del router, y sacar el fichero `nominas_noviembre.csv` del usuario `mlopez`, que envió troceado dentro de 24 consultas DNS a `cdnlog.example.org`. El fichero contiene nombre, DNI, IBAN y salario de 10 personas.

## Cronología (hora de Madrid, 9/12/2026)

| Hora | Qué pasa | Cómo se ve |
|---|---|---|
| 10:00:23 | Primer beacon visible al C2 | `http.request`, stream con `198.51.100.66` |
| 10:00:23 → 10:29:26 | 30 beacons, cada 60,1 s de media (desv. 3,5 s, CV 0,06) | `detectar_beaconing.py` |
| 10:12:43 | El C2 responde con la tarea 411: `scan 10.20.0.0/24 22,445,3389` | `follow,tcp,ascii,112` |
| 10:12:47 → 10:12:54 | SYN scan: 759 SYN (253 IPs × 3 puertos) | SYN desde `.37` a `10.20.0.0/24` |
| 10:12:47 → 10:12:54 | Contestan abiertos: `.5:445`, `.6:445`, `.6:3389`, `.1:22` | SYN-ACK hacia `.37` |
| 10:19:42 | El C2 responde con la tarea 412: `dnsx C:\Users\mlopez\Documents\nominas_noviembre.csv` | `follow,tcp,ascii,944` |
| 10:19:49 → 10:20:03 | Exfiltración: 24 consultas `<base32>.<seq>.k3.cdnlog.example.org` | `dns_sospechoso.py` |
| 10:20:40 → | Vuelve a `idle` y sigue con el beacon normal | respuestas de 19 bytes |

El malware ya estaba activo antes de que empezara la captura (el primer beacon llega a los 23 segundos y no hay nada que parezca la infección inicial), así que **la captura no dice cómo entró**. Eso hay que buscarlo en el propio equipo: correos del usuario, descargas, programas instalados recientemente...

## IOCs

**Red**
- `198.51.100.66`, `msupdate-cdn.example.net`: C2 por HTTP, puerto 80
- `cdnlog.example.org` (y en general `*.example.org`): exfiltración por DNS
- URI `/api/v2/status?id=7f3a9c21`
- User-Agent exacto `Mozilla/5.0 (Windows NT 10.0; Win64; x64)`, sin nada detrás
- Respuestas JSON `{"t":"idle",...}` / `{"t":"task",...}`

**Comportamiento**
- Conexiones al mismo destino con CV de intervalos < 0,1
- Nombres DNS con etiqueta de 50 caracteres en `[a-z2-7]` seguida de un número de 3 dígitos

## Respuestas

**1. ¿Y si el C2 fuera HTTPS?**
- Seguirían funcionando: conversaciones (paso 2), recuento de conexiones, el análisis de regularidad (paso 4), el escaneo (paso 6) y toda la parte de DNS (pasos 7 y 9, reglas 3 y 4), porque el DNS normal no va cifrado.
- Dejarían de funcionar: leer las órdenes (paso 5) y las reglas 1 y 2, que miran dentro del HTTP. A cambio, en TLS se vería el SNI (el nombre del servidor en el `ClientHello`) y se podría sacar la huella JA3/JA4 del cliente, que suele delatar a los malware porque no negocian TLS igual que un navegador.
- Si además el DNS fuera por DoH (DNS sobre HTTPS), la exfiltración quedaría oculta dentro de HTTPS. Por eso muchas empresas bloquean DoH hacia resolvedores públicos.

**2. ¿Por qué 22, 445 y 3389?**
Son las tres formas habituales de moverse lateralmente o de llegar a datos:
- 445 (SMB): carpetas compartidas, donde suelen estar los datos de la empresa, y también la vía para ejecutar cosas en otros Windows con credenciales robadas (psexec y similares).
- 3389 (RDP): escritorio remoto. Con unas credenciales válidas es entrar en la máquina como si estuvieras delante.
- 22 (SSH): servidores Linux y equipos de red. Aquí, el router.

**3. Umbral de CV y falsos positivos**
No hay un número mágico. Un punto de partida razonable es CV < 0,2 con al menos 10-15 conexiones, y luego una lista de excepciones. Cosas legítimas que salen como beacon: comprobaciones de actualizaciones (Windows Update, navegadores, antivirus), clientes de sincronización (OneDrive, Dropbox), agentes de monitorización, NTP, telemetría de casi cualquier programa y keep-alives de VPN. La diferencia suele estar en el destino (dominios conocidos y firmados) y en que esos programas están en todos los equipos, no en uno solo.

**4. Velocidad de la exfiltración**
El fichero ocupa 719 bytes y salió en unos 14 segundos: unos **50 bytes/s**. A ese ritmo, 100 MB tardarían alrededor de **23 días** sin parar. Por eso por DNS se saca lo pequeño y valioso: credenciales, claves, listados como este. Para volúmenes grandes los atacantes usan HTTPS hacia servicios en la nube que parezcan legítimos. Aun así, la velocidad se puede subir bastante (más trozos en paralelo, etiquetas más largas, respuestas TXT para la bajada) y hay herramientas que llegan a varios KB/s.
