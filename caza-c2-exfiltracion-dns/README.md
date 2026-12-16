# Cazar un equipo infectado en una captura de red: beaconing, escaneo y exfiltración por DNS

Lab de monitorización de red. Partimos de 30 minutos de tráfico de una oficina y, sin saber de antemano qué buscar, hay que encontrar el equipo comprometido, demostrar que está hablando con un servidor de mando y control (C2), averiguar qué órdenes recibió y recuperar los datos que sacó. Al final convertimos todo lo aprendido en reglas de Suricata para que la próxima vez salte una alerta.

En el lab de [forense-intrusion-ssh](../forense-intrusion-ssh/README.md) se trabajaba con logs del propio servidor. Aquí solo tenemos la red, que es lo que suele haber cuando el equipo afectado es un portátil o un PC de usuario y no un servidor con buenos logs.

Nivel: intermedio. Se usa `tshark` (Wireshark en terminal) y unos scripts cortos en Python, que están explicados.

## El escenario

Una gestoría con unas pocas personas. El martes 9 de diciembre el proveedor de internet les avisa de que una de sus IPs aparece en una lista de servidores maliciosos que han contactado con ellos. No dicen cuál ni desde qué equipo.

El router de la oficina tiene un puerto espejo y alguien dejó grabando una captura de 10:00 a 10:30. Es lo que tienes en `captura/oficina_2026-12-09.pcap`.

Lo que sabemos de la red:

| IP | Qué es |
|---|---|
| 10.20.0.1 | Router, también hace de DNS para la oficina |
| 10.20.0.5 | Servidor de ficheros (Samba) |
| 10.20.0.6 | Servidor Windows con escritorio remoto (programa de contabilidad) |
| 10.20.0.21, .22, .25, .37 | Puestos de trabajo |
| 10.20.0.40 | Impresora |

Preguntas a responder:

1. ¿Qué equipo está comprometido?
2. ¿Con qué servidor habla y cómo?
3. ¿Qué órdenes ha recibido?
4. ¿Ha sacado información? ¿Cuál?
5. ¿Cómo lo detectaríamos automáticamente la próxima vez?

## Qué hay en la carpeta

```
captura/oficina_2026-12-09.pcap   la captura (4 439 paquetes, ~1,3 MB)
scripts/
├── detectar_beaconing.py         busca conexiones que se repiten con regularidad
├── dns_sospechoso.py             resumen de DNS por dominio, con entropía
└── reconstruir_exfil.py          recompone datos sacados por DNS
reglas/lab-c2.rules               reglas de Suricata (paso 9)
SOLUCION.md
```

Las IPs y dominios "maliciosos" son de rangos y dominios reservados para documentación (`198.51.100.0/24`, `*.example.net`, `*.example.org`). Los datos que aparecen en la exfiltración son inventados: DNIs e IBAN a ceros.

## Requisitos

```bash
sudo apt install tshark python3
# solo para el paso 9:
sudo apt install suricata
```

Durante la instalación de tshark te preguntará si los usuarios normales pueden capturar tráfico. Para este lab da igual: solo vamos a leer un fichero.

> **Sobre las horas:** el pcap guarda las marcas de tiempo en UTC y tshark las muestra en la zona horaria de tu máquina. Todo el README está en hora de Madrid (10:00 a 10:30). Si tu máquina está en UTC, verás una hora menos. Puedes forzarlo con `TZ=Europe/Madrid tshark ...`.

Para no repetir la ruta en cada comando:

```bash
cd caza-c2-exfiltracion-dns
P=captura/oficina_2026-12-09.pcap
```

---

## Paso 1. Qué tenemos entre manos

```bash
capinfos $P
tshark -r $P -q -z io,phs
```

`capinfos` da el resumen del fichero: número de paquetes, duración, primera y última marca de tiempo. Sirve para confirmar que la captura cubre lo que creemos que cubre.

`-z io,phs` (*protocol hierarchy statistics*) cuenta los paquetes por protocolo. Es lo primero que miro siempre en una captura desconocida, porque en dos segundos te dice de qué va el tráfico. Aquí sale casi todo TLS (navegación HTTPS normal), DNS, un poco de NTP (la impresora sincronizando la hora) y algo que ya debería llamar la atención: **HTTP en claro con JSON**. En 2026 casi nadie navega por HTTP sin cifrar. Apúntalo.

## Paso 2. ¿Quién habla con quién?

```bash
tshark -r $P -q -z conv,ip | head -20
```

Lista las conversaciones entre parejas de IPs, ordenadas por volumen. Las columnas importantes son `Frames` y `Bytes` en cada sentido, `Relative Start` (cuándo empezó, en segundos desde el inicio de la captura) y `Duration`.

Fíjate en la primera fila: `10.20.0.37 <-> 198.51.100.66`. No es la que más bytes mueve (la navegación a Microsoft o Google mueve más), pero:

- empieza a los 23 segundos y dura prácticamente toda la captura (~1 743 s de 1 792),
- envía más de lo que recibe, al revés que cuando uno navega,
- es una IP que no corresponde a ningún servicio conocido de los que salen en el resto de la captura.

Una conexión larga, constante y pequeña con un destino raro es el patrón clásico de algo que "llama a casa".

Ahora cuenta cuántas conexiones nuevas abre cada equipo (paquetes SYN sin ACK, es decir, el primer paquete de cada conexión TCP):

```bash
tshark -r $P -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src \
    | sort | uniq -c | sort -rn
```

- `-Y` es el filtro de visualización, la misma sintaxis que en la barra de filtros de Wireshark.
- `-T fields -e campo` saca solo los campos que pides, separados por tabuladores. Es lo que permite encadenar tshark con `sort`, `awk` y compañía.

Los tres puestos normales abren unas 60 conexiones cada uno en media hora. `10.20.0.37` abre **más de 800**. Ya tenemos sospechoso.

## Paso 3. El tráfico HTTP en claro

```bash
tshark -r $P -Y http.request -T fields \
    -e frame.time -e ip.src -e ip.dst -e http.host -e http.request.uri -e http.user_agent
```

Todas las peticiones son iguales:

- de `10.20.0.37` a `198.51.100.66`,
- `Host: msupdate-cdn.example.net`, un nombre pensado para parecer de Microsoft,
- la ruta `/api/v2/status?id=7f3a9c21`. El `id` es el identificador de este equipo para el atacante,
- y el User-Agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64)`.

El User-Agent merece un comentario. Un navegador real manda algo como `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36`. Este se queda en el paréntesis: alguien copió el principio de uno real para disimular y no terminó el trabajo. Es un detalle tonto, pero sirve para detectarlo (paso 9).

Mira también **las horas**. Una por minuto, más o menos.

## Paso 4. Demostrar que es un beacon

"Más o menos una por minuto" a ojo no vale para un informe. Hay que medirlo. Eso es lo que hace `scripts/detectar_beaconing.py`:

```bash
tshark -r $P -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
       -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport \
  | python3 scripts/detectar_beaconing.py
```

Para cada pareja origen → destino:puerto con al menos 8 conexiones, calcula:

- **media**: el tiempo medio entre una conexión y la siguiente,
- **desv**: la desviación típica de esos intervalos,
- **CV** (coeficiente de variación): `desv / media`. Es la forma de comparar la regularidad de cosas que van a ritmos distintos. Una desviación de 3 segundos es muchísima regularidad si la media es 60, y casi nada si la media es 5.

Resultado:

```
origen          destino          puerto conex  media(s)  desv(s)    CV
------------------------------------------------------------------------
10.20.0.37      198.51.100.66        80    30      60.1      3.5  0.06  <-- regular
10.20.0.37      20.190.159.66       443    12     144.7    102.0  0.70
...
```

30 conexiones, cada 60 segundos de media con solo 3,5 segundos de variación. Las conexiones de una persona navegando (el resto de filas) tienen un CV de 0,7 o más: son irregulares porque las personas lo son.

Esa pequeña variación (60 ± 6 segundos, aproximadamente) es el **jitter**. Los malware lo añaden a propósito para que las conexiones no salgan exactamente cada 60,000 segundos, que sería trivial de detectar. Como ves, no basta.

## Paso 5. ¿Qué le dice el servidor?

Un beacon no tiene gracia si el servidor no contesta algo. Vamos a ver las respuestas. Primero, buscamos si alguna es distinta a las demás:

```bash
tshark -r $P -Y 'http.response' -T fields -e http.content_length | sort | uniq -c
```

28 respuestas tienen el mismo tamaño (19 bytes) y hay dos más grandes, de 69 y 90. Para ver el contenido, lo más cómodo es filtrar por lo que contienen y seguir la conversación TCP entera:

```bash
tshark -r $P -Y 'http contains "task"' -T fields -e frame.time -e tcp.stream
```

`tcp.stream` es el número que Wireshark asigna a cada conexión TCP. Con él podemos reconstruirla:

```bash
tshark -r $P -q -z follow,tcp,ascii,112
```

```
GET /api/v2/status?id=7f3a9c21 HTTP/1.1
Host: msupdate-cdn.example.net
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
...
HTTP/1.1 200 OK
...
{"t":"task","id":411,"c":"scan","a":"10.20.0.0/24","p":"22,445,3389"}
```

Repite con el otro stream (`944`). Las respuestas normales son `{"t":"idle","n":60}` ("nada que hacer, vuelve en 60 segundos"). Estas dos son **órdenes**:

| Hora | Orden | Traducción |
|---|---|---|
| 10:12:43 | `scan` sobre `10.20.0.0/24`, puertos `22,445,3389` | Escanea la red interna buscando SSH, carpetas compartidas y escritorio remoto |
| 10:19:42 | `dnsx` sobre `C:\Users\mlopez\Documents\nominas_noviembre.csv` | Saca este fichero por DNS |

Que el C2 hable por HTTP en claro es lo que nos permite leer todo esto. Con HTTPS veríamos la conexión y su regularidad (pasos 2 y 4 funcionarían igual), pero no el contenido. Por eso el análisis de patrones es tan importante: funciona aunque no puedas leer el tráfico.

## Paso 6. El escaneo

Ya sabemos que recibió la orden de escanear a las 10:12:43. Vamos a ver si la cumplió:

```bash
tshark -r $P -Y "ip.src==10.20.0.37 && ip.dst==10.20.0.0/24 && tcp.flags.syn==1 && tcp.flags.ack==0" \
       -T fields -e frame.time -e ip.dst -e tcp.dstport | head
tshark -r $P -Y "ip.src==10.20.0.37 && ip.dst==10.20.0.0/24 && tcp.flags.syn==1 && tcp.flags.ack==0" | wc -l
```

759 SYN en unos 6 segundos: las 253 IPs posibles de la red por 3 puertos. Ninguna persona hace eso; es un escáner.

Lo interesante para el atacante, y para nosotros, es **qué contestó que sí**. Cuando un puerto está abierto, el equipo responde al SYN con un SYN-ACK:

```bash
tshark -r $P -Y "ip.dst==10.20.0.37 && ip.src==10.20.0.0/24 && tcp.flags.syn==1 && tcp.flags.ack==1" \
       -T fields -e ip.src -e tcp.srcport
```

```
10.20.0.5   445
10.20.0.6   445
10.20.0.6   3389
10.20.0.1   22
```

El atacante ya tiene su lista de objetivos: el servidor de ficheros, el servidor de contabilidad (con escritorio remoto) y el SSH del router. Los puestos de trabajo contestaron con `RST` (cerrado) y las IPs donde no hay nada no contestaron.

Fíjate en un detalle del escáner: después del SYN-ACK, el `.37` responde con `RST` en vez de completar la conexión. Es un *SYN scan* (el `-sS` de nmap). Se hace así para ir más rápido y dejar menos rastro en los logs de los servicios escaneados, porque la conexión nunca llega a abrirse del todo.

## Paso 7. La exfiltración por DNS

A las 10:19:42 recibió la orden de sacar un fichero "por DNS". La idea es la siguiente: el equipo infectado no se conecta directamente a ningún servidor del atacante. Pregunta al DNS de la oficina por nombres como `<datos>.example.org`. Como el atacante controla el servidor DNS de ese dominio, la pregunta acaba llegando a él con los datos dentro del nombre. Funciona aunque haya un firewall que bloquee todo menos el DNS, que es lo habitual.

Para encontrarlo sin saber el dominio, usamos `scripts/dns_sospechoso.py`:

```bash
tshark -r $P -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | python3 scripts/dns_sospechoso.py
```

`dns.flags.response==0` se queda solo con las preguntas, no con las respuestas, para no contar cada nombre dos veces.

```
dominio                        consultas subdom. long.media entropia
----------------------------------------------------------------------
example.org                           24      24       74.0     4.22  <-- revisar
google.com                            37       3       16.1     1.77
...
```

Lo que hay que leer:

- **subdom.**: cuántos subdominios distintos se han consultado. Lo normal es que un dominio tenga 1, 2 o 3 (`www`, `drive`, `clients4` para Google). `example.org` tiene **24 distintos, uno por consulta**.
- **long.media**: 74 caracteres por nombre, contra 15-30 del resto.
- **entropía**: mide lo aleatorio que es el texto. Un subdominio "humano" como `login` o `drive` anda por 2. Uno con datos codificados se va a 4 o más.

Mira las consultas:

```bash
tshark -r $P -Y 'dns.flags.response==0 && dns.qry.name contains "example.org"' \
       -T fields -e frame.time -e dns.qry.name
```

```
10:19:49  izeuyrj2nzxw22lomfzv63tpozuwk3lcojss4y3toyfg433nmj.000.k3.cdnlog.example.org
10:19:50  ...........................................................001.k3.cdnlog.example.org
...
10:20:03  q.023.k3.cdnlog.example.org
```

Cada nombre tiene cuatro partes:

1. un trozo de datos en **base32**: solo letras `a-z` y dígitos `2-7`, que son caracteres válidos en un nombre DNS (el base64 no sirve porque usa `+`, `/` y distingue mayúsculas, y DNS no),
2. un **número de secuencia** (`000` a `023`), porque UDP no garantiza el orden de llegada,
3. un **identificador de sesión** (`k3`), por si se sacan varios ficheros a la vez,
4. el dominio del atacante.

El último trozo es solo `q` porque es lo que sobraba del fichero.

`scripts/reconstruir_exfil.py` hace el proceso inverso: ordena por secuencia, junta los trozos, añade el relleno que el base32 necesita y decodifica:

```bash
tshark -r $P -Y 'dns.flags.response==0 && dns.qry.name contains "cdnlog"' -T fields -e dns.qry.name \
  | python3 scripts/reconstruir_exfil.py cdnlog.example.org
```

Y sale el fichero de nóminas. Ahora sabemos exactamente qué datos personales han salido. No es una curiosidad: si hay datos personales de por medio, en España hay 72 horas para notificarlo a la AEPD (artículo 33 del RGPD), y la notificación tiene que decir qué datos y de cuántas personas.

## Paso 8. Línea temporal

Junta todo lo anterior en orden. Intenta hacerla tú antes de mirar la solución:

- primera conexión al C2,
- orden de escaneo y escaneo,
- orden de exfiltración y exfiltración,
- qué pasa después (¿sigue el beacon?).

## Paso 9. Convertirlo en detección con Suricata

Encontrar esto a mano está bien una vez. Lo útil es que la próxima vez salte solo. Suricata es un IDS: lee tráfico (en vivo o de un pcap) y lo compara con reglas. En `reglas/lab-c2.rules` hay cuatro, una por cada cosa que hemos visto:

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB posible beacon C2 - UA incompleto y ruta de status";
    flow:established,to_server;
    http.user_agent; content:"Mozilla/5.0 (Windows NT 10.0|3b| Win64|3b| x64)"; endswith;
    http.uri; content:"/api/v2/status?id="; startswith;
    classtype:trojan-activity; sid:9000001; rev:1;)
```

Cómo se lee:

- `alert http $HOME_NET any -> $EXTERNAL_NET any`: tráfico HTTP de la red interna hacia fuera.
- `flow:established,to_server`: solo dentro de una conexión ya establecida y en el sentido cliente → servidor.
- `http.user_agent; content:"..."; endswith`: el User-Agent **termina** justo ahí, sin nada detrás. Ese `endswith` es lo que distingue el falso de uno real, que empieza igual pero sigue. `|3b|` es el punto y coma en hexadecimal (en las reglas el `;` separa opciones, así que dentro de un texto hay que escaparlo).
- `http.uri; content:"..."; startswith`: y además pide esa ruta.
- `sid`: identificador único de la regla. Del 9 000 000 en adelante es el rango que se suele usar para reglas propias.

Las otras tres detectan la respuesta con una orden (`"t":"task"`), los nombres DNS con una etiqueta de 40 o más caracteres en base32 y el escaneo (más de 50 SYN a puertos de administración en 10 segundos desde un mismo equipo). Están comentadas en el fichero.

Pásale la captura:

```bash
mkdir -p /tmp/suricata-lab
sudo suricata -r $P -S reglas/lab-c2.rules -l /tmp/suricata-lab -k none
cut -c1-120 /tmp/suricata-lab/fast.log
grep -o '\[1:[0-9]*:' /tmp/suricata-lab/fast.log | sort | uniq -c
```

- `-r`: leer de un pcap en vez de una interfaz.
- `-S`: usar **solo** este fichero de reglas (con `-s` minúscula se añadiría a las que tengas instaladas).
- `-k none`: no comprobar los checksums. Las capturas hechas en la propia máquina suelen tener los checksums mal porque los calcula la tarjeta de red después, y Suricata descartaría esos paquetes.

Deberías ver 30 alertas del beacon, 2 de órdenes, 1 de exfiltración DNS y 1 de escaneo. La de DNS y la de escaneo salen una sola vez gracias al `threshold`: sin él tendrías 24 y 759 alertas para el mismo incidente, y con eso lo único que se consigue es que la gente deje de mirarlas.

> Las reglas 1 y 2 están hechas a medida de **este** malware, y cambiándole el User-Agent ya no saltan. Las 3 y 4 detectan **comportamientos** y son mucho más difíciles de esquivar. En la vida real se combinan los dos tipos.

## Paso 10. Qué hacer ahora

Esto ya es en la red real, no en la captura:

1. **Aislar `10.20.0.37`** de la red, pero sin apagarlo: lo que hay en memoria (el proceso del malware, sus conexiones) se pierde al apagar y puede ser la única forma de saber cómo entró.
2. **Bloquear** en el firewall `198.51.100.66` y en el DNS de la oficina los dominios `msupdate-cdn.example.net` y `cdnlog.example.org` (y en general `*.example.org`, si no se usa para nada legítimo).
3. **Buscar el `id=7f3a9c21`** en logs de proxy o firewall de otras sedes, si las hay. Si aparece otro `id`, hay otro equipo infectado.
4. **Revisar `10.20.0.5`, `.6` y `.1`**. El atacante sabe que tienen esos puertos abiertos. Hay que mirar sus logs de acceso desde las 10:12.
5. **Notificar** la brecha (paso 7) y avisar a los afectados.
6. A medio plazo: que el DNS de la oficina **solo** pueda resolver a través de un resolvedor que registre las consultas, y bloquear la salida directa al puerto 53 desde los puestos. Con eso la exfiltración por DNS queda registrada siempre, aunque nadie esté capturando.

## Preguntas para cerrar

1. Si el C2 hubiera ido por HTTPS, ¿qué pasos de este lab seguirían funcionando y cuáles no?
2. El atacante pidió escanear 3 puertos. ¿Por qué esos y no otros? ¿Qué buscaría en cada uno?
3. ¿Qué umbral de CV pondrías para alertar en una red real? ¿Qué cosas legítimas podrían salir como beacon? (Pista: piensa en qué programas de un PC hacen consultas periódicas a internet.)
4. Calcula a qué velocidad sacó datos por DNS. ¿Cuánto tardaría en sacar 100 MB a ese ritmo? ¿Qué te dice eso sobre qué tipo de datos se sacan por DNS?

La cronología completa y las respuestas están en [SOLUCION.md](SOLUCION.md).
