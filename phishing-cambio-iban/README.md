# El correo que pasaba SPF, DKIM y DMARC y era una estafa

Contabilidad recibe un correo de un proveedor que pide pagar la próxima factura en otra cuenta. El filtro lo ha dado por bueno: SPF, DKIM y DMARC en `pass`. Con cuatro correos, los logs del servidor y los del proxy hay que averiguar si es legítimo, cómo sabía el remitente el número de factura y desde cuándo hay alguien dentro.

Es el fraude del cambio de cuenta (lo verás como BEC, Business Email Compromise). Técnicamente es sencillo y es de los que más dinero cuestan, porque no hay malware que detectar.

Nivel: intermedio. Hace falta soltura con `grep` y saber leer un log. No hace falta montar nada: todo está en la carpeta y el análisis se hace sin red.

## El escenario

Talleres Ejemplo (ficticia, quince personas) usa el dominio `example.com` y tiene su propio servidor de correo, con Postfix y Dovecot. Marta lleva la contabilidad; Luis y Nuria, administración. Su proveedor de recambios usa `example.net`.

El lunes 14 de diciembre de 2026, a las 12:30, Marta reenvía a informática un mensaje que le ha parecido raro. La factura es de 4.860 euros, vence el viernes y todavía no está pagada. Te pasan el mensaje, otros tres que han llegado esos días y los logs.

1. ¿Cuáles de los cuatro correos son fraudulentos?
2. ¿Por qué el del cambio de cuenta pasa SPF, DKIM y DMARC?
3. ¿Quién cayó en el engaño, cuándo y cómo lo sabes? ¿Le pasó a alguien más?
4. ¿Cómo conocía el atacante el número de factura y el importe?
5. ¿Qué ha dejado preparado para seguir enterándose aunque Marta cambie la contraseña?
6. ¿Qué haces hoy, y qué cambias para que no se repita?

Las respuestas están en [SOLUCION.md](SOLUCION.md). Inténtalo antes.

Una aclaración sobre los nombres. Solo se usan dominios e IP reservados para documentación, y `example.org` hace aquí de "resto de internet": `vps71.example.org`, `envios.example.org` y `example-net.example.org` son de dueños distintos, como lo serían tres dominios `.com`. En un caso real el dominio imitador sería algo como el del proveedor con una letra cambiada o un guion de más.

## Requisitos

- Linux o WSL con Python 3.9 o superior, `grep`, `sed`, `awk` y `perl`.
- `dkimpy`, para verificar las firmas DKIM: `pip install dkimpy`, mejor en un entorno virtual.

## Qué hay en la carpeta

| Fichero | Qué es |
|---|---|
| `correos/*.eml` | Los cuatro mensajes, con todas sus cabeceras. |
| `logs/mail.log` | Postfix y Dovecot, días 9, 10, 11, 13 y 14. |
| `logs/squid_access.log` | Proxy de navegación de la oficina. |
| `logs/sieve_marta.txt` | Reglas de filtrado del buzón de Marta. |
| `dns/zona.txt` | Registros SPF, DKIM y DMARC de los dominios implicados. |
| `dns/zona_propuesta.txt` | Los mismos con la política que se propone en el paso 10. |
| `scripts/analizar_correo.py` | Saca lo importante de un `.eml` y recalcula SPF, DKIM y DMARC. |

Los equipos son `10.0.0.31` (Marta), `10.0.0.34` (Luis) y `10.0.0.38` (Nuria). El servidor de correo es `192.0.2.25`.

## Pasos

### 1. Hashes y primera lista

```bash
sha256sum correos/*.eml logs/* > /tmp/evidencias.sha256
for f in correos/*.eml; do python3 - "$f" <<'P'
import sys, email
from email import policy
m = email.message_from_file(open(sys.argv[1], encoding="utf-8"), policy=policy.default)
print(sys.argv[1], "|", m["From"], "|", m["Subject"])
P
done
```

```
correos/01-contrasena-caducada.eml | Soporte Informática <soporte@example.com> | Su contraseña caduca hoy
correos/02-factura-proveedor.eml | Carlos Ejemplo <facturacion@example.net> | Factura FA-2026-1187
correos/03-cambio-de-cuenta.eml | Carlos Ejemplo <facturacion@example-net.example.org> | Re: Factura FA-2026-1187
correos/04-campana-invierno.eml | Recambios Ejemplo <novedades@example.net> | Campaña de invierno: 10 % en baterías
```

Los hashes permiten demostrar al final que no has modificado nada (`sha256sum -c /tmp/evidencias.sha256`). Se usa Python para leer las cabeceras porque las que llevan tildes van codificadas (`=?utf-8?b?...`) y con `grep` no se entienden; `policy.default` es lo que hace que las devuelva ya descodificadas.

Un detalle de método: pide siempre el mensaje original como adjunto o como `.eml`. Si el usuario lo reenvía sin más, las cabeceras se pierden y lo que analizas es el correo del usuario.

En la lista ya se ve algo. Los mensajes 02 y 03 vienen de "Carlos Ejemplo", pero las direcciones no son la misma. Un cliente de correo en el móvil enseña solo el nombre.

### 2. Leer las cabeceras de abajo arriba

```bash
sed '/^$/q' correos/01-contrasena-caducada.eml
```

```
Return-Path: <rebote@vps71.example.org>
Received: from correo.example.com (vps71.example.org [203.0.113.71])
	by mx.example.com (Postfix) with ESMTP id 4XkQ2t1Zn3z9
	for <marta@example.com>; Wed, 09 Dec 2026 08:52:14 +0100
Authentication-Results: mx.example.com;
	spf=softfail smtp.mailfrom=vps71.example.org;
	dkim=none;
	dmarc=fail (p=none) header.from=example.com
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com; dmarc=pass header.from=example.com
From: Soporte =?utf-8?q?Inform=C3=A1tica?= <soporte@example.com>
To: marta@example.com
...
```

Cada servidor por el que pasa un correo añade sus cabeceras encima de las que había. Por eso se leen de abajo arriba, y por eso solo te puedes fiar de las que puso tu propio servidor, que son las de arriba. Lo demás lo ha escrito el remitente y puede poner lo que quiera.

Este correo lo aprovecha: hay dos `Authentication-Results` y ambas dicen ser de `mx.example.com`. La segunda está por debajo de nuestra línea `Received`, así que ya venía puesta. Es una falsificación para engañar a quien busque `pass` con un `grep`.

En la línea `Received`, `correo.example.com` es lo que dijo llamarse el otro servidor (el HELO). Entre paréntesis va lo que comprobó el nuestro: la conexión venía de `203.0.113.71`, que es `vps71.example.org`. `sed '/^$/q'` imprime hasta la primera línea vacía, que es donde acaban las cabeceras.

### 3. El cuerpo y el enlace

```bash
sed '1,/^$/d' correos/01-contrasena-caducada.eml | base64 -d
```

```
<html><body>
<p>Hola:</p>
<p>La contraseña de su buzón caduca hoy. Si no la renueva antes de las 14:00 dejará de recibir correo.</p>
<p><a href="http://acceso-correo.vps71.example.org/login?u=marta">https://correo.example.com/renovar</a></p>
<p>Departamento de Informática</p>
</body></html>
```

El cuerpo va en base64, que no es cifrado ni sospechoso por sí mismo, pero hace que una búsqueda de texto en el `.eml` no encuentre nada. Al descodificarlo aparece el truco de siempre: el texto del enlace es una dirección y el `href` es otra. Además lleva `?u=marta`, con lo que quien lo montó sabe quién ha pinchado.

No abras estos enlaces "para ver qué hay". Le confirmas al atacante que la dirección funciona y que alguien está investigando.

### 4. Analizarlo con el script

```bash
python3 scripts/analizar_correo.py correos/01-contrasena-caducada.eml
```

```
== 01-contrasena-caducada.eml
Asunto       Su contraseña caduca hoy
From         Soporte Informática <soporte@example.com>
Return-Path  <rebote@vps71.example.org>
Entrega      203.0.113.71
SPF          softfail (dominio vps71.example.org, no cuenta para DMARC)
DKIM         none
DMARC        fail, politica p=none: se entrega
Ojo          hay 2 Authentication-Results; solo vale la primera, la nuestra
Enlace       se ve:  hxxps://correo[.]example[.]com/renovar
             va a:   hxxp://acceso-correo[.]vps71[.]example[.]org/login?u=marta
```

El script no copia lo que dice la cabecera. Coge la IP de nuestra línea `Received` y los registros de `dns/zona.txt` y hace las cuentas:

- SPF comprueba si la IP que entrega está autorizada por el dominio del sobre (`Return-Path`), no por el del `From`.
- DKIM comprueba una firma del mensaje con la clave pública que el dominio firmante tiene en su DNS.
- DMARC exige que al menos uno de los dos pase y que, además, su dominio coincida con el que ve el usuario en el `From`. A eso se le llama alineamiento, y es la parte que le da sentido al conjunto.

Aquí DMARC falla, y aun así el correo se entregó, porque nuestro propio registro dice `p=none`, "infórmame pero no hagas nada". Alguien de fuera envió un correo como `soporte@example.com` a tres empleados de `example.com` y nuestra política era dejarlo pasar.

Las direcciones salen con `hxxp` y `[.]` para que nadie las pulse al pegarlas en un informe o un ticket.

### 5. El proveedor de verdad y el falso

```bash
python3 scripts/analizar_correo.py correos/02-factura-proveedor.eml correos/03-cambio-de-cuenta.eml
```

```
== 02-factura-proveedor.eml
Asunto       Factura FA-2026-1187
From         Carlos Ejemplo <facturacion@example.net>
Return-Path  <facturacion@example.net>
Entrega      198.51.100.25
SPF          pass (dominio example.net, alineado)
DKIM         pass (dominio example.net, alineado)
DMARC        pass, politica p=quarantine: se entrega

== 03-cambio-de-cuenta.eml
Asunto       Re: Factura FA-2026-1187
From         Carlos Ejemplo <facturacion@example-net.example.org>
Return-Path  <facturacion@example-net.example.org>
Reply-To     Carlos Ejemplo <facturacion@example-net.example.org>
Entrega      203.0.113.72
SPF          pass (dominio example-net.example.org, alineado)
DKIM         pass (dominio example-net.example.org, alineado)
DMARC        pass, politica p=none: se entrega
```

Los dos pasan todo. El segundo es fraudulento y no hay ningún error en la comprobación: el atacante registró un dominio parecido, le puso su SPF, su clave DKIM y su DMARC, y envió desde él. DMARC certifica que el correo viene del dominio que pone en el `From`. No dice si ese dominio es de quien tú crees.

Mira el texto (`sed '1,/^$/d' correos/03-cambio-de-cuenta.eml`). Cita el correo del día 10 con su número de factura y su importe, pide cambiar la cuenta, avisa de que no se le puede llamar por teléfono y pide confirmación por ese mismo canal. Lo primero indica que ha leído la conversación original. Lo demás es para que nadie lo verifique por otra vía.

### 6. No todo lo raro es malo

```bash
python3 scripts/analizar_correo.py correos/04-campana-invierno.eml
```

```
== 04-campana-invierno.eml
Asunto       Campaña de invierno: 10 % en baterías
From         Recambios Ejemplo <novedades@example.net>
Return-Path  <rebotes+20418@envios.example.org>
Entrega      198.51.100.180
SPF          pass (dominio envios.example.org, no cuenta para DMARC)
DKIM         pass (dominio example.net, alineado)
DMARC        pass, politica p=quarantine: se entrega
```

Remitente y `Return-Path` de dominios distintos, como en el phishing, y sin embargo es legítimo. El proveedor usa una plataforma de envíos que firma con una clave publicada en el DNS de `example.net`: esa firma solo la puede hacer alguien autorizado por ellos. SPF pasa pero para el dominio de la plataforma, así que no alinea, y a DMARC le vale con DKIM.

Si hubieras bloqueado por "el Return-Path no coincide con el From", te habrías llevado por delante medio correo comercial de la empresa.

Para ver que DKIM comprueba el contenido, cambia una cifra y vuelve a pasar el script:

```bash
sed 's/4.860,00/4.960,00/' correos/02-factura-proveedor.eml > /tmp/alterado.eml
python3 scripts/analizar_correo.py --corto correos/02-factura-proveedor.eml /tmp/alterado.eml
```

```
02-factura-proveedor.eml     spf=pass     dkim=pass  dmarc=pass  p=quarantine se entrega
alterado.eml                 spf=pass     dkim=fail  dmarc=pass  p=quarantine se entrega
```

La firma se rompe con una sola cifra. Fíjate en que DMARC sigue en `pass`, porque le basta con SPF.

### 7. ¿A quién llegó el phishing y quién pinchó?

Que el atacante conozca la factura apunta a un buzón comprometido, y el correo 01 es un buen candidato a puerta de entrada. Primero, los destinatarios:

```bash
for q in $(grep 'from=<rebote@vps71' logs/mail.log | awk '{print $4}'); do
    grep "$q to=<" logs/mail.log | grep -oE 'to=<[^>]+>.*status=[a-z]+'
done
```

```
to=<marta@example.com>, relay=mx.example.com[private/dovecot-lmtp], delay=0.6, dsn=2.0.0, status=sent
to=<luis@example.com>, relay=mx.example.com[private/dovecot-lmtp], delay=0.6, dsn=2.0.0, status=sent
to=<nuria@example.com>, relay=mx.example.com[private/dovecot-lmtp], delay=0.6, dsn=2.0.0, status=sent
```

Postfix reparte la información de un mensaje en varias líneas y las une con el identificador de cola (el cuarto campo). Por eso se busca primero el remitente, se saca el identificador y con él se llega al destinatario.

Ahora el proxy:

```bash
grep vps71 logs/squid_access.log | TZ=Europe/Madrid perl -pe 's/^(\d+)\.\d+/localtime($1)/e'
```

```
Wed Dec  9 09:06:40 2026    183 10.0.0.31 TCP_MISS/200 6120 GET http://acceso-correo.vps71.example.org/login?u=marta - HIER_DIRECT/203.0.113.71 text/html
Wed Dec  9 09:06:41 2026    261 10.0.0.31 TCP_MISS/200 14880 GET http://acceso-correo.vps71.example.org/logo.png - HIER_DIRECT/203.0.113.71 image/png
Wed Dec  9 09:07:22 2026    201 10.0.0.31 TCP_MISS/302 412 POST http://acceso-correo.vps71.example.org/login?u=marta - HIER_DIRECT/203.0.113.71 text/html
Wed Dec  9 09:18:03 2026    456 10.0.0.34 TCP_MISS/200 6120 GET http://acceso-correo.vps71.example.org/login?u=luis - HIER_DIRECT/203.0.113.71 text/html
Wed Dec  9 09:18:04 2026    282 10.0.0.34 TCP_MISS/200 14880 GET http://acceso-correo.vps71.example.org/logo.png - HIER_DIRECT/203.0.113.71 image/png
```

Squid guarda la hora en segundos desde 1970, y el `perl` la convierte. La diferencia entre Marta y Luis está en el método. Los dos abrieron la página (`GET`), pero solo desde el equipo de Marta se envió un formulario (`POST`), 42 segundos después, y el servidor contestó con una redirección (302). Es el patrón típico de "ha escrito la contraseña y la han mandado al correo de verdad para que no sospeche". El proxy no ve qué se envió, así que se trata como contraseña perdida.

Esto se ve tan claro porque la página iba por HTTP. Con HTTPS solo tendrías una línea `CONNECT` con el nombre del servidor y el volumen de datos.

### 8. ¿Se usó la contraseña?

Lista desde qué IP ha entrado cada usuario:

```bash
grep -oE 'user=<[^>]+>.*rip=[0-9.]+' logs/mail.log | sed 's/, .*rip=/ /' | sort | uniq -c
```

```
      8 user=<luis@example.com> 10.0.0.34
      1 user=<luis@example.com> 203.0.113.140
      8 user=<marta@example.com> 10.0.0.31
      7 user=<marta@example.com> 203.0.113.140
      8 user=<nuria@example.com> 10.0.0.38
```

`rip` es la IP remota en los logs de Dovecot. Cada persona entra siempre desde su equipo, y hay una dirección externa que aparece en dos cuentas. Su historia completa:

```bash
grep 'rip=203.0.113.140' logs/mail.log |
    sed -E 's/\.[0-9]+\+01:00 mx dovecot://; s/, method.*//'
```

```
2026-12-09T09:29:48 imap-login: Login: user=<marta@example.com>
2026-12-09T09:30:20 imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<luis@example.com>
2026-12-09T09:34:05 managesieve-login: Login: user=<marta@example.com>
2026-12-09T21:14:33 imap-login: Login: user=<marta@example.com>
2026-12-10T10:52:37 imap-login: Login: user=<marta@example.com>
2026-12-10T22:03:16 imap-login: Login: user=<marta@example.com>
2026-12-13T23:41:35 imap-login: Login: user=<marta@example.com>
2026-12-14T09:20:40 imap-login: Login: user=<marta@example.com>
```

Entraron en el buzón de Marta 22 minutos después del formulario, a la primera. Con la cuenta de Luis hubo un intento fallido, así que de ahí no se puede deducir que entregara su contraseña; más bien parece que probaron algo. Y hay una línea distinta de las demás: `managesieve-login`. ManageSieve es el protocolo para editar las reglas de filtrado del buzón. Marta no lo usa nunca.

### 9. La persistencia: una regla llamada "."

```bash
cat logs/sieve_marta.txt
grep 'forwarded to' logs/mail.log | grep -oE '^[^.]+|msgid=.*' | paste - -
```

```
# rule:[.]
if header :contains "subject" ["factura", "pago", "transferencia", "IBAN"] {
    redirect :copy "copia@vps71.example.org";
}

2026-12-10T10:15:41	msgid=<F1187.20261210101538@example.net>: forwarded to <copia@vps71.example.org>
2026-12-11T12:20:09	msgid=<pago-dic@cliente27.example.org>: forwarded to <copia@vps71.example.org>
2026-12-14T09:12:25	msgid=<b81f0c2e@example-net.example.org>: forwarded to <copia@vps71.example.org>
```

(De las reglas se enseña solo la segunda.) Una regla con un punto por nombre, para que en la lista del webmail no llame la atención, manda fuera una copia de todo lo que hable de facturas o pagos. `:copy` hace que el original llegue igualmente, así que Marta no nota nada. La regla vive en el servidor: cambiar la contraseña no la quita.

El primer mensaje reenviado es la factura FA-2026-1187, el día 10 a las 10:15. De ahí salieron el número, el importe y el vencimiento. El segundo es de otro cliente, que habrá que tratar también. `paste - -` junta las líneas de dos en dos, porque `grep -o` saca cada coincidencia en la suya.

### 10. Qué habría cambiado una política DMARC estricta

```bash
diff dns/zona.txt dns/zona_propuesta.txt
python3 scripts/analizar_correo.py --corto --zona dns/zona_propuesta.txt correos/*.eml
```

```
5,6c5,6
< example.com                              TXT  "v=spf1 ip4:192.0.2.25 ~all"
< _dmarc.example.com                       TXT  "v=DMARC1; p=none"
---
> example.com                              TXT  "v=spf1 ip4:192.0.2.25 -all"
> _dmarc.example.com                       TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"

01-contrasena-caducada.eml   spf=softfail dkim=none  dmarc=fail  p=reject     se rechaza
02-factura-proveedor.eml     spf=pass     dkim=pass  dmarc=pass  p=quarantine se entrega
03-cambio-de-cuenta.eml      spf=pass     dkim=pass  dmarc=pass  p=none       se entrega
04-campana-invierno.eml      spf=pass     dkim=pass  dmarc=pass  p=quarantine se entrega
```

(Del `diff` se ha quitado la línea del comentario.) Con `p=reject` el primer correo no habría entrado y la cadena se corta ahí, siempre que nuestro servidor aplique DMARC a lo que recibe, cosa que también hay que comprobar. Los dos legítimos siguen llegando. El del cambio de cuenta también: contra un dominio imitador no hay política DMARC nuestra que valga.

No se pasa de `none` a `reject` de golpe. Primero `p=none` con `rua=`, que hace que los demás servidores te manden informes de quién envía en tu nombre. Se revisan unas semanas, se arregla lo legítimo que falle (siempre aparece un programa de facturación o una impresora que escanea a correo), y luego `quarantine` y `reject`. Y antes hay que firmar el correo propio con DKIM, que `example.com` no tiene.

## Retos

1. Escribe la línea de tiempo completa, del 9 al 14, con hora, hecho y línea de log que lo prueba.
2. Haz un script que lea `mail.log` y avise de cualquier inicio de sesión desde una IP que ese usuario no haya usado antes, y de todo reenvío a un dominio externo. Con eso, ¿a qué hora del día 9 habría saltado?
3. Añade a `analizar_correo.py` un aviso cuando el nombre del `From` coincide con el de un contacto conocido y la dirección no.
4. Escribe en diez líneas el correo que mandarías al proveedor. Decide por qué canal.
5. Convierte la detección del reenvío en una regla Sigma.

## Problemas típicos

| Síntoma | Causa probable |
|---|---|
| `No module named 'dkim'` | Falta `pip install dkimpy`, o el entorno virtual no está activado. |
| DKIM da `fail` en los mensajes 02, 03 o 04 | El `.eml` se ha modificado al abrirlo y guardarlo en un editor. Recupéralo con `git checkout correos/`. |
| Las horas del proxy salen desplazadas | Falta `TZ=Europe/Madrid` delante de `perl`. |

No hay nada que desmontar. Borra `/tmp/alterado.eml` y `/tmp/evidencias.sha256`.
