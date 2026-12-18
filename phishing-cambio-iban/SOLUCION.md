# Solución

## 1. Qué correos son fraudulentos

El 01 (contraseña caducada) y el 03 (cambio de cuenta). El 02 es la factura auténtica y el 04 es publicidad legítima enviada con una plataforma externa.

## 2. Por qué el 03 pasa las tres comprobaciones

Porque es auténtico respecto a su propio dominio, `example-net.example.org`, que controla el atacante. SPF, DKIM y DMARC responden a "¿este correo viene del dominio que dice?". La pregunta que importaba era "¿es este el dominio de mi proveedor?", y esa la tiene que hacer una persona, o un filtro que compare con la lista de contactos habituales.

El 01 es el caso contrario: suplanta nuestro dominio de verdad, y DMARC sí lo detecta. Lo que falló fue la política, `p=none`.

## 3. Quién cayó

Marta, el 9 de diciembre a las 09:07:22. Pruebas: el `POST` desde `10.0.0.31` a la página falsa y el inicio de sesión correcto en su buzón desde `203.0.113.140` a las 09:29:48.

Luis abrió la página a las 09:18 pero no consta que enviara el formulario, y el único intento con su cuenta desde esa IP falló. Aun así se le cambia la contraseña: el coste es mínimo y el proxy solo cuenta lo que pasó por el proxy, no lo que hiciera desde el móvil. De Nuria no hay actividad.

## 4. De dónde salieron los datos de la factura

Del buzón de Marta. La regla de reenvío mandó fuera la factura el día 10 a las 10:15:41, y además el atacante entró por IMAP a las 10:52 de ese día. No hace falta suponer que el proveedor esté comprometido, aunque conviene avisarle.

## 5. La persistencia

La regla Sieve llamada `.`, que copia a `copia@vps71.example.org` lo que lleve "factura", "pago", "transferencia" o "IBAN" en el asunto. Se creó el día 9 en la sesión ManageSieve de las 09:34:05. El log no guarda el contenido de la regla, pero es la única sesión de ese tipo en todo el periodo y el primer reenvío es posterior.

Tampoco se cierra todo con cambiar la contraseña: las sesiones IMAP abiertas pueden seguir vivas hasta que se cortan.

## Línea de tiempo

| Cuándo | Qué | Dónde se ve |
|---|---|---|
| 9 dic, 08:52 | Phishing a Marta, Luis y Nuria desde `203.0.113.71` | mail.log |
| 9 dic, 09:06 - 09:07 | Marta abre la página y envía el formulario | squid_access.log |
| 9 dic, 09:18 | Luis abre la página, sin enviar nada | squid_access.log |
| 9 dic, 09:29 | Primer acceso ajeno al buzón de Marta, desde `203.0.113.140` | mail.log |
| 9 dic, 09:30 | Intento fallido con la cuenta de Luis | mail.log |
| 9 dic, 09:34 | Sesión ManageSieve: se crea la regla | mail.log, sieve_marta.txt |
| 10 dic, 10:15 | Llega la factura real y sale una copia | mail.log |
| 11 dic, 12:20 | Sale copia de un correo de otro cliente | mail.log |
| 14 dic, 09:12 | Correo con la cuenta falsa | 03-cambio-de-cuenta.eml |
| 14 dic, 09:20 | El atacante entra a mirar si hay respuesta | mail.log |
| 14 dic, 12:30 | Marta avisa | escenario |

## 6. Qué hacer

Hoy, en este orden:

1. Parar el pago. Contabilidad no paga la FA-2026-1187 hasta hablar con el proveedor por teléfono, a un número que ya tuvieran, no al que venga en el correo. Si se hubiera pagado, lo primero sería llamar al banco para intentar retener la transferencia: son las primeras horas las que cuentan.
2. Guardar las evidencias: los `.eml`, los logs y una copia de la regla antes de borrarla.
3. Cerrar el acceso: contraseña nueva para Marta (y Luis), cortar las sesiones (`doveadm kick marta@example.com`), borrar la regla. Si esa contraseña se usaba en otros sitios, también allí.
4. Buscar lo mismo en los demás: reglas de reenvío externo en todos los buzones y accesos desde `203.0.113.140`, `203.0.113.71` y `203.0.113.72`.
5. Bloquear esas IP y los dos dominios en el correo y el proxy.
6. Avisar al proveedor y al cliente 27, cuyo mensaje también salió.
7. Denunciar, y valorar con quien lleve protección de datos si hay que notificar: se han leído correos con datos de terceros. El RGPD da 72 horas desde que se tiene constancia. En España, INCIBE atiende estos casos en el 017.

Después, por orden de lo que más habría ayudado:

- Segundo factor en el correo. Con él, la contraseña robada no habría bastado en este ataque. Hay páginas de phishing que hacen de intermediario y roban la sesión ya iniciada, y contra esas solo aguantan bien FIDO2 y passkeys, pero es la medida con mejor relación entre esfuerzo y resultado.
- Una norma escrita en contabilidad: ningún cambio de cuenta se aplica sin una llamada a un número conocido. Es gratis y es lo único que frena el correo 03 aunque todo lo demás falle.
- Prohibir el reenvío automático a dominios externos, o al menos avisar cuando se cree uno.
- DMARC en `p=reject`, con DKIM propio y por fases, y que nuestro servidor lo aplique a lo que entra.
- Marcar en el asunto o en un aviso los correos externos cuyo nombre coincida con el de un contacto y la dirección no.

A Marta hay que darle las gracias. Avisó antes de pagar, y la próxima vez avisará si esta no acaba en bronca.

## Indicadores

```
203.0.113.71     vps71.example.org, envio del phishing y pagina falsa
203.0.113.140    accesos al buzon
203.0.113.72     mail.example-net.example.org, envio del cambio de cuenta
acceso-correo[.]vps71[.]example[.]org
example-net[.]example[.]org
copia@vps71[.]example[.]org
```
