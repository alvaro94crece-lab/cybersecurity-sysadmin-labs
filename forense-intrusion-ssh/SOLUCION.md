# Solución

Si has llegado aquí sin hacer el lab, vuelve al [README](README.md). Esto sirve para comparar con lo que hayas sacado tú.

## Resumen en cuatro líneas

Un atacante encontró con Nikto el fichero `/.env` de la aplicación expuesto en la web. Dentro estaba la contraseña SSH de la cuenta de servicio `deploy`. Tras una fuerza bruta contra otros usuarios que no dio resultado, entró con `deploy` usando esa contraseña, no consiguió ser root e instaló un minero de criptomonedas disfrazado de proceso del kernel. Para no perder el acceso, lo dejó en el cron y añadió su propia clave SSH, que usó dos horas después desde otra IP.

## Cronología (UTC)

| Fecha y hora | Fuente | Qué pasa |
|---|---|---|
| 13/11 22:09:51 | access.log | `203.0.113.57` empieza a escanear la web con Nikto |
| 13/11 22:13:08 | access.log | Nikto encuentra `/.env` → 200 |
| 13/11 22:13:48 | access.log | La misma IP vuelve a descargar `/.env`, ahora con `curl`. **Filtración de credenciales** |
| 14/11 02:01:10 | auth.log | Empieza la fuerza bruta SSH desde `203.0.113.57` (root, admin, oracle, postgres...) |
| 14/11 02:38:00 | auth.log | Termina la fuerza bruta. ~1 200 intentos, ninguno con éxito, ninguno contra `deploy` |
| 14/11 03:47:21 | auth.log | **Acceso inicial:** `Accepted password for deploy from 203.0.113.57`, a la primera |
| 14/11 03:48:02 / 03:48:40 | auth.log | Dos `sudo` denegados (`deploy` no está en sudoers) |
| 14/11 ~03:49–03:50 | .bash_history | Descarga de `kswapd0` y `c.json` desde `198.51.100.23` a `/var/tmp/.cache/` y ejecución |
| 14/11 03:50 | ps_aux | Arranca el proceso `./.kswapd0` (PID 23291) |
| 14/11 03:50:33 | syslog | **Persistencia 1:** se modifica el crontab de `deploy` |
| 14/11 ~03:50–03:53 | .bash_history | **Persistencia 2:** se añade la clave `root@kali` a `authorized_keys` y `unset HISTFILE` |
| 14/11 03:53:12 | auth.log | Se cierra la sesión del atacante |
| 14/11 04:00:01 | syslog | Primera ejecución de la tarea cron maliciosa (después, cada 10 min) |
| 14/11 05:30:44 | auth.log | **Segundo acceso** con la clave plantada desde `203.0.113.91`. Dura ~3 min |
| 14/11 ~11:30 | monitoring | Alerta de CPU al 100 % |
| 14/11 11:33–11:41 | auth.log | `sysadmin` entra, revisa procesos y crontab y recoge evidencias |

Tiempo entre la filtración del `.env` y el acceso: unas 5 h 30 min. Entre el acceso y la detección: unas 7 h 45 min.

## Respuestas a las preguntas del escenario

**1. ¿Ha entrado alguien?** Sí, con la cuenta `deploy`, por SSH, con contraseña, desde `203.0.113.57`. Y una segunda vez con clave pública desde `203.0.113.91`.

**2. ¿Cómo consiguió la contraseña?** Por el `.env` accesible desde la web. La fuerza bruta es una pista falsa: no hay ni un fallo para `deploy` y el acceso bueno es el primer intento con ese usuario.

**3. ¿Qué hizo dentro?** Reconocimiento, intento fallido de escalar a root, lectura del `.env` (otra vez, ya desde dentro) y despliegue de un minero (`/var/tmp/.cache/.kswapd0`). No hay indicios de que tocara la aplicación ni la base de datos, pero tuvo las credenciales de la BD en la mano, así que no se puede descartar. Habría que revisar los logs de MySQL/PostgreSQL.

**4. ¿Puede volver?** Sí, por dos vías: la clave `root@kali` en `authorized_keys` y, mientras no se cambie, la propia contraseña de `deploy`. El cron no da acceso, pero relanza el minero.

**5. ¿Qué hacer?** Ver el paso 10 del README. Lo más importante, por orden: quitar la clave, bloquear la contraseña, quitar el cron, matar el proceso, sacar el `.env` del alcance de nginx, rotar todas las credenciales del `.env` y desactivar el login por contraseña en SSH.

## IOCs

**Red**
- `203.0.113.57`: escaneo web, descarga del `.env`, fuerza bruta SSH, acceso inicial
- `203.0.113.91`: acceso con clave plantada
- `198.51.100.23`: servidor de descarga del minero (`/x/kswapd0`, `/x/c.json`)

**Host**
- `/var/tmp/.cache/.kswapd0` (binario) y `/var/tmp/.cache/.c.json` (configuración)
- Proceso `./.kswapd0 -c .c.json` con un usuario que no es root y CPU alta
- Línea de crontab: `*/10 * * * * pgrep -f .kswapd0 >/dev/null || nohup /var/tmp/.cache/.kswapd0 ...`
- Clave SSH `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK7f2mQe9pXrV1cL0bY4tN8sWjH3uZgD6aE5oRkPqTnM root@kali`
- Huella en logs: `SHA256:Zx8pLq2Wd7rT4nVb0sKcJ9yHm3eGfA6uQ1iO5tRwXkE`

**Web**
- User-Agent `Nikto/2.5.0`
- Peticiones con 200 a `/.env`

## Preguntas para cerrar

**1. ¿Por qué no pudo ser root?** Porque `deploy` no tiene sudo. Es exactamente para lo que sirve separar cuentas de servicio y de administración. Si hubiera tenido sudo (y más aún `NOPASSWD`, que en cuentas de despliegue es muy común), el atacante tendría el control total de la máquina. En ese caso el único remedio fiable es reinstalar, porque ya no te puedes fiar de nada del sistema (logs, binarios, módulos del kernel...).

**2. ¿Habría servido el `.env` con `PasswordAuthentication no`?** Para SSH, no: la contraseña de `deploy` no habría valido de nada. Pero las credenciales de la base de datos y del SMTP siguen expuestas. Con el SMTP podría mandar correo en nombre de la empresa, y la BD, si escucha solo en `127.0.0.1` como aquí, no se puede usar desde fuera. Desactivar las contraseñas en SSH tapa este ataque concreto. El problema de fondo es el `.env` público.

**3. Formas de vaciar el historial:** `unset HISTFILE` o `export HISTFILE=/dev/null` al principio de la sesión, `history -c` antes de salir, `ln -sf /dev/null ~/.bash_history`, matar la shell con `kill -9 $$` (bash no llega a escribir el historial) o usar otra shell (`sh`) que no guarda nada. En ese caso quedarían:
- `auth.log`: accesos, sudo, sesiones,
- `syslog`: cambios de crontab y ejecuciones,
- metadatos del sistema de ficheros: fechas de `/var/tmp/.cache`, de `authorized_keys`... (`stat`),
- el propio proceso en memoria: `/proc/<pid>/exe`, `cmdline`, `environ`, conexiones con `ss -tpn` (el minero estaría conectado al pool),
- si existiera, `auditd` o un EDR, que habrían registrado cada `execve`.

**4. ¿Qué alerta lo habría pillado a las 03:47?** Varias opciones, de más simple a menos:
- Alerta por cualquier `Accepted password` (si en ese servidor siempre se entra con clave, un login con contraseña ya es raro de por sí).
- Alerta por login de una cuenta de servicio desde una IP que no es la del CI ni la de la oficina.
- Alerta por cambios en `authorized_keys` o en crontabs (auditd con `-w /home -p wa`, o AIDE).
- Alerta por CPU sostenida alta. Existía, pero llegó horas tarde. Con un umbral de 15 minutos por encima del 90 % habría saltado sobre las 04:05.
- Y la que lo habría evitado: revisar periódicamente qué responde la web a rutas como `/.env` o `/.git/config`. Es lo mismo que hizo el atacante con Nikto, pero hecho por nosotros primero.
