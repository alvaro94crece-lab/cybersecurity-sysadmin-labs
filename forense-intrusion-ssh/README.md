# Investigación de una intrusión por SSH a partir de logs

Lab de análisis forense básico sobre un servidor Linux comprometido. No hay que montar ninguna máquina: todo lo que hace falta está en `evidencias/`, que es lo que se recogió del servidor el día del incidente. La idea es trabajar como lo harías de verdad, con `grep`, `awk` y poco más, e ir reconstruyendo qué pasó.

Nivel: básico-intermedio. Hace falta soltura con la terminal y saber leer un log, nada más.

## El escenario

`web01` es un Debian 12 que sirve la web de una pequeña empresa (Node detrás de nginx). El viernes 14 de noviembre a las 11:30 salta una alerta del monitoring: CPU al 100 % desde la madrugada. El administrador (usuario `sysadmin`, entra siempre desde la oficina, `10.0.0.5`) se conecta, ve un proceso raro, recoge unos cuantos ficheros y te los pasa antes de tocar nada más.

Tu trabajo es responder a esto:

1. ¿Ha entrado alguien? ¿Por dónde y con qué usuario?
2. ¿Cómo consiguió la contraseña?
3. ¿Qué hizo una vez dentro?
4. ¿Ha dejado alguna forma de volver a entrar?
5. ¿Qué hay que hacer ahora para limpiar y que no se repita?

## Qué hay en la carpeta

```
evidencias/
├── auth.log                  logins, sudo, sesiones (13 y 14 de noviembre)
├── syslog                    cron y algo de sistema
├── access.log                log de nginx
├── crontab_deploy.txt        crontab -l -u deploy
├── ps_aux_extracto.txt       procesos que más CPU consumían
├── srv_app_env.txt           el .env de la aplicación (contraseñas tapadas)
└── home_deploy/
    ├── .bash_history
    └── .ssh/authorized_keys
scripts/
└── triage_auth.sh            resumen automático del auth.log (paso 3)
```

Las IPs públicas son de los rangos reservados para documentación (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), así que no apuntan a nadie real.

---

## Paso 0. Antes de abrir nada: hashes

```bash
cd evidencias
sha256sum auth.log syslog access.log crontab_deploy.txt ps_aux_extracto.txt \
          srv_app_env.txt home_deploy/.bash_history home_deploy/.ssh/authorized_keys \
          > ../hashes_evidencias.sha256
```

**Por qué:** en una investigación real lo primero es poder demostrar que las evidencias no se han modificado desde que se recogieron. Si al final del análisis vuelves a lanzar `sha256sum -c ../hashes_evidencias.sha256` y todo sale `OK`, sabes que no has tocado nada sin querer (un `sed -i` mal puesto, un editor que guarda al cerrar...). Aquí es un lab y da igual, pero conviene coger el hábito.

Regla relacionada: trabaja siempre sobre copias y nunca ejecutes nada que venga de las evidencias.

## Paso 1. Hacerse una idea del tamaño del problema

```bash
wc -l auth.log syslog access.log
head -n1 auth.log; tail -n1 auth.log
```

**Qué buscamos:** cuánto ocupa cada log y qué franja horaria cubre. Si el incidente fuera de hace una semana y el `auth.log` solo tuviera dos días, ya sabríamos que nos faltan los rotados (`auth.log.1`, `auth.log.2.gz`...). Aquí cubre desde el 13 por la mañana hasta el 14 a las 11:41, que es justo la ventana que interesa. Las últimas líneas son del propio `sysadmin` recogiendo las evidencias (`ps`, `crontab -l`, `cp`). Conviene identificarlas pronto para no confundirlas luego con actividad del atacante.

Fíjate también en que el formato de syslog **no lleva año**. En un caso real, si el log cruza un fin de año, hay que tenerlo en cuenta al ordenar.

## Paso 2. ¿Hay fuerza bruta?

Lo primero que suele aparecer en cualquier servidor con el 22 abierto a internet:

```bash
grep -c 'Failed password' auth.log
grep 'Failed password' auth.log | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' \
    | sort | uniq -c | sort -rn
```

**Qué hace el `awk`:** recorre todas las palabras de la línea y, cuando encuentra `from`, imprime la siguiente, que es la IP. Se hace así y no con `$11` o similar porque la posición cambia: en `Failed password for root from ...` la IP está en un sitio y en `Failed password for invalid user admin from ...` está dos campos más allá.

Deberías ver unas cuantas IPs con pocos intentos (ruido normal de bots, pasa en cualquier servidor) y una que destaca muchísimo sobre las demás. Apúntala.

Ahora mira **cuándo** atacó esa IP y qué usuarios probó:

```bash
grep 'Failed password' auth.log | grep '203.0.113.57' | head -n1
grep 'Failed password' auth.log | grep '203.0.113.57' | tail -n1
```

**Pregunta:** ¿está `deploy` entre los usuarios que probó en la fuerza bruta? Guárdate la respuesta, es importante luego.

## Paso 3. El script de triaje

Lo de arriba a mano está bien para entender qué pasa, pero en la práctica conviene tener algo que haga el primer barrido de una vez. Para eso está `scripts/triage_auth.sh`:

```bash
chmod +x ../scripts/triage_auth.sh
../scripts/triage_auth.sh auth.log
```

Saca, en este orden: periodo del log, IPs con más fallos, usuarios más probados (los que no existen en el sistema van con `*`), logins aceptados, **IPs que han fallado y además han entrado**, y uso de sudo.

La sección importante es la quinta. Una IP que aparece en los fallos y también en un `Accepted` es lo primero que hay que revisar a mano. No significa automáticamente que la fuerza bruta funcionara: puede ser un compañero que se equivocó dos veces al teclear. Pero hay que descartarlo.

Léete el script. Está comentado y todo son herramientas estándar, sin dependencias.

## Paso 4. Los logins que sí entraron

```bash
grep 'Accepted' auth.log
```

**Qué mirar en cada línea:**

- el **usuario**,
- el **método** (`password` o `publickey`),
- la **IP de origen**,
- la **hora**.

Hay accesos de `sysadmin` desde `10.0.0.5` con clave pública, en horario de oficina. Eso encaja con lo que nos han contado y es normal.

Y luego hay dos accesos de `deploy` que no encajan en nada:

- uno con **contraseña** desde la misma IP de la fuerza bruta, a las 03:47,
- otro con **clave pública** desde una IP distinta (`203.0.113.91`), a las 05:30.

`deploy` es una cuenta de servicio para desplegar la aplicación. No debería entrar nadie con ella de madrugada, y mucho menos desde fuera.

## Paso 5. La fuerza bruta no funcionó (y eso es lo interesante)

Vuelve a la pregunta del paso 2. Si miras qué usuarios probó la IP atacante:

```bash
grep '203.0.113.57' auth.log | grep -c 'deploy'
```

Solo aparece en el login bueno. **No hay ni un solo fallo para `deploy`.** La fuerza bruta de las 02:00 fue contra `root`, `admin`, `oracle` y compañía, y falló entera. Una hora después la misma IP entra con `deploy` **a la primera**.

Eso quiere decir que el atacante ya conocía la contraseña. La pregunta es de dónde la sacó.

Aquí es donde hay que salir del `auth.log` y mirar otras fuentes. Si la IP atacante tocó el servidor por SSH, es muy probable que antes pasara por la web:

```bash
grep '203.0.113.57' access.log | awk '{print $4, $7, $9, $12, $13}'
```

**Qué hace:** de cada petición de esa IP saca la hora, la ruta pedida, el código de respuesta y el inicio del User-Agent.

Verás un escaneo con **Nikto** (lo dice el propio User-Agent) la noche anterior, probando rutas típicas: `/wp-login.php`, `/.git/config`, `/phpmyadmin/`... Casi todo devuelve 404. Busca lo que **no** es 404:

```bash
grep '203.0.113.57' access.log | awk '$9 != 404'
```

Quitando la portada y un par de 403, lo único que respondió fue `/.env`, con un **200**. Y justo después alguien lo pidió otra vez, ahora con `curl`: el escáner encontró el fichero y el atacante fue a por él a mano.

Abre `srv_app_env.txt`. Es una copia del `.env` de la aplicación y ahí está: `DEPLOY_USER=deploy` y `DEPLOY_PASS=...`, con un `TODO: quitar` que nadie llegó a hacer.

**Conclusión de este paso:** el vector de entrada no fue la fuerza bruta. Fue un `.env` expuesto en la web por una mala configuración de nginx, que contenía la contraseña SSH de `deploy`. La fuerza bruta, como mucho, fue ruido. Es muy habitual que un primer análisis se quede en "nos hicieron fuerza bruta" y no encuentre la causa real.

## Paso 6. ¿Qué hizo dentro?

Desde las 03:47 hasta que cierra sesión a las 03:53 (busca `session closed for user deploy`) tenemos unos 6 minutos. Hay dos fuentes:

**a) sudo en `auth.log`:**

```bash
grep 'sudo' auth.log | grep deploy
```

Intentó hacerse root dos veces y `deploy` no está en sudoers. Bien: el daño se queda en lo que pueda hacer ese usuario.

**b) el `.bash_history`:**

```bash
cat -n home_deploy/.bash_history
```

Las primeras líneas son trabajo normal (`git pull`, `pm2 restart`...). A partir de `id` empieza el atacante. Ve leyendo en orden:

| Comandos | Qué está haciendo |
|---|---|
| `id`, `uname -a`, `cat /etc/os-release`, `w` | Reconocimiento: quién soy, qué sistema es, quién más está conectado |
| `sudo -l`, `sudo bash`, `sudo id` | Intentar escalar a root (falla, cuadra con el auth.log) |
| `cat /srv/app/.env`, `nproc`, `free -m` | Mirar si hay más credenciales y cuánta CPU y RAM tiene la máquina |
| `mkdir /var/tmp/.cache`, `wget ... kswapd0` | Descargar un binario en un directorio oculto |
| `chmod +x`, `nohup ./.kswapd0 ...` | Ejecutarlo en segundo plano |
| `crontab -` | Persistencia (paso 7) |
| `echo ssh-ed25519 ... >> authorized_keys` | Persistencia (paso 7) |
| `unset HISTFILE` | Que lo que haga a partir de aquí no se guarde en el historial |

Dos detalles que conviene entender:

- **El nombre `kswapd0`** no es casual. `kswapd0` es un hilo legítimo del kernel. Si alguien hace un `ps` rápido, lo ve y no le da importancia. Compara en `ps_aux_extracto.txt` el proceso real del kernel (`[kswapd0]`, entre corchetes, usuario root, 0 % de CPU) con el falso (`./.kswapd0`, usuario `deploy`, casi 400 % de CPU). Con `nproc` el atacante quería saber cuántos núcleos había para exprimir. Es un **minero de criptomonedas**, y `c.json` es su configuración (pool y wallet).
- **`unset HISTFILE` va al final.** El atacante borró el rastro *después* de hacer todo lo importante, así que el historial lo recoge entero. Si lo hubiera puesto al principio, solo tendríamos el `auth.log` y el `syslog` para deducir qué pasó, y tocaría mucho más trabajo.

## Paso 7. Persistencia: cómo pensaba volver

Un atacante que solo quiere minar necesita dos cosas: que el minero vuelva a arrancar si alguien lo mata y poder volver a entrar aunque cambien la contraseña.

**Cron:**

```bash
cat crontab_deploy.txt
grep -i crontab syslog
grep 'deploy' syslog | grep CMD | head -n3
grep 'deploy' syslog | grep -c CMD
```

La primera línea del crontab (`rotate-logs.sh` a las 3:00) es legítima. La segunda la puso el atacante: cada 10 minutos comprueba con `pgrep` si el minero está vivo y, si no, lo relanza. En el `syslog` se ve el momento exacto en que se modificó el crontab (`REPLACE (deploy)` a las 03:50:33) y, a partir de las 04:00, todas sus ejecuciones.

**Clave SSH:**

```bash
cat home_deploy/.ssh/authorized_keys
```

Hay dos claves. La de `deploy-ci@gitlab-runner` es la del pipeline de despliegue. La de `root@kali` la añadió el atacante (es literalmente la línea del `echo` del historial). Con ella ya no necesita la contraseña.

**Y la usó.** Vuelve al paso 4: el acceso de las 05:30 desde `203.0.113.91` es con `publickey`. Puedes comprobar que es esa clave porque el `auth.log` registra la huella (`SHA256:Zx8p...`). Para sacar la huella de una clave pública:

```bash
grep kali home_deploy/.ssh/authorized_keys > /tmp/clave_atacante.pub
ssh-keygen -lf /tmp/clave_atacante.pub
```

> Ojo: la clave de este lab es inventada, así que la huella no va a coincidir con la del log. En un caso real este es el paso que confirma qué clave se usó en cada acceso.

Que el segundo acceso venga de otra IP es normal: el atacante usa varias máquinas, o una VPN, o es otra persona del mismo grupo. Lo que los une es la clave.

## Paso 8. Línea temporal

Con todo lo anterior, monta la cronología. Es lo que se entrega al final y lo que permite a cualquiera entender el incidente sin leerse los logs. Intenta hacerla tú antes de mirar la solución. Debería tener al menos estos hitos:

- escaneo web y descarga del `.env`,
- fuerza bruta SSH (inicio y fin),
- login con la contraseña de `deploy`,
- intentos de sudo,
- descarga y arranque del minero,
- modificación del crontab,
- cierre de la sesión,
- primera ejecución del cron,
- segundo acceso con la clave plantada,
- detección.

Un truco para no ir fichero a fichero es juntar los dos logs de syslog, que comparten formato, y filtrar:

```bash
sort -s -k1,1M -k2,2n -k3,3 auth.log syslog \
    | grep -E 'deploy|203\.0\.113\.' \
    | grep -v 'Failed password\|Invalid user\|maximum authentication\|Disconnecting' \
    | grep -v 'CRON.*deploy' | less
```

`sort -k1,1M` ordena por mes usando el nombre (`Nov`), `-k2,2n` por día como número y `-k3,3` por hora. Así quedan intercaladas las líneas de ambos ficheros. La `-s` hace que, si dos líneas tienen el mismo segundo, se respete el orden original. Sin ella, el `BEGIN EDIT` / `REPLACE` / `END EDIT` del crontab sale desordenado. Los `grep -v` quitan el ruido de la fuerza bruta y las ejecuciones repetidas del cron.

## Paso 9. Indicadores de compromiso (IOCs)

Haz una lista de todo lo que serviría para detectar este mismo ataque en otro servidor de la empresa: IPs, dominios, rutas de fichero, nombres de proceso, líneas de crontab, claves SSH... Con esta lista se puede hacer un barrido rápido del resto de máquinas, por ejemplo:

```bash
# en cada servidor
grep -rl 'root@kali' /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys 2>/dev/null
ls -la /var/tmp/.cache 2>/dev/null
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -q kswapd0 && echo "$u"; done
```

## Paso 10. Contención y limpieza

Esto ya no se puede hacer sobre las evidencias, es lo que harías en el servidor real. Piensa el orden: si matas el minero antes de quitar el cron, a los 10 minutos vuelve.

```bash
# 1. cortar el acceso del atacante
sudo sed -i '/root@kali/d' /home/deploy/.ssh/authorized_keys
sudo passwd -l deploy                         # bloquea la contraseña, la clave del CI sigue valiendo
sudo pkill -KILL -u deploy -f 'sshd: deploy'  # echa cualquier sesión abierta

# 2. quitar la persistencia y después parar el minero
sudo crontab -l -u deploy | grep -v kswapd0 | sudo crontab -u deploy -
sudo pkill -f '.kswapd0'
sudo cp -a /var/tmp/.cache /root/muestra_incidente/   # guardar muestra antes de borrar
sudo rm -rf /var/tmp/.cache

# 3. cerrar el agujero
#    - quitar el .env del alcance de nginx (ver nota abajo)
#    - rotar TODAS las contraseñas del .env (DB, SMTP, deploy): hay que darlas por filtradas
#    - SSH solo con clave:  PasswordAuthentication no  en /etc/ssh/sshd_config
```

Sobre nginx: lo correcto es que el `root` de la web apunte a la carpeta pública (`/srv/app/public`) y no a la raíz del proyecto. Como medida extra, bloquear cualquier fichero que empiece por punto:

```nginx
location ~ /\.(?!well-known) {
    deny all;
}
```

Y bloquear en el firewall las dos IPs está bien, pero es lo menos importante de la lista. Mañana vendrán de otra.

---

## Preguntas para cerrar

1. ¿Por qué el atacante no pudo hacerse root? ¿Qué habría cambiado si `deploy` estuviera en el grupo `sudo`?
2. Si `PasswordAuthentication no` hubiera estado puesto desde el principio, ¿habría servido de algo el `.env` filtrado? ¿Y las contraseñas de la base de datos?
3. El `.bash_history` es una evidencia muy frágil. Nombra dos formas en que el atacante podría haberlo dejado vacío y qué fuentes te quedarían entonces.
4. ¿Qué alerta habría detectado esto a las 03:47 en vez de a las 11:30?

La solución completa (cronología, IOCs y respuestas) está en [SOLUCION.md](SOLUCION.md). Mírala cuando hayas hecho tu versión.
