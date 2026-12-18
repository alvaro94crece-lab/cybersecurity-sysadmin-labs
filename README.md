# cybersecurity-sysadmin-labs
Laboratorios de ciberseguridad, bastionado de servidores (Hardening) y scripts de análisis para SysAdmin.

## Labs

| Carpeta | De qué va |
|---|---|
| [linux-hardening](linux-hardening/linux-hardening/README.md) | Script de bastionado para Ubuntu/Debian: UFW, SSH, Fail2ban y parámetros del kernel |
| [forense-intrusion-ssh](forense-intrusion-ssh/README.md) | Investigar una intrusión real a partir de logs: fuerza bruta, credenciales filtradas por un `.env`, minero y persistencia |
| [caza-c2-exfiltracion-dns](caza-c2-exfiltracion-dns/README.md) | Encontrar un equipo infectado en una captura de red: beaconing, escaneo interno, exfiltración por DNS y reglas de Suricata para detectarlo |
| [phishing-cambio-iban](phishing-cambio-iban/README.md) | Un correo de cambio de cuenta que pasa SPF, DKIM y DMARC y es una estafa: análisis de cabeceras, buzón comprometido, regla de reenvío oculta y política DMARC, con correos y logs |
