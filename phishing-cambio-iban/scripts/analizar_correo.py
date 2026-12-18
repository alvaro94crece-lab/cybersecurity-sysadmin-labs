#!/usr/bin/env python3
"""
analizar_correo.py - resume lo que importa de un .eml sospechoso

    python3 scripts/analizar_correo.py correos/03-cambio-de-cuenta.eml
    python3 scripts/analizar_correo.py --zona dns/zona_propuesta.txt correos/*.eml --corto

No se fia de la cabecera Authentication-Results: vuelve a calcular SPF, DKIM y
DMARC a partir del mensaje y de los registros DNS guardados en dns/zona.txt.
Trabaja sin red y no abre ningun enlace ni adjunto.

Simplificaciones: de SPF solo entiende ip4 y all, que es lo que hay en la
zona. Para saber cual es el dominio organizativo usa los dos ultimos trozos
del nombre (tres en example.org, que aqui hace de dominio publico como .com).
Una herramienta de verdad usa la Public Suffix List.

Necesita dkimpy:  pip install dkimpy

Autor: Alvaro Blanco Garay
"""
import argparse
import ipaddress
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

import dkim

NUESTRO_MX = "mx.example.com"


def cargar_zona(ruta):
    zona = {}
    for linea in Path(ruta).read_text(encoding="utf-8").splitlines():
        m = re.match(r'(\S+)\s+TXT\s+"(.*)"', linea)
        if m and not linea.startswith("#"):
            zona[m.group(1).lower()] = m.group(2)
    return zona


def dominio(direccion):
    return parseaddr(direccion or "")[1].rpartition("@")[2].lower()


def organizativo(dom):
    n = 3 if dom.endswith(".example.org") else 2
    return ".".join(dom.split(".")[-n:])


def spf(zona, dom, ip):
    """Evalua el registro SPF de izquierda a derecha: gana el primero que encaja."""
    registro = zona.get(dom, "")
    if not registro.startswith("v=spf1"):
        return "none"
    signos = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
    for termino in registro.split()[1:]:
        signo = termino[0] if termino[0] in signos else "+"
        mecanismo = termino.lstrip("+-~?")
        if mecanismo == "all":
            return signos[signo]
        if mecanismo.startswith("ip4:") and ip:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(mecanismo[4:]):
                return signos[signo]
    return "neutral"


def comprobar_dkim(zona, crudo, msg):
    """(resultado, dominio que firma). Verifica la firma de verdad."""
    firma = msg["DKIM-Signature"]
    if not firma:
        return "none", ""
    dom = re.search(r"\bd=([^;\s]+)", firma).group(1).lower()

    def dns(nombre, timeout=5):  # dkimpy pide el registro TXT por aqui
        del timeout
        nombre = nombre.decode() if isinstance(nombre, bytes) else nombre
        return zona.get(nombre.rstrip(".").lower(), "").encode()

    # Los .eml estan guardados con LF; la firma se calculo con CRLF
    en_red = crudo.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    try:
        ok = dkim.verify(en_red, dnsfunc=dns)
    except dkim.DKIMException:
        ok = False
    return ("pass" if ok else "fail"), dom


def dmarc(zona, dom_from, spf_res, dom_spf, dkim_res, dom_dkim):
    """DMARC pasa si SPF o DKIM pasan Y su dominio coincide con el del From."""
    org = organizativo(dom_from)
    registro = zona.get("_dmarc." + dom_from) or zona.get("_dmarc." + org)
    if not registro:
        return "none", "-", False, False
    politica = re.search(r"\bp=(\w+)", registro).group(1)
    por_spf = spf_res == "pass" and organizativo(dom_spf) == org
    por_dkim = dkim_res == "pass" and organizativo(dom_dkim) == org
    return ("pass" if por_spf or por_dkim else "fail"), politica, por_spf, por_dkim


class Enlaces(HTMLParser):
    """Guarda cada enlace como (destino real, texto que se ve)."""

    def __init__(self):
        super().__init__()
        self.lista, self._href, self._texto = [], None, ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._texto = dict(attrs).get("href", ""), ""

    def handle_data(self, data):
        if self._href is not None:
            self._texto += data

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.lista.append((self._href, self._texto.strip()))
            self._href = None


def desactivar(url):
    """hxxp y [.]: para poder pegarlo en un informe sin que nadie lo pulse."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def ip_de_entrada(msg):
    """IP que se conecto a nuestro servidor. Solo vale la Received que puso el."""
    for r in msg.get_all("Received", []):
        m = re.search(r"\[(\d+\.\d+\.\d+\.\d+)\].*?\bby\s+(\S+)", " ".join(r.split()))
        if m and m.group(2) == NUESTRO_MX:
            return m.group(1)
    return None


def analizar(ruta, zona, corto):
    crudo = Path(ruta).read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(crudo)
    ip = ip_de_entrada(msg)
    d_from, d_sobre = dominio(msg["From"]), dominio(msg["Return-Path"])
    r_spf = spf(zona, d_sobre, ip)
    r_dkim, d_dkim = comprobar_dkim(zona, crudo, msg)
    r_dmarc, politica, por_spf, por_dkim = dmarc(zona, d_from, r_spf, d_sobre, r_dkim, d_dkim)
    destino = {"none": "se entrega", "quarantine": "a spam", "reject": "se rechaza"}
    accion = destino.get(politica, "se entrega") if r_dmarc == "fail" else "se entrega"

    if corto:
        print(f"{Path(ruta).name:<28} spf={r_spf:<9}dkim={r_dkim:<5} dmarc={r_dmarc:<5} p={politica:<11}{accion}")
        return

    print(f"== {Path(ruta).name}")
    print(f"Asunto       {msg['Subject']}")
    print(f"From         {msg['From']}")
    print(f"Return-Path  {msg['Return-Path']}")
    if msg["Reply-To"]:
        print(f"Reply-To     {msg['Reply-To']}")
    print(f"Entrega      {ip}")
    print(f"SPF          {r_spf} (dominio {d_sobre}, {'alineado' if por_spf else 'no cuenta para DMARC'})")
    print(f"DKIM         {r_dkim}" + (f" (dominio {d_dkim}, {'alineado' if por_dkim else 'no cuenta para DMARC'})" if d_dkim else ""))
    print(f"DMARC        {r_dmarc}, politica p={politica}: {accion}")

    cabeceras = msg.get_all("Authentication-Results", [])
    if len(cabeceras) > 1:
        print(f"Ojo          hay {len(cabeceras)} Authentication-Results; solo vale la primera, la nuestra")
    cuerpo = msg.get_body(preferencelist=("html", "plain"))
    if cuerpo is not None and cuerpo.get_content_type() == "text/html":
        p = Enlaces()
        p.feed(cuerpo.get_content())
        for href, texto in p.lista:
            print(f"Enlace       se ve:  {desactivar(texto)}")
            print(f"             va a:   {desactivar(href)}")
    for adjunto in msg.iter_attachments():
        print(f"Adjunto      {adjunto.get_filename()} ({adjunto.get_content_type()})")
    print()


def main():
    p = argparse.ArgumentParser(description="Analiza cabeceras y autenticacion de un .eml")
    p.add_argument("correos", nargs="+")
    p.add_argument("--zona", default=str(Path(__file__).parent.parent / "dns" / "zona.txt"))
    p.add_argument("--corto", action="store_true", help="una linea por correo")
    a = p.parse_args()
    zona = cargar_zona(a.zona)
    for ruta in a.correos:
        analizar(ruta, zona, a.corto)
    return 0


if __name__ == "__main__":
    sys.exit(main())
