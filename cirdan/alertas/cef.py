"""Salida CEF al SIEM por syslog sobre TLS (#88, RC-124). El formato y el envío, sin base.

Las mismas alertas de #65 (`finding.created` y `score.above_threshold`, cirdan/alertas/outbox.py) salen también como un
evento CEF por cada integración `siem_cef` encendida de la empresa. El SIEM (Wazuh, QRadar, ArcSight, Sentinel con su
agente de syslog, etc.) escucha syslog sobre TLS (RFC 5425, puerto 6514 por omisión).

1. **Mensaje.** Una línea syslog RFC 5424 (facility local0) cuyo MSG es el evento CEF:
   `CEF:0|LowTide|LowTide|<versión>|<id de firma>|<nombre>|<severidad 0-10>|<extensiones>`. En la cabecera se escapan
   `\\` y `|`; en las extensiones `\\`, `=` y los saltos de línea. Ningún correo sale en el título (`sin_correos`).
2. **Marco.** Sobre TLS cada mensaje va con conteo de octetos (RFC 5425 y RFC 6587): `<largo> <mensaje>`.
3. **Conexión.** TLS 1.2 o más, con el certificado del SIEM verificado contra su nombre. Si el SIEM usa una CA propia,
   la empresa pega su certificado en PEM y solo esa CA vale. El nombre se resuelve una vez y la conexión va a esa IP:
   una IP privada, de loopback, de enlace local o reservada se rechaza (SSRF), salvo con
   SIEM_CEF_REDES_PRIVADAS=true, que solo pone el compose de pruebas para el SIEM de laboratorio.
4. **Reintentos.** Los mismos de Teams: 10 s, 1 min, 5 min y 30 min, y al quinto fallo `dead`, en `deliveries`.
   El error que queda en la fila dice qué pasó (TLS, sin respuesta, IP no permitida), nunca el certificado ni el PEM.
"""
import datetime as dt
import ipaddress
import re
import socket
import ssl

from cirdan.alertas.tarjeta import sin_correos
from cirdan.config import config
from cirdan.version import VERSION

PUERTO = 6514
TIEMPO = 10
PEM_MAXIMO = 16384
HOST_MAXIMO = 253
FACILITY = 16   # local0
_ETIQUETA = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?<!-)$')
# Severidad de LowTide -> (severidad CEF 0-10, severidad syslog RFC 5424)
SEVERIDAD = {'critical': (10, 2), 'high': (8, 3), 'medium': (5, 4), 'low': (3, 5)}
NOMBRES = {
    'finding.created': 'Hallazgo crítico nuevo',
    'score.above_threshold': 'El score de riesgo pasó el umbral',
    'test': 'Prueba de la integración CEF',
}


class DestinoInvalido(ValueError):
    """El host, el puerto o el certificado de la CA del SIEM no sirven."""


class DestinoNoPermitido(OSError):
    """El nombre del SIEM resolvió a una IP que LowTide no contacta (privada, loopback, enlace local o reservada)."""


# ------------------------------------------------------------------ validación (al guardar la integración)

def validar_host(host):
    """El host del SIEM en minúsculas: un nombre DNS o una IP pública. Nunca una URL, un usuario ni un puerto."""
    if not isinstance(host, str) or not host.strip():
        raise DestinoInvalido('Escribe el nombre o la IP del SIEM.')
    host = host.strip().lower().rstrip('.')
    try:
        ip = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        ip = None
    if ip is not None:
        if not _ip_permitida(ip):
            raise DestinoInvalido('La IP del SIEM debe ser pública.')
        return str(ip)
    if len(host) > HOST_MAXIMO or '.' not in host or not all(_ETIQUETA.match(e) for e in host.split('.')):
        raise DestinoInvalido('El host del SIEM debe ser un nombre DNS (por ejemplo siem.tuempresa.mx), sin '
                              'https://, usuario ni puerto.')
    if host == 'localhost' or host.endswith(('.localhost', '.local', '.internal')):
        raise DestinoInvalido('El host del SIEM debe resolverse en internet.')
    return host


def validar_puerto(puerto):
    if puerto is None:
        return PUERTO
    if isinstance(puerto, bool) or not isinstance(puerto, int) or not 1 <= puerto <= 65535:
        raise DestinoInvalido('El puerto del SIEM va de 1 a 65535 (syslog sobre TLS usa 6514).')
    return puerto


def validar_ca(pem):
    """El PEM de la CA del SIEM, normalizado, o None si no se dio. Solo certificados, nunca una llave privada."""
    if pem is None or (isinstance(pem, str) and not pem.strip()):
        return None
    if not isinstance(pem, str) or len(pem) > PEM_MAXIMO:
        raise DestinoInvalido('El certificado de la CA debe ser texto PEM de hasta %d caracteres.' % PEM_MAXIMO)
    pem = pem.strip() + '\n'
    if 'PRIVATE KEY' in pem or '-----BEGIN CERTIFICATE-----' not in pem:
        raise DestinoInvalido('Pega solo el certificado de la CA en PEM (BEGIN CERTIFICATE), nunca una llave.')
    try:
        ssl.create_default_context(cadata=pem)
    except (ssl.SSLError, ValueError):
        raise DestinoInvalido('El certificado de la CA no se pudo leer como PEM.') from None
    return pem


def _redes_privadas():
    return (config('SIEM_CEF_REDES_PRIVADAS') or '').strip().lower() == 'true'


def _ip_permitida(ip):
    return ip.is_global and not ip.is_multicast


# ------------------------------------------------------------------ formato

def _cabecera(valor):
    return str(valor).replace('\\', '\\\\').replace('|', '\\|').replace('\r', ' ').replace('\n', ' ')


def _extension(valor):
    return (str(valor).replace('\\', '\\\\').replace('=', '\\=').replace('\r\n', '\\n').replace('\n', '\\n')
            .replace('\r', '\\n'))


def _ms(iso):
    """Milisegundos desde 1970 de una fecha ISO con zona, o None."""
    if not iso:
        return None
    try:
        momento = dt.datetime.fromisoformat(str(iso))
    except ValueError:
        return None
    if momento.tzinfo is None:
        return None
    return int(momento.timestamp() * 1000)


def evento(tipo, payload, alerta_id=None, severidad='high'):
    """El evento CEF de una alerta (sin el marco syslog)."""
    if tipo not in NOMBRES:
        raise ValueError('evento sin formato CEF: %s' % tipo)
    payload = payload or {}
    sev_cef = SEVERIDAD.get(severidad, SEVERIDAD['high'])[0]
    ext = [('cat', tipo), ('dhost', payload.get('domain')), ('externalId', alerta_id)]
    if tipo == 'finding.created':
        firma = payload.get('rule_code') or tipo
        nombre = sin_correos(payload.get('title')) or NOMBRES[tipo]
        ext += [('rt', _ms(payload.get('detected_at'))),
                ('cs1Label', 'findingId'), ('cs1', payload.get('finding_id')),
                ('cs2Label', 'ruleCode'), ('cs2', payload.get('rule_code')),
                ('msg', '%s en %s' % (NOMBRES[tipo], payload.get('domain')))]
    elif tipo == 'score.above_threshold':
        firma, nombre = tipo, NOMBRES[tipo]
        ext += [('rt', _ms(payload.get('computed_at'))),
                ('cn1Label', 'score'), ('cn1', payload.get('score')),
                ('cn2Label', 'threshold'), ('cn2', payload.get('threshold')),
                ('cn3Label', 'previousScore'), ('cn3', payload.get('previous_score')),
                ('msg', 'El score de %s llegó a %s (umbral %s)' % (payload.get('domain'), payload.get('score'),
                                                                   payload.get('threshold')))]
    else:
        firma, nombre, sev_cef = tipo, NOMBRES[tipo], 1
        ext += [('msg', 'Si ves este evento, las alertas de LowTide llegarán a este SIEM.')]
    extensiones = ' '.join('%s=%s' % (k, _extension(v)) for k, v in ext if v not in (None, ''))
    cabecera = '|'.join(_cabecera(c) for c in ('CEF:0', 'LowTide', 'LowTide', VERSION, firma, nombre, sev_cef))
    return '%s|%s' % (cabecera, extensiones)


def syslog(cef, tipo, severidad='high', ahora=None):
    """El mensaje RFC 5424 con el evento CEF, ya con su marco de conteo de octetos (RFC 5425), en bytes."""
    ahora = ahora or dt.datetime.now(dt.timezone.utc)
    if ahora.tzinfo is None:
        raise ValueError('el momento del mensaje necesita zona horaria')
    pri = FACILITY * 8 + SEVERIDAD.get(severidad, (0, 6))[1] if tipo != 'test' else FACILITY * 8 + 6
    marca = ahora.astimezone(dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    msgid = re.sub(r'[^!-~]', '', tipo)[:32] or '-'
    mensaje = ('<%d>1 %s lowtide LowTide - %s - %s' % (pri, marca, msgid, cef)).encode('utf-8')
    return str(len(mensaje)).encode() + b' ' + mensaje


# ------------------------------------------------------------------ envío

def _resolver(host, puerto):
    """La primera IP permitida del host. Con SIEM_CEF_REDES_PRIVADAS=true acepta cualquiera (laboratorio)."""
    try:
        direcciones = socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise OSError('el nombre del SIEM no resuelve') from None
    privadas = _redes_privadas()
    for familia, _, _, _, direccion in direcciones:
        ip = ipaddress.ip_address(direccion[0])
        if privadas or _ip_permitida(ip):
            return familia, direccion
    raise DestinoNoPermitido('el SIEM resolvió a una IP que no es pública')


def contexto(ca_pem=None):
    ctx = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def enviar(host, puerto, mensajes, ca_pem=None, tiempo=TIEMPO):
    """Manda los mensajes ya enmarcados al SIEM por TLS, verificando su certificado contra `host`.

    Lanza OSError (incluye ssl.SSLError, socket.timeout y DestinoNoPermitido) si no se pudo."""
    familia, direccion = _resolver(host, puerto)
    with socket.socket(familia, socket.SOCK_STREAM) as crudo:
        crudo.settimeout(tiempo)
        crudo.connect(direccion)
        with contexto(ca_pem).wrap_socket(crudo, server_hostname=host) as tls:
            for mensaje in mensajes:
                tls.sendall(mensaje)
            try:
                tls.unwrap()   # cierre TLS limpio: el SIEM ya recibió todo
            except (ssl.SSLError, OSError):
                pass
    return True


def describir_error(error):
    """El texto que queda en deliveries.last_error: qué pasó, nunca el certificado ni datos de la alerta."""
    if isinstance(error, DestinoNoPermitido):
        return str(error)
    if isinstance(error, ssl.SSLCertVerificationError):
        return 'el certificado del SIEM no se pudo verificar (%s)' % (error.verify_message or 'TLS')
    if isinstance(error, ssl.SSLError):
        return 'falló el TLS con el SIEM (%s)' % type(error).__name__
    if isinstance(error, (socket.timeout, TimeoutError)):
        return 'el SIEM no respondió a tiempo'
    if isinstance(error, ConnectionRefusedError):
        return 'el SIEM rechazó la conexión'
    return 'sin conexión con el SIEM (%s)' % (str(error) if str(error).startswith('el ') else type(error).__name__)
