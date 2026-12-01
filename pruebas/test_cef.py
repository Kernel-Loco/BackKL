"""Salida CEF al SIEM (#88, RC-124), sin base ni red de afuera.

    python -m unittest -v pruebas/test_cef.py

El formato CEF y el marco syslog, la validación del destino y un envío real por TLS a un SIEM de prueba que escucha en
127.0.0.1 con un certificado de una CA de prueba (generados aquí, en memoria). La cola y los reintentos contra la base
están en pruebas/test_alertas.py y la API en pruebas/test_integracion_siem.py.
"""
import datetime as dt
import os
import re
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cirdan.alertas import cef

AHORA = dt.datetime(2026, 11, 30, 18, 5, 7, 123000, tzinfo=dt.timezone.utc)
# Armada por partes para que gitleaks no la tome por una llave: no lo es, solo trae el encabezado de una.
LLAVE_FALSA = '-----BEGIN ' + 'PRIVATE KEY-----\nabc\n-----END ' + 'PRIVATE KEY-----'
HALLAZGO = {'domain': 'acme-demo.mx', 'finding_id': '80000000-0000-4000-8000-000000000001',
            'title': 'Token de GitHub | expuesto = sí, de ana@acme-demo.mx\nen un repo',
            'severity': 'critical', 'rule_code': 'github_token_leak', 'detected_at': AHORA.isoformat()}
SCORE = {'domain': 'acme-demo.mx', 'score': 82, 'threshold': 70, 'previous_score': 64,
         'computed_at': AHORA.isoformat()}


def extensiones(evento):
    """Las extensiones de un evento CEF como dict, deshaciendo los escapes. Un trozo sin 'llave=' sigue al valor
    anterior (los valores pueden llevar espacios)."""
    crudo, llave = {}, None
    for trozo in _trozos(re.split(r'(?<!\\)\|', evento, maxsplit=7)[7]):
        nombre = trozo.split('=', 1)[0]
        if '=' in trozo and nombre.isalnum():
            llave, crudo[nombre] = nombre, trozo.split('=', 1)[1]
        else:
            crudo[llave] += ' ' + trozo
    return {k: _sin_escape(v) for k, v in crudo.items()}


def _trozos(texto):
    trozos, actual, i = [], '', 0
    while i < len(texto):
        if texto[i] == '\\':
            actual += texto[i:i + 2]
            i += 2
            continue
        if texto[i] == ' ':
            trozos.append(actual)
            actual = ''
        else:
            actual += texto[i]
        i += 1
    trozos.append(actual)
    return trozos


def _sin_escape(valor):
    salida, i = '', 0
    while i < len(valor):
        if valor[i] == '\\' and i + 1 < len(valor):
            salida += {'n': '\n'}.get(valor[i + 1], valor[i + 1])
            i += 2
        else:
            salida += valor[i]
            i += 1
    return salida


class Formato(unittest.TestCase):

    def test_1_hallazgo_critico_con_cabecera_y_extensiones_escapadas(self):
        evento = cef.evento('finding.created', HALLAZGO, 'a1', 'critical')
        cabecera = evento.split('|')
        self.assertEqual(cabecera[:4], ['CEF:0', 'LowTide', 'LowTide', cef.VERSION])
        self.assertEqual(cabecera[4], 'github_token_leak')
        self.assertEqual(evento.count('\n'), 0)   # una sola línea: un salto partiría el evento en el SIEM
        self.assertIn('Token de GitHub \\| expuesto', evento)   # | escapado en la cabecera
        self.assertNotIn('ana@acme-demo.mx', evento)            # sin correos
        self.assertIn('|10|', evento)
        ext = extensiones(evento)
        self.assertEqual(ext['cat'], 'finding.created')
        self.assertEqual(ext['dhost'], 'acme-demo.mx')
        self.assertEqual(ext['externalId'], 'a1')
        self.assertEqual(ext['cs1Label'], 'findingId')
        self.assertEqual(ext['cs1'], HALLAZGO['finding_id'])
        self.assertEqual(ext['cs2'], 'github_token_leak')
        self.assertEqual(int(ext['rt']), int(AHORA.timestamp() * 1000))

    def test_2_score_sobre_el_umbral(self):
        evento = cef.evento('score.above_threshold', SCORE, 'a2', 'high')
        self.assertEqual(evento.split('|')[4:7], ['score.above_threshold', 'El score de riesgo pasó el umbral', '8'])
        ext = extensiones(evento)
        self.assertEqual((ext['cn1'], ext['cn2'], ext['cn3']), ('82', '70', '64'))
        self.assertEqual(ext['msg'], 'El score de acme-demo.mx llegó a 82 (umbral 70)')

    def test_3_escapes_de_extension(self):
        self.assertEqual(cef._extension('a=b\\c\nd\r\ne'), 'a\\=b\\\\c\\nd\\ne')
        self.assertEqual(cef._cabecera('a|b\\c\nd'), 'a\\|b\\\\c d')
        with self.assertRaises(ValueError):
            cef.evento('domain.removed', {})

    def test_4_marco_syslog_rfc5424_con_conteo_de_octetos(self):
        evento = cef.evento('finding.created', HALLAZGO, 'a1', 'critical')
        marco = cef.syslog(evento, 'finding.created', 'critical', AHORA)
        largo, mensaje = marco.split(b' ', 1)
        self.assertEqual(int(largo), len(mensaje))   # bytes, no caracteres: el título lleva acentos
        self.assertTrue(mensaje.startswith(b'<130>1 2026-11-30T18:05:07.123Z lowtide LowTide - finding.created - CEF:0|'))
        self.assertEqual(cef.syslog('CEF:0|x', 'test', ahora=AHORA).split(b' ', 2)[1], b'<134>1')
        with self.assertRaises(ValueError):
            cef.syslog(evento, 'finding.created', ahora=AHORA.replace(tzinfo=None))


class Destino(unittest.TestCase):

    def test_1_acepta_nombres_e_ip_publicas(self):
        self.assertEqual(cef.validar_host(' SIEM.Acme-Demo.mx. '), 'siem.acme-demo.mx')
        self.assertEqual(cef.validar_host('8.8.8.8'), '8.8.8.8')
        self.assertEqual(cef.validar_puerto(None), 6514)
        self.assertEqual(cef.validar_puerto(514), 514)

    def test_2_rechaza_privadas_urls_y_puertos_malos(self):
        for host in (None, '', 'localhost', '127.0.0.1', '10.0.0.5', '192.168.1.10', '169.254.169.254', '[::1]',
                     'fd00::1', 'https://siem.acme.mx', 'siem.acme.mx:6514', 'user@siem.acme.mx', 'siem',
                     'siem.local', 'db.internal', '-x.acme.mx', 'a' * 64 + '.mx'):
            with self.subTest(host=host), self.assertRaises(cef.DestinoInvalido):
                cef.validar_host(host)
        for puerto in (0, 70000, '6514', True, 1.5):
            with self.subTest(puerto=puerto), self.assertRaises(cef.DestinoInvalido):
                cef.validar_puerto(puerto)

    def test_3_la_ca_es_solo_un_certificado(self):
        ca, _, _ = pki()
        self.assertTrue(cef.validar_ca(ca).startswith('-----BEGIN CERTIFICATE-----'))
        self.assertIsNone(cef.validar_ca(None))
        self.assertIsNone(cef.validar_ca('  '))
        for mala in ('hola', LLAVE_FALSA,
                     '-----BEGIN CERTIFICATE-----\nno es base64\n-----END CERTIFICATE-----', 'x' * 20000, 42):
            with self.subTest(mala=str(mala)[:30]), self.assertRaises(cef.DestinoInvalido):
                cef.validar_ca(mala)

    def test_4_al_enviar_un_nombre_que_resuelve_a_privada_no_se_conecta(self):
        with mock.patch.dict(os.environ, {'SIEM_CEF_REDES_PRIVADAS': 'false'}), \
                mock.patch('socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '',
                                                                ('10.1.2.3', 6514))]), \
                mock.patch('socket.socket.connect') as conectar:
            with self.assertRaises(cef.DestinoNoPermitido) as error:
                cef.enviar('siem.acme-demo.mx', 6514, [b'x'])
            conectar.assert_not_called()
        self.assertEqual(cef.describir_error(error.exception), 'el SIEM resolvió a una IP que no es pública')


# ------------------------------------------------------------------ SIEM de prueba con TLS en 127.0.0.1

def _certificado(sujeto, emisor, llave_publica, llave_emisor, ca=False, nombre=None):
    ahora = dt.datetime.now(dt.timezone.utc)
    constructor = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, sujeto)]))
                   .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, emisor)]))
                   .public_key(llave_publica).serial_number(x509.random_serial_number())
                   .not_valid_before(ahora - dt.timedelta(minutes=5)).not_valid_after(ahora + dt.timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        constructor = constructor.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                          encipher_only=False, decipher_only=False), critical=True)
    if nombre:
        constructor = constructor.add_extension(x509.SubjectAlternativeName([x509.DNSName(nombre)]), critical=False)
    # Python 3.13+ verifica en modo estricto (VERIFY_X509_STRICT): pide los identificadores de llave.
    constructor = constructor.add_extension(x509.SubjectKeyIdentifier.from_public_key(llave_publica), critical=False)
    constructor = constructor.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(llave_emisor.public_key()), critical=False)
    return constructor.sign(llave_emisor, hashes.SHA256())


def _pem(certificado):
    return certificado.public_bytes(serialization.Encoding.PEM).decode()


def pki(nombre='siem.prueba.lowtide'):
    """(PEM de la CA, PEM del certificado del servidor, PEM de su llave)."""
    llave_ca = ec.generate_private_key(ec.SECP256R1())
    ca = _certificado('CA de prueba RC-124', 'CA de prueba RC-124', llave_ca.public_key(), llave_ca, ca=True)
    llave = ec.generate_private_key(ec.SECP256R1())
    cert = _certificado(nombre, 'CA de prueba RC-124', llave.public_key(), llave_ca, nombre=nombre)
    return _pem(ca), _pem(cert), llave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()).decode()


class SiemDePrueba:
    """Un receptor de syslog TLS en 127.0.0.1 que guarda lo que recibe de una conexión."""

    def __init__(self, cert_pem, llave_pem):
        self.recibido = b''
        with tempfile.TemporaryDirectory() as carpeta:
            ruta_cert, ruta_llave = os.path.join(carpeta, 'c.pem'), os.path.join(carpeta, 'k.pem')
            with open(ruta_cert, 'w') as f:
                f.write(cert_pem)
            with open(ruta_llave, 'w') as f:
                f.write(llave_pem)
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(ruta_cert, ruta_llave)
        self.servidor = socket.create_server(('127.0.0.1', 0))
        self.puerto = self.servidor.getsockname()[1]
        self.hilo = threading.Thread(target=self._atender, daemon=True)
        self.hilo.start()

    def _atender(self):
        self.servidor.settimeout(5)
        try:
            conexion, _ = self.servidor.accept()
        except OSError:
            return
        try:
            with self.ctx.wrap_socket(conexion, server_side=True) as tls:
                while True:
                    trozo = tls.recv(65536)
                    if not trozo:
                        break
                    self.recibido += trozo
        except (ssl.SSLError, OSError):
            pass   # el cliente rechazó el certificado

    def cerrar(self):
        self.hilo.join(5)
        self.servidor.close()


class Envio(unittest.TestCase):
    NOMBRE = 'siem.prueba.lowtide'

    def setUp(self):
        self.ca, cert, llave = pki(self.NOMBRE)
        self.siem = SiemDePrueba(cert, llave)
        self.addCleanup(self.siem.cerrar)
        resolver = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', self.siem.puerto))]
        for parche in (mock.patch.dict(os.environ, {'SIEM_CEF_REDES_PRIVADAS': 'true'}),
                       mock.patch('socket.getaddrinfo', return_value=resolver)):
            parche.start()
            self.addCleanup(parche.stop)

    def test_1_llega_al_siem_por_tls_con_la_ca_de_la_empresa(self):
        mensajes = [cef.syslog(cef.evento('finding.created', HALLAZGO, 'a1', 'critical'), 'finding.created',
                               'critical', AHORA),
                    cef.syslog(cef.evento('score.above_threshold', SCORE, 'a2', 'high'), 'score.above_threshold',
                               'high', AHORA)]
        self.assertTrue(cef.enviar(self.NOMBRE, self.siem.puerto, mensajes, self.ca))
        self.siem.cerrar()
        self.assertEqual(self.siem.recibido, b''.join(mensajes))
        # el SIEM separa los mensajes por su largo
        largo, resto = self.siem.recibido.split(b' ', 1)
        self.assertTrue(resto[int(largo):].startswith(b'%d ' % len(mensajes[1].split(b' ', 1)[1])))

    def test_2_sin_la_ca_o_con_otro_nombre_no_manda_nada(self):
        with self.assertRaises(ssl.SSLCertVerificationError) as error:
            cef.enviar(self.NOMBRE, self.siem.puerto, [b'5 hola'])   # CA del sistema: no conoce la de prueba
        self.assertIn('certificado del SIEM', cef.describir_error(error.exception))
        self.siem.cerrar()
        self.assertEqual(self.siem.recibido, b'')

    def test_3_nombre_que_no_coincide_con_el_certificado(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            cef.enviar('otro.prueba.lowtide', self.siem.puerto, [b'5 hola'], self.ca)
        self.siem.cerrar()
        self.assertEqual(self.siem.recibido, b'')


class SinSiem(unittest.TestCase):

    def test_1_conexion_rechazada_queda_como_texto_claro(self):
        libre = socket.create_server(('127.0.0.1', 0))
        puerto = libre.getsockname()[1]
        libre.close()
        resolver = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', puerto))]
        with mock.patch.dict(os.environ, {'SIEM_CEF_REDES_PRIVADAS': 'true'}), \
                mock.patch('socket.getaddrinfo', return_value=resolver):
            with self.assertRaises(OSError) as error:
                cef.enviar('siem.prueba.lowtide', puerto, [b'5 hola'], tiempo=2)
        self.assertIn('SIEM', cef.describir_error(error.exception))


if __name__ == '__main__':
    unittest.main()
