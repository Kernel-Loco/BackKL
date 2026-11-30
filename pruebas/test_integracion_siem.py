"""API de la integración con el SIEM por CEF (#88, RC-124) contra el compose desechable.

    python -m unittest -v pruebas/test_integracion_siem.py      (con el compose desechable)

Solo el Admin, y solo con un plan que incluya SIEM (Acme pasa a Business durante la prueba y vuelve a Starter). Un host
privado o con esquema, un puerto fuera de rango o un PEM que no es certificado es 422. El envío real por TLS está en
pruebas/test_cef.py y la cola con sus reintentos en pruebas/test_alertas.py.
"""
import pathlib
import unittest

from pruebas import sesion
from pruebas.test_aislamiento import ACME, BETA, psql, scalar

ALEX, MAYA, DANA = 'alex.morgan@acme-demo.mx', 'maya.reed@acme-demo.mx', 'dana.cruz@beta-corp.mx'
RUTA = '/api/v1/integrations/siem'
HOST = 'siem.acme-demo.mx'
# Certificado público de una CA de prueba (lo genera pki() de test_cef.py). Esta prueba corre en el runner, sin
# cryptography, así que lee el PEM ya hecho. Solo se valida que sea un certificado, no se conecta a nada.
CA = (pathlib.Path(__file__).parent / 'fixtures' / 'ca_siem_prueba.pem').read_text()
# Armada por partes para que gitleaks no la tome por una llave: no lo es, solo trae el encabezado de una.
LLAVE_FALSA = '-----BEGIN ' + 'PRIVATE KEY-----\nx\n-----END ' + 'PRIVATE KEY-----'


def postgres(sql):
    ok, salida, err = psql(sql, user='postgres')
    if not ok:
        raise AssertionError(err)
    return salida


def plan(codigo):
    postgres("UPDATE organizations SET plan_id = (SELECT id FROM plans WHERE code = '%s') WHERE id = '%s';"
             % (codigo, ACME))


class IntegracionSiem(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        sesion.reset()
        cls.alex = sesion.login(ALEX)
        cls.dana = sesion.login(DANA)

    def setUp(self):
        seqs = {org: int(scalar("SELECT coalesce(max(chain_seq), 0) FROM audit_log WHERE organization_id = '%s';" % org,
                                user='postgres')) for org in (ACME, BETA)}
        self.addCleanup(postgres, "BEGIN; SET LOCAL session_replication_role = replica; "
                        "DELETE FROM deliveries WHERE integration_id IN (SELECT id FROM integrations "
                        "WHERE kind = 'siem_cef' AND organization_id IN ('%s', '%s')); "
                        "DELETE FROM integrations WHERE organization_id IN ('%s', '%s') AND kind = 'siem_cef'; "
                        "DELETE FROM audit_log WHERE (organization_id = '%s' AND chain_seq > %d) "
                        "OR (organization_id = '%s' AND chain_seq > %d); COMMIT;"
                        % (ACME, BETA, ACME, BETA, ACME, seqs[ACME], BETA, seqs[BETA]))
        plan('business')
        self.addCleanup(plan, 'starter')

    def test_1_el_admin_conecta_su_siem_con_su_ca(self):
        self.assertEqual(self.alex.get(RUTA)[1]['configured'], False)
        code, body = self.alex.request('PUT', RUTA, {'host': HOST, 'ca_pem': CA})
        self.assertEqual(code, 200, body)
        self.assertEqual((body['configured'], body['enabled'], body['host'], body['port'], body['custom_ca']),
                         (True, True, HOST, 6514, True))
        self.assertNotIn('BEGIN CERTIFICATE', str(body))   # la CA no vuelve
        fila = postgres("SELECT endpoint || '|' || (config->>'puerto') FROM integrations "
                        "WHERE organization_id = '%s' AND kind = 'siem_cef';" % ACME)
        self.assertEqual(fila, HOST + '|6514')
        evento = postgres("SELECT action || ' ' || details::text FROM audit_log WHERE organization_id = '%s' "
                          "ORDER BY chain_seq DESC LIMIT 1;" % ACME)
        self.assertTrue(evento.startswith('integration.siem_set '))
        self.assertIn(HOST, evento)
        self.assertNotIn('BEGIN CERTIFICATE', evento)
        # Guardar otra vez reemplaza la misma integración
        body = self.alex.request('PUT', RUTA, {'host': 'siem2.acme-demo.mx', 'port': 10514, 'enabled': False})[1]
        self.assertEqual((body['host'], body['port'], body['enabled'], body['custom_ca']),
                         ('siem2.acme-demo.mx', 10514, False, False))
        self.assertEqual(postgres("SELECT count(*) FROM integrations WHERE organization_id = '%s' "
                                  "AND kind = 'siem_cef';" % ACME), '1')
        self.assertFalse(self.dana.get(RUTA)[1]['configured'])   # cada empresa ve la suya

    def test_2_destino_invalido_es_422_y_solo_el_admin_entra(self):
        for cuerpo in ({'host': '10.0.0.5'}, {'host': 'https://siem.acme-demo.mx'}, {'host': 'localhost'},
                       {'host': '169.254.169.254'}, {'host': HOST, 'port': 0}, {'host': HOST, 'port': '6514'},
                       {'host': HOST, 'ca_pem': LLAVE_FALSA},
                       {'host': HOST, 'canal': 'x'}, {}):
            with self.subTest(cuerpo=cuerpo):
                self.assertEqual(self.alex.request('PUT', RUTA, cuerpo)[0], 422)
        maya = sesion.login(MAYA)
        for metodo, cuerpo in (('GET', None), ('PUT', {'host': HOST}), ('DELETE', None)):
            with self.subTest(metodo=metodo):
                self.assertEqual(maya.request(metodo, RUTA, cuerpo)[0], 403)
        self.assertEqual(maya.post(RUTA + '/test', {})[0], 403)

    def test_3_sin_plan_con_siem_es_403(self):
        plan('starter')
        code, body = self.alex.request('PUT', RUTA, {'host': HOST})
        self.assertEqual(code, 403, body)
        self.assertIn('Business', body['detail'])

    def test_4_desconectar_y_probar(self):
        self.assertEqual(self.alex.request('DELETE', RUTA)[0], 404)
        self.assertEqual(self.alex.post(RUTA + '/test', {})[0], 404)
        # .invalid nunca resuelve (RFC 2606): la prueba responde que no llegó, con el motivo, sin salir a la red
        self.assertEqual(self.alex.request('PUT', RUTA, {'host': 'siem.lowtide.invalid'})[0], 200)
        code, body = self.alex.post(RUTA + '/test', {})
        self.assertEqual(code, 200, body)
        self.assertEqual(body['delivered'], False)
        self.assertIn('SIEM', body['error'])
        self.assertEqual(self.alex.request('DELETE', RUTA)[0], 204)
        self.assertEqual(postgres("SELECT enabled FROM integrations WHERE organization_id = '%s' "
                                  "AND kind = 'siem_cef';" % ACME), 'f')
        self.assertEqual(self.alex.post(RUTA + '/test', {})[0], 404)


if __name__ == '__main__':
    unittest.main()
