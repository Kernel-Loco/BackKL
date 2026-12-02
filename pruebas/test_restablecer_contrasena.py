"""Restablecer una contraseña olvidada con el comando del operador (#199, RC-317) contra el compose desechable.

    python -m unittest -v pruebas/test_restablecer_contrasena.py      (con el compose desechable y DEMO_ACCOUNTS=true)

Corre el comando dentro del contenedor de la API, como en la VM, sobre la cuenta de demo de Jordan, y revisa el Hecho
cuando: la contraseña vieja da 401, la temporal entra (con su TOTP), la sesión abierta antes ya no sirve y el evento de
la bitácora no trae la contraseña. Al final le devuelve a la cuenta su huella.
"""
import os
import re
import subprocess
import unittest

from pruebas import sesion
from pruebas.pila import exigir_desechable
from pruebas.test_aislamiento import ACME, psql, scalar

JORDAN, JORDAN_ID = 'jordan.tate@acme-demo.mx', '30000000-0000-4000-8000-000000000003'
NADIE = '30000000-0000-4000-8000-0000000003ff'
MOTIVO = 'Lo pidió por Teams el 2 dic'
TEMPORAL = re.compile(r'se muestra una sola vez\): (\S+)$', re.M)


def postgres(sql):
    ok, salida, err = psql(sql, user='postgres')
    if not ok:
        raise AssertionError(err)
    return salida


def comando(*args):
    exigir_desechable()
    return subprocess.run(['docker', 'exec', os.environ.get('CIRDAN_TEST_API_CONTAINER', 'cirdan-api'), 'python', '-m',
                           'cirdan.auth.restablecer_contrasena', *args],
                          capture_output=True, text=True, encoding='utf-8', timeout=120)


class RestablecerContrasena(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        sesion.reset()
        cls.huella = postgres("SELECT password_hash FROM users WHERE id = '%s';" % JORDAN_ID)

    @classmethod
    def tearDownClass(cls):
        postgres("UPDATE users SET password_hash = '%s', cancelled_at = NULL WHERE id = '%s';"
                 % (cls.huella, JORDAN_ID))
        sesion.reset()

    def setUp(self):
        self.seq = int(scalar("SELECT coalesce(max(chain_seq), 0) FROM audit_log WHERE organization_id = '%s';" % ACME,
                              user='postgres'))

    def eventos(self, accion):
        return postgres("SELECT coalesce(string_agg(actor_type || '|' || details::text, E'\\n' ORDER BY chain_seq), '') "
                        "FROM audit_log WHERE organization_id = '%s' AND chain_seq > %d AND action = '%s' "
                        "AND entity_id = '%s';" % (ACME, self.seq, accion, JORDAN_ID))

    def test_1_la_vieja_da_401_la_temporal_entra_y_la_sesion_abierta_se_cierra(self):
        abierta = sesion.login(JORDAN)
        self.assertEqual(abierta.get(sesion.AUTH + '/me')[0], 200)
        r = comando(ACME, JORDAN_ID, '--motivo', MOTIVO)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        temporal = TEMPORAL.search(r.stdout).group(1)
        self.assertGreaterEqual(len(temporal), 12)
        self.assertEqual(r.stdout.count(temporal), 1)   # sale una sola vez
        # La sesión abierta antes ya no sirve.
        self.assertEqual(abierta.get(sesion.AUTH + '/me')[0], 401)
        # La contraseña vieja da 401.
        self.assertEqual(sesion.post_login(sesion.Client(), JORDAN, sesion.PASSWORD)[0], 401)
        # La temporal entra: pasa la contraseña y el TOTP de siempre.
        cliente = sesion.Client()
        codigo, cuerpo = sesion.post_login(cliente, JORDAN, temporal)
        self.assertEqual(codigo, 200, cuerpo)
        self.assertTrue(cuerpo['mfa_required'])
        codigo, cuerpo = cliente.post(sesion.AUTH + '/mfa/verify',
                                      {'mfa_token': cuerpo['mfa_token'], 'code': sesion.next_code(JORDAN)})
        self.assertEqual(codigo, 200, cuerpo)
        self.assertEqual(cliente.get(sesion.AUTH + '/me')[0], 200)
        # La huella es argon2id cifrada (RC-330) y el evento queda sin la contraseña, con el motivo y actor 'system'.
        huella = postgres("SELECT password_hash FROM users WHERE id = '%s';" % JORDAN_ID)
        self.assertTrue(huella.startswith('lt'), huella[:4])
        self.assertNotIn(temporal, huella)
        evento = self.eventos('auth.password_reset')
        self.assertEqual(evento.count('\n'), 0, evento)
        self.assertTrue(evento.startswith('system|'), evento)
        self.assertIn(MOTIVO, evento)
        self.assertIn('"via": "command"', evento)
        todo = postgres("SELECT coalesce(string_agg(details::text, ' '), '') FROM audit_log WHERE organization_id = '%s' "
                        "AND chain_seq > %d;" % (ACME, self.seq))
        self.assertNotIn(temporal, todo)
        self.assertNotIn(temporal, sesion.api_logs())

    def test_2_sin_cuenta_cancelada_o_sin_motivo_no_cambia_nada(self):
        antes = postgres("SELECT password_hash FROM users WHERE id = '%s';" % JORDAN_ID)
        for args, texto in (((ACME, NADIE, '--motivo', MOTIVO), 'No hay un usuario'),
                            (('no-es-uuid', JORDAN_ID, '--motivo', MOTIVO), 'no es un id'),
                            ((ACME, JORDAN_ID, '--motivo', ' x '), 'entre 3 y 300')):
            with self.subTest(args=args):
                r = comando(*args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(texto, r.stderr)
                self.assertNotIn('temporal', r.stdout)
        postgres("UPDATE users SET cancelled_at = now() WHERE id = '%s';" % JORDAN_ID)
        try:
            r = comando(ACME, JORDAN_ID, '--motivo', MOTIVO)
        finally:
            postgres("UPDATE users SET cancelled_at = NULL WHERE id = '%s';" % JORDAN_ID)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn('cancelada', r.stderr)
        self.assertEqual(postgres("SELECT password_hash FROM users WHERE id = '%s';" % JORDAN_ID), antes)
        self.assertEqual(self.eventos('auth.password_reset'), '')


if __name__ == '__main__':
    unittest.main()
