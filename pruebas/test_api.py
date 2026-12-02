"""Pruebas de la API de Cirdan contra el servidor local (biblioteca estándar).

Desde la raíz del repo, con todo levantado (`docker compose up -d`, DEMO_ACCOUNTS=true):
    python -m unittest -v pruebas/test_api.py

Cada empresa entra con la sesión de una cuenta de demo: la empresa sale de la sesión,
no de un encabezado (#25).
"""
import unittest
import urllib.error
import urllib.request

from pruebas import sesion

ACME = '20000000-0000-4000-8000-000000000001'
BETA = '20000000-0000-4000-8000-000000000002'


class ApiCirdan(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        sesion.reset()
        cls.acme = sesion.login('alex.morgan@acme-demo.mx')
        cls.beta = sesion.login('dana.cruz@beta-corp.mx')

    def test_1_entra_como_rol_sin_privilegios(self):
        # RC-291: el rol ya no sale en /health. Se lee con la misma conexión de la API (cirdan.db.transaction y su
        # DATABASE_URL), dentro de su contenedor.
        self.assertEqual(sesion.en_api(
            'from cirdan.db import transaction\n'
            'with transaction() as conn:\n'
            "    print(conn.execute('SELECT current_user AS rol').fetchone()['rol'])"), 'cirdan_app')

    def test_1b_health_solo_dice_ok(self):
        # RC-291: /health no pide sesión, así que no da la versión de PostgreSQL ni el rol de la base.
        for ruta in ('/health', '/api/v1/health'):  # RC-260: la segunda es la que el monitor externo ve por el portal
            with self.subTest(ruta=ruta):
                code, body = sesion.Client().get(ruta)
                self.assertEqual((code, body), (200, {'status': 'ok'}))

    def test_1c_health_falla_si_la_base_no_contesta(self):
        # Con la base caída health() no responde ok: la excepción de la conexión llega al 500 de FastAPI.
        self.assertEqual(sesion.en_api(
            'import cirdan.db, psycopg\n'
            "cirdan.db.DSN = 'postgresql://nadie@127.0.0.1:1/nada?connect_timeout=2'\n"
            'from cirdan.api.main import health\n'
            'try:\n'
            '    health()\n'
            "    print('respondio')\n"
            'except psycopg.OperationalError:\n'
            "    print('fallo')"), 'fallo')

    def test_2_acme_ve_sus_cinco_dominios_con_score(self):
        code, body = self.acme.get('/domains')
        self.assertEqual(code, 200)
        self.assertEqual([(d['domain'], d['score'], d['level']) for d in body[:3]],
                         [('acme-demo.mx', 60, 'High'), ('acme-portal.mx', 0, 'Low'), ('acme-tienda.mx', 0, 'Low')])
        self.assertEqual({d['domain']: d['authorization'] for d in body[3:]},
                         {'partner-example.com': 'Pending TXT', 'old-example.net': 'Expired'})

    def test_3_score_por_categoria_cuadra_con_los_pesos_y_el_piso(self):
        code, body = self.acme.get('/domains/acme-demo.mx/score')
        self.assertEqual(code, 200)
        weighted = sum(c['score'] * c['weight'] for c in body['categories'])
        self.assertAlmostEqual(weighted, 27.5)
        self.assertEqual(body['score'], 60)  # la brecha crítica abierta pone el piso en 60

    def test_4_hallazgos_ordenados_por_severidad(self):
        code, body = self.acme.get('/domains/acme-demo.mx/findings')
        self.assertEqual(code, 200)
        self.assertEqual([f['severity'] for f in body], ['Critical', 'High', 'High', 'Medium'])

    def test_5_beta_no_ve_los_dominios_de_acme(self):
        code, body = self.beta.get('/domains')
        self.assertEqual(code, 200)
        self.assertNotIn('acme-demo.mx', [d['domain'] for d in body])
        code, _ = self.beta.get('/domains/acme-demo.mx/findings')
        self.assertEqual(code, 404)

    def test_6_sin_sesion_no_responde_datos_aunque_mande_el_encabezado(self):
        anonimo = sesion.Client()
        self.assertEqual(anonimo.get('/domains')[0], 401)
        self.assertEqual(anonimo.get('/domains', headers={'X-Organization': ACME})[0], 401)

    def test_7_el_explorador_de_la_base_no_lee_otra_empresa_sin_sesion(self):
        # RC-58: sin DEMO_EXPLORER=true, /db no existe (404). Con ella pide sesión (401). Nunca 200 por el encabezado.
        # Los dos modos los prueba pruebas/test_explorador.py dentro del contenedor.
        code, body = sesion.Client().get('/db/tables/users/rows', headers={'X-Organization': BETA})
        self.assertIn(code, (401, 404), body)

    def test_8_toda_respuesta_trae_la_proteccion_contra_marcos_y_nosniff(self):
        # RC-283 y RC-89: también errores y el 403 que da el middleware de origen antes de llegar a una ruta. /docs no
        # existe con el API_DOCS por omisión (RC-303).
        casos = (('GET', '/health', None, 200), ('GET', '/api/v1/health', None, 200),
                 ('GET', '/domains', None, 401), ('GET', '/no-existe', None, 404),
                 ('GET', '/docs', None, 404), ('POST', '/api/v1/auth/logout', 'https://otro.example', 403))
        for metodo, ruta, origen, esperado in casos:
            req = urllib.request.Request(sesion.BASE + ruta, method=metodo,
                                         headers={'Origin': origen} if origen else {})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    estado, cabeceras = r.status, r.headers
            except urllib.error.HTTPError as e:
                estado, cabeceras = e.code, e.headers
            with self.subTest(ruta=ruta):
                self.assertEqual(estado, esperado)
                self.assertEqual(cabeceras.get_all('X-Frame-Options'), ['DENY'])
                self.assertEqual(cabeceras.get_all('X-Content-Type-Options'), ['nosniff'])
                self.assertIn("default-src 'none'", cabeceras['Content-Security-Policy'])
                self.assertIn("frame-ancestors 'none'", cabeceras['Content-Security-Policy'])
                self.assertIn("base-uri 'none'", cabeceras['Content-Security-Policy'])
                self.assertIn("form-action 'none'", cabeceras['Content-Security-Policy'])
                self.assertEqual(cabeceras.get_all('Strict-Transport-Security'),
                                 ['max-age=31536000; includeSubDomains'])
                self.assertEqual(cabeceras.get_all('Referrer-Policy'), ['no-referrer'])
                self.assertEqual(cabeceras.get_all('Permissions-Policy'),
                                 ['camera=(), microphone=(), geolocation=(), usb=()'])
                # RC-136: nada de la API queda en una caché, tampoco los errores (el pendiente de ZAP en /auth/me)
                self.assertEqual(cabeceras.get_all('Cache-Control'), ['no-store'])

    def test_9_auth_me_sin_cache_y_el_captcha_conserva_el_suyo(self):
        # RC-136: /api/v1/auth/me sin sesión (401) y el reto del captcha, que ya ponía no-store, salen con uno solo.
        for ruta, esperado in (('/api/v1/auth/me', 401), ('/api/v1/auth/captcha', 200)):
            try:
                with urllib.request.urlopen(sesion.BASE + ruta, timeout=10) as r:
                    estado, cabeceras = r.status, r.headers
            except urllib.error.HTTPError as e:
                estado, cabeceras = e.code, e.headers
            with self.subTest(ruta=ruta):
                self.assertEqual(estado, esperado)
                self.assertEqual(cabeceras.get_all('Cache-Control'), ['no-store'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
