"""La OpenAPI de LowTide con ejemplos (#53, RC-98, cirdan/api/openapi.py) y docs/openapi.json.

Importa la API, así que corre dentro del contenedor, con docs/ montado (el paso sin base ni red no instala FastAPI):

    docker compose run --rm -v "$PWD/pruebas:/app/pruebas:ro" -v "$PWD/docs:/app/docs:ro" api \\
        python -m unittest -v pruebas/test_openapi.py

No toca la base ni la red: solo arma el esquema.
"""
import json
import re
import unittest

from cirdan.api import openapi
from cirdan.api.main import app

ESQUEMA = json.loads(openapi.ARCHIVO.read_text(encoding='utf-8'))
OPERACIONES = [(ruta, metodo, op) for ruta, ops in ESQUEMA['paths'].items() for metodo, op in ops.items()]
CORREO = re.compile(r'[\w.+-]+@([\w-]+(?:\.[\w-]+)+)')
DOMINIOS_PERMITIDOS = {'acme-demo.mx', 'beta-corp.mx', 'olmardo.com', 'lowtidesec.com', 'example.com'}


class OpenApi(unittest.TestCase):
    def test_1_el_archivo_es_el_que_sale_del_codigo(self):
        self.assertEqual(openapi.ARCHIVO.read_text(encoding='utf-8'), openapi.texto(app),
                         'docs/openapi.json no es el del código: corre python -m cirdan.api.openapi --escribir')

    def test_2_cada_operacion_tiene_resumen_y_un_ejemplo_de_error(self):
        self.assertGreater(len(OPERACIONES), 70)
        for ruta, metodo, op in OPERACIONES:
            with self.subTest(ruta=ruta, metodo=metodo):
                self.assertTrue(op.get('summary'))
                self.assertEqual(op['responses']['4XX']['content']['application/json']['example'],
                                 json.loads((openapi.EJEMPLOS / openapi.ERROR).read_text(encoding='utf-8')))

    def test_3_las_respuestas_de_ejemplo_son_las_de_docs_api_v1(self):
        """Son los mismos JSON que pruebas/test_api_v1.py compara con la API real."""
        for (metodo, ruta), nombre in openapi.EJEMPLOS_RESPUESTA.items():
            with self.subTest(ruta=ruta):
                ejemplo = ESQUEMA['paths'][ruta][metodo]['responses']['200']['content']['application/json']['example']
                self.assertEqual(ejemplo, json.loads((openapi.EJEMPLOS / nombre).read_text(encoding='utf-8')))

    def test_4_cada_cuerpo_tiene_su_ejemplo_y_no_sobra_ninguno(self):
        con_cuerpo = {(metodo, ruta) for ruta, metodo, op in OPERACIONES if 'requestBody' in op}
        sin_ejemplo = sorted((m, r) for m, r in con_cuerpo
                             if 'example' not in ESQUEMA['paths'][r][m]['requestBody']['content']['application/json'])
        self.assertEqual(sin_ejemplo, [], 'cuerpos sin ejemplo: súmalos a EJEMPLOS_PETICION')
        sobran = sorted(set(openapi.EJEMPLOS_PETICION) - {(m, r) for r, m, _ in OPERACIONES})
        self.assertEqual(sobran, [], 'EJEMPLOS_PETICION nombra rutas que ya no existen')
        self.assertIn(('post', '/api/v1/domains'), con_cuerpo)   # el alta lee el JSON a mano: el cuerpo lo pone openapi

    def test_5_los_ejemplos_no_traen_secretos_ni_dominios_ajenos(self):
        texto = json.dumps([openapi.EJEMPLOS_PETICION[k] for k in sorted(openapi.EJEMPLOS_PETICION)], ensure_ascii=False)
        self.assertNotIn('CIRDAN_FAKE_', texto)
        self.assertNotRegex(texto, r'Lowtide-Demo', 'la contraseña de las cuentas de demo')
        self.assertEqual({d for d in CORREO.findall(texto)} - DOMINIOS_PERMITIDOS, set())
        for k, ejemplo in openapi.EJEMPLOS_PETICION.items():
            for campo in ('password', 'current_password', 'new_password', 'token', 'mfa_token', 'mfa_setup_token'):
                if campo in ejemplo:
                    with self.subTest(ruta=k, campo=campo):
                        self.assertRegex(ejemplo[campo], r'^<.+>$', 'un secreto de ejemplo va como <marcador>')

    def test_6_la_api_publica_los_ejemplos_de_las_peticiones(self):
        """Con API_DOCS=true, /openapi.json y /docs salen de app.openapi(): también traen los ejemplos."""
        vivo = app.openapi()
        login = vivo['paths']['/api/v1/auth/login']['post']['requestBody']['content']['application/json']
        self.assertEqual(login['example'], openapi.EJEMPLOS_PETICION[('post', '/api/v1/auth/login')])
        self.assertIs(app.openapi(), vivo)   # se arma una vez


if __name__ == '__main__':
    unittest.main(verbosity=2)
