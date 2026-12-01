"""OpenAPI de LowTide con ejemplos (#53, RC-98).

FastAPI arma el esquema de las rutas y sus modelos. Aquí se le suman ejemplos:
- de cada cuerpo que se manda (EJEMPLOS_PETICION). Las rutas que leen el JSON a mano, como el alta de un dominio, no
  declaran su cuerpo en FastAPI: aquí se declara, con su ejemplo, sin cambiar lo que la ruta acepta;
- de la respuesta 200 de las rutas que tienen su ejemplo en docs/api_v1/ (EJEMPLOS_RESPUESTA), los mismos JSON que
  pruebas/test_api_v1.py compara con la API real, y de un error con el formato de docs/api_v1/error.json.

La API publica el esquema solo con API_DOCS=true (RC-303), y ahí salen los ejemplos de las peticiones; los de las
respuestas, solo si la carpeta docs/ está junto al código. La versión completa queda en docs/openapi.json, que se
genera con:

    python -m cirdan.api.openapi --escribir

pruebas/test_openapi.py falla si docs/openapi.json no es el que sale del código.
"""
import argparse
import copy
import json
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
EJEMPLOS = RAIZ / 'docs' / 'api_v1'
ARCHIVO = RAIZ / 'docs' / 'openapi.json'

# (método, ruta) -> archivo de docs/api_v1/ con la respuesta 200 de ejemplo.
EJEMPLOS_RESPUESTA = {
    ('get', '/api/v1/domains'): 'dominios.json',
    ('get', '/api/v1/domains/{fqdn}/findings'): 'hallazgos.json',
    ('get', '/api/v1/domains/{fqdn}/score'): 'score.json',
    ('get', '/api/v1/domains/{fqdn}/score/history'): 'historico.json',
    ('get', '/api/v1/findings/{finding_id}/explanation'): 'explicacion.json',
    ('get', '/api/v1/scoring/weights'): 'pesos.json',
}
ERROR = 'error.json'

# Una carta de ejemplo: en una petición real va el PDF firmado en base64 (hasta 5 MiB).
_CARTA = {'fqdn': 'acme-demo.mx', 'signer_name': 'Alex Morgan', 'signer_title': 'Director de TI',
          'signer_email': 'alex.morgan@acme-demo.mx', 'valid_from': '2026-11-01', 'valid_until': '2027-10-31',
          'passive_monitoring_confirmed': True, 'template_version': 1, 'activities': [1, 2, 3, 4, 5, 6],
          'letter_base64': '<el PDF de la carta en base64>'}

# (método, ruta) -> cuerpo de ejemplo. Sin contraseñas ni tokens de verdad: los valores entre <> se reemplazan.
EJEMPLOS_PETICION = {
    ('post', '/api/v1/auth/login'): {'email': 'alex.morgan@acme-demo.mx', 'password': '<tu contraseña>',
                                     'captcha': '<el reto de GET /api/v1/auth/captcha resuelto>'},
    ('post', '/api/v1/auth/mfa/verify'): {'mfa_token': '<mfa_token que devolvió el login>', 'code': '123456'},
    ('post', '/api/v1/auth/link/request'): {'email': 'alex.morgan@acme-demo.mx',
                                            'captcha': '<el reto de GET /api/v1/auth/captcha resuelto>'},
    ('post', '/api/v1/auth/link/verify'): {'token': '<el token del enlace del correo>'},
    ('post', '/api/v1/auth/password-reset'): {'email': 'alex.morgan@acme-demo.mx',
                                              'captcha': '<el reto de GET /api/v1/auth/captcha resuelto>'},
    ('post', '/api/v1/auth/password-reset/confirm'): {'token': '<el token del enlace del correo>',
                                                      'new_password': '<la nueva, de 12 a 128 caracteres>'},
    ('post', '/api/v1/auth/mfa/setup'): {'current_password': '<tu contraseña>'},
    ('post', '/api/v1/auth/mfa/enable'): {'code': '123456'},
    ('post', '/api/v1/auth/mfa/enroll/setup'): {'mfa_setup_token': '<mfa_setup_token que devolvió el login>'},
    ('post', '/api/v1/auth/mfa/enroll/enable'): {'mfa_setup_token': '<mfa_setup_token que devolvió el login>',
                                                 'code': '123456'},
    ('post', '/api/v1/auth/password'): {'current_password': '<tu contraseña>',
                                        'new_password': '<la nueva, de 12 a 128 caracteres>'},
    ('post', '/api/v1/auth/passkeys/register/options'): {'current_password': '<tu contraseña>', 'code': '123456'},
    ('post', '/api/v1/auth/passkeys/register/verify'): {'credential': {'id': '<la credencial que dio el navegador>'},
                                                        'name': 'Laptop del trabajo'},
    ('post', '/api/v1/auth/passkeys/login/verify'): {'login_token': '<login_token de las opciones>',
                                                     'credential': {'id': '<la credencial que dio el navegador>'}},
    ('post', '/api/v1/domains'): _CARTA,
    ('post', '/api/v1/signature-requests'): dict(_CARTA, letter_base64='<el PDF de la carta sin firmar en base64>'),
    ('post', '/api/v1/signature-uploads'): _CARTA,
    ('post', '/api/v1/signature-requests/{request_id}/accept'): {'confirm_fqdn': 'acme-demo.mx'},
    ('post', '/api/v1/findings/{finding_id}/triage'): {'status': 'accepted_risk', 'review_date': '2027-02-28',
                                                      'note': 'El proveedor lo corrige en su próxima versión'},
    ('post', '/api/v1/domains/{fqdn}/action-plan/simulate'): {'action_ids': ['<id de una acción del plan>']},
    ('put', '/api/v1/scoring/weights'): {
        'category_weights': {'infrastructure': 0.3, 'digital_identity': 0.2, 'configuration': 0.2,
                             'data_leaks': 0.3},
        'band_cutoffs': {'medium': 40, 'high': 60, 'critical': 80}},
    ('post', '/api/v1/domains/{fqdn}/assistant'): {'question': '¿Qué significa y por dónde empiezo?',
                                                  'finding_ids': ['<id de un hallazgo>']},
    ('post', '/api/v1/api-keys'): {'name': 'SIEM de la empresa', 'domain': 'acme-demo.mx', 'expires_in_days': 90,
                                   'own_use': True},
    ('put', '/api/v1/sources/{code}'): {'enabled': False},
    ('put', '/api/v1/integrations/teams'): {
        'url': 'https://prod-00.westus.logic.azure.com/workflows/<id>/triggers/manual/paths/invoke?sig=<firma>',
        'enabled': True},
    ('put', '/api/v1/integrations/siem'): {'host': 'siem.acme-demo.mx', 'port': 6514, 'enabled': True},
    ('patch', '/api/v1/users/{user_id}'): {'role': 'manager', 'reason': 'Pasa a la gerencia de TI'},
    ('post', '/api/v1/users/access-review'): {'notes': 'Revisión trimestral: sin cuentas de más'},
    ('post', '/api/v1/platform/organization'): {'organization_id': '<id de la empresa>'},
}


def _leer(nombre, carpeta):
    return json.loads((carpeta / nombre).read_text(encoding='utf-8'))


def con_ejemplos(esquema, carpeta=EJEMPLOS):
    """Suma los ejemplos al esquema (lo cambia y lo devuelve). Los de las respuestas solo si `carpeta` existe."""
    rutas = esquema.get('paths', {})
    for (metodo, ruta), ejemplo in EJEMPLOS_PETICION.items():
        operacion = rutas.get(ruta, {}).get(metodo)
        if operacion is None:
            continue
        cuerpo = operacion.setdefault('requestBody', {
            'required': True, 'content': {'application/json': {'schema': {'type': 'object'}}}})
        cuerpo['content'].setdefault('application/json', {'schema': {'type': 'object'}})['example'] = ejemplo
    if not carpeta.is_dir():
        return esquema
    error = _leer(ERROR, carpeta)
    for (metodo, ruta), nombre in EJEMPLOS_RESPUESTA.items():
        operacion = rutas.get(ruta, {}).get(metodo)
        if operacion is not None:
            ok = operacion.setdefault('responses', {}).setdefault('200', {'description': 'Respuesta correcta'})
            ok.setdefault('content', {}).setdefault('application/json', {})['example'] = _leer(nombre, carpeta)
    for ruta in rutas.values():
        for operacion in ruta.values():
            operacion.setdefault('responses', {})['4XX'] = {
                'description': 'Error: {"detail": "texto en español"}. Los códigos de cada ruta están en '
                               'docs/contrato_api_v1.md',
                'content': {'application/json': {'example': error}}}
    return esquema


def instalar(app, carpeta=EJEMPLOS):
    """Cambia app.openapi para que el esquema que publica la API (con API_DOCS=true) traiga los ejemplos."""
    original = app.openapi

    def openapi():
        if not getattr(app, '_openapi_con_ejemplos', False):
            con_ejemplos(original(), carpeta)
            app._openapi_con_ejemplos = True
        return app.openapi_schema
    app.openapi = openapi


def texto(app=None):
    """docs/openapi.json como debe quedar: el esquema completo con sus ejemplos. Lleva la versión de
    cirdan/version.py, así que se vuelve a generar cuando sube."""
    if app is None:
        from cirdan.api.main import app
    esquema = con_ejemplos(copy.deepcopy(app.openapi()))
    return json.dumps(esquema, ensure_ascii=False, indent=2) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description='OpenAPI de LowTide con ejemplos (#53, RC-98).')
    parser.add_argument('--escribir', action='store_true', help='guarda docs/openapi.json')
    args = parser.parse_args(argv)
    salida = texto()
    if args.escribir:
        ARCHIVO.write_text(salida, encoding='utf-8')
        print('esquema guardado en %s' % ARCHIVO.relative_to(RAIZ))
    else:
        print(salida, end='')


if __name__ == '__main__':
    main()
