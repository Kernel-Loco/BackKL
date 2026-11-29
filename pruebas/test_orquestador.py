"""Pruebas del orquestador (#22) sin red: TXT simulado y el recolector `ejemplo` con su respuesta grabada.

Necesitan psycopg y dnspython, así que corren dentro del contenedor de la API, con la base levantada:

    docker compose run --rm -v "$PWD/pruebas:/app/pruebas:ro" api python -m unittest -v pruebas/test_orquestador.py

Cada prueba corre en una transacción que se deshace al final: la base queda igual. Nunca consultan
en vivo los dominios de la demo (acme-demo.mx no es del equipo).

Las del límite diario por fuente (#13b, RC-184) piden la migración 008 y la semilla 005 aplicadas. En una base nueva
las carga db/init/cargar_cirdan.sh con el resto (en las pruebas aisladas, al levantar la pila con stack.sh up). La
del cambio de día entra como postgres para poner daily_used_on en ayer y se salta si el contenedor no tiene
POSTGRES_PASSWORD. Para correrla, agrega -e POSTGRES_PASSWORD al docker compose run de arriba, con la variable
exportada antes en la terminal (sin escribir su valor en el comando).
"""
import contextlib
import hashlib
import io
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from cirdan import orquestador, planes
from cirdan.alertas import outbox as alertas_outbox
from cirdan.api import v1 as api_v1
from cirdan.config import config
from cirdan.db import DSN
from cirdan.orquestador import __main__ as cli
from cirdan.orquestador.txt import ConsultaTxt
from cirdan.recolectores import api_docs, certspotter, crtsh, ejemplo, github, shodan
from cirdan.recolectores import contrato, transporte
from cirdan.recolectores.contrato import Activo, Hallazgo, Resultado
from cirdan.score import configuracion, criterio
from pruebas.test_certspotter import AHORA, EMISIONES, RespaldoSimulado, emision
from pruebas.test_certspotter import FUENTES_CT, RedSimulada, con_red_simulada
from pruebas.test_certspotter import recolectar as recolectar_ct
from pruebas.test_crtsh import SUBDOMINIOS, CrtshSimulado, cert

ACME = '20000000-0000-4000-8000-000000000001'
BETA = '20000000-0000-4000-8000-000000000002'
TXT_ACME = 'cirdan-verification=c41d7e2a9b06'   # token de acme-demo.mx en la semilla


class DnsSimulado:
    """Reemplaza la consulta DNS y anota si se llamó."""

    def __init__(self, consulta):
        self.consulta = consulta
        self.llamadas = []

    def __call__(self, fqdn):
        self.llamadas.append(fqdn)
        return self.consulta


def responde(*valores):
    return DnsSimulado(ConsultaTxt(tuple(valores)))


# Resultados de una corrida, para probar los reintentos sin recolector ni red
FALLA = SimpleNamespace(estado='failed', activos=[], hallazgos=[], consultas=1, avisos=[], sin_cobertura=[], sin_llave=[],
                        error='crt.sh no respondió')
BIEN = Resultado('acme-demo.mx', 'ejemplo', activos=[Activo('domain', 'acme-demo.mx'),
                                                     Activo('subdomain', 'www.acme-demo.mx')], consultas=1)

# Hallazgos armados con las funciones de cada recolector. Las pruebas de test_github.py y test_shodan.py, que no
# entran al contenedor (leen docs/ y db/), revisan que una corrida parcial dé estas partes y estos revisados.
def resultado_github(*hallazgos, revisados=None, sin_revisar=None):
    """Como github.recolectar: con la cobertura parcial, los códigos sin hallazgos van a sin_cobertura."""
    activos = [Activo('domain', 'acme-demo.mx')] + [Activo('email', h.activo) for h in hallazgos
                                                    if h.codigo == 'email_in_public_commits']
    sin_cobertura = [] if revisados is None else [c for c in github.CODIGOS if c not in {h.codigo for h in hallazgos}]
    return Resultado('acme-demo.mx', 'github', activos=activos, hallazgos=list(hallazgos), sin_cobertura=sin_cobertura,
                     revisados=revisados, sin_revisar=sin_revisar)


def secreto(repo, ruta):
    return github.hallazgo_secreto('acme-demo.mx', 'acme-demo/' + repo, {'ruta': ruta, 'regla': 'cirdan-fake-token',
                                                                         'primera_vez': '2026-09-01T12:00:00Z',
                                                                         'ultima_vez': '2026-09-01T12:00:00Z'}, AHORA)


def correo(usuario, *repos):
    datos = {'repos': ['acme-demo/' + r for r in repos], 'commits': 1, 'primera_vez': '2026-09-01T12:00:00Z'}
    return github.hallazgo_correo(usuario + '@acme-demo.mx', datos, AHORA)


def resultado_shodan(*puertos, revisados=None, sin_revisar=None, cves=(), omitidos=()):
    """Un resultado de Shodan con un hallazgo por (ip, puerto), sobre su activo service, y uno por (ip, CVE). omitidos son
    (ip, CVE) que el tope MAX_CVE dejó fuera. Como shodan.recolectar, SIN_LLAVE va siempre a sin_cobertura y, con la
    cobertura parcial, también los códigos sin hallazgos."""
    hosts, datos = ['acme-demo.mx'], {'tags': [], 'hostnames_ajenos': 0, 'cpes': []}
    res = Resultado('acme-demo.mx', 'shodan', revisados=revisados, sin_revisar=sin_revisar,
                    omitidos=[shodan.hallazgo_cve('acme-demo.mx', ip, cve, hosts, datos, AHORA).huella
                              for ip, cve in omitidos])
    for ip in sorted({ip for ip, _ in puertos} | {ip for ip, _ in cves}):
        res.activos.append(Activo('ip', ip, {'hosts': hosts}))
    res.hallazgos += [shodan.hallazgo_cve('acme-demo.mx', ip, cve, hosts, datos, AHORA) for ip, cve in cves]
    for ip, puerto in puertos:
        servicio = '%s:%d/tcp' % (ip, puerto)
        res.activos.append(Activo('service', servicio, {'hosts': hosts, 'parent': ip, 'ip_address': ip}))
        res.hallazgos.append(shodan.hallazgo_puerto(shodan.codigo_de_puerto(puerto), 'acme-demo.mx', servicio, ip,
                                                    puerto, hosts, datos, AHORA))
    con_hallazgos = {h.codigo for h in res.hallazgos}
    res.sin_cobertura = [] if revisados is None else [c for c in shodan.CODIGOS_PUERTOS if c not in con_hallazgos]
    res.sin_cobertura += list(shodan.SIN_LLAVE)
    return res


# El día del límite diario, como lo calculan reserve_source_quota() y adjust_source_quota() (migración 008)
HOY_UTC = "(now() AT TIME ZONE 'UTC')::date"


# La carta de acme-demo.mx de la semilla 001 (41...01) vence el 31 dic 2026. renovar_carta() inserta en la transacción
# de la prueba una renovación vigente hoy, que se va con el rollback (la tabla es inmutable: renovar crea otra
# fila), así las pruebas no dependen de la fecha en que corren. La semilla no se toca.
CARTA_ACME_DEMO = '41000000-0000-4000-8000-000000000001'


def renovar_carta(conn):
    conn.execute(
        'INSERT INTO domain_authorizations (organization_id, domain_id, signer_name, signer_title, signer_email, '
        'signed_document_key, signed_document_sha256, valid_from, valid_until, accepted_by, template_version, activities) '
        'SELECT organization_id, domain_id, signer_name, signer_title, signer_email, '
        "signed_document_key || '.prueba', signed_document_sha256, current_date - 1, current_date + 30, "
        'accepted_by, template_version, activities FROM domain_authorizations WHERE id = %s', (CARTA_ACME_DEMO,))


def conexion_postgres():
    """Conexión como postgres, solo para preparar lo que cirdan_app no puede escribir. Sin la clave, la prueba se salta."""
    clave = config('POSTGRES_PASSWORD')
    if not clave:
        raise unittest.SkipTest('falta POSTGRES_PASSWORD: agrégala con -e POSTGRES_PASSWORD al docker compose run')
    return psycopg.connect(make_conninfo(host=config('PGHOST', '127.0.0.1'), port=config('PGPORT', '5433'),
                                         dbname=config('PGDATABASE', 'cirdan'), user=config('POSTGRES_USER', 'postgres'),
                                         password=clave), row_factory=dict_row)


class Orquestador(unittest.TestCase):

    def setUp(self):
        self.conn = psycopg.connect(DSN, row_factory=dict_row)
        self.tx = self.conn.transaction(force_rollback=True)
        self.tx.__enter__()
        self.conn.execute("SELECT set_config('app.current_org', %s, true)", (ACME,))
        renovar_carta(self.conn)
        # Sin el tope de escaneos a mano (RC-297): aquí se piden varios del mismo dominio en una prueba. El tope y
        # su lugar en solicitar() los prueba pruebas/test_planes.py.
        sin_tope = mock.patch.object(planes, 'check_plan_limits', return_value=None)
        sin_tope.start()
        self.addCleanup(sin_tope.stop)

    def tearDown(self):
        self.tx.__exit__(None, None, None)
        self.conn.close()

    def solicitar(self, fqdn, dns, conn=None, trigger='on_demand'):
        return orquestador.solicitar(ACME, fqdn, consultar=dns, conn=conn or self.conn, trigger=trigger)

    def uno(self, sql, *params):
        return self.conn.execute(sql, params).fetchone()

    def en_vivo(self, s, resultados, dormir, fuentes=('ejemplo',), conn=None):
        """Corre `ejemplo` (u otras fuentes) en vivo con estos resultados seguidos, sin red ni esperas reales."""
        seguidos = iter(resultados)

        def siguiente(*a, **k):  # un resultado o una función que hace algo mientras la fuente corre
            r = next(seguidos)
            return r() if callable(r) else r
        with mock.patch.object(orquestador, 'ejecutar', siguiente), \
                mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True):
            return orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=list(fuentes), conn=conn or self.conn,
                                      dormir=dormir)

    def corrida(self, scan_id):
        return self.uno('SELECT status, attempt, next_retry_at, error FROM scan_source_runs WHERE scan_id = %s', scan_id)

    def corrida_de(self, scan_id, codigo):
        return self.uno('SELECT r.status, r.attempt, r.next_retry_at, r.error, r.raw_payload FROM scan_source_runs r '
                        'JOIN data_sources d ON d.id = r.source_id WHERE r.scan_id = %s AND d.code = %s', scan_id, codigo)

    def cupo(self, codigo, conn=None):
        """(límite, usadas hoy en UTC, día guardado) de una fuente. Un día guardado anterior a hoy cuenta como 0 usadas."""
        f = (conn or self.conn).execute(
            'SELECT daily_limit, CASE WHEN daily_used_on >= %s THEN daily_used ELSE 0 END AS usadas, daily_used_on '
            'FROM data_sources WHERE code = %%s' % HOY_UTC, (codigo,)).fetchone()
        return f['daily_limit'], f['usadas'], f['daily_used_on']

    def exige_cupo(self, codigo, consultas):
        """Una prueba en vivo reserva cupo real, aunque se deshaga al final: si esta base ya no lo tiene hoy, que lo diga."""
        limite, usadas, _ = self.cupo(codigo)
        self.assertTrue(limite is None or usadas + consultas <= limite, '%s ya no tiene cupo hoy en esta base' % codigo)
        return limite, usadas

    # --------------------------------------------------------------------- acepta

    def test_1_acepta_con_autorizacion_vigente_y_txt_verificado(self):
        s = self.solicitar('acme-demo.mx', responde('v=spf1 -all', TXT_ACME))
        self.assertTrue(s.aceptada, s.detalle)
        self.assertEqual(s.txt, 'match')
        scan = self.uno('SELECT status, txt_verification_id::text FROM scans WHERE id = %s', s.scan_id)
        self.assertEqual(scan['status'], 'running')
        evidencia = self.uno('SELECT check_reason, result, observed_values FROM dns_txt_verifications WHERE id = %s',
                             scan['txt_verification_id'])
        self.assertEqual((evidencia['check_reason'], evidencia['result']), ('pre_scan', 'match'))
        # RC-272: el SPF no se guarda, solo su huella, y el token va tal cual, en el orden de la consulta.
        self.assertEqual(evidencia['observed_values'],
                         ['sha256:' + hashlib.sha256(b'v=spf1 -all').hexdigest(), TXT_ACME])

    def carta_con_alcance(self, actividades):
        """Una carta vigente que vence después de la de renovar_carta(), así es la que toma el escaneo (RC-59)."""
        self.conn.execute(
            'INSERT INTO domain_authorizations (organization_id, domain_id, signer_name, signer_title, signer_email, '
            'signed_document_key, signed_document_sha256, valid_from, valid_until, accepted_by, template_version, '
            "activities) SELECT organization_id, domain_id, signer_name, signer_title, signer_email, "
            "signed_document_key || '.rc59', signed_document_sha256, current_date - 1, current_date + 60, accepted_by, "
            '%s, %s FROM domain_authorizations WHERE id = %s',
            (None if actividades is None else 1, actividades, CARTA_ACME_DEMO))

    def test_2b_la_fuente_que_la_carta_no_autoriza_no_corre(self):
        self.carta_con_alcance([2])   # solo DNS: ct_logs (actividad 1) queda fuera
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertTrue(s.aceptada, s.detalle)
        usado = self.uno("SELECT daily_used, daily_used_on FROM data_sources WHERE code = 'ct_logs'")
        with mock.patch.object(orquestador, 'ejecutar', wraps=orquestador.ejecutar) as ejecutar, \
                mock.patch.object(orquestador, 'en_vivo_permitido', return_value=True), \
                mock.patch.object(orquestador, '_reservar', wraps=orquestador._reservar) as reservar:
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo', 'ct_logs'], modo='vivo',
                                         conn=self.conn)
        self.assertEqual([c.args[0].FUENTE for c in ejecutar.call_args_list], ['ejemplo'])
        self.assertEqual([c.args[1] for c in reservar.call_args_list], ['ejemplo'])   # en vivo, sin cupo de ct_logs
        self.assertEqual(self.uno("SELECT daily_used, daily_used_on FROM data_sources WHERE code = 'ct_logs'"), usado)
        self.assertEqual(resumen['status'], 'partial')
        self.assertEqual(resumen['stats']['sources_unauthorized'], ['ct_logs'])
        self.assertLessEqual(set(crtsh.CODIGOS), set(resumen['stats']['rules_without_coverage']))
        run = self.uno('SELECT r.status, r.attempt, r.next_retry_at, r.error FROM scan_source_runs r '
                       "JOIN data_sources d ON d.id = r.source_id WHERE r.scan_id = %s AND d.code = 'ct_logs'", s.scan_id)
        self.assertEqual((run['status'], run['attempt'], run['next_retry_at']), ('failed', 0, None))
        self.assertEqual(run['error'], 'no autorizada por la carta')  # un motivo fijo (RC-300); el detalle va en avisos

    def test_2c_carta_sin_alcance_no_corre_ninguna_fuente(self):
        self.carta_con_alcance(None)   # carta de antes de la 029 que nadie llenó: falla cerrado
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertTrue(s.aceptada, s.detalle)
        with mock.patch.object(orquestador, 'ejecutar') as ejecutar:
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs', 'dns'], modo='reproducir',
                                         conn=self.conn)
        ejecutar.assert_not_called()
        self.assertEqual(resumen['status'], 'failed')
        self.assertEqual(resumen['stats']['sources_unauthorized'], ['ct_logs', 'dns'])

    def test_2d_el_escaneo_usa_la_carta_nueva(self):
        # RC-272: la carta nueva vence antes que la de renovar_carta() y que la 41...01 de la semilla. Antes de la 037
        # el escaneo tomaba la vigente de valid_until más lejano. Ahora la carga revoca las otras y el escaneo usa la
        # nueva.
        nueva = self.uno(
            'INSERT INTO domain_authorizations (organization_id, domain_id, signer_name, signer_title, signer_email, '
            'signed_document_key, signed_document_sha256, valid_from, valid_until, accepted_by, template_version, '
            "activities) SELECT organization_id, domain_id, signer_name, signer_title, signer_email, "
            "signed_document_key || '.rc272', signed_document_sha256, current_date, current_date + 5, accepted_by, "
            'template_version, activities FROM domain_authorizations WHERE id = %s RETURNING id', CARTA_ACME_DEMO)['id']
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertTrue(s.aceptada, s.detalle)
        self.assertEqual(self.uno('SELECT authorization_id FROM scans WHERE id = %s', s.scan_id)['authorization_id'],
                         nueva)
        otras = self.uno('SELECT count(*) AS n FROM domain_authorizations a JOIN domains d ON d.id = a.domain_id '
                         "WHERE d.fqdn = 'acme-demo.mx' AND a.revoked_at IS NULL AND a.id <> %s", nueva)
        self.assertEqual(otras['n'], 0)

    def apagar_para_acme(self, codigo):
        """Acme apaga la fuente (org_source_settings, #117, RC-235), en la transacción de la prueba."""
        self.conn.execute(
            'INSERT INTO org_source_settings (organization_id, source_id, enabled, changed_by) '
            "SELECT %s, d.id, false, u.id FROM data_sources d, users u WHERE d.code = %s "
            "AND u.email = 'alex.morgan@acme-demo.mx'", (ACME, codigo))

    def test_235a_la_fuente_que_la_organizacion_apago_no_corre_y_el_score_es_parcial(self):
        self.apagar_para_acme('ct_logs')
        self.assertEqual(orquestador.fuentes_apagadas(self.conn), ['ct_logs'])
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertTrue(s.aceptada, s.detalle)
        with mock.patch.object(orquestador, 'ejecutar', wraps=orquestador.ejecutar) as ejecutar:
            # Sin `fuentes`: las de fuentes_activas() menos las apagadas.
            with mock.patch.object(orquestador, 'fuentes_activas', return_value=['ct_logs', 'ejemplo']):
                resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', modo='reproducir', conn=self.conn)
        self.assertEqual([c.args[0].FUENTE for c in ejecutar.call_args_list], ['ejemplo'])
        self.assertEqual(resumen['status'], 'partial')
        self.assertEqual(resumen['stats']['sources_disabled_by_org'], ['ct_logs'])
        self.assertEqual([r['source'] for r in resumen['sources']], ['ejemplo'])
        self.assertIsNone(self.corrida_de(s.scan_id, 'ct_logs'))
        scan = self.uno('SELECT status, stats FROM scans WHERE id = %s', s.scan_id)
        self.assertEqual((scan['status'], scan['stats']['sources_disabled_by_org']), ('partial', ['ct_logs']))
        score = self.uno('SELECT partial_coverage FROM domain_scores WHERE scan_id = %s', s.scan_id)
        self.assertIs(score['partial_coverage'], True)

    def test_235b_la_apagada_tampoco_corre_si_viene_en_fuentes_y_otra_empresa_no_la_ve(self):
        self.apagar_para_acme('ejemplo')
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with mock.patch.object(orquestador, 'ejecutar') as ejecutar:
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir',
                                         conn=self.conn)
        ejecutar.assert_not_called()
        self.assertEqual(resumen['status'], 'failed')   # no corrió ninguna: nada que comparar
        self.assertEqual(resumen['stats']['sources_disabled_by_org'], ['ejemplo'])
        # Con RLS, Beta no ve lo que apagó Acme.
        self.conn.execute("SELECT set_config('app.current_org', %s, true)", (BETA,))
        self.assertEqual(orquestador.fuentes_apagadas(self.conn), [])
        self.conn.execute("SELECT set_config('app.current_org', %s, true)", (ACME,))

    def test_235c_una_fila_encendida_es_lo_mismo_que_no_tenerla(self):
        self.apagar_para_acme('ejemplo')
        self.conn.execute("UPDATE org_source_settings SET enabled = true")
        self.assertEqual(orquestador.fuentes_apagadas(self.conn), [])
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir',
                                     conn=self.conn)
        self.assertEqual(resumen['status'], 'completed')
        self.assertNotIn('sources_disabled_by_org', resumen['stats'])

    def test_2_corre_el_recolector_grabado_y_cierra_el_escaneo(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir', conn=self.conn)
        self.assertEqual(resumen['status'], 'completed')
        duracion = resumen['stats'].pop('duration_seconds')
        self.assertIsInstance(duracion, float)
        segundos = resumen['stats'].pop('seconds_by_source')
        self.assertEqual(list(segundos), ['ejemplo'])
        self.assertLessEqual(segundos['ejemplo'], duracion)
        self.assertEqual(resumen['stats'], {'assets': 2, 'findings': 1, 'new_findings': 1, 'resolved_findings': 0,
                                            'sources_ok': 1, 'sources_failed': 0, 'queries': 0,
                                            'queries_by_source': {'ejemplo': 0}})
        run = self.uno('SELECT r.status, r.attempt, r.raw_payload FROM scan_source_runs r WHERE r.scan_id = %s', s.scan_id)
        self.assertEqual((run['status'], run['attempt']), ('succeeded', 0))
        self.assertEqual(run['raw_payload']['hallazgos'], 1)
        self.assertEqual(self.uno('SELECT status FROM scans WHERE id = %s', s.scan_id)['status'], 'completed')
        score = self.uno('SELECT id::text, score, category_scores, partial_coverage FROM domain_scores WHERE scan_id = %s',
                 s.scan_id)
        self.assertIsNotNone(score)
        self.assertFalse(score['partial_coverage'])
        self.assertTrue(0 <= score['score'] <= 100)
        self.assertIn('configuration', score['category_scores'])
        aportes = self.uno('SELECT count(*) AS n FROM score_contributions WHERE score_id = %s', score['id'])['n']
        hallazgos_vigentes = self.uno("SELECT count(*) AS n FROM findings WHERE domain_id = %s "
                          "AND status IN ('open', 'accepted_risk')", s.domain_id)['n']
        self.assertEqual(aportes, hallazgos_vigentes)

        conteo_activos = self.uno('SELECT count(*) AS n FROM assets WHERE domain_id = %s', s.domain_id)['n']
        conteo_hallazgos = self.uno('SELECT count(*) AS n FROM findings WHERE domain_id = %s', s.domain_id)['n']
        self.conn.execute("UPDATE findings SET status = 'resolved', resolved_at = now() WHERE domain_id = %s "
                  "AND rule_id = (SELECT id FROM scoring_rules WHERE code = 'spf_missing' "
                  "AND rule_set_id = '90000000-0000-4000-8000-000000000001')", (s.domain_id,))
        repetido = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        orquestador.correr(ACME, repetido.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir', conn=self.conn)
        self.assertEqual(self.uno('SELECT count(*) AS n FROM assets WHERE domain_id = %s', s.domain_id)['n'], conteo_activos)
        self.assertEqual(self.uno('SELECT count(*) AS n FROM findings WHERE domain_id = %s', s.domain_id)['n'], conteo_hallazgos)
        self.assertEqual(self.uno("SELECT status FROM findings WHERE domain_id = %s AND rule_id = "
                      "(SELECT id FROM scoring_rules WHERE code = 'spf_missing' "
                      "AND rule_set_id = '90000000-0000-4000-8000-000000000001')",
                      s.domain_id)['status'], 'open')

    # --------------------------------------------------------------------- guardar el escaneo (#23)

    def escanear_ejemplo(self):
        """Un escaneo con la grabación de `ejemplo`: deja abierto su spf_missing. Devuelve la solicitud y el hallazgo."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir', conn=self.conn)
        f = self.uno("SELECT f.id::text, f.status FROM findings f JOIN data_sources d ON d.id = f.source_id "
                     "WHERE f.domain_id = %s AND d.code = 'ejemplo'", s.domain_id)
        self.assertEqual(f['status'], 'open')
        return s, f

    def reescanear(self, resultado, fuente='ejemplo', ahora=None):
        """Otro escaneo de acme-demo.mx en el que `fuente` responde con este resultado, a la hora `ahora`."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with mock.patch.object(orquestador, 'ejecutar', lambda *a, **k: resultado):
            return s, orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=[fuente], modo='reproducir',
                                         ahora=ahora, conn=self.conn)

    def estado(self, finding_id):
        return self.uno('SELECT status, resolved_at, last_scan_id::text FROM findings WHERE id = %s', finding_id)

    def test_2a_si_los_pesos_cambian_a_mitad_del_escaneo_el_score_sale_con_los_nuevos(self):
        """RC-62: un PUT /scoring/weights mientras corre la fuente. El score del escaneo usa el juego activo al guardar."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        inicial = configuracion.juego_activo(self.conn, ACME)
        pesos = {categoria: 0.25 for categoria in criterio.CATEGORIAS}
        nuevo = {}

        def cambia_pesos_y_corre(*a, **k):  # lo que deja el PUT, en la misma transacción de la prueba
            configuracion.bloquear_pesos(self.conn, ACME)
            self.conn.execute('UPDATE scoring_rule_sets SET is_active = false WHERE organization_id = %s AND is_active',
                              (ACME,))
            nuevo['id'] = self.uno(
                'INSERT INTO scoring_rule_sets (organization_id, version, category_weights, is_active, validated_by, '
                "activated_at) VALUES (%s, %s, %s, true, 'prueba', now()) RETURNING id::text",
                ACME, int(inicial['version']) + 50, Jsonb(pesos))['id']
            self.conn.execute(
                'INSERT INTO scoring_rules (rule_set_id, code, category, base_severity, weight, max_penalty) '
                'SELECT %s, code, category, base_severity, weight, max_penalty FROM scoring_rules WHERE rule_set_id = %s',
                (nuevo['id'], inicial['id']))
            # y el recálculo del PUT, que deja un rules_change con el juego nuevo antes del cierre (RC-310)
            configuracion.recalcular_scores(self.conn, ACME, nuevo['id'], pesos)
            return contrato.ejecutar(*a, **k)

        with mock.patch.object(orquestador, 'ejecutar', cambia_pesos_y_corre):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir',
                                         conn=self.conn)
        self.assertEqual(resumen['status'], 'completed')
        score = self.uno('SELECT id::text, rule_set_id::text FROM domain_scores WHERE scan_id = %s', s.scan_id)
        self.assertNotEqual(nuevo['id'], inicial['id'])
        self.assertEqual(score['rule_set_id'], nuevo['id'])
        reglas_del_aporte = self.uno('SELECT count(*) AS n FROM score_contributions sc JOIN scoring_rules r '
                                     'ON r.id = sc.rule_id WHERE sc.score_id = %s AND r.rule_set_id = %s',
                                     score['id'], nuevo['id'])['n']
        self.assertGreater(reglas_del_aporte, 0)
        # RC-310: el rules_change del PUT quedó antes, y el del escaneo es el último snapshot del dominio, el que leen
        # /domains y el recálculo de pesos.
        del_put = self.uno("SELECT count(*) AS n FROM domain_scores WHERE domain_id = %s AND reason = 'rules_change' "
                           'AND rule_set_id = %s', s.domain_id, nuevo['id'])['n']
        self.assertEqual(del_put, 1)
        ultimo = self.uno('SELECT id::text, reason, rule_set_id::text FROM domain_scores WHERE domain_id = %s '
                          'ORDER BY computed_at DESC, created_at DESC, id DESC LIMIT 1', s.domain_id)
        self.assertEqual((ultimo['id'], ultimo['reason'], ultimo['rule_set_id']), (score['id'], 'scan', nuevo['id']))

    def test_2a1_si_los_cortes_cambian_a_mitad_del_escaneo_el_score_sale_con_los_nuevos(self):
        """RC-237: un PUT que solo cambia los cortes de bandas mientras corre la fuente. El score del escaneo guarda el
        juego nuevo, así su banda, su letra y su piso salen de los cortes nuevos y no de los del inicio."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        inicial = configuracion.juego_activo(self.conn, ACME)
        cortes = {'medium': 50, 'high': 70, 'critical': 85}
        self.assertNotEqual(configuracion.cortes_de_fila(inicial), cortes)
        nuevo = {}

        def cambia_cortes_y_corre(*a, **k):  # lo que deja el PUT con los mismos pesos y otros cortes
            self.conn.execute('UPDATE scoring_rule_sets SET is_active = false WHERE organization_id = %s AND is_active',
                              (ACME,))
            nuevo['id'] = self.uno(
                'INSERT INTO scoring_rule_sets (organization_id, version, category_weights, is_active, validated_by, '
                'activated_at, band_medium_from, band_high_from, band_critical_from) '
                "VALUES (%s, %s, %s, true, 'prueba', now(), %s, %s, %s) RETURNING id::text",
                ACME, int(inicial['version']) + 50, Jsonb(inicial['category_weights']), cortes['medium'],
                cortes['high'], cortes['critical'])['id']
            self.conn.execute(
                'INSERT INTO scoring_rules (rule_set_id, code, category, base_severity, weight, max_penalty) '
                'SELECT %s, code, category, base_severity, weight, max_penalty FROM scoring_rules WHERE rule_set_id = %s',
                (nuevo['id'], inicial['id']))
            return contrato.ejecutar(*a, **k)

        usados = []
        calcular = orquestador.motor.calcular

        def calcular_anotado(*a, **k):
            usados.append(a[3] if len(a) > 3 else k.get('cortes'))
            return calcular(*a, **k)

        with mock.patch.object(orquestador, 'ejecutar', cambia_cortes_y_corre), \
                mock.patch.object(orquestador.motor, 'calcular', calcular_anotado):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir',
                                         conn=self.conn)
        self.assertEqual(resumen['status'], 'completed')
        score = self.uno('SELECT rule_set_id::text FROM domain_scores WHERE scan_id = %s', s.scan_id)
        self.assertEqual(score['rule_set_id'], nuevo['id'])
        self.assertEqual(configuracion.cortes_del_juego(self.conn, score['rule_set_id']), cortes)
        self.assertEqual(usados, [cortes])  # el piso y la banda del cálculo salieron de los cortes nuevos

    def test_2a2_el_ultimo_score_es_el_del_que_tomo_el_candado_al_final(self):
        """RC-62: un PUT antes del cierre del escaneo y otro después. computed_at sigue el orden del candado de pesos
        y el modelo corre antes de tomarlo."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        juego = configuracion.juego_activo(self.conn, ACME)
        pesos = configuracion.pesos_del_juego(juego)
        orden = []
        preparar, bloquear = orquestador._preparar_score, configuracion.bloquear_pesos

        def put_antes(*a, **k):  # el recálculo de un PUT que gana el candado antes de que cierre el escaneo
            configuracion.bloquear_pesos(self.conn, ACME)
            configuracion.recalcular_scores(self.conn, ACME, juego['id'], pesos)
            return contrato.ejecutar(*a, **k)

        def preparar_anotado(*a, **k):
            orden.append('modelo')
            return preparar(*a, **k)

        def bloquear_anotado(*a, **k):
            orden.append('candado')
            return bloquear(*a, **k)

        with mock.patch.object(orquestador, 'ejecutar', put_antes), \
                mock.patch.object(orquestador, '_preparar_score', preparar_anotado), \
                mock.patch.object(configuracion, 'bloquear_pesos', bloquear_anotado):
            orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir', conn=self.conn)
        self.assertEqual(orden[-2:], ['modelo', 'candado'])
        ultimo = 'SELECT reason, scan_id::text, computed_at FROM domain_scores ds JOIN domains d ON d.id = ds.domain_id ' \
                 "WHERE d.fqdn = 'acme-demo.mx' ORDER BY ds.computed_at DESC, ds.created_at DESC, ds.id DESC LIMIT 1"
        del_escaneo = self.uno(ultimo)
        self.assertEqual((del_escaneo['reason'], del_escaneo['scan_id']), ('scan', s.scan_id))
        configuracion.bloquear_pesos(self.conn, ACME)  # un PUT que llega después del cierre
        configuracion.recalcular_scores(self.conn, ACME, juego['id'], pesos)
        despues = self.uno(ultimo)
        self.assertEqual((despues['reason'], despues['scan_id']), ('rules_change', s.scan_id))
        self.assertGreater(despues['computed_at'], del_escaneo['computed_at'])

    def test_2a3_si_lo_dieron_por_caido_antes_del_cierre_no_corre_el_modelo(self):
        """RC-62: el modelo corre antes del candado, pero no si el escaneo ya no está en 'running'."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        llamadas, abandonados = [], []
        guardar = orquestador._guardar_resultado

        def guarda_y_lo_abandonan(*a, **k):  # la última fuente ya pasó su latido y otra petición lo da por caído
            cambios = guardar(*a, **k)
            self.conn.execute("UPDATE scans SET updated_at = now() - interval '31 minutes' WHERE id = %s", (s.scan_id,))
            abandonados.extend(orquestador.abandonar_vencidos(self.conn, ACME, scan_id=s.scan_id))
            return cambios

        with mock.patch.object(orquestador, '_guardar_resultado', guarda_y_lo_abandonan), \
                mock.patch.object(orquestador, '_preparar_score', lambda *a, **k: llamadas.append(a)):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo'], modo='reproducir',
                                         conn=self.conn)
        self.assertEqual(abandonados, [s.scan_id])  # se abandonó después del último latido, no antes
        self.assertEqual(resumen['status'], 'failed')
        self.assertEqual(llamadas, [])
        self.assertIsNone(self.uno('SELECT 1 FROM domain_scores WHERE scan_id = %s', s.scan_id))

    def escanear_secreto_github(self, ultima_vez):
        huella = 'ab' * 32
        titulo = 'Clave de acceso publicada en GitHub: acme-demo/api, archivo config/.env'
        hallazgo = Hallazgo(
            'secret_in_public_repo', 'critical', 'acme-demo.mx', titulo,
            {'title': titulo, 'repo': 'acme-demo/api', 'ruta': 'config/.env', 'tipo': 'test-token',
             'huella': huella, 'primera_vez': '2026-09-01T00:00:00+00:00', 'ultima_vez': ultima_vez},
            {'tipo': 'secreto_en_repositorio', 'antiguedad_dias': 0, 'exposicion': 'publica', 'sensibilidad': 'alta'},
            huella,
        )
        resultado = Resultado('acme-demo.mx', 'github', activos=[Activo('domain', 'acme-demo.mx')],
                              hallazgos=[hallazgo])
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with mock.patch.object(orquestador, 'ejecutar', return_value=resultado):
            orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['github'], modo='reproducir', conn=self.conn)
        return self.uno('SELECT id::text FROM findings WHERE fingerprint = %s', bytes.fromhex(huella))['id']

    def test_2h0_un_critico_nuevo_deja_su_alerta_a_teams_en_su_transaccion(self):
        """RC-114: el outbox. El secreto crítico que abre el escaneo deja su alerta finding.created y una entrega
        pendiente por integración de Teams encendida, en la misma transacción. Reescanear el mismo no repite la alerta.
        Con la conexión de la prueba no se lanza el hilo que despacha: lo prueba pruebas/test_alertas.py."""
        teams = str(uuid.uuid4())
        url = 'https://prod-1.westus.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=CIRDAN_FAKE_firma'
        self.conn.execute("INSERT INTO integrations (id, organization_id, kind, name, endpoint, secret_enc, config) "
                          "VALUES (%s, %s, 'webhook', 'Microsoft Teams', 'prod-1.westus.logic.azure.com', %s, "
                          "'{\"formato\": \"teams\"}')", (teams, ACME, alertas_outbox.cifrar_url(teams, url)))
        with mock.patch.object(alertas_outbox, 'despachar_en_segundo_plano') as hilo:
            finding_id = self.escanear_secreto_github('2026-09-20T00:00:00+00:00')
            hilo.assert_not_called()
        alerta = self.uno("SELECT id::text, severity, payload->>'rule_code' AS regla FROM alerts "
                          "WHERE finding_id = %s AND event_type = 'finding.created'", finding_id)
        self.assertEqual((alerta['severity'], alerta['regla']), ('critical', 'secret_in_public_repo'))
        entrega = self.uno('SELECT integration_id::text, status FROM deliveries WHERE alert_id = %s', alerta['id'])
        self.assertEqual((entrega['integration_id'], entrega['status']), (teams, 'pending'))
        self.escanear_secreto_github('2026-09-20T00:00:00+00:00')   # sigue abierto: no es nuevo
        self.assertEqual(self.uno("SELECT count(*) AS n FROM alerts WHERE finding_id = %s", finding_id)['n'], 1)

    def test_2h_un_secreto_rotado_no_se_reabre_sin_un_commit_posterior(self):
        finding_id = self.escanear_secreto_github('2026-09-20T00:00:00+00:00')
        self.conn.execute("UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = %s", (finding_id,))
        actor_id = self.uno('SELECT id::text FROM users WHERE organization_id = %s ORDER BY id LIMIT 1', ACME)['id']
        orquestador.audit(self.conn, ACME, orquestador.ACCION_HALLAZGO_RESUELTO, actor_id, entity_type='finding',
                          entity_id=finding_id, details={'reason': orquestador.MOTIVO_SECRETO_ROTADO})

        self.escanear_secreto_github('2026-09-20T00:00:00+00:00')
        estado = self.estado(finding_id)
        self.assertEqual(estado['status'], 'resolved')
        self.assertIsNotNone(estado['resolved_at'])

        self.escanear_secreto_github('2099-01-01T00:00:00+00:00')
        estado = self.estado(finding_id)
        self.assertEqual(estado['status'], 'open')
        self.assertIsNone(estado['resolved_at'])

    def test_2b_lo_que_la_fuente_ya_no_encuentra_queda_resuelto_y_deja_de_sumar(self):
        _, f = self.escanear_ejemplo()
        s, _ = self.reescanear(BIEN)  # `ejemplo` respondió bien y ya no trae el hallazgo
        estado = self.estado(f['id'])
        self.assertEqual(estado['status'], 'resolved')
        self.assertIsNotNone(estado['resolved_at'])
        self.assertEqual(estado['last_scan_id'], s.scan_id)
        score = self.uno('SELECT id::text FROM domain_scores WHERE scan_id = %s', s.scan_id)
        self.assertIsNone(self.uno('SELECT 1 FROM score_contributions WHERE score_id = %s AND finding_id = %s',
                                   score['id'], f['id']))

    def test_2c_un_codigo_sin_cobertura_no_se_da_por_resuelto(self):
        _, f = self.escanear_ejemplo()
        self.reescanear(Resultado(**dict(vars(BIEN), sin_cobertura=['spf_missing'])))
        self.assertEqual(self.estado(f['id'])['status'], 'open')

    def test_2d_una_fuente_que_falla_no_resuelve_nada(self):
        _, f = self.escanear_ejemplo()
        self.reescanear(FALLA)
        self.assertEqual(self.estado(f['id'])['status'], 'open')

    def test_2e_riesgo_aceptado_y_falso_positivo_no_cambian(self):
        _, f = self.escanear_ejemplo()
        for decision in ('accepted_risk', 'false_positive'):
            self.conn.execute('UPDATE findings SET status = %s WHERE id = %s', (decision, f['id']))
            self.reescanear(BIEN)
            self.assertEqual(self.estado(f['id'])['status'], decision)

    def test_2f_las_caracteristicas_del_reto_quedan_en_la_evidencia(self):
        _, f = self.escanear_ejemplo()
        evidencia = self.uno('SELECT evidence FROM findings WHERE id = %s', f['id'])['evidence']
        self.assertEqual(set(evidencia['caracteristicas']), {'tipo', 'antiguedad_dias', 'exposicion', 'sensibilidad'})

    def test_2g_un_hallazgo_sin_su_activo_va_en_el_dominio_y_no_tumba_el_escaneo(self):
        caracteristicas = {'tipo': 'spf_ausente', 'antiguedad_dias': 0, 'exposicion': 'publica', 'sensibilidad': 'baja'}
        huerfano = Hallazgo('spf_missing', 'medium', 'nadie.acme-demo.mx', 'Sin SPF', {'title': 'Sin SPF'},
                            caracteristicas, 'ab' * 32)
        s, resumen = self.reescanear(Resultado(**dict(vars(BIEN), hallazgos=[huerfano])))
        self.assertEqual(resumen['status'], 'completed')
        f = self.uno("SELECT a.asset_type, a.value, f.evidence FROM findings f JOIN assets a ON a.id = f.asset_id "
                     "WHERE f.fingerprint = %s", bytes.fromhex('ab' * 32))
        self.assertEqual((f['asset_type'], f['value']), ('domain', 'acme-demo.mx'))
        self.assertEqual(f['evidence']['activo_no_encontrado'], 'nadie.acme-demo.mx')
        self.assertEqual(f['evidence']['caracteristicas'], caracteristicas)

    def conteos(self, scan_id):
        """(new_findings, resolved_findings) como quedaron en scans.stats, de donde los lee el histórico de la API v1."""
        stats = self.uno('SELECT stats FROM scans WHERE id = %s', scan_id)['stats']
        return stats['new_findings'], stats['resolved_findings']

    def con_spf(self, finding_id):
        """Una respuesta de `ejemplo` que vuelve a dar este hallazgo: la misma huella."""
        huella = self.uno("SELECT encode(fingerprint, 'hex') AS h FROM findings WHERE id = %s", finding_id)['h']
        spf = Hallazgo('spf_missing', 'medium', 'acme-demo.mx', 'Sin SPF', {'title': 'Sin SPF'},
                       {'tipo': 'spf_ausente', 'antiguedad_dias': 0, 'exposicion': 'publica', 'sensibilidad': 'baja'},
                       huella)
        return Resultado(**dict(vars(BIEN), hallazgos=[spf]))

    def test_2h_stats_cuenta_lo_que_el_escaneo_abre_y_lo_que_resuelve(self):
        """new_findings son los hallazgos que el escaneo inserta o reabre, y resolved_findings los que resuelve (RC-55)."""
        s, f = self.escanear_ejemplo()
        self.assertEqual(self.conteos(s.scan_id), (1, 0))  # spf_missing sale por primera vez
        s, _ = self.escanear_ejemplo()
        self.assertEqual(self.conteos(s.scan_id), (0, 0))  # ya estaba abierto
        s, _ = self.reescanear(BIEN)
        self.assertEqual(self.conteos(s.scan_id), (0, 1))
        s, _ = self.reescanear(self.con_spf(f['id']))
        self.assertEqual(self.conteos(s.scan_id), (1, 0))  # estaba resuelto y se reabre
        self.assertEqual(self.estado(f['id'])['status'], 'open')

    def test_2h2_la_salida_a_siem_da_por_recurrente_solo_lo_que_aporto_a_los_dos_ultimos_scores(self):
        """recurrence de la salida a SIEM (#98, RC-212). Cada score de escaneo guarda un aporte por hallazgo vigente:
        recurring si el hallazgo está en los dos últimos scores de escaneo del dominio y new si no, como uno resuelto
        que se reabre (está en el último y no en el anterior). Un score de otro motivo (correction) no cuenta.
        solo_viejo es la brecha 80...0001, que también aportó al score de la semilla a0...01: con 'todos los scores' en
        vez de 'los dos últimos' saldría recurring. solo_nuevo también aportó a un score de escaneo más viejo que los
        dos: con 'el último y cualquier anterior' saldría recurring. Un escaneo caído que terminó después del más viejo
        de los dos scores, en el que la fuente de 'uno' respondió, pudo cerrarlo, y el último reabrirlo: sale new. Si
        esa fuente falló en el caído y solo respondió otra, sigue recurring. Un score de escaneo sin ninguna fuente que
        respondiera (sources_ok = 0) no cuenta. previous_severity es la del más viejo de los dos scores.
        Los scores y el escaneo caído llevan momentos fijos, porque en esta transacción now() es el mismo para todos."""
        abiertos = self.conn.execute(
            "SELECT f.id::text, f.rule_id, f.severity, f.domain_id, f.source_id FROM findings f "
            "JOIN domains d ON d.id = f.domain_id "
            "WHERE d.fqdn = 'acme-demo.mx' AND f.status = 'open' ORDER BY f.id LIMIT 4").fetchall()
        self.assertEqual(len(abiertos), 4)
        solo_viejo, uno, solo_nuevo, ninguno = abiertos
        self.assertEqual(solo_viejo['id'], '80000000-0000-4000-8000-000000000001')
        self.assertIsNotNone(self.uno("SELECT 1 FROM score_contributions WHERE finding_id = %s "
                                      "AND score_id = 'a0000000-0000-4000-8000-000000000001'", solo_viejo['id']))
        escaneo = self.uno("SELECT s.id FROM scans s JOIN domains d ON d.id = s.domain_id "
                           "WHERE d.fqdn = 'acme-demo.mx' ORDER BY s.queued_at DESC LIMIT 1")['id']

        def score(momento, motivo, hallazgos, scan_id=escaneo, severidades=None):
            score_id = self.uno(
                'INSERT INTO domain_scores (organization_id, domain_id, scan_id, rule_set_id, score, category_scores, '
                "reason, computed_at) VALUES (%s, %s, %s, '90000000-0000-4000-8000-000000000001', 50, '{}', %s, %s) "
                'RETURNING id', ACME, uno['domain_id'], scan_id, motivo, momento)['id']
            for f in hallazgos:
                self.conn.execute(
                    'INSERT INTO score_contributions (organization_id, score_id, finding_id, rule_id, penalty, severity, '
                    "factors) VALUES (%s, %s, %s, %s, 1, %s, '{}')",
                    (ACME, score_id, f['id'], f['rule_id'], (severidades or {}).get(f['id'], f['severity'])))
            return score_id
        score('2098-12-30T00:00:00+00:00', 'scan', [solo_nuevo])
        score('2099-01-01T00:00:00+00:00', 'scan', [uno, solo_viejo], severidades={uno['id']: 'low'})
        score('2099-01-02T00:00:00+00:00', 'scan', [uno, solo_nuevo])
        score('2099-01-03T00:00:00+00:00', 'correction', abiertos)

        def consulta(campo):
            filas = {f['id']: f[campo] for f in self.conn.execute(api_v1.SIEM_FINDINGS_SQL, {'fqdn': 'acme-demo.mx'})}
            return [filas[f['id']] for f in abiertos]

        def recurrencia():
            return consulta('recurrence')
        self.assertEqual(recurrencia(), ['new', 'recurring', 'new', 'new'])
        # previous_severity sale del más viejo de los dos scores (el del 1 ene), no del último ni del de corrección
        self.assertEqual(consulta('previous_severity'), [solo_viejo['severity'], 'low', None, None])

        # solicitar() siempre tiene una carta vigente gracias a setUp (renovar_carta), así la prueba no depende de la
        # fecha en que corre
        def solicitar():
            s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
            self.assertTrue(s.aceptada, s.detalle)
            return s.scan_id
        # Un escaneo caído (sin score) pedido antes del más viejo de los dos scores y que terminó después: cuenta por
        # finished_at. queued_at (hoy, antes de los scores de 2098 y 2099) no cuenta, y desde la 035 (RC-285) no cambia.
        caido = solicitar()
        self.conn.execute("UPDATE scans SET status = 'failed', finished_at = '2099-01-01T13:00:00+00:00' WHERE id = %s",
                          (caido,))
        corrida = ('INSERT INTO scan_source_runs (organization_id, scan_id, source_id, status) VALUES (%s, %s, %s, %s) '
                   'ON CONFLICT (scan_id, source_id) DO UPDATE SET status = EXCLUDED.status')
        self.conn.execute(corrida, (ACME, caido, uno['source_id'], 'failed'))
        self.assertEqual(recurrencia(), ['new', 'recurring', 'new', 'new'])
        # Solo respondió otra fuente (la de 'ninguno'): no tocó los hallazgos de 'uno', que sigue recurring
        self.assertNotEqual(ninguno['source_id'], uno['source_id'])
        self.conn.execute(corrida, (ACME, caido, ninguno['source_id'], 'succeeded'))
        self.assertEqual(recurrencia(), ['new', 'recurring', 'new', 'new'])
        self.conn.execute(corrida, (ACME, caido, uno['source_id'], 'succeeded'))
        self.assertEqual(recurrencia(), ['new', 'new', 'new', 'new'])
        # Terminó antes del más viejo de los dos scores: ya no cuenta, ese score es posterior y tiene la foto
        self.conn.execute("UPDATE scans SET finished_at = '2098-12-31T13:00:00+00:00' WHERE id = %s", (caido,))
        self.assertEqual(recurrencia(), ['new', 'recurring', 'new', 'new'])
        # Un escaneo posterior en el que no respondió ninguna fuente guarda score sin 'uno', pero no cuenta
        vacio = solicitar()
        self.conn.execute("UPDATE scans SET status = 'failed', finished_at = '2099-01-04T01:00:00+00:00', "
                          "stats = '{\"sources_ok\": 0, \"sources_failed\": 1}' WHERE id = %s", (vacio,))
        score('2099-01-04T01:00:00+00:00', 'scan', [], scan_id=vacio)
        self.assertEqual(recurrencia(), ['new', 'recurring', 'new', 'new'])
        # Con una fuente que respondió sí cuenta, y 'uno', que no aportó a ese score, sale new
        self.conn.execute("UPDATE scans SET stats = '{\"sources_ok\": 1, \"sources_failed\": 0}' WHERE id = %s",
                          (vacio,))
        self.assertEqual(recurrencia(), ['new', 'new', 'new', 'new'])
        # cvss, con la expresión del portal sobre la CVE combinada: de la tabla cves o, si cves no tiene su CVSS, de
        # evidence.cvss si es un número de 0 a 10
        self.conn.execute("INSERT INTO cves (cve_id, cvss_base_score) VALUES ('CVE-2099-0002', 5.0)")
        self.conn.execute("UPDATE findings SET cve_id = 'CVE-2099-0002' WHERE id = %s", (ninguno['id'],))
        for f, cvss in ((solo_viejo, '9.8'), (uno, '11'), (solo_nuevo, '"7.5"'), (ninguno, '9.0')):
            self.conn.execute("UPDATE findings SET evidence = evidence || jsonb_build_object('cvss', %s::jsonb) "
                              'WHERE id = %s', (cvss, f['id']))
        self.assertEqual([None if x is None else float(x) for x in consulta('cvss')], [9.8, None, None, 5.0])

    def test_2i_no_cuentan_la_fuente_caida_sin_cobertura_ni_lo_que_decidio_el_cliente(self):
        _, f = self.escanear_ejemplo()
        for resultado in (FALLA, Resultado(**dict(vars(BIEN), sin_cobertura=['spf_missing']))):
            s, _ = self.reescanear(resultado)
            self.assertEqual(self.conteos(s.scan_id), (0, 0))
        for decision in ('accepted_risk', 'false_positive'):
            self.conn.execute('UPDATE findings SET status = %s WHERE id = %s', (decision, f['id']))
            for resultado in (BIEN, self.con_spf(f['id'])):  # ni se resuelve ni se reabre
                s, _ = self.reescanear(resultado)
                self.assertEqual(self.conteos(s.scan_id), (0, 0))
            self.assertEqual(self.estado(f['id'])['status'], decision)

    def test_2j_lo_que_una_fuente_resuelve_y_otra_reabre_en_el_mismo_escaneo_no_cuenta(self):
        # Hoy dos fuentes no dan la misma huella y esto no pasa. Se simula con `ct_logs` dando la huella de `ejemplo`.
        _, f = self.escanear_ejemplo()
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        respuestas = iter([BIEN, self.con_spf(f['id'])])  # `ejemplo` ya no lo da y luego `ct_logs` sí
        with mock.patch.object(orquestador, 'ejecutar', lambda *a, **k: next(respuestas)):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo', 'ct_logs'], modo='reproducir',
                                         conn=self.conn)
        self.assertEqual([r['status'] for r in resumen['sources']], ['succeeded', 'succeeded'])
        self.assertEqual(self.conteos(s.scan_id), (0, 0))  # empezó abierto y terminó abierto
        self.assertEqual(self.estado(f['id'])['status'], 'open')

    def test_2k_guarda_los_hallazgos_con_el_candado_de_su_empresa(self):
        """Dos escaneos de la misma empresa guardan sus hallazgos de uno en uno, así el segundo no cuenta como nuevo lo
        que insertó el primero. Otra empresa no espera (RC-55)."""
        self.escanear_ejemplo()  # el candado sigue tomado hasta que termina la transacción de la prueba
        otra = psycopg.connect(DSN, autocommit=True)
        self.addCleanup(otra.close)
        intentar = 'SELECT pg_try_advisory_xact_lock(hashtext(%s), hashtext(%s))'
        self.assertFalse(otra.execute(intentar, (orquestador.CANDADO_HALLAZGOS, ACME)).fetchone()[0])
        self.assertTrue(otra.execute(intentar, (orquestador.CANDADO_HALLAZGOS, BETA)).fetchone()[0])

    def abiertos(self, campo, *hallazgos):
        """{valor de evidence[campo]: estado} de esos hallazgos. Solo los de la prueba: la base puede traer otros."""
        filas = self.conn.execute('SELECT evidence->>%s AS valor, status FROM findings WHERE fingerprint = ANY(%s)',
                                  (campo, [bytes.fromhex(h.huella) for h in hallazgos])).fetchall()
        return {f['valor']: f['status'] for f in filas}

    def sin_partes(self, *hallazgos):
        """Como lo guardado antes de evidence.partes."""
        self.conn.execute("UPDATE findings SET evidence = evidence - 'partes' WHERE fingerprint = ANY(%s)",
                          ([bytes.fromhex(h.huella) for h in hallazgos],))

    def partes(self, hallazgo):
        return self.uno("SELECT evidence->'partes' AS p FROM findings WHERE fingerprint = %s",
                        bytes.fromhex(hallazgo.huella))['p']

    def test_2l_un_repo_que_no_se_pudo_clonar_no_cierra_sus_secretos(self):
        """GitHub revisó sitio pero no clonó api (#23): el secreto de api sigue abierto aunque su código traiga otros
        hallazgos, y el escaneo queda parcial. Lo que ya no sale de sitio, que sí se revisó, se cierra, y también el
        correo que solo salió en sitio, aunque su código quedó en sin_cobertura: con revisados deciden las partes. El
        correo que también salió en api sigue abierto."""
        api, sitio, viejo = secreto('api', 'config/.env'), secreto('sitio', 'web/.env'), secreto('sitio', 'web/viejo.env')
        de_sitio, de_los_dos = correo('ana', 'sitio'), correo('luis', 'api', 'sitio')
        _, resumen = self.reescanear(resultado_github(api, sitio, viejo, de_sitio, de_los_dos), 'github')
        self.assertEqual(resumen['status'], 'completed')
        self.assertEqual(self.uno("SELECT evidence->'partes' AS p FROM findings WHERE fingerprint = %s",
                                  bytes.fromhex(api.huella))['p'], ['acme-demo/api'])
        s, resumen = self.reescanear(resultado_github(sitio, revisados=['acme-demo/sitio']), 'github')
        self.assertEqual(self.abiertos('ruta', api, sitio, viejo),
                         {'config/.env': 'open', 'web/.env': 'open', 'web/viejo.env': 'resolved'})
        self.assertEqual([self.abiertos('title', h).popitem()[1] for h in (de_sitio, de_los_dos)], ['resolved', 'open'])
        self.assertEqual((resumen['status'], resumen['stats']['sources_partial']), ('partial', ['github']))
        self.assertEqual(resumen['stats']['rules_without_coverage'],   # sin hallazgos, también los de flujos (#106)
                         ['email_in_public_commits', 'file_share_link_in_repo', 'gha_unpinned_action',
                          'gha_untrusted_code'])
        self.assertTrue(resumen['sources'][0]['cobertura_parcial'])
        self.assertTrue(self.uno('SELECT partial_coverage FROM domain_scores WHERE scan_id = %s',
                                 s.scan_id)['partial_coverage'])
        s, resumen = self.reescanear(resultado_github(sitio), 'github')  # una corrida completa sí lo cierra
        self.assertEqual(self.abiertos('ruta', api, sitio, viejo),
                         {'config/.env': 'resolved', 'web/.env': 'open', 'web/viejo.env': 'resolved'})
        self.assertEqual(resumen['status'], 'completed')
        self.assertNotIn('sources_partial', resumen['stats'])

    def test_2m_con_todos_los_repos_conocidos_se_cierra_lo_de_un_repo_que_ya_no_esta(self):
        """Con sin_revisar GitHub sabe cuáles son todos sus repos (#23): lo de un repo borrado o que se hizo privado se
        cierra aunque la corrida sea parcial, y lo de api, que existe y no se revisó, sigue abierto. Sin ningún hallazgo
        los dos códigos van a sin_cobertura y deciden las partes: el último secreto de sitio también se cierra."""
        api, borrado, sitio = secreto('api', 'config/.env'), secreto('borrado', 'a.env'), secreto('sitio', 'web/.env')
        de_borrado, de_api = correo('ana', 'borrado', 'sitio'), correo('luis', 'api', 'borrado')
        self.reescanear(resultado_github(api, borrado, sitio, de_borrado, de_api), 'github')
        s, resumen = self.reescanear(resultado_github(sitio, revisados=['acme-demo/sitio'],
                                                      sin_revisar=['acme-demo/api']), 'github')
        self.assertEqual(self.abiertos('ruta', api, borrado, sitio),
                         {'config/.env': 'open', 'a.env': 'resolved', 'web/.env': 'open'})
        self.assertEqual([self.abiertos('title', h).popitem()[1] for h in (de_borrado, de_api)], ['resolved', 'open'])
        self.assertEqual(resumen['status'], 'partial')
        self.reescanear(resultado_github(revisados=['acme-demo/sitio'], sin_revisar=['acme-demo/api']), 'github')
        self.assertEqual(self.abiertos('ruta', api, borrado, sitio),
                         {'config/.env': 'open', 'a.env': 'resolved', 'web/.env': 'resolved'})
        self.assertEqual(self.abiertos('title', de_api).popitem()[1], 'open')

    def test_2n_una_ip_sin_respuesta_de_internetdb_no_cierra_sus_puertos(self):
        """Shodan revisó ip_b pero ip_a no respondió (#23): los hallazgos de ip_a siguen abiertos aunque su código
        traiga otros, y el escaneo queda parcial. Lo que ya no sale de ip_b, que sí se revisó, se cierra. Con
        sin_revisar se cierra lo de ip_c, que ya no resuelve, y siguen las CVE de ip_b, que esta vez no se revisaron
        completas (por ejemplo, con 'vulns' roto)."""
        ip_a, ip_b, ip_c = '20.69.154.199', '40.65.94.253', '40.65.94.254'
        cve_b = ('CVE-2024-0001', 'CVE-2024-0002')
        antes = resultado_shodan((ip_a, 3389), (ip_b, 3389), (ip_b, 8081), (ip_b, 9000), (ip_c, 3389),
                                 cves=[(ip_b, c) for c in cve_b])
        self.reescanear(antes, 'shodan')
        rdp, servicios, cves = ([h for h in antes.hallazgos if h.codigo == c]
                                for c in ('exposed_rdp', 'exposed_service', 'known_vulnerability'))
        s, resumen = self.reescanear(resultado_shodan((ip_b, 3389), (ip_b, 8081), revisados=[ip_b]), 'shodan')
        self.assertEqual(self.abiertos('ip', *rdp), {ip_a: 'open', ip_b: 'open', ip_c: 'open'})
        self.assertEqual(self.abiertos('puerto', *servicios), {'8081': 'open', '9000': 'resolved'})
        self.assertEqual(self.abiertos('cve', *cves), dict.fromkeys(cve_b, 'open'))
        self.assertEqual((resumen['status'], resumen['stats']['sources_partial']), ('partial', ['shodan']))
        self.reescanear(resultado_shodan((ip_b, 3389), (ip_b, 8081), revisados=[ip_b],
                                         sin_revisar=[ip_a, ip_a + '/cve', ip_b + '/cve'], cves=[(ip_b, cve_b[0])]),
                        'shodan')
        self.assertEqual(self.abiertos('ip', *rdp), {ip_a: 'open', ip_b: 'open', ip_c: 'resolved'})
        self.assertEqual(self.abiertos('cve', *cves), dict.fromkeys(cve_b, 'open'))

    def test_2n2_un_documento_de_api_se_guarda_como_api_doc_hijo_de_su_sitio(self):
        """La migración 015 (#63, RC-118): la base acepta el tipo api_doc, el activo cuelga de su sitio y su hallazgo
        queda sobre él."""
        sitio = 'api.acme-demo.mx'
        url = 'https://%s/openapi.json' % sitio
        res = Resultado('acme-demo.mx', 'ejemplo')
        res.activos += [Activo('subdomain', sitio, {}),
                        Activo('api_doc', url, {'host': sitio, 'parent': sitio, 'formato': 'OpenAPI'})]
        hallazgo = api_docs._hallazgo('api_auth_not_declared', 'acme-demo.mx', url, 'api_doc', 'Sin autenticación',
                                      {'host': sitio, 'url': url}, AHORA, sitio)
        res.hallazgos.append(hallazgo)
        self.reescanear(res)
        fila = self.uno('SELECT a.asset_type, p.value AS padre, p.asset_type AS tipo_padre FROM assets a '
                        'JOIN assets p ON p.id = a.parent_asset_id WHERE a.value = %s', url)
        self.assertEqual(fila, {'asset_type': 'api_doc', 'padre': sitio, 'tipo_padre': 'subdomain'})
        guardado = self.uno('SELECT a.value, f.status FROM findings f JOIN assets a ON a.id = f.asset_id '
                            'WHERE f.fingerprint = %s', bytes.fromhex(hallazgo.huella))
        self.assertEqual(guardado, {'value': url, 'status': 'open'})

    def test_2o_lo_guardado_sin_partes_las_saca_de_su_evidencia(self):
        """Lo guardado antes de evidence.partes (#23): el secreto las saca de 'repo', el puerto de 'ip', la CVE de 'ip'
        con '/cve' y el correo de 'repos', este solo si no se cortó en MAX_REPOS_ACTIVO. Lo de otra fuente que no
        trae partes no se cierra con la cobertura parcial."""
        self.assertIn('< %d ' % github.MAX_REPOS_ACTIVO, orquestador.PARTES)
        api, borrado = secreto('api', 'config/.env'), secreto('borrado', 'a.env')
        cinco = ['r%d' % i for i in range(github.MAX_REPOS_ACTIVO)]
        de_borrado, cortado = correo('ana', 'borrado'), correo('luis', *cinco)
        self.reescanear(resultado_github(api, borrado, de_borrado, cortado), 'github')
        self.sin_partes(api, borrado, de_borrado, cortado)
        self.reescanear(resultado_github(revisados=[], sin_revisar=['acme-demo/api', 'acme-demo/r5']), 'github')
        self.assertEqual(self.abiertos('ruta', api, borrado), {'config/.env': 'open', 'a.env': 'resolved'})
        self.assertEqual([self.abiertos('title', h).popitem()[1] for h in (de_borrado, cortado)], ['resolved', 'open'])
        ip_a, ip_b = '20.69.154.199', '40.65.94.253'
        antes = resultado_shodan((ip_a, 3389), (ip_b, 3389), cves=[(ip_a, 'CVE-2024-0001')])
        self.reescanear(antes, 'shodan')
        self.sin_partes(*antes.hallazgos)
        self.reescanear(resultado_shodan(revisados=[ip_a], sin_revisar=[ip_a + '/cve', ip_b, ip_b + '/cve']), 'shodan')
        self.assertEqual(self.abiertos('ip', *antes.hallazgos[1:]), {ip_a: 'resolved', ip_b: 'open'})
        self.assertEqual(self.abiertos('cve', antes.hallazgos[0]), {'CVE-2024-0001': 'open'})
        _, f = self.escanear_ejemplo()
        for revisados in ([], ['otro']):
            s, resumen = self.reescanear(Resultado(**dict(vars(BIEN), revisados=revisados)))
            self.assertEqual(self.estado(f['id'])['status'], 'open')
            self.assertEqual(resumen['status'], 'partial')

    def test_2p_la_api_no_muestra_las_partes_y_si_el_origen_de_crtsh(self):
        """evidence.partes es para el orquestador (#23). El origen de un certificado (crtsh o certspotter) sí sale."""
        from cirdan.api import v1
        evidencia = {'title': 'Certificado por vencer', 'origen': 'certspotter', 'partes': ['acme-demo/api'],
                     'huella': 'ab' * 32, 'caracteristicas': {'tipo': 'x'}}
        fila = dict.fromkeys(('id', 'breach_name', 'rule_code', 'asset', 'asset_type', 'category', 'source', 'severity',
                              'base_severity', 'status', 'recurrence', 'cve_id', 'cvss', 'epss', 'in_kev', 'detected_at',
                              'last_scan_id', 'attack_version', 'attack_technique_id', 'attack_technique_name',
                              'attack_source_url', 'attack_unmapped_reason', 'iso_version', 'iso_control_id',
                              'iso_control_name', 'iso_source_url', 'cis_version', 'cis_safeguard_id',
                              'cis_safeguard_name', 'cis_source_url'), None)
        fila['attack_version'] = 'Enterprise v19'
        self.assertEqual(v1._finding(dict(fila, evidence=evidencia))['evidence'], {'origen': 'certspotter'})

    def test_2q_con_la_cobertura_parcial_lo_abierto_conserva_las_partes_que_no_se_revisaron(self):
        """Un correo que salió en api y sitio sale después solo en sitio, con api sin clonar (#23): sus partes siguen
        con api, así que no se cierra si en la siguiente corrida parcial ya no sale de sitio. Cuando api se revisa, sale
        de sus partes, y una corrida completa sin el correo lo cierra."""
        en_los_dos, en_sitio = correo('luis', 'api', 'sitio'), correo('luis', 'sitio')
        self.assertEqual(en_los_dos.huella, en_sitio.huella)
        self.reescanear(resultado_github(en_los_dos), 'github')
        self.reescanear(resultado_github(en_sitio, revisados=['acme-demo/sitio']), 'github')
        self.assertEqual(self.partes(en_sitio), ['acme-demo/sitio', 'acme-demo/api'])
        for sin_revisar in (None, ['acme-demo/api']):
            self.reescanear(resultado_github(revisados=['acme-demo/sitio'], sin_revisar=sin_revisar), 'github')
            self.assertEqual(self.abiertos('title', en_sitio).popitem()[1], 'open', sin_revisar)
        self.reescanear(resultado_github(en_sitio, revisados=['acme-demo/api', 'acme-demo/sitio']), 'github')
        self.assertEqual(self.partes(en_sitio), ['acme-demo/sitio'])   # api se revisó y el correo ya no salió ahí
        self.reescanear(resultado_github(), 'github')
        self.assertEqual(self.abiertos('title', en_sitio).popitem()[1], 'resolved')

    def test_2s_las_cve_van_a_cves_y_a_findings_cve_id(self):
        """La visita web (#18) trae de la NVD sus CVE con CVSS: entran completas en cves como cirdan_app y cada
        known_vulnerability lleva su cve_id. En el orden de producción (fuentes_activas va por code: shodan antes que
        web) la CVE que Shodan deduce entra como stub y la fila de la NVD de la misma CVE ya no cambia (eso es del
        cargador diario): la API toma el CVSS de la evidencia. Una CVE que ya está no cambia y cve_id se conserva."""
        from cirdan.recolectores import contrato, nvd, visita
        from pruebas.test_huellas import fixture, tecnologia
        self.assertEqual(self.uno('SELECT current_user AS u')['u'], 'cirdan_app')
        ip = '198.51.100.7'
        # 1. Shodan primero: sus dos CVE entran como stub
        self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2099-7777'), (ip, 'CVE-2099-0101')]), 'shodan')
        stubs = self.conn.execute('SELECT cve_id, description, cvss_base_score FROM cves WHERE cve_id = ANY(%s)',
                                  (['CVE-2099-7777', 'CVE-2099-0101'],)).fetchall()
        self.assertEqual(sorted((f['cve_id'], f['description'], f['cvss_base_score']) for f in stubs),
                         [('CVE-2099-0101', None, None), ('CVE-2099-7777', None, None)])
        # 2. La visita web después: sus otras CVE entran completas; la de Shodan sigue como stub
        revision = nvd.revisar(tecnologia('Nginx', '1.18.0'), fixture('nvd_nginx_1.18.0'), 'acme-demo.mx')
        web = Resultado('acme-demo.mx', 'web', cves=revision['cves'])
        web.activos.append(Activo('domain', 'acme-demo.mx', {'web': {'estado': 'visitado', 'fuente': 'web'}}))
        web.hallazgos = [visita._hallazgo(c, 'acme-demo.mx', 'acme-demo.mx', AHORA, 'https://acme-demo.mx/')
                         for c in revision['hallazgos']]
        self.assertEqual(contrato.validar(web, codigos=set(visita.CODIGOS)), [])
        ids = sorted(h.evidencia['cve'] for h in web.hallazgos)
        self.assertEqual(len(ids), 3)
        self.assertIn('CVE-2099-0101', ids)
        completas = {f['cve_id']: f for f in revision['cves']}
        for _ in range(2):   # la segunda vez es el ON CONFLICT de cves y el DO UPDATE de findings
            s, _ = self.reescanear(web, 'web')
            filas = {f['cve_id']: f for f in self.conn.execute(
                'SELECT cve_id, description, cvss_base_score, cvss_vector, published_at FROM cves '
                'WHERE cve_id = ANY(%s)', (ids,)).fetchall()}
            self.assertEqual(sorted(filas), ids)
            for cve in ids:
                if cve == 'CVE-2099-0101':
                    self.assertEqual((filas[cve]['description'], filas[cve]['cvss_base_score']), (None, None))
                    continue
                puntaje = filas[cve]['cvss_base_score']
                self.assertEqual((filas[cve]['description'], None if puntaje is None else float(puntaje),
                                  filas[cve]['cvss_vector']),
                                 (completas[cve]['description'], completas[cve]['cvss_base_score'],
                                  completas[cve]['cvss_vector']))
                self.assertEqual(filas[cve]['published_at'] is None, completas[cve].get('published_at') is None)
            guardadas = self.conn.execute('SELECT evidence->>%s AS cve, cve_id FROM findings WHERE fingerprint = ANY(%s)',
                                          ('cve', [bytes.fromhex(h.huella) for h in web.hallazgos])).fetchall()
            self.assertEqual(sorted((f['cve'], f['cve_id']) for f in guardadas), [(c, c) for c in ids])
        shodan_ids = self.conn.execute(
            "SELECT f.cve_id FROM findings f JOIN data_sources d ON d.id = f.source_id WHERE d.code = 'shodan' "
            'AND f.cve_id = ANY(%s)', (['CVE-2099-7777', 'CVE-2099-0101'],)).fetchall()
        self.assertEqual(sorted(f['cve_id'] for f in shodan_ids), ['CVE-2099-0101', 'CVE-2099-7777'])
        # 3. La API da el CVSS de la NVD: de cves si la fila está completa y de la evidencia si es un stub
        from cirdan.api import v1
        cvss = {f['evidence']['cve']: f['cvss'] for f in self.conn.execute(v1.FINDINGS_SQL, ('acme-demo.mx',))
                if f['source'] == 'web' and 'cve' in f['evidence']}
        self.assertEqual({c: None if v is None else float(v) for c, v in cvss.items()},
                         {c: completas[c]['cvss_base_score'] for c in ids})
        self.assertIsNotNone(cvss['CVE-2099-0101'])   # el stub toma el CVSS de la evidencia

    def test_2r_una_cve_que_el_tope_dejo_fuera_sigue_abierta(self):
        """Las CVE que MAX_CVE deja fuera van en omitidos (#23): la que se reportó antes y ahora quedó fuera sigue
        abierta, el escaneo no queda a medias por eso y una omitida que nunca se reportó no se guarda. Si ya no sale
        ni en omitidos, se cierra."""
        ip = '40.65.94.253'
        antes = resultado_shodan(cves=[(ip, 'CVE-2024-0001'), (ip, 'CVE-2024-0002')])
        nunca = resultado_shodan(cves=[(ip, 'CVE-2024-0003')]).hallazgos[0]
        self.reescanear(antes, 'shodan')
        _, resumen = self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2024-0002')],
                                                      omitidos=[(ip, 'CVE-2024-0001'), (ip, 'CVE-2024-0003')]), 'shodan')
        self.assertEqual(self.abiertos('cve', *antes.hallazgos, nunca), {'CVE-2024-0001': 'open', 'CVE-2024-0002': 'open'})
        self.assertNotIn('sources_partial', resumen['stats'])
        self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2024-0002')], omitidos=[(ip, 'CVE-2024-0001')],
                                         revisados=[ip, ip + '/cve']), 'shodan')   # su IP/cve se revisó: no basta
        self.assertEqual(self.abiertos('cve', *antes.hallazgos), {'CVE-2024-0001': 'open', 'CVE-2024-0002': 'open'})
        self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2024-0002')]), 'shodan')
        self.assertEqual(self.abiertos('cve', *antes.hallazgos), {'CVE-2024-0001': 'resolved', 'CVE-2024-0002': 'open'})

    def test_2s_lo_guardado_sin_partes_que_vuelve_a_salir_en_una_corrida_parcial(self):
        """Un correo guardado antes de evidence.partes que vuelve a salir en una corrida parcial sin sin_revisar (#23):
        con 'repos' entero conserva el repo que no se revisó, y con 'repos' cortado en MAX_REPOS_ACTIVO queda sin partes
        y espera a una corrida completa, aunque las siguientes den sin_revisar (test_2u: si la corrida en que vuelve a
        salir da sin_revisar, lleva esas partes)."""
        cinco = ['r%d' % i for i in range(github.MAX_REPOS_ACTIVO)]
        dos, cortado = correo('rosa', 'api', 'sitio'), correo('pepe', *cinco)
        self.reescanear(resultado_github(dos, cortado), 'github')
        self.sin_partes(dos, cortado)
        revisados = ['acme-demo/r0', 'acme-demo/sitio']
        self.reescanear(resultado_github(correo('rosa', 'sitio'), correo('pepe', 'r0'), revisados=revisados), 'github')
        self.assertEqual([self.partes(h) for h in (dos, cortado)], [['acme-demo/sitio', 'acme-demo/api'], []])
        for sin_revisar in (None, ['acme-demo/api', 'acme-demo/r5']):
            self.reescanear(resultado_github(revisados=revisados, sin_revisar=sin_revisar), 'github')
            self.assertEqual([self.abiertos('title', h).popitem()[1] for h in (dos, cortado)], ['open'] * 2, sin_revisar)
        self.reescanear(resultado_github(), 'github')
        self.assertEqual([self.abiertos('title', h).popitem()[1] for h in (dos, cortado)], ['resolved'] * 2)

    def test_2t_una_parte_previa_que_ya_no_existe_no_se_conserva(self):
        """Con sin_revisar, una parte previa que no se revisó y no está ahí ya no existe, como un repo borrado (#23): no
        se conserva, y la siguiente corrida parcial sin sin_revisar ya puede cerrar el correo."""
        self.reescanear(resultado_github(correo('ines', 'api', 'borrado')), 'github')
        en_api = correo('ines', 'api')
        self.reescanear(resultado_github(en_api, revisados=['acme-demo/api'], sin_revisar=['acme-demo/sitio']), 'github')
        self.assertEqual(self.partes(en_api), ['acme-demo/api'])
        self.reescanear(resultado_github(revisados=['acme-demo/api']), 'github')
        self.assertEqual(self.abiertos('title', en_api).popitem()[1], 'resolved')

    def test_2u_lo_guardado_sin_partes_con_todos_los_repos_conocidos_lleva_los_no_revisados(self):
        """Un correo guardado antes de evidence.partes con 'repos' cortado vuelve a salir en una corrida parcial que da
        sin_revisar (#23): sus partes son los repos donde salió más los no revisados, así que se cierra cuando esos se
        revisan, sin esperar a una corrida completa, que con más de MAX_REPOS repos nunca llega."""
        cortado = correo('teo', *['r%d' % i for i in range(github.MAX_REPOS_ACTIVO)])
        self.reescanear(resultado_github(cortado), 'github')
        self.sin_partes(cortado)
        for i in range(2):   # la segunda vez parte de las [] que deja una corrida sin sin_revisar
            sin_revisar = ['acme-demo/r1'] if i else None
            self.reescanear(resultado_github(correo('teo', 'r0'), revisados=['acme-demo/r0'], sin_revisar=sin_revisar),
                            'github')
            self.assertEqual(self.partes(cortado), ['acme-demo/r0', 'acme-demo/r1'] if i else [])
        self.reescanear(resultado_github(revisados=['acme-demo/r0'], sin_revisar=['acme-demo/r1']), 'github')
        self.assertEqual(self.abiertos('title', cortado).popitem()[1], 'open')
        self.reescanear(resultado_github(revisados=['acme-demo/r0', 'acme-demo/r1']), 'github')
        self.assertEqual(self.abiertos('title', cortado).popitem()[1], 'resolved')

    def test_2v_resolved_findings_no_cuenta_lo_que_la_cobertura_parcial_deja_abierto(self):
        """resolved_findings cuenta lo que el escaneo cerró de verdad (RC-55, #23): no el secreto de un repo que no se
        revisó ni una CVE que el tope dejó fuera. El primer escaneo de cada fuente puede cerrar lo de la semilla, así
        que ahí solo se miran los nuevos."""
        api, sitio, viejo = secreto('api', 'config/.env'), secreto('sitio', 'web/.env'), secreto('sitio', 'web/viejo.env')
        s, _ = self.reescanear(resultado_github(api, sitio, viejo), 'github')
        self.assertEqual(self.conteos(s.scan_id)[0], 3)
        s, _ = self.reescanear(resultado_github(sitio, revisados=['acme-demo/sitio']), 'github')
        self.assertEqual(self.conteos(s.scan_id), (0, 1))  # cierra viejo y no api, que no se revisó
        self.assertEqual(self.abiertos('ruta', api, sitio, viejo),
                         {'config/.env': 'open', 'web/.env': 'open', 'web/viejo.env': 'resolved'})
        s, _ = self.reescanear(resultado_github(sitio), 'github')
        self.assertEqual(self.conteos(s.scan_id), (0, 1))  # la corrida completa cierra api
        ip = '40.65.94.253'
        s, _ = self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2024-0001'), (ip, 'CVE-2024-0002')]), 'shodan')
        self.assertEqual(self.conteos(s.scan_id)[0], 2)
        s, _ = self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2024-0002')], omitidos=[(ip, 'CVE-2024-0001')]),
                               'shodan')
        self.assertEqual(self.conteos(s.scan_id), (0, 0))  # la omitida sigue abierta
        s, _ = self.reescanear(resultado_shodan(cves=[(ip, 'CVE-2024-0002')]), 'shodan')
        self.assertEqual(self.conteos(s.scan_id), (0, 1))

    def test_2w_un_correo_guardado_en_otro_dominio_de_la_empresa_conserva_sus_partes(self):
        """La huella de un correo no lleva el dominio, así que el upsert lo trae desde otro dominio de la misma empresa
        (#23). Si salió en api y sitio y ahora sale solo en sitio, con api sin clonar, conserva api en sus partes y la
        siguiente corrida parcial no lo cierra ni lo cuenta como resuelto."""
        en_los_dos, en_sitio = correo('ana', 'api', 'sitio'), correo('ana', 'sitio')
        self.reescanear(resultado_github(en_los_dos), 'github')
        tienda = self.uno("SELECT id FROM domains WHERE fqdn = 'acme-tienda.mx'")['id']
        activo = self.uno("INSERT INTO assets (organization_id, domain_id, asset_type, value, first_seen_at, "
                          "last_seen_at) VALUES (%s, %s, 'email', %s, now(), now()) RETURNING id",
                          ACME, tienda, en_los_dos.activo)['id']
        self.conn.execute('UPDATE findings SET domain_id = %s, asset_id = %s WHERE fingerprint = %s',
                          (tienda, activo, bytes.fromhex(en_los_dos.huella)))
        self.reescanear(resultado_github(en_sitio, revisados=['acme-demo/sitio']), 'github')
        self.assertEqual(self.partes(en_sitio), ['acme-demo/sitio', 'acme-demo/api'])
        s, _ = self.reescanear(resultado_github(revisados=['acme-demo/sitio']), 'github')
        self.assertEqual(self.abiertos('title', en_sitio).popitem()[1], 'open')
        self.assertEqual(self.conteos(s.scan_id)[1], 0)

    NUEVO = emision('9010', ['nuevo.acme-demo.mx'], '2026-07-27T00:00:00Z', '2026-10-25T12:00:00Z')  # solo en Cert Spotter
    API_RENOVADO = cert(9, ['api.acme-demo.mx'], '2026-10-10T00:00:00', '2027-01-08T00:00:00')

    def ct_logs(self, certs, paginas, limite_en=None):
        """Lo que da ct_logs sin red: crt.sh responde `certs` y Cert Spotter sus páginas, con un 429 en `limite_en`."""
        res, _ = recolectar_ct(RespaldoSimulado(paginas=paginas, crtsh={'%.acme-demo.mx': certs}, limite_en=limite_en))
        return res

    def certificado_que_cert_spotter_no_dio(self, guardados_sin_partes):
        antes = self.ct_logs(SUBDOMINIOS, [[self.NUEVO]])
        self.reescanear(antes, 'ct_logs', AHORA)
        por_vencer = [h for h in antes.hallazgos if h.codigo == 'cert_expiring_soon']
        self.assertEqual(sorted(h.activo for h in por_vencer), ['api.acme-demo.mx', 'nuevo.acme-demo.mx'])
        vencido = [h for h in antes.hallazgos if h.codigo == 'cert_expired']
        self.assertEqual([h.activo for h in vencido], ['dev.acme-demo.mx'])
        if guardados_sin_partes:
            self.sin_partes(*antes.hallazgos)
        # crt.sh ya trae renovado el de api y la segunda página de Cert Spotter, la del nuevo, da 429
        s, resumen = self.reescanear(self.ct_logs(SUBDOMINIOS + [self.API_RENOVADO], [EMISIONES, [self.NUEVO]],
                                                  limite_en=1), 'ct_logs', AHORA)
        self.assertEqual(self.abiertos('host', *por_vencer), {'api.acme-demo.mx': 'resolved',
                                                               'nuevo.acme-demo.mx': 'open'})
        # el certificado vencido de dev sí llegó y el comodín de la primera página ya lo cubre: también se cierra
        self.assertEqual(self.abiertos('host', *vencido), {'dev.acme-demo.mx': 'resolved'})
        self.assertEqual(resumen['stats']['sources_partial'], ['ct_logs'])
        self.assertEqual(self.conteos(s.scan_id)[1], 2)
        self.reescanear(self.ct_logs(SUBDOMINIOS + [self.API_RENOVADO], [EMISIONES]), 'ct_logs',
                        AHORA)  # una corrida completa
        self.assertEqual(self.abiertos('host', *por_vencer)['nuevo.acme-demo.mx'], 'resolved')

    def test_2x_un_certificado_que_cert_spotter_no_dio_completo_no_se_cierra(self):
        """crt.sh responde y Cert Spotter llega sin su segunda página (RC-55): el certificado por vencer que solo Cert
        Spotter traía, en esa página, sigue abierto y ct_logs va en sources_partial. Lo que sí llegó se decide: el de
        api, que crt.sh ya trae renovado, se cierra. Una corrida completa sin el nuevo lo cierra."""
        self.certificado_que_cert_spotter_no_dio(guardados_sin_partes=False)

    def test_2y_un_certificado_guardado_sin_partes_las_saca_de_host_y_vence(self):
        """Lo de ct_logs guardado antes de evidence.partes saca su parte de 'host' y 'vence' (RC-55)."""
        self.assertIn("(evidence->>'host') || '@' || (evidence->>'vence')", orquestador.PARTES)
        self.certificado_que_cert_spotter_no_dio(guardados_sin_partes=True)

    def test_2z_un_por_vencer_que_ya_vencio_se_cierra_aunque_toda_corrida_sea_parcial(self):
        """RC-55: si ct_logs siempre queda parcial (Cert Spotter con 429 en la página del nuevo), el por vencer que solo
        traía esa página se cierra cuando pasa su vencimiento, sin esperar una corrida completa. Uno con 'vence' que no
        es un isoformat en UTC no se cierra por eso ni tumba el escaneo."""
        antes = self.ct_logs(SUBDOMINIOS, [[self.NUEVO]])
        self.reescanear(antes, 'ct_logs', AHORA)
        [nuevo] = [h for h in antes.hallazgos if h.activo == 'nuevo.acme-demo.mx']
        parcial = self.ct_logs(SUBDOMINIOS + [self.API_RENOVADO], [EMISIONES, [self.NUEVO]], limite_en=1)
        self.reescanear(parcial, 'ct_logs', datetime(2026, 10, 25, 11, 59, tzinfo=timezone.utc))  # todavía no vence
        self.assertEqual(self.abiertos('host', nuevo), {'nuevo.acme-demo.mx': 'open'})
        for vence in ('2026-10-25T12:00:00Z', '25/10/2026', '2026-02-30T00:00:00+00:00x'):
            with self.subTest(vence=vence):
                self.conn.execute("UPDATE findings SET evidence = jsonb_set(evidence, '{vence}', to_jsonb(%s::text)) "
                                  'WHERE fingerprint = %s', (vence, bytes.fromhex(nuevo.huella)))
                _, resumen = self.reescanear(parcial, 'ct_logs', datetime(2026, 10, 26, tzinfo=timezone.utc))
                self.assertEqual(resumen['stats']['sources_partial'], ['ct_logs'])
                self.assertEqual(self.abiertos('host', nuevo), {'nuevo.acme-demo.mx': 'open'})
        self.assertEqual(nuevo.evidencia['vence'], '2026-10-25T12:00:00+00:00')
        self.conn.execute("UPDATE findings SET evidence = jsonb_set(evidence, '{vence}', to_jsonb(%s::text)) "
                          'WHERE fingerprint = %s', (nuevo.evidencia['vence'], bytes.fromhex(nuevo.huella)))
        s, _ = self.reescanear(parcial, 'ct_logs', datetime(2026, 10, 25, 12, 0, 1, tzinfo=timezone.utc))
        self.assertEqual(self.abiertos('host', nuevo), {'nuevo.acme-demo.mx': 'resolved'})
        self.assertEqual(self.conteos(s.scan_id)[1], 1)

    TIENDA_SECTIGO = cert(50, ['tienda.acme-demo.mx'], '2026-10-01T00:00:00', '2027-01-01T00:00:00',
                          emisor='C=GB, O=Sectigo Limited, CN=Sectigo RSA Domain Validation Secure Server CA')

    def test_2z3_la_autoridad_nueva_y_el_nombre_interno_se_cierran_por_fecha_aunque_toda_corrida_sea_parcial(self):
        """RC-218: si ct_logs siempre queda parcial y no vuelve a ver esos certificados, cert_new_issuer se cierra a los
        90 días de emitido y cert_internal_name a los 365 días de vencido, cuando crtsh.py ya no los daría. Antes no."""
        completo = self.ct_logs(SUBDOMINIOS + [self.TIENDA_SECTIGO], [EMISIONES])
        self.reescanear(completo, 'ct_logs', AHORA)
        # el 9004 de EMISIONES (SSL Corporation) también es una autoridad nueva: solo cuenta el de Sectigo
        [nueva] = [h for h in completo.hallazgos if h.codigo == 'cert_new_issuer' and 'Sectigo' in h.evidencia['emisor']]
        [interno] = [h for h in completo.hallazgos if h.codigo == 'cert_internal_name']
        self.assertEqual((nueva.evidencia['emitido'], interno.evidencia['vence']),
                         ('2026-10-01T00:00:00+00:00', '2026-08-26T00:00:00+00:00'))
        parcial = Resultado(**dict(vars(completo), hallazgos=[], sin_cobertura=[], sin_revisar=None,
                                   revisados=['nada.acme-demo.mx@2026-01-01T00:00:00+00:00']))
        for ahora, esperado in ((datetime(2026, 12, 29, 23, 59, tzinfo=timezone.utc), ('open', 'open')),
                                (datetime(2026, 12, 30, 0, 0, 1, tzinfo=timezone.utc), ('resolved', 'open')),
                                (datetime(2027, 8, 25, 23, 59, tzinfo=timezone.utc), ('resolved', 'open')),
                                (datetime(2027, 8, 26, 0, 0, 1, tzinfo=timezone.utc), ('resolved', 'resolved'))):
            with self.subTest(ahora=ahora):
                _, resumen = self.reescanear(parcial, 'ct_logs', ahora)
                self.assertEqual(resumen['stats']['sources_partial'], ['ct_logs'])
                self.assertEqual((self.abiertos('emisor', nueva).popitem()[1],
                                  self.abiertos('host', interno).popitem()[1]), esperado)

    def test_2z4_el_respaldo_sin_todas_sus_paginas_no_cierra_un_nombre_interno(self):
        """RC-218: con crt.sh caído, el respaldo de Cert Spotter sin todas sus páginas no trae los vencidos y deja
        cert_internal_name en sin_cobertura. Su revisados no lleva partes interno:, así que el nombre interno dev, que
        sale de un certificado vencido, sigue abierto entre los dos escaneos y no cuenta como resuelto."""
        sin_comodin = EMISIONES[:3]   # sin el comodín 9004, que cubriría al vencido de dev
        self.reescanear(self.ct_logs(SUBDOMINIOS, [sin_comodin]), 'ct_logs', AHORA)
        [interno] = [h for h in self.ct_logs(SUBDOMINIOS, [sin_comodin]).hallazgos if h.codigo == 'cert_internal_name']
        respaldo, _ = recolectar_ct(RespaldoSimulado(paginas=[sin_comodin, []], limite_en=1))
        self.assertIn('cert_internal_name', respaldo.sin_cobertura)
        self.assertFalse([p for p in respaldo.revisados if p.startswith(crtsh.INTERNO)])
        s, resumen = self.reescanear(respaldo, 'ct_logs', AHORA)
        self.assertEqual(resumen['stats']['sources_partial'], ['ct_logs'])
        self.assertEqual(self.abiertos('host', interno), {'dev.acme-demo.mx': 'open'})
        self.assertEqual(self.conteos(s.scan_id)[1], 0)

    def test_2z5_el_cierre_por_fecha_usa_las_ventanas_de_crtsh(self):
        """Los días de CIERRE_POR_FECHA son los de crtsh.py: si una ventana cambia allá, esta prueba lo avisa."""
        self.assertEqual(orquestador.CIERRE_POR_FECHA,
                         (('cert_expiring_soon', 'vence', 0), ('cert_new_issuer', 'vence', 0),
                          ('cert_new_issuer', 'emitido', crtsh.VENTANA_EMISOR_DIAS),
                          ('cert_internal_name', 'vence', crtsh.VENTANA_VENCIDOS_DIAS)))

    def test_2z2_un_archivo_danado_de_la_grabacion_de_ct_logs_no_cierra_nada(self):
        """RC-46 (Ernesto, 9 nov): al reproducir con un archivo de la grabación dañado, ct_logs no cierra ningún
        hallazgo en ese escaneo, ni el por vencer de pagos, que solo trae crt.sh. El escaneo queda parcial, con ct_logs
        en sources_partial, y el primer aviso de la fuente nombra el archivo. Con la grabación sana otra vez tampoco se
        cierra nada, porque todo sigue ahí."""
        pagos = cert(40, ['pagos.acme-demo.mx'], '2026-07-27T00:00:00', '2026-10-24T12:00:00')
        with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)):
            carpeta = crtsh.carpeta_de('acme-demo.mx')
            simulado = RespaldoSimulado([EMISIONES[:3], []], crtsh={'%.acme-demo.mx': SUBDOMINIOS + [pagos]})
            antes, _ = recolectar_ct(simulado, carpeta, 'grabar', nueva=True)

            def escanear():
                s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
                return s, orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], modo='reproducir',
                                             ahora=AHORA, conn=self.conn)
            escanear()
            todos = dict.fromkeys(('api.acme-demo.mx', 'dev.acme-demo.mx', 'pagos.acme-demo.mx'), 'open')
            self.assertEqual(self.abiertos('host', *antes.hallazgos), todos)
            for nombre in ('subdominios_acme-demo.mx.json', 'certspotter_acme-demo.mx.json',
                           'dns_dev.acme-demo.mx.json'):
                bueno = (carpeta / nombre).read_bytes()
                (carpeta / nombre).write_bytes(b'')
                s, resumen = escanear()
                (carpeta / nombre).write_bytes(bueno)
                with self.subTest(nombre=nombre):
                    self.assertEqual(self.abiertos('host', *antes.hallazgos), todos)
                    self.assertEqual(self.conteos(s.scan_id)[1], 0)
                    self.assertEqual((resumen['status'], resumen['stats']['sources_partial']), ('partial', ['ct_logs']))
                    fuente = resumen['sources'][0]
                    self.assertEqual((fuente['status'], fuente['error']), ('succeeded', None))
                    self.assertEqual(fuente['avisos'][0], crtsh.DANADA % ('1 archivo dañado', nombre))
            s, resumen = escanear()
            self.assertEqual(self.abiertos('host', *antes.hallazgos), todos)
            self.assertNotIn('sources_partial', resumen['stats'])

    def test_3_una_fuente_que_falla_al_reproducir_deja_el_escaneo_parcial_sin_reintento(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        # crt.sh no tiene respuestas grabadas de acme-demo.mx: falla sin salir a la red
        resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo', 'ct_logs'], modo='reproducir',
                                     conn=self.conn)
        self.assertEqual(resumen['status'], 'partial')
        fallida = self.uno("SELECT r.status, r.attempt, r.next_retry_at IS NOT NULL AS reintento, r.error FROM scan_source_runs r "
                           "JOIN data_sources d ON d.id = r.source_id WHERE r.scan_id = %s AND d.code = 'ct_logs'", s.scan_id)
        # la respuesta grabada sería la misma: no hay reintento que esperar
        self.assertEqual((fallida['status'], fallida['attempt'], fallida['reintento']), ('failed', 0, False))
        self.assertTrue(fallida['error'])
        score = self.uno('SELECT partial_coverage FROM domain_scores WHERE scan_id = %s', s.scan_id)
        self.assertTrue(score['partial_coverage'])

    def test_3b_una_fuente_con_codigos_sin_cobertura_deja_el_escaneo_parcial(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)):
            # respaldo de Cert Spotter grabado sin red: crt.sh caído y Cert Spotter simulado (#14b)
            cliente = crtsh.ClienteCrtsh(modo='grabar', carpeta=crtsh.carpeta_de('acme-demo.mx'), transporte=RespaldoSimulado(),
                                         dormir=lambda s: None, nueva=True)
            crtsh.recolectar('acme-demo.mx', cliente, AHORA)
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], modo='reproducir', ahora=AHORA,
                                         conn=self.conn)
        self.assertEqual(resumen['status'], 'partial')
        self.assertEqual(resumen['stats']['rules_without_coverage'],
                         ['cert_expired', 'cert_internal_name', 'cert_new_issuer', 'lookalike_domain'])  # RC-218
        self.assertNotIn('sources_partial', resumen['stats'])   # el respaldo con todas sus páginas es completo (RC-55)
        self.assertEqual((resumen['stats']['sources_ok'], resumen['stats']['assets']), (1, 4))
        run = self.uno('SELECT status, attempt FROM scan_source_runs WHERE scan_id = %s', s.scan_id)
        self.assertEqual((run['status'], run['attempt']), ('succeeded', 0))
        self.assertEqual(self.uno('SELECT status FROM scans WHERE id = %s', s.scan_id)['status'], 'partial')
        score = self.uno('SELECT partial_coverage FROM domain_scores WHERE scan_id = %s', s.scan_id)
        self.assertTrue(score['partial_coverage'])

    def test_3c_un_escaneo_en_vivo_busca_dominios_parecidos_solo_en_crtsh(self):
        """Lo que corre POST /api/v1/domains/{fqdn}/scans (#109, RC-226): crt.sh consulta el dominio autorizado, %marca%
        y las variantes aprobadas, y lookalike_domain ya tiene cobertura. El crt.sh es simulado, así que nada sale a
        la red aunque se deje pasar acme-demo.mx como dominio en vivo."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.exige_cupo('ct_logs', crtsh.MAX_CONSULTAS)  # en vivo, ct_logs reserva su máximo antes de correr
        t = CrtshSimulado()
        with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)), \
                mock.patch.object(crtsh, '_descargar', t), mock.patch.object(crtsh.time, 'sleep', lambda s: None), \
                mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], ahora=AHORA,
                                         conn=self.conn)
        consultas = [crtsh.urllib.parse.parse_qs(crtsh.urllib.parse.urlparse(u).query)['q'][0] for u in t.urls]
        self.assertEqual(consultas, ['%.acme-demo.mx', '%acme-demo%'] + crtsh.candidatos_parecidos('acme-demo.mx'))
        dominios = [crtsh.urllib.parse.parse_qs(crtsh.urllib.parse.urlparse(u).query)['domain'] for u in t.cert_spotter]
        self.assertEqual(dominios, [['acme-demo.mx']])  # Cert Spotter tampoco sale del dominio autorizado
        self.assertEqual([n for n in t.dns if not n.endswith('acme-demo.mx')], [])  # ni su DNS
        self.assertNotIn('rules_without_coverage', resumen['stats'])
        self.assertEqual(resumen['sources'][0]['sin_cobertura'], [])
        # el vencido, el que vence pronto, el nombre interno dev (RC-218) y 5 parecidos
        self.assertEqual(resumen['sources'][0]['hallazgos'], 8)
        parecidos = self.conn.execute(
            "SELECT f.evidence->>'dominio_parecido' AS d, a.value AS activo FROM findings f "
            "JOIN scoring_rules r ON r.id = f.rule_id JOIN assets a ON a.id = f.asset_id "
            "WHERE f.last_scan_id = %s AND r.code = 'lookalike_domain' AND f.status = 'open' ORDER BY 1",
            (s.scan_id,)).fetchall()
        esperados = ['acme-dem0.mx', 'acme-demo-login.com', 'acme-demo-pagos.com', 'acme-demo.com.mx', 'cuenta-segura.net']
        self.assertEqual(sorted((p['d'], p['activo']) for p in parecidos), [(p, 'acme-demo.mx') for p in esperados])
        # el dominio parecido solo va en la evidencia: nunca entra a assets
        self.assertIsNone(self.uno('SELECT 1 FROM assets WHERE value = ANY(%s)', esperados))

    def test_3c2_si_crtsh_no_responde_a_los_parecidos_el_escaneo_queda_parcial(self):
        """Hecho cuando 3 de RC-226: sin respuesta de crt.sh a %marca% ni a las variantes, lookalike_domain va en
        rules_without_coverage y un parecido abierto de antes no se da por resuelto."""
        class SinParecidos(CrtshSimulado):
            def __call__(self, url, timeout):
                q = crtsh.urllib.parse.parse_qs(crtsh.urllib.parse.urlparse(url).query).get('q')
                if q and q[0] != '%.acme-demo.mx':
                    raise crtsh.urllib.error.HTTPError(url, 502, 'Bad Gateway', None, None)
                return super().__call__(url, timeout)

        def escanear(t):
            s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
            with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)), \
                    mock.patch.object(crtsh, '_descargar', t), mock.patch.object(crtsh.time, 'sleep', lambda s: None), \
                    mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True):
                return orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], ahora=AHORA, conn=self.conn)

        def abiertos():
            return self.uno("SELECT count(*) AS n FROM findings f JOIN scoring_rules r ON r.id = f.rule_id "
                            "WHERE r.code = 'lookalike_domain' AND f.status = 'open' AND f.evidence->>'origen' = 'crtsh'")['n']
        self.exige_cupo('ct_logs', 2 * crtsh.MAX_CONSULTAS)  # dos escaneos en vivo, cada uno reserva su máximo
        antes = abiertos()
        escanear(CrtshSimulado())
        self.assertEqual(abiertos(), antes + 5)
        resumen = escanear(SinParecidos())
        self.assertEqual(resumen['status'], 'partial')
        self.assertEqual(resumen['stats']['rules_without_coverage'], ['lookalike_domain'])
        self.assertEqual(resumen['sources'][0]['hallazgos'], 3)  # con el nombre interno dev (RC-218)
        self.assertEqual(abiertos(), antes + 5)  # nunca '0 parecidos': siguen abiertos

    def escanear_ct(self, t):
        """Un escaneo en vivo de acme-demo.mx solo con ct_logs y un crt.sh simulado: nada sale a la red."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)), \
                mock.patch.object(crtsh, '_descargar', t), mock.patch.object(crtsh.time, 'sleep', lambda s: None), \
                mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True):
            return s, orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], ahora=AHORA,
                                         conn=self.conn)

    def test_3c6_cert_spotter_se_pide_una_vez_por_pagina_en_cada_escaneo(self):
        """RC-326, con base. Un escaneo en vivo con las cinco fuentes que piden Cert Spotter hace 2 consultas (la
        página y la vacía que cierra), no 10, y el cupo diario de cada fuente sube solo con lo que de verdad salió. Sin
        compartir (certspotter.descargar directo al transporte) son 8 consultas más, 2 de ct_logs, identity, shodan y
        web (identity desde RC-56)."""
        def escanear(compartido):
            red = RedSimulada()
            antes = {codigo: self.cupo(codigo)[1] for codigo in FUENTES_CT}
            s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
            with contextlib.ExitStack() as pila:
                pila.enter_context(con_red_simulada(red))
                pila.enter_context(mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(pila.enter_context(
                    tempfile.TemporaryDirectory()))))
                pila.enter_context(mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True))
                if not compartido:
                    pila.enter_context(mock.patch.object(certspotter, 'descargar', transporte.descargar))
                resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=list(FUENTES_CT), ahora=AHORA,
                                             conn=self.conn)
            subio = {codigo: self.cupo(codigo)[1] - antes[codigo] for codigo in FUENTES_CT}
            return red, resumen['stats']['queries_by_source'], subio
        for codigo in FUENTES_CT:  # cada corrida reserva su MAX_CONSULTAS, más lo que gastan los dos escaneos
            self.exige_cupo(codigo, orquestador.cargar(codigo).MAX_CONSULTAS + 40)
        con, por_fuente, subio = escanear(compartido=True)
        self.assertEqual(len(con.cert_spotter), 2)
        self.assertEqual(subio, por_fuente)  # el cupo cuenta lo que gastó cada fuente, nada reservado de más
        sin, por_fuente_sin, subio_sin = escanear(compartido=False)
        self.assertEqual(len(sin.cert_spotter), 10)
        self.assertEqual(subio_sin, por_fuente_sin)
        self.assertEqual({codigo: por_fuente_sin[codigo] - por_fuente[codigo] for codigo in FUENTES_CT},
                         {'api_docs': 0, 'ct_logs': 2, 'identity': 2, 'shodan': 2, 'web': 2})

    def test_3c7_un_reintento_del_orquestador_vuelve_a_pedir_cert_spotter(self):
        """RC-326, con base. Con crt.sh caído y Cert Spotter con 503, ct_logs queda en 'retrying'. Si Cert Spotter
        vuelve antes del minuto, el reintento sí le pide las páginas otra vez, no repite la falla guardada, y ct_logs
        termina bien con lo de Cert Spotter tras un solo reintento."""
        red = RespaldoSimulado(crtsh=None, certspotter_caido=True)
        esperas, antes = [], []

        def descargar(req, plazo, tope, cronometro=None):
            return red(req.full_url, 0)

        def dormir(segundos):
            esperas.append(segundos)
            antes.append(len(red.de('api.certspotter.com')))
            red.certspotter_caido = False
        self.exige_cupo('ct_logs', 2 * crtsh.MAX_CONSULTAS)
        # Programado: uno a mano no reintenta ct_logs si ya gastó consultas (RC-297, cirdan/planes.py)
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME), trigger='scheduled')
        with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)), \
                mock.patch.object(transporte, 'descargar', descargar), \
                mock.patch.object(crtsh.time, 'sleep', lambda s: None), \
                mock.patch.object(crtsh, '_resolver_dns', lambda nombre, control=False: None), \
                mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], ahora=AHORA,
                                         conn=self.conn, dormir=dormir)
        self.assertEqual(sum(esperas), 60)  # un solo reintento, al minuto
        self.assertEqual(len(red.de('api.certspotter.com')) - antes[0], 2)  # la página y la vacía, otra vez a la red
        self.assertEqual(self.corrida(s.scan_id)['status'], 'succeeded')
        self.assertEqual(resumen['sources'][0]['status'], 'succeeded')

    def test_3c3_una_variante_sin_respuesta_mantiene_abierto_su_parecido(self):
        """B4 de RC-226, con base. Si %marca% responde y la variante acme-dem0.mx no, su huella va en omitidos y el
        parecido que abrió un escaneo anterior sigue abierto. El escaneo queda parcial (B3 de la ronda 4): le faltó
        una de las búsquedas. Cuando crt.sh vuelve a responder y ya no tiene certificados de esa variante, se cierra."""
        class SinLaVariante(CrtshSimulado):
            def __call__(self, url, timeout):
                q = crtsh.urllib.parse.parse_qs(crtsh.urllib.parse.urlparse(url).query).get('q')
                if q and q[0] == 'acme-dem0.mx':
                    raise crtsh.urllib.error.HTTPError(url, 502, 'Bad Gateway', None, None)
                return super().__call__(url, timeout)
        huella = bytes.fromhex(crtsh._huella('lookalike_domain', 'acme-demo.mx', 'acme-dem0.mx'))

        def estado():
            return [f['status'] for f in self.conn.execute(
                'SELECT status FROM findings WHERE fingerprint = %s', (huella,)).fetchall()]
        self.exige_cupo('ct_logs', 3 * crtsh.MAX_CONSULTAS)
        self.assertEqual(estado(), [])
        self.escanear_ct(CrtshSimulado())
        self.assertEqual(estado(), ['open'])
        _, resumen = self.escanear_ct(SinLaVariante())
        self.assertNotIn('rules_without_coverage', resumen['stats'])
        self.assertEqual(resumen['sources'][0]['sin_cobertura'], [])
        self.assertEqual(resumen['sources'][0]['hallazgos'], 7)  # los 8 de siempre menos el de la variante
        self.assertEqual(estado(), ['open'])  # no saber si sigue ahí no es que ya no esté
        self.assertEqual((resumen['status'], resumen['stats']['sources_partial']), ('partial', ['ct_logs']))
        sin_certificado = CrtshSimulado()
        del sin_certificado.respuestas['acme-dem0.mx']
        _, resumen = self.escanear_ct(sin_certificado)
        self.assertEqual(estado(), ['resolved'])  # crt.sh respondió y ya no lo trae: ahora sí se cierra
        self.assertNotIn('sources_partial', resumen['stats'])

    def test_3c5_con_certificados_parciales_un_parecido_que_ya_no_sale_se_cierra(self):
        """B2 y H9 de la ronda 4 de RC-226, con base. Si Cert Spotter no responde, pueden faltar certificados y el
        escaneo queda parcial, pero la búsqueda de parecidos sí se hizo completa: el parecido de una variante que
        respondió y ya no tiene certificado se cierra. El de una variante que no respondió sigue abierto, y los que
        siguen saliendo también."""
        class SinCertSpotter(CrtshSimulado):
            def __init__(self, caida=None):
                super().__init__()
                self.caida = caida

            def __call__(self, url, timeout):
                partes = crtsh.urllib.parse.urlparse(url)
                q = crtsh.urllib.parse.parse_qs(partes.query).get('q')
                if partes.netloc == 'api.certspotter.com' or (q and q[0] == self.caida):
                    raise crtsh.urllib.error.HTTPError(url, 502, 'Bad Gateway', None, None)
                return super().__call__(url, timeout)

        def estado(parecido):
            huella = bytes.fromhex(crtsh._huella('lookalike_domain', 'acme-demo.mx', parecido))
            return [f['status'] for f in self.conn.execute(
                'SELECT status FROM findings WHERE fingerprint = %s', (huella,)).fetchall()]
        self.exige_cupo('ct_logs', 3 * crtsh.MAX_CONSULTAS)
        self.escanear_ct(CrtshSimulado())
        self.assertEqual((estado('acme-dem0.mx'), estado('acme-demo-login.com')), (['open'], ['open']))
        caida = SinCertSpotter(caida='acme-dem0.mx')  # certificados parciales y la variante sin respuesta
        _, resumen = self.escanear_ct(caida)
        self.assertEqual((resumen['status'], resumen['stats']['sources_partial']), ('partial', ['ct_logs']))
        self.assertEqual((estado('acme-dem0.mx'), estado('acme-demo-login.com')), (['open'], ['open']))
        sin_certificado = SinCertSpotter()  # certificados parciales, y la variante responde sin certificados
        del sin_certificado.respuestas['acme-dem0.mx']
        _, resumen = self.escanear_ct(sin_certificado)
        self.assertEqual((resumen['status'], resumen['stats']['sources_partial']), ('partial', ['ct_logs']))
        self.assertNotIn('rules_without_coverage', resumen['stats'])
        self.assertEqual((estado('acme-dem0.mx'), estado('acme-demo-login.com')), (['resolved'], ['open']))

    def test_3c4_solo_los_dominios_vigentes_de_la_organizacion_cuentan_como_propios(self):
        """B1 de RC-226. Un dominio dado de baja o sin verificar no es propio: su parecido se sigue reportando y no
        deja de consultarse como variante. Uno verificado o en pausa sí lo es."""
        for fqdn, estado in (('acme-dem0.mx', 'removed'), ('acme-demo-login.com', 'pending_verification'),
                             ('acme-demo-pagos.com', 'paused')):
            self.conn.execute('INSERT INTO domains (organization_id, fqdn, status, txt_token) VALUES (%s, %s, %s, %s)',
                              (ACME, fqdn, estado, 'rc226-' + estado))
        vistos = []
        real = orquestador.ejecutar

        def ejecutar(*a, **k):
            vistos.append(sorted(k.get('propios') or ()))
            return real(*a, **k)
        self.exige_cupo('ct_logs', crtsh.MAX_CONSULTAS)
        t = CrtshSimulado()
        with mock.patch.object(orquestador, 'ejecutar', ejecutar):
            s, _ = self.escanear_ct(t)
        # de la semilla: acme-portal.mx y acme-tienda.mx (verified) y old-example.net (paused). partner-example.com,
        # sin verificar, no va
        self.assertEqual(vistos, [['acme-demo-pagos.com', 'acme-portal.mx', 'acme-tienda.mx', 'old-example.net']])
        consultas = [crtsh.urllib.parse.parse_qs(crtsh.urllib.parse.urlparse(u).query)['q'][0] for u in t.urls]
        self.assertIn('acme-dem0.mx', consultas)  # el dado de baja se sigue consultando como variante
        parecidos = [f['d'] for f in self.conn.execute(
            "SELECT f.evidence->>'dominio_parecido' AS d FROM findings f JOIN scoring_rules r ON r.id = f.rule_id "
            "WHERE f.last_scan_id = %s AND r.code = 'lookalike_domain' AND f.status = 'open' ORDER BY 1",
            (s.scan_id,)).fetchall()]
        self.assertEqual(sorted(parecidos),
                         ['acme-dem0.mx', 'acme-demo-login.com', 'acme-demo.com.mx', 'cuenta-segura.net'])

    def test_3d_en_vivo_la_fuente_que_falla_se_reintenta_en_el_mismo_escaneo(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        esperas = []
        resumen = self.en_vivo(s, [FALLA, FALLA, BIEN], esperas.append)
        self.assertEqual(sum(esperas), 6 * 60)  # 1 y 5 minutos, de a lo más LATIDO segundos
        self.assertLessEqual(max(esperas), orquestador.LATIDO)
        run = self.corrida(s.scan_id)
        self.assertEqual((run['status'], run['attempt'], run['next_retry_at'], run['error']), ('succeeded', 2, None, None))
        self.assertEqual(self.uno('SELECT count(*) AS n FROM scan_source_runs WHERE scan_id = %s', s.scan_id)['n'], 1)
        self.assertEqual(resumen['status'], 'completed')

    def test_3e_en_vivo_despues_del_cuarto_intento_la_fuente_queda_fallida(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        esperas = []
        resumen = self.en_vivo(s, [FALLA] * 4, esperas.append)
        self.assertEqual(sum(esperas), 31 * 60)  # 1, 5 y 25 minutos
        run = self.corrida(s.scan_id)
        self.assertEqual((run['status'], run['attempt'], run['next_retry_at']), ('failed', 3, None))
        self.assertEqual(resumen['status'], 'failed')  # su única fuente falló

    def test_3f_si_dan_el_escaneo_por_caido_mientras_espera_deja_de_reintentar(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))

        def cortar(segundos):  # otra petición lo da por caído durante la espera
            self.conn.execute("UPDATE scans SET status = 'failed' WHERE id = %s", (s.scan_id,))
        resumen = self.en_vivo(s, [FALLA, BIEN], cortar)
        self.assertEqual(resumen['status'], 'failed')
        run = self.corrida(s.scan_id)
        self.assertEqual((run['status'], run['next_retry_at']), ('failed', None))
        self.assertIsNone(self.uno("SELECT 1 FROM audit_log WHERE entity_id = %s AND action = 'scan.finished'", s.scan_id))

    def test_3g_la_espera_marca_vida_en_cada_paso_y_corta_a_mitad(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        esperas = []

        def dormir(segundos):  # lo dan por caído en el primer paso de la espera de 5 minutos
            esperas.append(segundos)
            if len(esperas) == 2:
                self.conn.execute("UPDATE scans SET status = 'failed' WHERE id = %s", (s.scan_id,))
        resumen = self.en_vivo(s, [FALLA, FALLA, BIEN], dormir)
        self.assertEqual(len(esperas), 2)  # sin la marca de vida de cada paso dormiría los 5 minutos completos
        self.assertEqual(resumen['status'], 'failed')

    def test_3h_si_lo_dan_por_caido_mientras_la_fuente_corre_no_se_escribe_encima_de_su_fila(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))

        def abandonar_y_responder():  # la corrida tardó más de 30 minutos y otra petición lo dio por caído
            self.conn.execute("UPDATE scans SET updated_at = now() - interval '31 minutes' WHERE id = %s", (s.scan_id,))
            orquestador.abandonar_vencidos(self.conn, ACME, scan_id=s.scan_id)
            return BIEN
        resumen = self.en_vivo(s, [FALLA, abandonar_y_responder], lambda segundos: None)
        self.assertEqual(resumen['status'], 'failed')
        run = self.corrida(s.scan_id)
        # sigue como la dejó el abandono, que conserva el error del primer intento: no 'succeeded' sin error
        self.assertEqual((run['status'], run['attempt'], run['error']), ('failed', 1, 'no respondió'))  # motivo (RC-300)

    def test_3i_la_fila_suma_las_consultas_de_sus_intentos_y_guarda_los_errores_anteriores(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        resumen = self.en_vivo(s, [FALLA, FALLA, BIEN], lambda segundos: None)
        fuente = resumen['sources'][0]
        self.assertEqual((fuente['status'], fuente['consultas']), ('succeeded', 3))
        self.assertEqual(fuente['avisos'], ['Intento 1: no respondió', 'Intento 2: no respondió'])  # motivos (RC-300)
        guardado = self.uno('SELECT raw_payload FROM scan_source_runs WHERE scan_id = %s', s.scan_id)['raw_payload']
        self.assertEqual((guardado['consultas'], guardado['avisos']), (3, fuente['avisos']))  # `ejemplo` guarda raw_payload

    def test_3i2_una_fuente_sin_cupo_tambien_se_reintenta(self):
        """crt.sh caído y Cert Spotter sin cupo: crt.sh no tiene cupo y puede volver en un minuto."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        sin_cupo = SimpleNamespace(**dict(vars(FALLA), error='crt.sh no respondió. Cert Spotter no respondió a '
                                          'acme-demo.mx después de 1 intento (llegó a su límite de consultas, Retry-After 3600 s)'))
        resumen = self.en_vivo(s, [sin_cupo, BIEN], lambda segundos: None)
        self.assertEqual(resumen['sources'][0]['status'], 'succeeded')

    def test_3i3_un_activo_que_dan_dos_fuentes_cuenta_una_vez_en_stats(self):
        """Hasta #23, stats.assets cuenta los (tipo, valor) distintos de las fuentes que respondieron, no la suma."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        www, api, mail = (Activo('subdomain', n + '.acme-demo.mx') for n in ('www', 'api', 'mail'))
        respuestas = iter([SimpleNamespace(**dict(vars(BIEN), activos=[www, api])),
                           SimpleNamespace(**dict(vars(BIEN), activos=[www, mail]))])
        with mock.patch.object(orquestador, 'ejecutar', lambda *a, **k: next(respuestas)):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo', 'ct_logs'], modo='reproducir',
                                         conn=self.conn)
        self.assertEqual([f['activos'] for f in resumen['sources']], [2, 2])  # cada fuente guarda lo suyo
        self.assertEqual((resumen['status'], resumen['stats']['assets']), ('completed', 3))  # www una sola vez

    def test_3i4_stats_guarda_las_consultas_y_los_segundos_de_cada_fuente(self):
        """#52 (RC-87): el costo medido del escaneo. Cuenta las consultas de todos los intentos, también las de una
        fuente que falló. seconds_by_source no suma las esperas entre reintentos y duration_seconds sí."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.exige_cupo('ct_logs', crtsh.MAX_CONSULTAS)
        reloj = [1000.0]

        def tarda(resultado):  # cada corrida del recolector tarda 2 s en el reloj simulado
            def correr_fuente():
                reloj[0] += 2
                return resultado
            return correr_fuente

        def dormir(segundos):
            reloj[0] += segundos
        tiempo = SimpleNamespace(monotonic=lambda: reloj[0], sleep=time.sleep)
        with mock.patch.object(orquestador, 'time', tiempo):
            resumen = self.en_vivo(s, [tarda(FALLA)] * 4 + [tarda(BIEN)], dormir, fuentes=('ejemplo', 'ct_logs'))
        esperado = {'queries': 5, 'queries_by_source': {'ejemplo': 4, 'ct_logs': 1},
                    'seconds_by_source': {'ejemplo': 8.0, 'ct_logs': 2.0}, 'duration_seconds': 8 + 31 * 60 + 2.0}
        self.assertEqual(resumen['status'], 'partial')  # `ejemplo` agotó sus 4 intentos
        self.assertEqual({k: resumen['stats'][k] for k in esperado}, esperado)
        guardado = self.uno('SELECT stats FROM scans WHERE id = %s', s.scan_id)['stats']
        self.assertEqual({k: guardado[k] for k in esperado}, esperado)
        # las llaves de antes siguen igual (las leen la API v1, el SIEM y RC-229)
        self.assertEqual({k: guardado[k] for k in ('assets', 'findings', 'sources_ok', 'sources_failed')},
                         {'assets': 2, 'findings': 0, 'sources_ok': 1, 'sources_failed': 1})

    def test_3j_mientras_corre_una_fuente_un_hilo_marca_vida_y_para_al_terminar(self):
        latidos = []
        with mock.patch.object(orquestador, 'LATIDO', 0.01), \
                mock.patch.object(orquestador, '_latido', lambda org, scan_id, conn=None: latidos.append(scan_id) or True):
            with orquestador._latiendo(ACME, 'escaneo', None):  # el tope de 20 minutos no llega
                time.sleep(0.2)
            marcados = len(latidos)
            time.sleep(0.1)
        self.assertGreater(marcados, 0)
        self.assertLessEqual(len(latidos), marcados + 1)  # a lo más la marca que ya iba en camino

    def test_3k_el_hilo_de_latido_no_pasa_del_tope_de_una_corrida(self):
        latidos = []
        with mock.patch.object(orquestador, 'LATIDO', 0.01), \
                mock.patch.object(orquestador, 'TOPE_CORRIDA', timedelta(seconds=0.05)), \
                mock.patch.object(orquestador, '_latido', lambda org, scan_id, conn=None: latidos.append(scan_id) or True):
            with orquestador._latiendo(ACME, 'escaneo', None):
                time.sleep(0.3)
        self.assertTrue(1 <= len(latidos) <= 5, latidos)  # una corrida colgada deja de marcar vida

    def test_3k2_si_un_latido_falla_queda_un_aviso_en_el_log(self):
        def falla(org, scan_id, conn=None):
            raise psycopg.OperationalError('la base no respondió')
        with mock.patch.object(orquestador, 'LATIDO', 0.01), mock.patch.object(orquestador, '_latido', falla), \
                self.assertLogs('cirdan.orquestador', 'WARNING') as logs:
            with orquestador._latiendo(ACME, 'escaneo', None):
                time.sleep(0.1)
            time.sleep(0.05)
        self.assertIn('No se pudo marcar vida del escaneo escaneo: la base no respondió', logs.output[0])

    def test_3l_cada_paso_de_la_espera_escribe_la_marca_de_vida(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        frescas = []

        def dormir(segundos):  # en cada paso revisa que la marca sea de ahora y luego la envejece
            frescas.append(self.uno('SELECT updated_at = now() AS f FROM scans WHERE id = %s', s.scan_id)['f'])
            self.conn.execute("UPDATE scans SET updated_at = now() - interval '1 hour' WHERE id = %s", (s.scan_id,))
        self.en_vivo(s, [FALLA, FALLA, BIEN], dormir)
        self.assertEqual(frescas, [True] * 6)  # 1 paso de la espera de 1 minuto y 5 de la de 5

    def test_3m_cada_corrida_de_una_fuente_va_con_el_hilo_de_latido(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        dentro = []

        @contextlib.contextmanager
        def latiendo(org, scan_id, conn):
            self.assertEqual((org, scan_id), (ACME, s.scan_id))
            dentro.append(True)
            yield
            dentro.append(False)

        def responder():
            self.assertEqual(dentro, [True])  # ejecutar corre dentro de _latiendo
            return BIEN
        with mock.patch.object(orquestador, '_latiendo', latiendo):
            self.en_vivo(s, [responder], lambda segundos: None)
        self.assertEqual(dentro, [True, False])

    def test_3m2_cada_corrida_de_una_fuente_va_con_el_candado_de_turno_de_su_modo(self):
        # Si se quita turno.con_candado(_candado_de(...)) de correr(), producción deja de tomar el turno (RC-46).
        from cirdan.recolectores import turno
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        puesto, pedidos = object(), []

        def candado_de(modo, conn):
            pedidos.append((modo, conn))
            return puesto

        def responder():
            self.assertIs(turno._CANDADO.get(), puesto)   # ejecutar corre con el candado puesto
            return BIEN
        with mock.patch.object(orquestador, '_candado_de', candado_de):
            self.en_vivo(s, [responder], lambda segundos: None)
        self.assertEqual(pedidos, [('vivo', self.conn)])
        self.assertIsNone(turno._CANDADO.get(), 'el candado quedó puesto al terminar la fuente')

    # ------------------------------------------------------- límite diario por fuente (#13b, RC-184)

    def test_3n_sin_cupo_la_fuente_falla_sin_llamar_al_recolector_ni_reintentar(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        limite, usadas, _ = self.cupo('ct_logs')
        self.assertIsNotNone(limite, 'la semilla 005 pone el límite diario de ct_logs')
        llamadas, esperas = [], []

        def responder():
            llamadas.append(True)
            return BIEN
        with mock.patch.object(crtsh, 'MAX_CONSULTAS', limite + 1):  # una corrida de ct_logs ya no cabe hoy
            resumen = self.en_vivo(s, [responder], esperas.append, fuentes=('ejemplo', 'ct_logs'))
        self.assertEqual(llamadas, [True])  # solo `ejemplo`: a ct_logs ni se le llamó
        self.assertEqual(esperas, [])       # sin reintento a 1, 5 ni 25 minutos
        texto = orquestador.SIN_CUPO % 'ct_logs'
        # puede quedar cupo, pero no el máximo de una corrida completa
        self.assertEqual(texto, 'Sin cupo diario: ct_logs no tiene cupo para una corrida completa hoy (día UTC).')
        run = self.corrida_de(s.scan_id, 'ct_logs')
        self.assertEqual((run['status'], run['attempt'], run['next_retry_at'], run['error']), ('failed', 0, None, 'sin cupo'))
        self.assertEqual((run['raw_payload']['consultas'], run['raw_payload']['avisos']), (0, [texto]))  # ct_logs guarda raw_payload
        fuente = resumen['sources'][1]
        self.assertEqual((fuente['source'], fuente['status'], fuente['error']), ('ct_logs', 'failed', 'sin cupo'))
        self.assertEqual((resumen['status'], resumen['stats']['sources_failed']), ('partial', 1))  # `ejemplo` sí respondió
        self.assertEqual(self.cupo('ct_logs')[1], usadas)  # la reserva que no cupo no dejó nada

    def test_3n2_si_el_cupo_se_acaba_entre_reintentos_la_fuente_queda_fallida(self):
        # Programado: uno a mano no reintenta ct_logs si ya gastó consultas (RC-297, cirdan/planes.py)
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME), trigger='scheduled')
        limite, usadas, _ = self.cupo('ct_logs')
        self.assertIsNotNone(limite)
        if limite - usadas < 0:  # el ajuste registra lo gastado de más: lo usado hoy puede pasar del límite
            self.skipTest('ct_logs ya gastó más que su límite hoy en esta base: no hay reserva que quepa justo')
        llamadas, esperas = [], []

        def fallar():
            llamadas.append(True)
            return FALLA
        # la primera reserva cabe justo y la consulta que gasta el primer intento deja sin lugar a la segunda
        with mock.patch.object(crtsh, 'MAX_CONSULTAS', limite - usadas):
            resumen = self.en_vivo(s, [fallar], esperas.append, fuentes=('ct_logs',))
        self.assertEqual(llamadas, [True])
        self.assertEqual(sum(esperas), 60)  # solo la espera del primer reintento
        run = self.corrida_de(s.scan_id, 'ct_logs')
        self.assertEqual((run['status'], run['attempt'], run['next_retry_at']), ('failed', 1, None))
        self.assertEqual(run['raw_payload']['avisos'], ['Intento 1: no respondió', orquestador.SIN_CUPO % 'ct_logs'])
        self.assertEqual(resumen['status'], 'failed')  # su única fuente falló
        self.assertEqual(self.cupo('ct_logs')[1], usadas + FALLA.consultas)  # lo gastado de más se registra igual

    def test_3o_la_reserva_y_el_ajuste_dejan_en_daily_used_lo_que_se_gasto(self):
        # Programado: uno a mano no reintenta ct_logs si ya gastó consultas (RC-297, cirdan/planes.py)
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME), trigger='scheduled')
        reservadas = crtsh.MAX_CONSULTAS
        _, usadas = self.exige_cupo('ct_logs', 2 + reservadas)  # 2 intentos de 1 consulta y la reserva del tercero
        durante = []

        def mientras(r):
            def corrida():  # mientras corre, ya está reservado el máximo de la corrida
                durante.append(self.cupo('ct_logs')[1])
                return r
            return corrida
        resumen = self.en_vivo(s, [mientras(FALLA), mientras(FALLA), mientras(BIEN)], lambda segundos: None,
                               fuentes=('ct_logs',))
        self.assertEqual(resumen['sources'][0]['status'], 'succeeded')
        self.assertEqual(durante, [usadas + reservadas, usadas + 1 + reservadas, usadas + 2 + reservadas])
        self.assertEqual(self.cupo('ct_logs')[1], usadas + 3)  # 1 consulta por intento
        self.assertTrue(self.uno('SELECT daily_used_on = %s AS hoy FROM data_sources WHERE code = %%s' % HOY_UTC,
                                 'ct_logs')['hoy'])

    def test_3p_reproducir_no_reserva_ni_gasta_cupo(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        # con mocks y no relecturas de daily_used: otro escaneo en la misma base lo puede mover mientras tanto
        with mock.patch.object(orquestador, '_reservar', side_effect=AssertionError('reservó al reproducir')) as reservar, \
                mock.patch.object(orquestador, '_ajustar', side_effect=AssertionError('ajustó al reproducir')) as ajustar:
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ejemplo', 'ct_logs'], modo='reproducir',
                                         conn=self.conn)
        self.assertEqual(resumen['status'], 'partial')  # crt.sh no tiene grabación de acme-demo.mx
        self.assertEqual((reservar.call_count, ajustar.call_count), (0, 0))

    def test_3p2_un_dominio_fuera_de_dominios_en_vivo_pasa_a_reproducir_y_no_gasta_cupo(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: False), \
                mock.patch.object(orquestador, '_reservar', side_effect=AssertionError('reservó al reproducir')) as reservar, \
                mock.patch.object(orquestador, '_ajustar', side_effect=AssertionError('ajustó al reproducir')) as ajustar:
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], conn=self.conn)
        self.assertEqual(resumen['status'], 'failed')  # pasó a reproducir y crt.sh no tiene grabación de acme-demo.mx
        self.assertEqual((reservar.call_count, ajustar.call_count), (0, 0))

    def test_3q_sin_limite_en_daily_limit_no_se_limita(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        limite, usadas, _ = self.cupo('ejemplo')
        self.assertIsNone(limite, '`ejemplo` no tiene límite diario en las semillas')
        with mock.patch.object(ejemplo, 'MAX_CONSULTAS', 1000000):  # una reserva enorme también cabe
            resumen = self.en_vivo(s, [BIEN], lambda segundos: None)
        self.assertEqual(resumen['sources'][0]['status'], 'succeeded')
        self.assertEqual(self.cupo('ejemplo')[1], usadas + BIEN.consultas)

    def test_3r_el_cupo_de_un_dia_viejo_se_reinicia(self):
        """Como postgres deja ct_logs lleno ayer. Después corre como cirdan_app en la misma transacción, que se deshace."""
        # Deshace la carta de setUp: desde la 037 (RC-272) dos cartas sin confirmar del mismo dominio en dos conexiones
        # se esperan una a otra (candado del dominio y la revocación de la anterior), y esta prueba quedaría colgada.
        self.tx.__exit__(None, None, None)
        self.tx = self.conn.transaction(force_rollback=True)
        self.tx.__enter__()
        pg = conexion_postgres()
        tx = pg.transaction(force_rollback=True)
        tx.__enter__()
        try:
            ayer = pg.execute('SELECT %s - 1 AS d' % HOY_UTC).fetchone()['d']
            pg.execute("UPDATE data_sources SET daily_used = coalesce(daily_limit, 1000), daily_used_on = %s "
                       "WHERE code = 'ct_logs'", (ayer,))
            pg.execute('SET LOCAL ROLE cirdan_app')  # desde aquí, con los permisos de la API
            pg.execute("SELECT set_config('app.current_org', %s, true)", (ACME,))
            renovar_carta(pg)  # la de setUp ya se deshizo
            s = self.solicitar('acme-demo.mx', responde(TXT_ACME), conn=pg)
            resumen = self.en_vivo(s, [BIEN], lambda segundos: None, fuentes=('ct_logs',), conn=pg)
            self.assertEqual(resumen['sources'][0]['status'], 'succeeded')  # lo de ayer no cuenta hoy
            fila = pg.execute('SELECT daily_used, daily_used_on = %s AS hoy FROM data_sources WHERE code = %%s' % HOY_UTC,
                              ('ct_logs',)).fetchone()
            self.assertEqual((fila['daily_used'], fila['hoy']), (BIEN.consultas, True))
            # un ajuste de ayer que llega tarde no toca el día nuevo
            pg.execute('SELECT public.adjust_source_quota(%s, %s, %s)', ('ct_logs', ayer, 50))
            self.assertEqual(self.cupo('ct_logs', pg)[1], BIEN.consultas)
        finally:
            tx.__exit__(None, None, None)
            pg.close()

    def test_3r2_el_dia_del_cupo_nunca_retrocede(self):
        """Una transacción que empezó antes de medianoche UTC ve hoy = ayer: si la fila ya está en el día nuevo, suma ahí."""
        pg = conexion_postgres()
        tx = pg.transaction(force_rollback=True)
        tx.__enter__()
        try:
            manana = pg.execute('SELECT %s + 1 AS d' % HOY_UTC).fetchone()['d']
            pg.execute("UPDATE data_sources SET daily_limit = 100, daily_used = 7, daily_used_on = %s "
                       "WHERE code = 'ct_logs'", (manana,))
            pg.execute('SET LOCAL ROLE cirdan_app')
            dia = pg.execute('SELECT public.reserve_source_quota(%s, %s) AS d', ('ct_logs', 3)).fetchone()['d']
            self.assertEqual(dia, manana)  # no vuelve a hoy ni parte de 0
            self.assertEqual(self.cupo('ct_logs', pg)[1:], (10, manana))
            pg.execute('SELECT public.adjust_source_quota(%s, %s, %s)', ('ct_logs', dia, -2))
            self.assertEqual(self.cupo('ct_logs', pg)[1], 8)
        finally:
            tx.__exit__(None, None, None)
            pg.close()

    def test_3s_las_funciones_del_cupo_rechazan_consultas_negativas_o_nulas(self):
        for n in (-1, None):
            with self.subTest(consultas=n), self.assertRaises(psycopg.Error), self.conn.transaction():
                self.conn.execute('SELECT public.reserve_source_quota(%s, %s::integer)', ('ct_logs', n))
        with self.subTest(ajuste=None), self.assertRaises(psycopg.Error), self.conn.transaction():
            # con NULL, GREATEST(daily_used + NULL, 0) daría 0 y borraría lo usado del día
            self.conn.execute('SELECT public.adjust_source_quota(%%s, %s, NULL::integer)' % HOY_UTC, ('ct_logs',))
        self.assertIsNone(self.uno('SELECT public.reserve_source_quota(%s, %s) AS dia', 'no_existe', 1)['dia'])

    def test_3t_cirdan_app_no_puede_cambiar_el_cupo_directo(self):
        for columna in ('daily_used', 'daily_used_on', 'daily_limit'):
            with self.subTest(columna=columna), self.assertRaises(psycopg.errors.InsufficientPrivilege), \
                    self.conn.transaction():
                self.conn.execute("UPDATE data_sources SET %s = NULL WHERE code = 'ct_logs'" % columna)

    # --------------------------------------------------------------------- rechaza

    def test_4_rechaza_sin_autorizacion_y_ni_consulta_el_dns(self):
        dns = responde('cirdan-verification=8f3c2a91e7b4')
        s = self.solicitar('partner-example.com', dns)
        self.assertFalse(s.aceptada)
        self.assertEqual(s.motivos, ['authorization_missing'])
        self.assertEqual(dns.llamadas, [])
        self.assertIsNone(self.uno("SELECT 1 FROM scans s JOIN domains d ON d.id = s.domain_id WHERE d.fqdn = 'partner-example.com'"))

    def test_5_rechaza_con_la_autorizacion_vencida(self):
        s = self.solicitar('old-example.net', responde('cirdan-verification=3d7f9b1e5c82'))
        self.assertFalse(s.aceptada)
        self.assertIn('authorization_expired', s.motivos)

    def test_5b_si_el_trigger_rechaza_el_motivo_sale_de_la_base_y_no_del_texto_del_error(self):
        """Segundo candado: la carta se revoca entre la revisión y la fila de scans, y el trigger la rechaza."""
        consulta = ConsultaTxt((TXT_ACME,))

        def revoca_y_responde(fqdn):
            # Todas las no revocadas (la de la semilla y la que renovó setUp, vigentes o no): así se revoca la que
            # eligió solicitar(), sea cual sea
            self.conn.execute("UPDATE domain_authorizations a SET revoked_at = now() FROM domains d "
                              "WHERE d.id = a.domain_id AND d.fqdn = 'acme-demo.mx' AND a.revoked_at IS NULL")
            return consulta
        s = self.solicitar('acme-demo.mx', revoca_y_responde)
        self.assertEqual((s.aceptada, s.motivos), (False, ['authorization_revoked']))  # antes salía authorization_expired

    def test_6_rechaza_si_el_txt_no_coincide_y_guarda_la_evidencia(self):
        s = self.solicitar('acme-demo.mx', responde('cirdan-verification=otro-token'))
        self.assertEqual((s.aceptada, s.motivos, s.txt), (False, ['txt_not_verified'], 'mismatch'))
        self.assertIn('no coincide', s.detalle)
        evidencia = self.uno("SELECT result FROM dns_txt_verifications WHERE domain_id = %s AND check_reason = 'pre_scan' "
                             "ORDER BY created_at DESC LIMIT 1", s.domain_id)
        self.assertEqual(evidencia['result'], 'mismatch')
        self.assertIsNone(self.uno("SELECT 1 FROM scans WHERE domain_id = %s AND status = 'running'", s.domain_id))

    def test_7_rechaza_si_no_hay_txt_o_el_dns_no_responde(self):
        sin_txt = self.solicitar('acme-demo.mx', DnsSimulado(ConsultaTxt(None)))
        self.assertEqual((sin_txt.aceptada, sin_txt.txt), (False, 'missing'))
        sin_dns = self.solicitar('acme-demo.mx', DnsSimulado(ConsultaTxt(None, error='Timeout')))
        self.assertEqual((sin_dns.aceptada, sin_dns.txt), (False, 'dns_error'))

    def test_7b_la_evidencia_guarda_el_resolvedor_que_dio_el_resultado(self):
        """#119, RC-236: un match por DNS sobre HTTPS queda con resolver_ip 1.0.0.1, y uno por el 53 con 1.1.1.1."""
        for resolvedor in ('1.0.0.1', '1.1.1.1'):
            with self.subTest(resolvedor=resolvedor):
                s = self.solicitar('acme-demo.mx', DnsSimulado(ConsultaTxt((TXT_ACME,), resolvedor)))
                self.assertTrue(s.aceptada, s.detalle)
                try:
                    evidencia = self.uno('SELECT host(v.resolver_ip) AS ip, v.result FROM scans s JOIN '
                                         'dns_txt_verifications v ON v.id = s.txt_verification_id WHERE s.id = %s',
                                         s.scan_id)
                    self.assertEqual((evidencia['ip'], evidencia['result']), (resolvedor, 'match'))
                finally:   # el siguiente subTest no choca con este escaneo aunque aquí falle algo
                    self.conn.execute("UPDATE scans SET status = 'completed', finished_at = now() WHERE id = %s",
                                      (s.scan_id,))

    def test_8_no_consulta_en_vivo_un_dominio_de_la_demo(self):
        s = orquestador.solicitar(ACME, 'acme-demo.mx', conn=self.conn)  # sin DNS simulado = consulta real
        self.assertEqual((s.aceptada, s.motivos), (False, ['live_scan_not_allowed']))

    def test_9_no_permite_dos_escaneos_a_la_vez_del_mismo_dominio(self):
        self.assertTrue(self.solicitar('acme-demo.mx', responde(TXT_ACME)).aceptada)
        segunda = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertEqual((segunda.aceptada, segunda.motivos), (False, ['scan_in_progress']))

    def test_9b_un_escaneo_sin_marca_de_vida_se_da_por_caido_y_deja_pedir_otro(self):
        primero = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        fuente = self.uno("SELECT id::text FROM data_sources WHERE code = 'ejemplo'")['id']
        self.conn.execute("INSERT INTO scan_source_runs (organization_id, scan_id, source_id, status, attempt, next_retry_at) "
                          "VALUES (%s, %s, %s, 'retrying', 1, now())", (ACME, primero.scan_id, fuente))
        # la API se cortó a mitad: el escaneo quedó en running y nadie marcó que siguiera vivo
        self.conn.execute("UPDATE scans SET updated_at = now() - interval '31 minutes' WHERE id = %s", (primero.scan_id,))
        segundo = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertTrue(segundo.aceptada, segundo.motivos)
        viejo = self.uno('SELECT status, finished_at IS NOT NULL AS cerrado, stats FROM scans WHERE id = %s', primero.scan_id)
        self.assertEqual((viejo['status'], viejo['cerrado'], viejo['stats']['error']), ('failed', True, orquestador.ERROR_ABANDONO))
        run = self.corrida(primero.scan_id)
        self.assertEqual((run['status'], run['next_retry_at'], run['error']), ('failed', None, orquestador.ERROR_ABANDONO))
        self.assertTrue(self.uno("SELECT 1 FROM audit_log WHERE entity_id = %s AND action = 'scan.abandoned'", primero.scan_id))

    def test_9c_con_marca_de_vida_reciente_sigue_en_curso(self):
        primero = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.conn.execute("UPDATE scans SET updated_at = now() - interval '29 minutes' WHERE id = %s", (primero.scan_id,))
        segundo = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.assertEqual((segundo.aceptada, segundo.motivos), (False, ['scan_in_progress']))
        self.assertEqual(self.uno('SELECT status FROM scans WHERE id = %s', primero.scan_id)['status'], 'running')

    def test_9d_marcar_fallido_cierra_las_fuentes_aunque_el_escaneo_ya_no_corra(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        fuente = self.uno("SELECT id::text FROM data_sources WHERE code = 'ejemplo'")['id']
        self.conn.execute("INSERT INTO scan_source_runs (organization_id, scan_id, source_id, status, attempt, next_retry_at) "
                          "VALUES (%s, %s, %s, 'retrying', 1, now())", (ACME, s.scan_id, fuente))
        self.conn.execute("UPDATE scans SET status = 'failed' WHERE id = %s", (s.scan_id,))  # lo dieron por caído antes
        with mock.patch.object(orquestador, 'transaction', lambda org: contextlib.nullcontext(self.conn)):
            orquestador.marcar_fallido(ACME, s.scan_id, KeyboardInterrupt())  # Ctrl+C no trae texto
        run = self.corrida(s.scan_id)
        self.assertEqual((run['status'], run['next_retry_at'], run['error']), ('failed', None, 'error interno'))  # RC-300

    def test_9e_marcar_fallido_con_ctrl_c_deja_el_motivo_en_el_escaneo(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        with mock.patch.object(orquestador, 'transaction', lambda org: contextlib.nullcontext(self.conn)):
            orquestador.marcar_fallido(ACME, s.scan_id, KeyboardInterrupt())
        scan = self.uno('SELECT status, stats FROM scans WHERE id = %s', s.scan_id)
        self.assertEqual((scan['status'], scan['stats']['error']), ('failed', 'error interno'))  # RC-300: el texto, al log

    def test_9f_un_error_de_la_base_no_se_guarda_y_va_al_log_con_el_id(self):
        """RC-300: el texto de una excepción de psycopg (tabla, restricción y valores) no queda en scan_source_runs.error,
        ni en los avisos de los intentos ni en el resumen. Queda 'error interno' y el texto va al log con el escaneo."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        texto = ('UniqueViolation: duplicate key value violates unique constraint "assets_organization_id_kind_value_key"'
                 '\nDETAIL:  Key (organization_id, kind, value)=(%s, subdomain, secreto.acme-demo.mx) already exists.' % ACME)
        roto = SimpleNamespace(**dict(vars(FALLA), error=texto))
        with self.assertLogs('cirdan.orquestador', 'WARNING') as logs:
            resumen = self.en_vivo(s, [roto] * (contrato.MAX_INTENTO + 1), lambda segundos: None)
        run = self.corrida_de(s.scan_id, 'ejemplo')
        self.assertEqual((run['status'], run['error']), ('failed', 'error interno'))
        self.assertEqual(resumen['sources'][0]['error'], 'error interno')
        self.assertNotIn('secreto', repr((run, resumen)))
        self.assertTrue(all(aviso.endswith('error interno') for aviso in run['raw_payload']['avisos']))
        self.assertTrue(any(s.scan_id in linea and 'secreto.acme-demo.mx' in linea for linea in logs.output))

    def test_10_un_dominio_de_otra_empresa_no_existe_para_mi(self):
        s = self.solicitar('olmardo.com', responde('cirdan-verification=ab439d2b39a7'))
        self.assertEqual((s.aceptada, s.motivos), (False, ['domain_not_found']))

    # ---------------------------------------------------------------- línea de comandos

    def test_11_la_linea_de_comandos_muestra_el_aviso_de_cert_spotter(self):
        """Si crt.sh responde y Cert Spotter no, ct_logs queda correcto y sin error: el aviso solo se ve en la
        terminal. crt.sh y Cert Spotter son simulados, así que nada sale a la red."""
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        self.exige_cupo('ct_logs', crtsh.MAX_CONSULTAS)  # en vivo, ct_logs reserva su máximo antes de correr
        t = RespaldoSimulado(crtsh={'%.acme-demo.mx': SUBDOMINIOS}, limite_en=0)  # 429 en la primera página
        with tempfile.TemporaryDirectory() as d, mock.patch.object(crtsh, 'CARPETA_GRABADAS', Path(d)), \
                mock.patch.object(crtsh, '_descargar', t), mock.patch.object(crtsh.time, 'sleep', lambda s: None), \
                mock.patch.object(orquestador, 'en_vivo_permitido', lambda fqdn: True):
            resumen = orquestador.correr(ACME, s.scan_id, 'acme-demo.mx', fuentes=['ct_logs'], ahora=AHORA,
                                         conn=self.conn)
        ct_logs = resumen['sources'][0]
        self.assertEqual((ct_logs['status'], ct_logs['error'], ct_logs['avisos_omitidos']), ('succeeded', None, 0))

        def terminal(resumen):
            salida = io.StringIO()
            with mock.patch.object(cli, 'solicitar', lambda *a, **k: s), \
                    mock.patch.object(cli, 'correr', lambda *a, **k: resumen), contextlib.redirect_stdout(salida):
                self.assertEqual(cli.main(['acme-demo.mx', '--org', 'ACME']), 0)
            return salida.getvalue().splitlines()
        lineas = terminal(resumen)
        avisos = [linea for linea in lineas if linea.startswith('    aviso: ')]
        self.assertEqual(len(avisos), 1, lineas)
        self.assertTrue(avisos[0].endswith(certspotter.SIN_COMPLEMENTO), avisos[0])
        # La corrida guarda solo 10 avisos: la terminal dice cuántos más hubo
        muchos = dict(resumen, sources=[dict(ct_logs, avisos=['aviso %d' % i for i in range(10)], avisos_omitidos=3)])
        self.assertIn('    y 3 avisos más', terminal(muchos))

    def test_11b_con_ctrl_c_la_linea_de_comandos_cierra_el_escaneo(self):
        s = self.solicitar('acme-demo.mx', responde(TXT_ACME))
        cerrados = []

        def interrumpir(*a, **k):
            raise KeyboardInterrupt
        with mock.patch.object(cli, 'solicitar', lambda *a, **k: s), mock.patch.object(cli, 'correr', interrumpir), \
                mock.patch.object(cli, 'marcar_fallido', lambda org, scan_id, e: cerrados.append((scan_id, type(e)))), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                cli.main(['acme-demo.mx', '--org', 'ACME'])
        self.assertEqual(cerrados, [(s.scan_id, KeyboardInterrupt)])


class TurnoHost(unittest.TestCase):
    """Una petición a la vez por host entre escaneos (comentario 10281.2 de RC-46): el candado de PostgreSQL de
    orquestador._turno_host, con la base real. Cada prueba usa hosts propios, así no choca con otro escaneo ni con otra
    prueba. Nada sale a la red: los sitios los simula `visitar`."""

    def setUp(self):
        from cirdan.recolectores import turno, visita
        self.turno, self.visita = turno, visita
        self.host = 'turno-%s.acme-demo.mx' % uuid.uuid4().hex[:12]

    def sostener(self, host, dentro, soltar, espera=5):
        """Un hilo con el turno de `host` hasta que `soltar` se active. `dentro` se activa al tenerlo."""
        def correr():
            with orquestador._turno_host(host, espera):
                dentro.set()
                soltar.wait(10)
        hilo = threading.Thread(target=correr, daemon=True)
        hilo.start()
        self.assertTrue(dentro.wait(10), 'el primer hilo no tomó el turno')
        return hilo

    def test_1_el_mismo_host_espera_a_que_termine_la_otra_peticion(self):
        dentro, soltar, eventos = threading.Event(), threading.Event(), []
        hilo = self.sostener(self.host, dentro, soltar)

        def segundo():
            with orquestador._turno_host(self.host, 10):
                eventos.append('segundo dentro')
        otro = threading.Thread(target=segundo, daemon=True)
        otro.start()
        otro.join(1.0)
        self.assertEqual(eventos, [], 'entró al host mientras el otro escaneo tenía su petición abierta')
        eventos.append('primero suelta')
        soltar.set()
        otro.join(10)
        hilo.join(10)
        self.assertEqual(eventos, ['primero suelta', 'segundo dentro'])

    def test_2_otro_host_no_espera(self):
        dentro, soltar = threading.Event(), threading.Event()
        hilo = self.sostener(self.host, dentro, soltar)
        try:
            inicio = time.monotonic()
            with orquestador._turno_host('otro-' + self.host, 5):
                self.assertLess(time.monotonic() - inicio, 3)
        finally:
            soltar.set()
            hilo.join(10)

    def test_3_si_la_espera_no_alcanza_lanza_sin_turno_y_no_entra(self):
        dentro, soltar = threading.Event(), threading.Event()
        hilo = self.sostener(self.host, dentro, soltar)
        try:
            inicio = time.monotonic()
            with self.assertRaises(self.turno.SinTurno) as error:
                with orquestador._turno_host(self.host, 0.3):
                    self.fail('entró sin turno')
            self.assertLess(time.monotonic() - inicio, 5)
            self.assertIn(self.host, str(error.exception))
            with self.assertRaises(self.turno.SinTurno):
                with orquestador._turno_host(self.host, 0):
                    self.fail('entró sin tiempo para esperar')
        finally:
            soltar.set()
            hilo.join(10)

    def test_4_una_peticion_que_lanza_suelta_el_turno(self):
        with self.assertRaises(RuntimeError):
            with orquestador._turno_host(self.host, 5):
                raise RuntimeError('la petición falló')
        inicio = time.monotonic()
        with orquestador._turno_host(self.host, 5):
            self.assertLess(time.monotonic() - inicio, 3)

    def test_5_sin_base_no_sale_la_peticion_y_no_es_falta_de_tiempo(self):
        # Una base que no conecta no corta la corrida como si se acabara el tiempo: SinBase deja la fuente en 'failed'.
        self.assertFalse(issubclass(self.turno.SinBase, shodan.SinTiempo))
        malo = make_conninfo(DSN, port='1')
        with mock.patch.object(orquestador.db, 'DSN', malo), self.assertRaises(self.turno.SinBase) as error:
            with orquestador._turno_host(self.host, 3):
                self.fail('entró sin poder tomar el candado')
        self.assertIn(self.host, str(error.exception))

    def test_6_el_candado_va_en_vivo_y_al_grabar(self):
        self.assertIs(orquestador._candado_de('vivo', None), orquestador._turno_host)
        self.assertIs(orquestador._candado_de('grabar', None), orquestador._turno_host)
        self.assertIsNone(orquestador._candado_de('reproducir', None))
        self.assertIsNone(orquestador._candado_de('vivo', object()))

    def test_7_dos_escaneos_que_piden_el_mismo_host_no_se_enciman(self):
        # Dos hilos como dos escaneos (de olmardo.com y de tienda.olmardo.com, por ejemplo), cada uno con su cliente y
        # el candado real, piden las mismas páginas. Nunca hay dos peticiones abiertas al mismo host, y cada escaneo
        # hizo todas las suyas: si uno se cae (SinTurno, SinBase), el máximo de 1 no probaría que se turnan.
        abiertas, maximo, pedidas, errores, candado = {}, {}, {}, [], threading.Lock()

        def visitar(url, timeout):
            host = urlsplit(url).hostname
            with candado:
                abiertas[host] = abiertas.get(host, 0) + 1
                maximo[host] = max(maximo.get(host, 0), abiertas[host])
            time.sleep(0.2)
            with candado:
                abiertas[host] -= 1
            return {'rechazada': True}

        def escaneo(n, hosts):
            try:
                cliente = self.visita.ClienteWeb(modo='vivo', carpeta=self.visita.carpeta_de('acme-demo.mx'),
                                                 visitar=visitar, dormir=lambda s: None)
                with self.turno.con_candado(orquestador._candado_de('vivo', None)):
                    for host in hosts:
                        cliente.sitio('https://%s/' % host)
                pedidas[n] = cliente.pedidas
            except BaseException as e:   # un hilo que lanza no lo ve unittest: se revisa abajo
                errores.append((n, repr(e)))

        compartidos = ['a-' + self.host, 'b-' + self.host, 'c-' + self.host]
        hilos = [threading.Thread(target=escaneo, args=(n, compartidos), daemon=True) for n in range(2)]
        hilos.append(threading.Thread(target=escaneo, args=(2, ['solo-' + self.host]), daemon=True))
        for hilo in hilos:
            hilo.start()
        for hilo in hilos:
            hilo.join(30)
        self.assertFalse([h for h in hilos if h.is_alive()], 'un escaneo no terminó en 30 s')
        self.assertEqual(errores, [])
        self.assertEqual(pedidas, {0: 3, 1: 3, 2: 1})
        self.assertEqual({h: maximo.get(h) for h in compartidos}, {h: 1 for h in compartidos})
        self.assertEqual(maximo.get('solo-' + self.host), 1)

    def test_8_el_connect_cuenta_en_la_espera_y_la_conexion_lleva_keepalives(self):
        real, vistos = psycopg.connect, []

        def lento(*a, **k):
            vistos.append(k)
            time.sleep(0.5)
            return real(*a, **k)
        with mock.patch.object(orquestador.psycopg, 'connect', lento):
            with self.assertRaises(self.turno.SinTurno) as error:
                with orquestador._turno_host(self.host, 0.3):   # el connect se comió la espera
                    self.fail('entró sin tiempo para esperar el turno')
            self.assertIn('no quedó tiempo', str(error.exception))
            inicio = time.monotonic()
            with orquestador._turno_host(self.host, 5):
                self.assertLess(time.monotonic() - inicio, 3)
        self.assertEqual(len(vistos), 2)
        for k in vistos:
            self.assertEqual({n: k[n] for n in ('keepalives', 'keepalives_idle', 'tcp_user_timeout')},
                             {'keepalives': 1, 'keepalives_idle': 5, 'tcp_user_timeout': 10000})
            self.assertIn('-c tcp_keepalives_idle=5', k['options'])
        # El servidor acepta los keepalives de la sesión (son de usuario): así suelta el candado si el cliente se cae.
        with psycopg.connect(DSN, **orquestador.RED_TURNO) as conn:
            self.assertEqual(conn.execute('SHOW tcp_user_timeout').fetchone()[0], '10000')   # SHOW da los ms sin unidad
            self.assertEqual(conn.execute('SHOW tcp_keepalives_idle').fetchone()[0], '5')


if __name__ == '__main__':
    unittest.main(verbosity=2)
