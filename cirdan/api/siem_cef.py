"""Integración con el SIEM por CEF sobre syslog TLS (#88, RC-124): el Admin da el host, el puerto y, si su SIEM usa una
CA propia, el certificado de esa CA en PEM.

Pide un plan con API y SIEM (plans.api_and_siem), como las llaves de API. Una empresa tiene a lo más una integración
CEF: guardar otra la reemplaza. Las alertas que ya están en cola siguen en `deliveries` y salen al destino nuevo.
La CA es pública (es un certificado), pero la API solo dice si hay una, sin devolverla.
"""
import uuid

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
from psycopg.types.json import Jsonb

from cirdan.alertas import cef
from cirdan.auth.deps import Session, client_ip, require_roles
from cirdan.db import audit, transaction

router = APIRouter(prefix='/api/v1/integrations/siem', tags=['integraciones'])
admin = require_roles('admin')

SIN_INTEGRACION = 'Tu empresa todavía no conecta un SIEM por CEF.'
SIN_PLAN = 'Tu plan no incluye la salida a SIEM. Está en Business y Enterprise.'

ACTUAL_SQL = '''
SELECT i.id::text, i.endpoint AS host, (i.config->>'puerto')::int AS port, (i.config ? 'ca_pem') AS custom_ca,
       i.enabled, i.updated_at,
       (SELECT jsonb_build_object('status', d.status, 'attempt', d.attempt, 'latency_ms', d.latency_ms,
                                  'delivered_at', d.delivered_at, 'last_error', d.last_error)
          FROM deliveries d WHERE d.integration_id = i.id ORDER BY d.created_at DESC LIMIT 1) AS last_delivery
  FROM integrations i
 WHERE i.kind = 'siem_cef'
 ORDER BY i.created_at LIMIT 1
'''


def _vista(fila):
    if not fila:
        return {'configured': False, 'enabled': False, 'host': None, 'port': None, 'custom_ca': False,
                'last_delivery': None}
    return {'configured': True, 'enabled': fila['enabled'], 'host': fila['host'], 'port': fila['port'],
            'custom_ca': fila['custom_ca'], 'updated_at': fila['updated_at'], 'last_delivery': fila['last_delivery']}


def _con_plan(conn):
    plan = conn.execute('SELECT p.api_and_siem FROM organizations o JOIN plans p ON p.id = o.plan_id').fetchone()
    if not plan or not plan['api_and_siem']:
        raise HTTPException(403, SIN_PLAN)


@router.get('', summary='La integración CEF de la empresa (solo Admin)')
def get_siem(session: Session = Depends(admin)):
    with transaction(session.org_id) as conn:
        return _vista(conn.execute(ACTUAL_SQL).fetchone())


@router.put('', summary='Conecta o cambia el SIEM que recibe las alertas por CEF sobre syslog TLS (solo Admin)')
def put_siem(request: Request, payload: dict[str, object] = Body(...), session: Session = Depends(admin)):
    desconocidos = set(payload) - {'host', 'port', 'ca_pem', 'enabled'}
    if desconocidos:
        raise HTTPException(422, 'Campos desconocidos: %s' % ', '.join(sorted(desconocidos)))
    encendida = payload.get('enabled', True)
    if not isinstance(encendida, bool):
        raise HTTPException(422, 'enabled debe ser true o false.')
    try:
        host = cef.validar_host(payload.get('host'))
        puerto = cef.validar_puerto(payload.get('port'))
        ca = cef.validar_ca(payload.get('ca_pem'))
    except cef.DestinoInvalido as error:
        raise HTTPException(422, str(error)) from error
    ajustes = {'puerto': puerto, **({'ca_pem': ca} if ca else {})}
    with transaction(session.org_id) as conn:
        _con_plan(conn)
        actual = conn.execute(ACTUAL_SQL).fetchone()
        integracion = actual['id'] if actual else str(uuid.uuid4())
        if actual:
            conn.execute('UPDATE integrations SET endpoint = %s, config = %s, enabled = %s, updated_at = now() '
                         'WHERE id = %s', (host, Jsonb(ajustes), encendida, integracion))
        else:
            conn.execute("INSERT INTO integrations (id, organization_id, kind, name, endpoint, config, enabled) "
                         "VALUES (%s, %s, 'siem_cef', 'SIEM (CEF)', %s, %s, %s)",
                         (integracion, session.org_id, host, Jsonb(ajustes), encendida))
        audit(conn, session.org_id, 'integration.siem_set', session.audit_user_id, client_ip(request), None, None,
              {'integration_id': integracion, 'host': host, 'port': puerto, 'custom_ca': bool(ca),
               'enabled': encendida, 'replaced': bool(actual)}, platform=session.audit_platform)
        return _vista(conn.execute(ACTUAL_SQL).fetchone())


@router.delete('', status_code=204, summary='Desconecta el SIEM (solo Admin)')
def delete_siem(request: Request, session: Session = Depends(admin)):
    with transaction(session.org_id) as conn:
        actual = conn.execute(ACTUAL_SQL).fetchone()
        if not actual:
            raise HTTPException(404, SIN_INTEGRACION)
        conn.execute("UPDATE integrations SET enabled = false, updated_at = now() WHERE id = %s", (actual['id'],))
        audit(conn, session.org_id, 'integration.siem_removed', session.audit_user_id, client_ip(request), None, None,
              {'integration_id': actual['id'], 'host': actual['host']}, platform=session.audit_platform)
    return Response(status_code=204)


@router.post('/test', summary='Manda un evento CEF de prueba al SIEM (solo Admin)')
def test_siem(session: Session = Depends(admin)):
    with transaction(session.org_id) as conn:
        fila = conn.execute("SELECT endpoint, config FROM integrations WHERE kind = 'siem_cef' AND enabled "
                            "ORDER BY created_at LIMIT 1").fetchone()
    if not fila:
        raise HTTPException(404, SIN_INTEGRACION)
    ajustes = fila['config'] or {}
    try:
        cef.enviar(fila['endpoint'], int(ajustes.get('puerto') or cef.PUERTO),
                   [cef.syslog(cef.evento('test', {}), 'test')], ajustes.get('ca_pem'))
    except OSError as error:
        return {'delivered': False, 'error': cef.describir_error(error)}
    return {'delivered': True}
