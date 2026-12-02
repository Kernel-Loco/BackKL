"""Restablece la contraseña olvidada de una cuenta del portal (#199, RC-317). Comando del operador.

La recuperación por correo (RC-335) no le sirve a una cuenta cuyo dominio no recibe correo, como las de olmardo.com,
que no tiene MX. Para esas, quien administra la VM da una contraseña temporal. Corre dentro del contenedor de la API,
como cirdan_app y con el RLS de la empresa, con los dos ids que postgres saca del correo (como restablecer_mfa.py):

    docker exec cirdan-pg16 psql -U postgres -d cirdan -Atc \
      "SELECT organization_id, id FROM users WHERE email = '<correo>'"
    docker compose exec -T api python -m cirdan.auth.restablecer_contrasena <empresa> <usuario> --motivo "..."

En una transacción, con la fila bloqueada: guarda la huella argon2id cifrada de una contraseña temporal al azar, borra
las passkeys de la cuenta (como /password y la recuperación por correo, RC-331) y deja `auth.password_reset` en la
bitácora con el motivo, actor 'system' y sin la contraseña. Antes del commit cierra todas las sesiones abiertas de la
cuenta: si Valkey no responde, la contraseña no cambia. Después borra los fallos de login y de cambio de contraseña,
para que la temporal entre aunque la cuenta estuviera bloqueada.

La temporal sale una sola vez en la terminal y no va al log ni a la base. No obliga a cambiarla al entrar (decisión 2b
del 16 nov, comentario 10471): se le pide por escrito a la persona que la cambie en su perfil. El TOTP no se toca: el
siguiente inicio de sesión lo pide. No restablece una cuenta cancelada (RC-258), desactivada o de demo apagada, ni una
de una empresa que no esté en trial o active, como la recuperación por correo.
"""
import argparse
import logging
import secrets
import sys
import uuid

from cirdan.auth import passwords
from cirdan.db import audit, transaction

log = logging.getLogger('cirdan.auth.restablecer_contrasena')

# Sin letras ni números que se confundan al dictarla o copiarla a mano (0/O, 1/l/I).
ALFABETO = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
LARGO = 20   # unos 116 bits; MIN_LENGTH es 12


class Error(Exception):
    """El comando no se puede hacer. El mensaje es para la terminal del operador."""


def _uuid(valor, que):
    try:
        return str(uuid.UUID(valor))
    except (ValueError, TypeError, AttributeError):
        raise Error('%s no es un id válido.' % que) from None


def _motivo(motivo):
    # Un salto de línea o un tabulador cuenta como espacio: no pega las palabras.
    limpio = ' '.join(''.join(c if c.isprintable() else ' ' for c in (motivo or '')).split())
    if not 3 <= len(limpio) <= 300:
        raise Error('El motivo debe tener entre 3 y 300 caracteres.')
    return limpio


def temporal():
    """Una contraseña temporal al azar que pasa la revisión local (largo y lista de comunes)."""
    while True:
        clave = ''.join(secrets.choice(ALFABETO) for _ in range(LARGO))
        if passwords.MIN_LENGTH <= len(clave) <= passwords.MAX_LENGTH and not passwords.is_common(clave):
            return clave


def restablecer(org, user_id, motivo):
    """Guarda una contraseña temporal para `user_id` de la empresa `org` y cierra sus sesiones.

    Devuelve {'temporal', 'email', 'passkeys', 'totp'}. Lanza Error si la cuenta no existe, está cancelada, desactivada,
    es de demo apagada o su empresa no está en trial ni active (como la recuperación por correo), y deja que salga la
    excepción de Valkey si no se pudieron cerrar las sesiones (sin guardar nada)."""
    from cirdan.auth import sessions
    from cirdan.auth.demo import HASH_DE_RELLENO
    org, user_id, motivo = _uuid(org, 'La empresa'), _uuid(user_id, 'El usuario'), _motivo(motivo)
    clave = temporal()
    # La huella antes de bloquear la fila: en un proceso nuevo, la llave puede venir de Key Vault (hasta 90 s), y el
    # argon2id también tarda. Con la fila bloqueada esperarían el /login y la recuperación por correo de esa cuenta.
    huella = passwords.hash_password(clave, user_id)
    with transaction(org) as conn:
        # FOR NO KEY UPDATE, el mismo candado que /login, /password y la recuperación por correo: un cambio a la vez.
        fila = conn.execute('SELECT u.email::text, u.password_hash, u.cancelled_at, u.is_active, o.status::text, '
                            '       u.mfa_enabled_at IS NOT NULL AS totp '
                            '  FROM users u JOIN organizations o ON o.id = u.organization_id '
                            ' WHERE u.id = %s FOR NO KEY UPDATE OF u', (user_id,)).fetchone()
        if fila is None:
            raise Error('No hay un usuario con ese id en esa empresa.')
        if fila['cancelled_at'] is not None:
            raise Error('La cuenta está cancelada desde %s y no se restablece. Crea una cuenta nueva.'
                        % fila['cancelled_at'])
        if fila['password_hash'] == HASH_DE_RELLENO:
            raise Error('Es una cuenta de demo apagada (sin contraseña): no se restablece.')
        if not fila['is_active']:
            raise Error('La cuenta está desactivada y no se restablece. Si debe volver, la reactiva el Admin de su '
                        'empresa y después se restablece.')
        if fila['status'] not in ('trial', 'active'):
            raise Error('La empresa está en estado %s y no se restablece ninguna de sus cuentas.' % fila['status'])
        conn.execute('UPDATE users SET password_hash = %s, updated_at = now() WHERE id = %s', (huella, user_id))
        # Las passkeys antes de cualquier audit(), como en routes.py, para no esperar una fila de passkey con el
        # candado de la bitácora.
        borradas = conn.execute('DELETE FROM webauthn_credentials WHERE user_id = %s RETURNING id::text',
                                (user_id,)).fetchall()
        for passkey in borradas:
            audit(conn, org, 'auth.passkey_deleted', None, None, 'passkey', passkey['id'],
                  {'reason': 'password_reset'})
        audit(conn, org, 'auth.password_reset', None, None, 'user', user_id,
              {'via': 'command', 'reason': motivo, 'passkeys_removed': len(borradas)})
        # Todas las sesiones de la cuenta, en cualquier empresa. Antes del commit: sin Valkey no cambia nada.
        sessions.delete_others(user_id, None)
    for borrar, que in ((lambda: sessions.clear_fails(fila['email'].lower()), 'login'),
                        (lambda: sessions.clear_password_attempts(user_id), 'cambio de contraseña')):
        try:
            borrar()
        except Exception:   # vencen solos en 15 min; la contraseña ya cambió
            log.warning('no se pudieron borrar los fallos de %s del usuario %s', que, user_id)
    return {'temporal': clave, 'email': fila['email'], 'passkeys': len(borradas), 'totp': fila['totp']}


def main(argv=None, salida=None):
    salida = salida or print
    parser = argparse.ArgumentParser(prog='python -m cirdan.auth.restablecer_contrasena',
                                     description='Da una contraseña temporal a una cuenta que olvidó la suya (RC-317).')
    parser.add_argument('empresa', help='id de la empresa (organizations.id)')
    parser.add_argument('usuario', help='id de la cuenta (users.id)')
    parser.add_argument('--motivo', required=True,
                        help='canal y folio de la solicitud y cómo se verificó la identidad, sin nombres, teléfonos ni '
                             'correos (queda en la bitácora, que no se borra)')
    args = parser.parse_args(argv)
    try:
        resultado = restablecer(args.empresa, args.usuario, args.motivo)
    except Error as error:
        print('error: %s' % error, file=sys.stderr)
        return 2
    salida('Contraseña restablecida. Sesiones cerradas y %d passkeys borradas.' % resultado['passkeys'])
    salida('Contraseña temporal (se muestra una sola vez): %s' % resultado['temporal'])
    salida('Pídele por escrito a la persona que la cambie en su perfil al entrar. El TOTP no cambió.')
    if not resultado['totp']:
        salida('Ojo: la cuenta no tiene TOTP, así que la temporal sola abre la sesión. Pásala solo a la persona cuya '
               'identidad verificaste y pídele que active su app autenticadora en su perfil.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
