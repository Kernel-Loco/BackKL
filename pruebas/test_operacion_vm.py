"""Pruebas de la operación de la VM (RC-260), sin red ni Docker.

Revisan lo que pide el Hecho cuando sin tocar la VM: los scripts de infra/vm/ tienen sintaxis válida, el timer del
latido corre cada 5 min y llama al script del clon en /opt/lowtide/BackKL, ninguna Ping URL ni correo real vive en
el repo, poner_latido_urls_vm.ps1 no imprime las URL, y el acta de continuidad y el registro de mantenimiento traen
sus columnas. Sin bash en el PATH se salta la revisión de sintaxis.

    python -m unittest -v pruebas/test_operacion_vm.py
"""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
VM = RAIZ / 'infra' / 'vm'
SCRIPTS = ['lowtide-latido.sh', 'operacion_vm.sh', 'azure_monitor.sh']


def leer(ruta):
    return Path(ruta).read_text(encoding='utf-8')


def fila_encabezado(texto, primera):
    """Las celdas de la primera fila de tabla que empieza con `| primera |`."""
    for linea in texto.splitlines():
        if linea.startswith(f'| {primera} |'):
            return [c.strip() for c in linea.strip().strip('|').split('|')]
    return None


class Scripts(unittest.TestCase):
    def test_1_estan_todos(self):
        for nombre in SCRIPTS + ['lowtide-latido.service', 'lowtide-latido.timer', 'poner_latido_urls_vm.ps1']:
            self.assertTrue((VM / nombre).is_file(), nombre)

    @unittest.skipUnless(shutil.which('bash'), 'sin bash')
    def test_2_sintaxis_bash(self):
        for nombre in SCRIPTS:
            r = subprocess.run(['bash', '-n', nombre], cwd=VM, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'{nombre}: {r.stderr}')

    def test_3_modo_estricto_y_root(self):
        for nombre in SCRIPTS:
            self.assertRegex(leer(VM / nombre), r'(?m)^set -e?uo pipefail$', nombre)
        operacion = leer(VM / 'operacion_vm.sh')
        self.assertIn('id -u', operacion)
        self.assertIn('--revisar', operacion)
        self.assertIn('LOWTIDE_OPERACION_OK', operacion)


class Latido(unittest.TestCase):
    def test_1_timer_cada_5_min(self):
        timer = leer(VM / 'lowtide-latido.timer')
        self.assertRegex(timer, r'(?m)^OnUnitActiveSec=5min$')
        self.assertRegex(timer, r'(?m)^OnBootSec=')
        self.assertRegex(timer, r'(?m)^WantedBy=timers\.target$')

    def test_2_servicio_llama_al_clon(self):
        servicio = leer(VM / 'lowtide-latido.service')
        self.assertRegex(servicio, r'(?m)^ExecStart=/bin/bash /opt/lowtide/BackKL/infra/vm/lowtide-latido\.sh$')
        self.assertRegex(servicio, r'(?m)^Type=oneshot$')
        self.assertRegex(servicio, r'(?m)^NoNewPrivileges=yes$')

    def test_3_umbral_y_checks(self):
        latido = leer(VM / 'lowtide-latido.sh')
        self.assertIn('UMBRAL_DISCO:-80', latido)
        self.assertIn('/etc/lowtide/latido.env', latido)
        self.assertIn('HC_DISCO_URL', latido)
        self.assertIn('HC_API_URL', latido)
        self.assertIn('/fail', latido)
        # No lee un latido.env que otro usuario pueda cambiar.
        self.assertIn("stat -c '%u'", latido)
        self.assertIn('022', latido)

    def test_4_sin_urls_ni_correos_en_el_repo(self):
        uuid = re.compile(r'hc-ping\.com/[0-9a-f]{8}-[0-9a-f]{4}-')
        correo = re.compile(r'[\w.+-]+@[\w-]+\.[\w.]+')
        for archivo in VM.iterdir():
            texto = leer(archivo)
            self.assertIsNone(uuid.search(texto), f'{archivo.name} trae una Ping URL')
            self.assertEqual(correo.findall(texto), [], f'{archivo.name} trae un correo')

    def test_5_poner_urls_no_las_imprime(self):
        ps1 = leer(VM / 'poner_latido_urls_vm.ps1')
        self.assertIn('-AsSecureString', ps1)
        for linea in ps1.splitlines():
            if re.search(r'Write-(Host|Output)|Out-File|Set-Content', linea):
                self.assertNotRegex(linea, r'\$(u|disco|api)\b', linea)


class Documentos(unittest.TestCase):
    def test_1_continuidad(self):
        texto = leer(RAIZ / 'docs' / 'continuidad.md')
        for titulo in ('## Prueba 1.', '## Prueba 2.', '## Prueba 3.'):
            self.assertIn(titulo, texto)
        celdas = fila_encabezado(texto, 'Fecha')
        self.assertIsNotNone(celdas)
        for columna in ('Fecha', 'Quién', 'Qué falló'):
            self.assertIn(columna, celdas)

    def test_2_mantenimiento(self):
        texto = leer(RAIZ / 'docs' / 'mantenimiento.md')
        celdas = fila_encabezado(texto, 'Fecha')
        self.assertEqual(celdas, ['Fecha', 'Quién', 'Qué se hizo', 'Resultado', 'Registro'])
        self.assertRegex(texto, r'(?m)^\| \d{1,2} \w{3} \d{4}')

    def test_3_despliegue_y_politica_citan_rc_260(self):
        despliegue = leer(RAIZ / 'docs' / 'despliegue.md')
        self.assertIn('## Operación de la VM (RC-260)', despliegue)
        for paso in ('infra/vm/operacion_vm.sh', 'infra/vm/azure_monitor.sh', 'poner_latido_urls_vm.ps1',
                     'https://lowtidesec.com/api/v1/health'):
            self.assertIn(paso, despliegue)
        politica = leer(RAIZ / 'docs' / 'politica_seguridad_privacidad.md')
        for control in ('| 7.13 ', '| 8.16 ', '| 8.17 ', '| 8.20 '):
            fila = next(l for l in politica.splitlines() if l.startswith(control))
            self.assertIn('RC-260', fila, control)


if __name__ == '__main__':
    unittest.main()
