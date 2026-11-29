"""Flujos de GitHub Actions inseguros en los repos públicos (#106, RC-223). No es un recolector: lo usa github.py.

Lee los archivos de .github/workflows/ de la rama por omisión del mismo clon bare que github.py ya baja para gitleaks,
sin consultas nuevas, y busca dos patrones:
- gha_untrusted_code (alta): un flujo con pull_request_target que hace checkout del código del PR (su rama o su sha),
  que así corre con los permisos y los secretos del repo, o una expresión ${{ github.event.* }} de un campo que escribe
  un extraño (título, cuerpo, rama, comentario, mensaje de commit) dentro de un run:, que se pega en el script antes
  de correrlo (inyección de comandos). Un hallazgo por repo, archivo y patrón.
- gha_unpinned_action (baja): un uses: de una acción de terceros (ni actions/ ni github/) fijada por etiqueta o rama
  y no por el sha completo del commit, que su dueño puede cambiar sin aviso. Un hallazgo por repo, con el conteo.

Lee el YAML por líneas y por sangría, sin cargarlo: así no hace falta PyYAML y un archivo con anclas o alias no puede
crecer en memoria. Basta para la forma en que se escriben los flujos (bloques con sangría). Un flujo escrito todo en
estilo de flujo ({...} en una línea) puede no dar su hallazgo, pero nunca da uno falso de otro archivo.

La evidencia lleva ruta, línea y el patrón que coincidió, nunca el archivo ni la línea completa: un run puede traer
otros datos del repo.
"""
import io
import re
import tarfile

CARPETA = '.github/workflows/'
EXTENSIONES = ('.yml', '.yaml')
MAX_FLUJOS = 20                  # archivos por repo
MAX_BYTES_FLUJO = 512 * 1024     # por archivo
MAX_LISTA = 1024 * 1024          # salida de git ls-tree
MAX_TAR = 12 * 1024 * 1024       # salida de git archive: MAX_FLUJOS de MAX_BYTES_FLUJO más los encabezados
MAX_LINEA = 4096                 # una línea más larga no se revisa
MAX_EJEMPLOS = 10                # acciones sin fijar que nombra la evidencia
MAX_RUTA = 300

UNTRUSTED, UNPINNED = 'gha_untrusted_code', 'gha_unpinned_action'
CODIGOS = (UNTRUSTED, UNPINNED)
CHECKOUT_PR = 'checkout_del_pr_en_pull_request_target'
EXPRESION_EN_RUN = 'expresion_no_confiable_en_run'
SIN_FIJAR = 'accion_de_terceros_sin_sha'
PATRONES = {UNTRUSTED: (CHECKOUT_PR, EXPRESION_EN_RUN), UNPINNED: (SIN_FIJAR,)}

# git ls-tree -l: modo, tipo, objeto, tamaño (con relleno) y ruta, separados por -z.
ENTRADA = re.compile(r'([0-7]{6}) (blob|tree|commit) ([0-9a-f]{40}|[0-9a-f]{64}) +(\d+|-)\t(.+)', re.DOTALL)
CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f]')
COMENTARIO = re.compile(r'(^|\s)#.*$')
DISPARADOR = re.compile(r'\bpull_request_target\b')
# La rama o el sha del PR en un ref: del checkout (o refs/pull/N/head|merge).
REF_DEL_PR = re.compile(r'^\s*(?:-\s+)?ref\s*:\s*.*?(github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref'
                        r'|refs/pull/)')
RUN = re.compile(r'^(\s*)(-\s+)?run\s*:(.*)$')
# Campos de github.event que escribe quien abre el PR, el issue o el comentario, o quien sube un commit.
NO_CONFIABLE = re.compile(
    r'\$\{\{[^}]*?\b(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|'
    r'repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|'
    r'pages(?:\[[^\]]*\]|\.\*)\.page_name|head_commit\.(?:message|author\.(?:email|name))|'
    r'commits(?:\[[^\]]*\]|\.\*)\.(?:message|author\.(?:email|name))|'
    r'workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name))))|github\.head_ref)\b')
# Lo que la evidencia guarda como `campo`: el nombre del campo, nunca su valor.
CAMPO = re.compile(r'github\.event\.[A-Za-z0-9_.*\[\]\']{1,120}|github\.head_ref|refs/pull/')
USES = re.compile(r'^\s*(?:-\s+)?uses\s*:\s*[\'"]?([^\s\'"#]+)')
SHA = re.compile(r'[0-9a-f]{40}')
ACCION = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._/-]{1,200}@[A-Za-z0-9._/+-]{1,200}')
DUENOS_DE_GITHUB = ('actions', 'github')


def ruta_valida(ruta):
    return (isinstance(ruta, str) and 0 < len(ruta) <= MAX_RUTA and ruta.startswith(CARPETA)
            and '/' not in ruta[len(CARPETA):] and ruta.lower().endswith(EXTENSIONES) and not CONTROL.search(ruta))


def leer_lista(texto):
    """(rutas, saltados) de la salida de git ls-tree -z -l HEAD -- .github/workflows/. Solo los archivos .yml o .yaml
    directo en la carpeta, que son los que corre GitHub, de hasta MAX_BYTES_FLUJO. rutas va ordenada y con hasta
    MAX_FLUJOS. saltados cuenta los de más, los grandes y los de nombre que no se puede usar."""
    rutas, saltados = [], 0
    for entrada in (texto or '').split('\0'):
        m = ENTRADA.fullmatch(entrada)
        if not m or m.group(2) != 'blob' or not m.group(5).startswith(CARPETA):
            continue
        ruta, tamano = m.group(5), m.group(4)
        if not ruta.lower().endswith(EXTENSIONES) or '/' in ruta[len(CARPETA):]:
            continue
        if not ruta_valida(ruta) or tamano == '-' or int(tamano) > MAX_BYTES_FLUJO:
            saltados += 1
            continue
        rutas.append(ruta)
    rutas = sorted(set(rutas))
    return rutas[:MAX_FLUJOS], saltados + max(0, len(rutas) - MAX_FLUJOS)


def leer_tar(datos, rutas):
    """{ruta: texto} de los archivos `rutas` en el tar de git archive, leídos en memoria y sin extraer nada a disco.
    Lo que no es un archivo normal de esa lista se ignora. ValueError si el tar no se puede leer."""
    buscadas, textos = set(rutas), {}
    try:
        with tarfile.open(fileobj=io.BytesIO(datos), mode='r:') as tar:
            for _ in range(len(buscadas) * 4 + 8):   # git archive pone las carpetas y un encabezado global
                miembro = tar.next()
                if miembro is None:
                    break
                if miembro.isfile() and miembro.name in buscadas and miembro.size <= MAX_BYTES_FLUJO:
                    archivo = tar.extractfile(miembro)
                    textos[miembro.name] = archivo.read(MAX_BYTES_FLUJO + 1).decode('utf-8', 'replace')
    except (tarfile.TarError, EOFError, OSError) as e:
        raise ValueError('tar ilegible') from e
    return textos


def _sin_comentario(linea):
    return COMENTARIO.sub('', linea)


def revisar(ruta, texto):
    """Lo que coincide en un flujo: [{regla, ruta, patron, linea, coincidencias, campo o acciones}], sin el texto."""
    lineas = [ln if len(ln) <= MAX_LINEA else '' for ln in (texto or '').split('\n')]
    limpias = [_sin_comentario(ln) for ln in lineas]
    encontrados = {}

    def anotar(patron, numero, **extra):
        x = encontrados.get(patron)
        if x is None:
            regla = next(r for r, ps in PATRONES.items() if patron in ps)
            encontrados[patron] = dict({'regla': regla, 'ruta': ruta, 'patron': patron, 'linea': numero,
                                        'coincidencias': 1}, **extra)
        else:
            x['coincidencias'] += 1
            for clave, valor in extra.items():
                if isinstance(valor, list):
                    x[clave] = list(dict.fromkeys(x[clave] + valor))[:MAX_EJEMPLOS]

    if any(DISPARADOR.search(ln) for ln in limpias):
        for i, ln in enumerate(limpias, 1):
            m = REF_DEL_PR.search(ln)
            if m:
                anotar(CHECKOUT_PR, i, campo=m.group(1))

    i = 0
    while i < len(lineas):
        m = RUN.match(limpias[i])
        if not m:
            i += 1
            continue
        columna = len(m.group(1)) + len(m.group(2) or '')
        resto = m.group(3).strip()
        bloque = [(i, lineas[i])]
        i += 1
        if resto[:1] in ('|', '>') or not resto:
            # Bloque literal o plegado (o el valor en las líneas que siguen): toda línea más adentro que la llave.
            while i < len(lineas) and (not lineas[i].strip() or len(lineas[i]) - len(lineas[i].lstrip()) > columna):
                bloque.append((i, lineas[i]))
                i += 1
        for j, ln in bloque:
            m2 = NO_CONFIABLE.search(ln)
            if m2:
                anotar(EXPRESION_EN_RUN, j + 1, campo=m2.group(1))

    for i, ln in enumerate(limpias, 1):
        m = USES.match(ln)
        if not m:
            continue
        accion = m.group(1)
        if accion.startswith(('./', 'docker://')) or '@' not in accion:
            continue
        dueno, ref = accion.partition('/')[0].lower(), accion.rpartition('@')[2]
        if dueno in DUENOS_DE_GITHUB or SHA.fullmatch(ref):
            continue
        anotar(SIN_FIJAR, i, acciones=[accion] if ACCION.fullmatch(accion) else [])
    return [encontrados[p] for ps in PATRONES.values() for p in ps if p in encontrados]
