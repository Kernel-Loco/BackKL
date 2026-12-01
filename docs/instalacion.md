# Instalar LowTide desde cero (#53, RC-98)

Esta guía es para alguien que no es del equipo y quiere ver LowTide funcionando en su computadora: la base, la API y
el portal, con los datos de demo. Al final dice qué cambia para publicarlo en un servidor, con el compose del
despliegue o con Terraform. Se probó siguiéndola paso a paso desde una carpeta vacía.

Los datos de demo son de empresas ficticias (Acme Demo y Beta Corp) y del dominio de prueba del equipo, olmardo.com.
Nada de esta guía consulta un dominio ajeno: el escaneo del paso 6 usa respuestas grabadas, sin red.

## 1. Lo que necesitas

- **Git.**
- **Docker** con Compose 2.24 o más nuevo y BuildKit. Docker Desktop (Windows y macOS) ya los trae. En Linux,
  instala `docker-buildx-plugin` y `docker-compose-plugin` del repositorio de Docker.
- **Python 3**, solo para generar contraseñas y llaves en el paso 3 (en Windows puede llamarse `python` en vez de
  `python3`).
- **Node.js** 22.13 o más reciente (o 20.19+, o 24+), para el portal.
- Unos 4 GB de RAM libres y unos 5 GB de disco para las imágenes.

En Windows, corre los comandos en Git Bash.

## 2. Bajar el código

Los dos repos van uno junto al otro, en la misma carpeta:

```bash
mkdir lowtide && cd lowtide
git clone https://github.com/Kernel-Loco/BackKL.git
git clone https://github.com/Kernel-Loco/FrontKL.git
```

## 3. Configurar el backend

`.env.example` trae todas las variables con su explicación. Cópialo y genera contraseñas y llaves al azar. Este
bloque lo hace por ti y nunca las imprime:

```bash
cd BackKL
cp .env.example .env
python3 - <<'EOF'
import base64, re, secrets
from pathlib import Path
env = Path('.env')
texto = env.read_text(encoding='utf-8')
def poner(nombre, valor):
    global texto
    texto = re.sub(r'(?m)^%s=.*$' % nombre, '%s=%s' % (nombre, valor), texto)
for nombre in ('POSTGRES_PASSWORD', 'CIRDAN_APP_PASSWORD', 'CIRDAN_RETENTION_PASSWORD', 'VALKEY_PASSWORD',
               'VALKEY_ADMIN_PASSWORD'):
    poner(nombre, secrets.token_urlsafe(24))
for nombre in ('TOTP_ENCRYPTION_KEY', 'PASSWORD_HASH_ENCRYPTION_KEY', 'SOURCE_KEYS_ENCRYPTION_KEY'):
    poner(nombre, base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
poner('DEMO_ACCOUNTS', 'true')   # las cuentas de demo, solo en tu computadora
env.write_text(texto, encoding='utf-8')
print('listo: .env con contraseñas y llaves al azar')
EOF
```

Qué hizo:
- Cinco contraseñas distintas: la de PostgreSQL, la del usuario de la aplicación, la del rol de retención y las dos
  de Valkey.
- Tres llaves distintas: la que cifra el secreto del MFA, la de las huellas de las contraseñas y la de las llaves
  de las fuentes. La API no arranca si dos son iguales.
- Prendió las cuentas de demo (`DEMO_ACCOUNTS=true`). **Nunca** en un servidor publicado: ahí la API las apaga sola.

El `.env` no se sube a git (está en `.gitignore`). Guárdalo: sin esas llaves no se pueden leer los datos cifrados de
la base.

## 4. Levantar la base, Valkey y la API

```bash
docker compose up -d --build
```

La primera vez tarda unos minutos: construye la imagen de la API y crea la base con sus migraciones y semillas.
Comprueba que quedó:

```bash
curl http://127.0.0.1:8000/health      # {"status": "ok"}
docker compose ps                      # cirdan-pg16, cirdan-valkey y cirdan-api en healthy
```

Si algo falla, `docker compose logs api` y `docker compose logs db` dicen por qué. Los problemas más comunes están al
final.

## 5. Levantar el portal

En otra terminal, desde la carpeta `lowtide`:

```bash
cd FrontKL
npm ci          # instala las versiones exactas
npm run dev     # http://localhost:3000
```

Abre http://localhost:3000 **en el puerto 3000**: la API solo acepta escrituras que vengan de ese origen.

Entra con una cuenta de demo. Todas usan la contraseña `Lowtide-Demo-2026` (son públicas: solo sirven en tu
computadora):

| Cuenta | Empresa | Rol |
|---|---|---|
| `alex.morgan@acme-demo.mx` | Acme Demo | Admin |
| `jordan.tate@acme-demo.mx` | Acme Demo | Analista |
| `maya.reed@acme-demo.mx` | Acme Demo | Gerente |
| `dana.cruz@beta-corp.mx` | Beta Corp | Admin |

El portal pide un código de 6 dígitos de una app autenticadora. Para las cuentas de demo lo da la API:

```bash
docker compose exec api python -m cirdan.auth.demo codigo alex.morgan@acme-demo.mx
```

Qué hacer en el portal, paso a paso y con capturas, está en el
[manual de usuario](https://github.com/Kernel-Loco/FrontKL/blob/dev/docs/manual/README.md).

## 6. Ver datos y correr un escaneo sin red

No hace falta escanear para ver el portal con datos: la base de demo ya trae a Acme Demo con `acme-demo.mx`, sus
hallazgos, su score y su histórico. Entra con `alex.morgan@acme-demo.mx`.

Para ver cómo corre un escaneo, uno de olmardo.com, el dominio de prueba del equipo, con las respuestas que el repo
trae grabadas. No consulta nada en internet:

```bash
docker compose exec api python -m cirdan.orquestador olmardo.com --modo reproducir
```

Imprime cada fuente con lo que halló. El repo solo trae grabadas algunas fuentes de olmardo.com, así que el resultado
es `partial` y las demás salen como «sin cobertura»: es lo esperado, y LowTide nunca lo cuenta como «sin
hallazgos». El plan de demo permite un escaneo a mano por dominio al día. Si lo repites, sale `RECHAZADO` con ese
motivo.

Escanear un dominio de verdad pide tres cosas, y la API y la base las revisan:
- una carta de autorización firmada (`docs/plantilla_carta_autorizacion.md`);
- el registro TXT `cirdan-verification=<token>` publicado en el DNS del dominio;
- el dominio en `DOMINIOS_EN_VIVO` del `.env`.

Ver la [política de uso ético](politica_uso_etico.md).

## 7. Apagar o empezar de nuevo

```bash
docker compose down        # apaga todo; la base se conserva
docker compose down -v     # apaga y BORRA la base: el siguiente up la vuelve a crear con los datos de demo
```

## Problemas comunes

| Lo que ves | Qué pasa y qué hacer |
|---|---|
| `required variable VALKEY_ADMIN_PASSWORD is missing` | El `.env` no la trae: repite el paso 3 |
| `docker build` se detiene diciendo que pide BuildKit | Falta el plugin buildx (paso 1) |
| La API no arranca y el log habla de las llaves | Dos llaves iguales o vacías: repite el paso 3 |
| El puerto 8000, 5433 o 6379 ya está ocupado | Otro programa lo usa. Cambia `PGPORT` o `VALKEY_PORT` en el `.env`; el 8000 de la API se cambia en `docker-compose.yml` |
| El login del portal responde 403 | El portal no está en http://localhost:3000. La API solo acepta escrituras de los orígenes de `ALLOWED_ORIGINS` |
| El código de 6 dígitos no entra | Pide otro con el comando del paso 5: cada código vale 30 s y solo una vez |
| Las cuentas de demo no entran | `DEMO_ACCOUNTS` no está en `true`. Ponlo y corre `docker compose up -d` |

## Publicarlo en un servidor

Para que otros entren por internet hay dos caminos. Los dos levantan la misma pila que esta guía, más el portal y un
túnel de Cloudflare, sin abrir puertos:

- **Compose del despliegue** en una máquina que ya tengas: [`despliegue.md`](despliegue.md). Pide un dominio en
  Cloudflare con su túnel, `ALLOWED_ORIGINS` con ese dominio, `COOKIE_SECURE=true` y las llaves en un gestor de
  secretos (el equipo usa Azure Key Vault). Las cuentas de demo y la vista de demo quedan apagadas siempre.
- **Terraform**, que crea la máquina en Azure desde cero: [`terraform.md`](terraform.md). Por omisión la crea sin
  túnel; después se sigue `despliegue.md`.

La documentación de la API está en [`openapi.json`](openapi.json) (ábrelo en https://editor.swagger.io o en
cualquier visor de OpenAPI) y en el [contrato de la API](contrato_api_v1.md). En tu computadora también la ves en
http://127.0.0.1:8000/docs con `API_DOCS=true` en el `.env`. En un servidor publicado siempre está apagada.
