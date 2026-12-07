#!/bin/bash
# Latido de la VM (RC-260, fila 8.16 de la política). Lo corre lowtide-latido.timer cada 5 min como root.
# - Disco de / al 80 % o más: /fail al check 'lowtide-disco' de healthchecks.io.
# - La API no da 200 en /health (o la base no responde): /fail al check 'lowtide-api'.
# healthchecks.io avisa por correo con un /fail y también cuando deja de llegar el ping (VM apagada o timer parado).
# Las URL de ping van en /etc/lowtide/latido.env (600 root), que se llena con infra/vm/poner_latido_urls_vm.ps1.
# Sin ese archivo el latido no manda nada. El archivo no se imprime nunca.
set -uo pipefail

conf=/etc/lowtide/latido.env
if [ ! -r "$conf" ]; then
  echo "Sin $conf: no se manda nada."
  exit 0
fi
# Solo se lee si es de root y nadie más puede escribirlo: quien lo cambie decide a dónde va el latido.
if [ -L "$conf" ] || [ "$(stat -c '%u' "$conf")" != 0 ] || [ $(( 0$(stat -c '%a' "$conf") & 022 )) -ne 0 ]; then
  echo "$conf no es de root o el grupo u otros pueden escribirlo: no se lee."
  exit 1
fi
# shellcheck disable=SC1090
. "$conf"
umbral=${UMBRAL_DISCO:-80}

enviar() {  # $1 URL de ping, $2 ok|fail, $3 texto
  [ -n "$1" ] || return 0
  local destino=$1
  [ "$2" = fail ] && destino="$1/fail"
  curl -fsS -m 10 --retry 3 -o /dev/null --data-raw "$3" "$destino" || echo "No se pudo avisar a healthchecks ($2)."
}

uso=$(df --output=pcent / | tail -1 | tr -dc '0-9')
texto_disco="Disco / al ${uso:-?} % (umbral ${umbral} %) en $(hostname)"
if [ "${uso:-100}" -ge "$umbral" ]; then
  enviar "${HC_DISCO_URL:-}" fail "$texto_disco"; echo "$texto_disco: FALLA"
else
  enviar "${HC_DISCO_URL:-}" ok "$texto_disco"; echo "$texto_disco: bien"
fi

# /health de la API responde 200 solo si también llega a la base (cirdan/api/main.py).
if docker exec cirdan-api python -c "import urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=5); sys.exit(0 if r.status==200 else 1)" >/dev/null 2>&1; then
  enviar "${HC_API_URL:-}" ok "API /health 200"; echo 'API /health 200: bien'
else
  estado=$(docker inspect -f '{{.State.Status}}' cirdan-api 2>/dev/null || echo 'no existe')
  enviar "${HC_API_URL:-}" fail "API sin /health 200 (contenedor: $estado)"; echo "API sin /health 200 ($estado): FALLA"
fi
