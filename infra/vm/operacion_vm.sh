#!/bin/bash
# Operación de vm-lowtide (RC-260, filas 7.13, 8.16, 8.17 y 8.20 de la política). Se corre como root en la VM,
# desde la carpeta del clon (/opt/lowtide/BackKL), después de desplegar el commit que trae este archivo:
#
#   sudo bash infra/vm/operacion_vm.sh            # revisa, arregla lo que falte e imprime la evidencia
#   sudo bash infra/vm/operacion_vm.sh --revisar  # solo revisa, no cambia nada
#
# Lo que hace (y se puede correr las veces que haga falta):
# 1. Hora (8.17): NTP activo. Si está apagado, lo prende con timedatectl set-ntp true.
# 2. Parches (7.13): unattended-upgrades instalado, con la lista de paquetes y la actualización diarias. Solo las
#    fuentes de seguridad de Ubuntu (la configuración de Ubuntu por omisión): Docker sale de su propio repositorio y
#    no se actualiza solo, para que nunca reinicie la pila sin aviso. Sin reinicio automático.
# 3. Monitoreo (8.16): instala lowtide-latido.service y lowtide-latido.timer (cada 5 min).
# 4. Red (8.20): lista los puertos en escucha del host y avisa si alguno escucha fuera de 127.0.0.1 salvo SSH, y
#    que ningún contenedor publique puertos.
# No toca la base, Valkey, la API ni el .env. El NSG y Azure Monitor se revisan desde una PC con
# infra/vm/azure_monitor.sh.
set -euo pipefail
umask 022

revisar=0
[ "${1:-}" = --revisar ] && revisar=1
[ "$(id -u)" = 0 ] || { echo 'Se corre como root (sudo).'; exit 1; }
cd "$(dirname "$0")/../.."
[ -f infra/vm/lowtide-latido.sh ] || { echo 'No encuentro infra/vm/lowtide-latido.sh: corre desde el clon de BackKL.'; exit 1; }

problemas=0
falta() { echo "FALTA: $*"; problemas=$((problemas + 1)); }

echo '== 1. Hora (8.17)'
if [ "$(timedatectl show -p NTP --value)" != yes ]; then
  if [ $revisar = 1 ]; then falta 'NTP apagado'; else timedatectl set-ntp true; echo 'NTP encendido.'; fi
fi
for _ in $(seq 1 12); do
  [ "$(timedatectl show -p NTPSynchronized --value)" = yes ] && break
  [ $revisar = 1 ] && break
  sleep 5
done
timedatectl status | sed -n '/Local time\|System clock synchronized\|NTP service\|Time zone/p'
[ "$(timedatectl show -p NTPSynchronized --value)" = yes ] || falta 'el reloj no dice sincronizado'
servicio_hora=$(systemctl list-units --type=service --state=active --no-legend 'chrony*' 'systemd-timesyncd*' | awk '{print $1}' | paste -sd ' ')
echo "Servicio de hora: ${servicio_hora:-ninguno activo}"
command -v chronyc >/dev/null && chronyc -n tracking 2>/dev/null | sed -n '/Reference ID\|System time\|Leap status/p' || true

echo '== 2. Parches (7.13)'
auto=/etc/apt/apt.conf.d/20auto-upgrades
if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
  if [ $revisar = 1 ]; then falta 'unattended-upgrades no está instalado'
  else DEBIAN_FRONTEND=noninteractive apt-get install -y -q unattended-upgrades
    dpkg -s unattended-upgrades >/dev/null 2>&1 || falta 'no se pudo instalar unattended-upgrades'; fi
fi
UU=0; UPL=0
eval "$(apt-config shell UU APT::Periodic::Unattended-Upgrade UPL APT::Periodic::Update-Package-Lists)"
if [ "$UU" != 1 ] || [ "$UPL" != 1 ]; then
  if [ $revisar = 1 ]; then falta "actualizaciones automáticas apagadas ($auto)"
  else
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > "$auto"
    chmod 644 "$auto"
    echo "Escrito $auto."
  fi
fi
apt-config dump | grep -E '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) |^Unattended-Upgrade::Automatic-Reboot ' || true
echo "Orígenes que se actualizan solos:"
apt-config dump | sed -n 's/^Unattended-Upgrade::Allowed-Origins:: "\(.*\)";$/  \1/p'
systemctl is-enabled apt-daily-upgrade.timer >/dev/null 2>&1 || falta 'apt-daily-upgrade.timer no está habilitado'
systemctl list-timers apt-daily-upgrade.timer --no-pager | sed -n 2p
if [ -f /var/log/unattended-upgrades/unattended-upgrades.log ]; then
  echo "Última corrida: $(grep -h 'Starting unattended upgrades' /var/log/unattended-upgrades/unattended-upgrades.log | tail -1 | cut -c1-19)"
  echo "Últimos paquetes: $(grep -h 'Packages that will be upgraded' /var/log/unattended-upgrades/unattended-upgrades.log | tail -1 | cut -c1-300)"
fi
[ -f /var/run/reboot-required ] && echo 'Pide reiniciar (/var/run/reboot-required): se anota en docs/mantenimiento.md al hacerlo.'

echo '== 3. Latido (8.16)'
if [ $revisar = 0 ]; then
  install -m 644 infra/vm/lowtide-latido.service infra/vm/lowtide-latido.timer /etc/systemd/system/
  install -d -m 700 -o root -g root /etc/lowtide
  # Versión anterior instalada desde _plan (antes del PR de RC-260): el script ahora vive en el clon.
  rm -f /usr/local/sbin/lowtide-latido
  systemctl daemon-reload
  systemctl enable --now lowtide-latido.timer
  systemctl start lowtide-latido.service || true
fi
systemctl is-active lowtide-latido.timer >/dev/null 2>&1 || falta 'lowtide-latido.timer no está activo'
[ -f /etc/lowtide/latido.env ] || falta '/etc/lowtide/latido.env (las URL de healthchecks.io: infra/vm/poner_latido_urls_vm.ps1)'
journalctl -u lowtide-latido.service -n 2 --no-pager -o cat || true

echo '== 4. Red (8.20)'
echo 'Puertos TCP en escucha del host:'
ss -Hltn | awk '{print "  " $4}' | sort -u
# systemd-resolved escucha en 127.0.0.53/54 (cae en 127.0.0.0/8). En Ubuntu 24.04 el 22 lo abre ssh.socket (systemd).
fuera=$(ss -Hltnp | awk '{print $4, $6}' | grep -vE '^(127\.[0-9.]+(%[a-z0-9]+)?|\[::1\]|::1):[0-9]+ ' | grep -vE '^[^ ]*:22 ' || true)
if [ -n "$fuera" ]; then falta "puertos fuera de 127.0.0.1 que no son SSH:"; echo "$fuera" | sed 's/^/  /'; fi
publicados=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -- '->' || true)
if [ -n "$publicados" ]; then falta 'contenedores con puertos publicados:'; echo "$publicados" | sed 's/^/  /'
else echo 'Ningún contenedor publica puertos en el host.'; fi
echo "SSH: $(sshd -T 2>/dev/null | grep -E '^(passwordauthentication|pubkeyauthentication|permitrootlogin) ' | paste -sd ' ')"

echo '== 5. Registro de Docker (8.15): rotación y cuántos días guarda'
for c in $(docker ps --format '{{.Names}}'); do
  ruta=$(docker inspect -f '{{.LogPath}}' "$c")
  opciones=$(docker inspect -f '{{.HostConfig.LogConfig.Type}} {{index .HostConfig.LogConfig.Config "max-size"}}x{{index .HostConfig.LogConfig.Config "max-file"}}' "$c")
  [ "$opciones" = 'json-file 10mx3' ] || falta "$c sin rotación de 10 MB x 3 ($opciones)"
  total=$(du -cb "$ruta"* 2>/dev/null | tail -1 | cut -f1)
  # json-file rota a .log.1 y .log.2: el último en orden es el más viejo.
  viejo=$(ls -1 "$ruta"* 2>/dev/null | sort | tail -1)
  desde=$(head -c 400 "$viejo" 2>/dev/null | grep -o '"time":"[^"]*' | head -1 | cut -d'"' -f4 | cut -c1-16)
  echo "  $c: $opciones, $(( ${total:-0} / 1024 )) KB, la línea más vieja es de ${desde:-?} UTC"
done

echo "== Resultado: $problemas pendientes"
[ $problemas = 0 ] && echo LOWTIDE_OPERACION_OK
exit $(( problemas > 0 ))
