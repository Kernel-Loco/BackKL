# Registro de mantenimiento de vm-lowtide (RC-260, fila 7.13 de la política)

Las actualizaciones de seguridad de Ubuntu se instalan solas cada día con `unattended-upgrades`
(`infra/vm/operacion_vm.sh`) y quedan en `/var/log/unattended-upgrades/` de la VM. Aquí va cada cambio hecho a mano en
la VM: actualizaciones de paquetes, reinicios, cambios de Docker o del sistema. No van los despliegues del código, que
quedan en git y en los comentarios de Jira.

Cada fila lleva la fecha y la hora de Monterrey, quién lo hizo, qué se hizo, cómo quedó y dónde está el registro.

| Fecha | Quién | Qué se hizo | Resultado | Registro |
|---|---|---|---|---|
| 20 nov 2026, 16:39 a 16:41 | Ernesto (sesión de despliegue) | `apt upgrade` de 12 paquetes: docker-ce 29.10.0, Compose 5.8.0, snapd, python3-jwt, sqlite y linux-tools. 10 paquetes de systemd 255.4-1ubuntu8.19 quedaron diferidos por las fases de Ubuntu. Reinicio con `az vm restart` | Kernel 7.0.0-1020-azure, sin `reboot-required`. Los 5 contenedores con el mismo ID y healthy, `/health` 200, `/login` 200. Se perdieron las sesiones de Valkey | `/var/tmp/apt_upgrade_20261120.log` en la VM |
| 20 nov 2026, 16:47 a 16:51 | Ernesto (sesión de despliegue) | Los 10 paquetes de systemd con `Always-Include-Phased-Updates` y un segundo reinicio, porque needrestart dejaba docker, dbus y otros servicios con la libsystemd vieja | 0 paquetes pendientes, sin unidades fallidas, needrestart sin servicios por reiniciar. Contenedores healthy, `/health` 200. Otra vez se perdieron las sesiones de Valkey | `/var/tmp/apt_upgrade_systemd_20261120.log` en la VM |

## Cómo se agrega una fila

1. Antes de actualizar a mano, revisa que no haya una demo en curso: un reinicio de Docker o de la VM borra las
   sesiones de Valkey y todos vuelven a entrar.
2. Guarda la salida en `/var/tmp/apt_upgrade_<fecha>.log` (por ejemplo, `sudo apt-get upgrade -y 2>&1 | sudo tee ...`).
3. Después, `sudo bash infra/vm/operacion_vm.sh --revisar` debe terminar en `LOWTIDE_OPERACION_OK`.
4. Agrega la fila aquí en un PR a dev.
