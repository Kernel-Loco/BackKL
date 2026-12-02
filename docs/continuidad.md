# Continuidad y recuperación de LowTide (RC-260, filas 5.29 y 5.30 de la política)

Acta de las pruebas de recuperación de `vm-lowtide`: el plan B de RC-91 y una restauración de un respaldo real de
RC-233. Las guías están en `docs/despliegue.md` ('Plan B', 'Copiar los datos de la VM', 'Volver a la VM' y
'Restaurar'). Las horas van en hora de Monterrey. Cada prueba nueva se agrega abajo con los mismos datos.

## Qué cubre cada plan

| Falla | Plan | Dónde |
|---|---|---|
| La VM o Azure no responden | Plan B: la misma pila en una PC del equipo con su propio túnel (`lowtide-planb`) y los CNAME de lowtidesec.com y www apuntando a él | `docs/despliegue.md`, 'Plan B' |
| Se pierde o se daña la base | Restaurar el respaldo diario cifrado (`lowtide-respaldo.timer`, 03:00) en una base nueva y comparar con `db/respaldo/conteos.sql` | `docs/despliegue.md`, 'Respaldo diario' y 'Restaurar' |
| Se pierde Valkey | Nada que restaurar: no guarda nada en disco. Se pierden sesiones, verificaciones en dos pasos pendientes y bloqueos, y cada quien vuelve a entrar | `docker-compose.yml` |
| El disco se llena o la API cae | Aviso por correo: alerta de Azure Monitor al 80 % y latido de healthchecks.io cada 5 min (`infra/vm/`) | `docs/despliegue.md`, 'Operación de la VM' |

## Prueba 1. Plan B en vivo (RC-91, comentario 10458)

- Fecha: 15 nov 2026, hacia las 21:27.
- Quién: Ernesto De Luna Quintero.
- Pasos:
  1. La misma pila en la PC de Ernesto, en los commits de la VM (BackKL a2f20a5 y FrontKL 36acdbd), con el túnel
     `lowtide-planb` y sin puertos abiertos.
  2. Datos: el respaldo más reciente de la VM (`cirdan_20261116T032109Z_b578a104.dump.age`), restaurado y comparado
     con `comparar.sh`: iguales, 25 tablas, 20 con RLS, FORCE y política.
  3. Corte: los CNAME de lowtidesec.com y www pasan al túnel del plan B.
  4. Inicio de sesión con contraseña y MFA de equipo@lowtidesec.com por el plan B.
  5. Vuelta: los dos CNAME regresan a `lowtide-vm`.
- Hasta que lowtidesec.com respondió: al corte, lowtidesec.com a los 9 s y www a los 16 s desde la PC. A la vuelta,
  la VM respondió a los 20 s y 29 s. El tiempo total de la maniobra no se cronometró.
- Qué falló: nada. Lo que hay que saber: antes del corte, el túnel del plan B necesita las rutas de los dos nombres
  (lowtidesec.com y www). Agregarlas no mueve el DNS, así que el corte es solo editar los dos CNAME.
- Plazo: el 'Está lista cuando' de RC-91 pedía la prueba antes del 13 nov. Se hizo el 15 nov y el 23 nov
  (comentario 10635) la fecha pasó a antes de S16, así que el punto cumple.

Otra prueba del mismo compose, que no es el plan B de continuidad: el 20 nov (RC-277, comentario 10572 de RC-91) la
pila de la PC se publicó en `pruebas.lowtidesec.com` con un túnel aparte y `/login` respondió 24 s después de
`docker compose up -d` ('Plan B de pruebas' en `docs/despliegue.md`).

## Prueba 2. Restauración de un respaldo real (RC-233, comentario 10459 de RC-91 y 10490 de RC-233)

- Fecha: 15 nov 2026, de 21:46 a 21:55 (unos 9 minutos para toda la prueba).
- Quién: Ernesto De Luna Quintero.
- Pasos:
  1. El respaldo más reciente de `stlowtiderespaldo/respaldos` (`cirdan_20261116T032109Z_b578a104.dump.age`),
     bajado con su sha256 revisado contra el del blob y descifrado con la llave de Ernesto.
  2. Restaurado en una base nueva, `cirdan_restaurada_20261116_032109`, de una pila aislada en la PC de Ernesto con
     BackKL a2f20a5, el mismo commit que la VM. No se tocaron la base de la VM ni la de desarrollo.
  3. `db/respaldo/conteos.sql` como postgres en la base de la VM (con `az vm run-command`) y en la restaurada.
  4. Las dos salidas, idénticas: 25 tablas con las mismas filas, RLS, FORCE y políticas, y PUBLIC solo con CONNECT
     sobre la base. La bitácora coincidió (25 filas) porque no hubo actividad entre el respaldo y el conteo.
  5. La pila aislada y el respaldo bajado se borraron al terminar.
- Hasta que lowtidesec.com respondió: no aplica. La restauración fue a una base aparte y lowtidesec.com siguió en la
  VM sin corte. Si hubiera que restaurar en la VM, el sitio queda fuera mientras dura la restauración y vuelve al
  levantar la API con la base restaurada.
- Qué falló: nada. Lo que no consta: la duración del `pg_restore` por separado.
- El mismo día (22:11) se probó el timer del respaldo con un arranque forzado: terminó con `Result=success` y subió
  `cirdan_20261116T041107Z_53bb4533.dump.age`. Desde el 17 nov (comentario 10490) el timer sube un respaldo diario.

## Prueba 3. La API detenida 10 min llega como aviso (RC-260)

Pendiente de correr fuera del horario de demo, con OK de Ernesto. Pasos:

1. En la VM, desde `/opt/lowtide/BackKL`: `docker compose stop api` y anotar la hora.
2. Esperar 10 minutos sin tocar nada.
3. Anotar a qué hora llegó cada correo: el de UptimeRobot (`https://lowtidesec.com/api/v1/health`) y el de
   healthchecks.io (`lowtide-api`).
4. `docker compose start api` y anotar cuándo vuelve el 200 y cuándo llegan los correos de recuperación.

| Fecha | Quién | API detenida | Correo de UptimeRobot | Correo de healthchecks.io | API de vuelta | Qué falló |
|---|---|---|---|---|---|---|
| | | | | | | |
