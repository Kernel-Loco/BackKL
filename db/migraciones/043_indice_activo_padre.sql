-- =====================================================================
-- Cirdan · db/migraciones/043_indice_activo_padre.sql (#11, RC-43)
-- Índice de la FK compuesta de assets a su activo padre
-- (organization_id, domain_id, parent_asset_id), que la 001 declaró sin
-- índice. Al borrar un activo, Postgres busca si otro lo tiene de padre:
-- sin índice recorre toda la tabla por cada fila borrada. Borrar 20 000
-- activos tardaba 15 s y con el índice tarda menos de 1 s. Lo usan el job
-- de retención de 12 meses (RC-257, migración 039), el fin de servicio
-- (RC-258, migración 040) y la prueba del tope del CSV de activos
-- (pruebas/test_inventario_activos.py, test_7).
-- Solo agrega el índice: no cambia datos, permisos ni RLS. Se puede correr
-- otra vez sin error. En una base que ya existe se aplica a mano (ver
-- db/README.md); con pocas filas tarda menos de un segundo.
-- =====================================================================

CREATE INDEX IF NOT EXISTS assets_parent_idx ON assets (organization_id, domain_id, parent_asset_id)
  WHERE parent_asset_id IS NOT NULL;
