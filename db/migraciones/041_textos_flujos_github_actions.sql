-- =====================================================================
-- Cirdan · db/migraciones/041_textos_flujos_github_actions.sql (RC-223)
-- Textos y mapeo a marcos de las reglas gha_untrusted_code y
-- gha_unpinned_action (#106): flujos de GitHub Actions inseguros en los
-- repos públicos de la organización declarada, que el recolector de
-- GitHub lee del mismo clon que ya baja para gitleaks
-- (cirdan/recolectores/flujos_github.py). Nada se ejecuta: solo se leen
-- los archivos de .github/workflows/.
-- Las reglas de scoring_rules van en la semilla 028, que necesita esta
-- migración antes (la FK de scoring_rules.code a scoring_rule_texts).
-- Los textos y su mapeo entran en la misma transacción por la FK
-- diferida de la 012.
-- Los textos son un borrador sin firmar (reviewed_by NULL): los revisa
-- Ernesto en el PR y, si los aprueba, la firma va en una migración que
-- los compara antes, como la 022.
-- Mapeo: ATT&CK T1195.001 en las dos (quien ataca compromete las
-- herramientas de desarrollo del software). gha_untrusted_code con
-- ISO/IEC 27001:2022 A.8.28 y CIS Controls v8.1 16.1 (desarrollo seguro
-- de la integración continua); gha_unpinned_action con A.5.21 y 16.4
-- (componentes de terceros de la cadena de suministro).
-- Se puede correr otra vez sin error y sin cambiar nada.
-- En una base que ya existe se aplica a mano antes de la semilla 028 y
-- antes de reconstruir la API (ver db/README.md).
-- =====================================================================

-- El texto lleva acentos, aunque psql corra en una consola con otra
-- página de códigos.
SET client_encoding = 'UTF8';

BEGIN;

INSERT INTO scoring_rule_texts (code, title, meaning, recommendation) VALUES
 ('gha_untrusted_code',
  'Un flujo de GitHub Actions de un repositorio público corre código o texto que escribe cualquier persona',
  'Un flujo de GitHub Actions de un repositorio público de la empresa toma algo que cualquier persona con cuenta de GitHub puede escribir, como el código de una solicitud de cambios, su título, su rama o un comentario, y lo corre con los permisos del repositorio. Así, alguien de fuera puede ejecutar sus propios comandos en la integración continua de la empresa, leer sus secretos o cambiar su código, y la revisión solo lee los archivos del flujo y nunca lo ejecuta.',
  'Pide a quien mantiene el repositorio que no baje el código de una solicitud de cambios en un flujo que corre con los permisos del repositorio, o que lo corra sin secretos ni permisos de escritura, y que pase los textos de la solicitud o del comentario a una variable de entorno en vez de pegarlos dentro del comando. Si el flujo ya corrió con una solicitud de alguien de fuera, cambia los secretos del repositorio.'),
 ('gha_unpinned_action',
  'Un repositorio público usa acciones de GitHub de terceros sin fijarlas a una versión exacta',
  'Los flujos de GitHub Actions de un repositorio público de la empresa usan acciones de otras personas u organizaciones por su etiqueta o su rama, como v1 o main, y no por el identificador exacto de un commit. Quien controla esa acción puede cambiar lo que hay detrás de la etiqueta sin avisar, y la siguiente vez que corra el flujo correrá su código con los permisos del repositorio.',
  'Pide a quien mantiene el repositorio que fije cada acción de terceros al identificador completo de su commit y que las actualice revisando cada cambio, por ejemplo con Dependabot. Las acciones de GitHub, como las de actions, no hace falta fijarlas.')
ON CONFLICT (code) DO NOTHING;

INSERT INTO scoring_rule_framework_mappings (
  rule_code, attack_version, attack_technique_id, attack_technique_name, attack_source_url, attack_unmapped_reason,
  iso_version, iso_control_id, iso_control_name, iso_source_url,
  cis_version, cis_safeguard_id, cis_safeguard_name, cis_source_url
) VALUES
  ('gha_untrusted_code', 'Enterprise v19', 'T1195.001',
   'Compromiso de la cadena de suministro: dependencias y herramientas de desarrollo de software',
   'https://attack.mitre.org/versions/v19/techniques/T1195/001/', NULL,
   'ISO/IEC 27001:2022', 'A.8.28', 'Codificación segura', 'https://www.iso.org/standard/27001',
   'CIS Controls v8.1', '16.1', 'Proceso de desarrollo seguro de aplicaciones', 'https://www.cisecurity.org/controls/v8-1'),
  ('gha_unpinned_action', 'Enterprise v19', 'T1195.001',
   'Compromiso de la cadena de suministro: dependencias y herramientas de desarrollo de software',
   'https://attack.mitre.org/versions/v19/techniques/T1195/001/', NULL,
   'ISO/IEC 27001:2022', 'A.5.21', 'Seguridad de la información en la cadena de suministro de TIC',
   'https://www.iso.org/standard/27001',
   'CIS Controls v8.1', '16.4', 'Inventario de componentes de software de terceros',
   'https://www.cisecurity.org/controls/v8-1')
ON CONFLICT (rule_code) DO NOTHING;

COMMIT;
