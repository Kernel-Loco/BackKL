# Documentos

| Documento | Qué es | Tarjeta |
|---|---|---|
| [`instalacion.md`](instalacion.md) | **Instalar LowTide desde cero**, backend y portal con los datos de demo, para alguien ajeno al equipo, y cómo publicarlo con el compose o con Terraform | #53 |
| [`openapi.json`](openapi.json) | OpenAPI de la API con ejemplos de cada cuerpo y de las respuestas de `api_v1/`. Se genera con `python -m cirdan.api.openapi --escribir` y `pruebas/test_openapi.py` revisa que esté al día | #53 |
| [`contrato_plugin.md`](contrato_plugin.md) | Contrato de plugin de los recolectores: esquema, interfaz, filtro de alcance, reintentos y respuestas grabadas | #13 |
| [`criterio_criticidad.md`](criterio_criticidad.md) | Criterio de criticidad: bandas, regla de piso y alerta | #29 |
| [`codigos_reglas.md`](codigos_reglas.md) | Lista de códigos del catálogo de reglas: las 42 reglas del juego v1 con categoría, severidad, tope y recolector, y cómo agregar un código | #30 |
| [`contrato_api_v1.md`](contrato_api_v1.md) | Contrato de API v1: endpoints, campos y JSON de ejemplo en [`api_v1/`](api_v1/) | #21 |
| [`dataset_ml.md`](dataset_ml.md) | Dataset semisintético del ML: plantillas, rúbrica de sensibilidad, reparto a ciegas y acuerdo entre etiquetadores | #33 |
| [`cuentas_de_prueba.md`](cuentas_de_prueba.md) | **Cuentas de prueba del portal y cómo pasar el MFA** (para todo el equipo) | #25 |
| [`politica_uso_etico.md`](politica_uso_etico.md) | Política de uso ético y alcance de LowTide: solo dominios autorizados, solo observación, datos personales, uso aceptable y cómo se cumple en el código | #6 |
| [`politica_seguridad_privacidad.md`](politica_seguridad_privacidad.md) | Política de seguridad y privacidad de LowTide: metodología de ISO/IEC 27001, controles del Anexo A que aplican, aviso de privacidad conforme a la LFPDPPP 2025, retención, derechos ARCO con el buzón arco@lowtidesec.com, validez legal, pendientes y términos de uso del portal | #78 y #96g |
| [`auditoria_interna.md`](auditoria_interna.md) | Primera auditoría interna de LowTide (ISO/IEC 27001, cláusula 9.2) del 24 nov 2026: programa, alcance, criterio, quién la hizo y su limitación, una muestra de 13 controles marcados Existe con su evidencia y los hallazgos con su decisión | #178 |
| [`revision_por_la_direccion.md`](revision_por_la_direccion.md) | Acta de la primera revisión por la dirección (ISO/IEC 27001, cláusula 9.3) del 24 nov 2026: las entradas de la norma, la medición de los objetivos de la sección 2.1 de la política, la aceptación de los pendientes de su sección 9 y las decisiones | #178 |
| [`plantilla_carta_autorizacion.md`](plantilla_carta_autorizacion.md) | Plantilla de la carta de autorización que firma quien controla cada dominio: alcance, vigencia, datos personales, firmas y Anexo A de actividades | #6 |
| [`hallazgos_esperados.md`](hallazgos_esperados.md) | Hallazgos esperados del dominio de prueba olmardo.com, por fuente, con código, severidad, fecha y estado | #10b |
| [`etapa4_ciberinteligencia.md`](etapa4_ciberinteligencia.md) | Etapa 4 · Ciberinteligencia: el ciclo de inteligencia con las piezas de LowTide, exposición contra compromiso (IOC y Pirámide del Dolor), el mapeo a MITRE ATT&CK y la capa de ATT&CK Navigator [`attack_navigator_lowtide.json`](attack_navigator_lowtide.json) | #58 |
| [`medicion_cobertura.md`](medicion_cobertura.md) | Cobertura por regla y superficie moderna, método de medición y límites para falsos positivos | #84 |
| [`reto_hackeo.md`](reto_hackeo.md) | Reto de hackeo para el grupo: permiso, alcance, reglas, cómo reportar, clasificación y registro de reportes con su arreglo | #85 |
| [`pentest.md`](pentest.md) | Vulnerabilidades y remediación con pruebas de penetración: alcance, 32 casos de aislamiento, autorización y sesión, nmap, hallazgos con CVSS 3.1 y su respuesta, y la sección para el documento integrado | #58b |
| [`pruebas_usuarios.md`](pruebas_usuarios.md) | Pruebas con usuarios en la VM: 3 personas ajenas al equipo, 5 tareas con guion, consentimiento, protocolo, cuestionario SUS y resultados con su tarjeta por cada tarea no completada | #50 |
| [`asvs_nivel1.md`](asvs_nivel1.md) | LowTide revisado con OWASP ASVS 5.0 nivel 1: los 70 requisitos con su estado y evidencia, y los pendientes con su arreglo. La lista oficial fijada está en `asvs/` | #75 |
| [`servicios_externos.md`](servicios_externos.md) | Servicios externos: cuenta y dueño, plan, costo, límite, vencimiento de la llave y plan B de cada uno, las licencias y el gasto real | #8 |

La base de datos se documenta en [`db/README.md`](../db/README.md).
