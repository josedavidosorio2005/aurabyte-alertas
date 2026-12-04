# Aurabyte Radar

Web pública en español que reúne las incorporaciones y revisiones de [CISA KEV](https://github.com/cisagov/kev-data), [NVD](https://nvd.nist.gov/developers/vulnerabilities) y [GitHub Advisory Database](https://docs.github.com/en/rest/security-advisories/global-advisories). Incluye enlaces a las fuentes, búsqueda por CVE o producto, filtros de severidad y explotación conocida, y RSS en `/api/feed.xml`.

## Desarrollo

Requiere Node.js 22.13 o posterior. Ejecuta `npm ci`, `npm run build` y aplica la migración en tu base local antes de iniciar `npm run dev`.

```sh
node --import ./scripts/sites-env.mjs ./node_modules/wrangler/bin/wrangler.js d1 execute DB --local --config dist/server/wrangler.json --persist-to .wrangler/state --file drizzle/0000_next_sphinx.sql
node --test tests/radar.test.mjs
```

La base D1 conserva las revisiones de los avisos y el avance por fuente. Al abrir el sitio por primera vez puede mostrar un corte inicial de las APIs. El panel consulta los cambios cada minuto mientras está visible y muestra fechas de Colombia. El buscador cubre los avisos presentados en el radar.

## Suscripciones

Una persona elige el canal y la frecuencia. Para WhatsApp indica su número internacional y para correo indica su dirección. Si el proveedor está pendiente, la persona puede autorizar una invitación cuando se habilite. La solicitud vence a los 30 días. El enlace de confirmación enviado al destino vence en 24 horas. Telegram utiliza un enlace al bot y el usuario debe pulsar Iniciar. El modo inmediato agrupa los cambios de cada ciclo y el diario agrupa las novedades desde la entrega anterior, a partir de las 08:00 de Bogotá. Cada envío contiene un enlace de baja y el bot también acepta /stop.

Los contactos se cifran con AES-GCM y se deduplican mediante HMAC. El navegador no tiene acceso a los secretos ni al directorio de personas. Las variables se configuran en el servidor. Conserva una copia segura de RADAR_KEY antes de migrar de alojamiento, ya que cambiarla requiere migrar los contactos cifrados y los enlaces vigentes.

| Configuración | Variables |
| --- | --- |
| Web y almacenamiento | DB (D1), PUBLIC_ORIGIN (origen HTTPS), RADAR_KEY (32 bytes aleatorios en base64) |
| Correo | RESEND_API_KEY y EMAIL_FROM (remitente con dominio verificado en Resend) |
| Telegram | TELEGRAM_BOT_TOKEN y TELEGRAM_BOT_NAME (sin @). Usa un bot dedicado sin webhook, porque el servicio recibe los comandos con getUpdates. |
| WhatsApp Cloud API | WA_ACCESS_TOKEN, WA_PHONE_ID, WA_CONFIRM_TEMPLATE y WA_ALERT_TEMPLATE. Opcionales WA_LANGUAGE (es) y WA_GRAPH_VERSION (v27.0). |
| Consultas con cuota propia | NVD_API_KEY y GITHUB_READ_TOKEN, opcionales |
| Actualización programada | RADAR_JOB_KEY, secreto usado para firmar las peticiones de mantenimiento |

Para WhatsApp, configura dos plantillas aprobadas del mismo idioma. La primera tendrá un parámetro de texto para el enlace de confirmación. La segunda tendrá dos parámetros de texto, el resumen y el enlace de baja. Ejemplo para confirmación: «Solicitaste avisos de seguridad de Aurabyte. Para confirmar tu suscripción abre {{1}}. Este enlace vence en 24 horas.» Ejemplo de alerta: «Actualización de Aurabyte Radar. {{1}}. Puedes cancelar tu suscripción en {{2}}. Gracias.»

## Actualización desatendida

La tarea vinculada al sitio invoca `POST /api/jobs` cada hora. El repositorio incluye un flujo adicional de GitHub Actions previsto cada cinco minutos. Solo se ejecuta automáticamente en el repositorio público designado y requiere configurar RADAR_GITHUB_REPO_ID con su ID numérico en el servidor. Para un repositorio privado requiere activar la variable RADAR_ENABLE_CRON en GitHub. El flujo se autentica con un token OIDC de corta duración emitido por GitHub. Cada ejecución comprueba CISA y GitHub si están pendientes y NVD cada dos horas, avanza la paginación si quedan resultados y procesa invitaciones y envíos pendientes. Los fallos mantienen el cursor previo de la fuente y se reintentan. Las cuotas de los proveedores, la programación y el momento de publicación de cada fuente determinan la demora. El primer recorrido por una fuente carga su historial reciente sin enviar alertas masivas.

Para ejecutar el ciclo desde una tarea vinculada, consulta los metadatos privados del sitio como propietario y recupera el valor de servicio siwc_bypass_bearer_token sin imprimirlo. Invoca `scripts/radar-job.py` con RADAR_ORIGIN igual al origen publicado y pasa la credencial por stdin. El servidor conserva como RADAR_JOB_KEY el SHA-256 hexadecimal de la concatenación de «aurabyte-job-v1:» con esa credencial. La petición lleva solo la hora en milisegundos y una firma HMAC de «tick:» seguida de la hora. Si el propietario rota la credencial de servicio, debe actualizar el secreto derivado. Comprueba los resultados por fuente en `GET /api/radar`.

En despliegues propios puede usarse un valor aleatorio independiente para RADAR_JOB_KEY y firmar directamente las peticiones. Los webhooks o las claves de terceros nunca se incluyen en Git.

## Publicar desde GitHub

En Settings → Pages → Build and deployment, selecciona GitHub Actions. Cada cambio en main ejecuta pruebas, compila la interfaz y publica GitHub Pages. La web pública usa el servidor de Aurabyte Radar para los contactos, las confirmaciones y los envíos. Las versiones del servidor se despliegan en el alojamiento del Worker.

Para activar un canal, guarda las variables de su fila en Settings → Secrets and variables → Actions como Repository secrets. Usa solo la dirección en EMAIL_FROM. En Actions → Conectar un canal de alertas → Run workflow selecciona el canal. El flujo autentica al repositorio mediante OIDC y el servidor guarda los valores cifrados. En WhatsApp puedes definir WA_LANGUAGE como variable del repositorio si tus plantillas usan otro idioma. El indicador de canal refleja que hay configuración. Confirma la recepción en una cuenta propia antes de anunciar el servicio.
