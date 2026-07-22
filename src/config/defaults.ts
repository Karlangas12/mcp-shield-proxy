/**
 * Configuración por defecto y plantilla que genera `init`.
 *
 * La lista negra de partida cubre las herramientas que, en los servidores MCP
 * más usados, pueden causar daño irreversible: ejecución de comandos, borrado
 * de ficheros y DDL de base de datos. Es el mínimo con el que el proxy aporta
 * valor sin que el usuario tenga que investigar nada.
 */

/**
 * Contenido del `mcp-shield.config.yaml` que crea `init`.
 *
 * Se escribe como texto en lugar de serializar un objeto para poder incluir los
 * comentarios: la configuración de una herramienta de seguridad tiene que
 * explicarse sola, porque quien la edita se juega algo.
 */
export const DEFAULT_CONFIG_YAML = `# mcp-shield-proxy — configuración
#
# Cortafuegos local entre tu cliente MCP y los servidores MCP de terceros.
# Documentación: https://github.com/motor3/mcp-shield-proxy
#
# Criterio general: se falla cerrado. Si algo no se puede comprobar
# (no hay terminal para confirmar, se agota el presupuesto), se bloquea.

version: 1

# Nombre con el que este servidor aparece en la auditoría.
server: mi-servidor-mcp

# --- Control de herramientas -------------------------------------------------
tools:
  # Qué hacer con las herramientas que no casan con ninguna regla.
  # allow | ask | block
  default: allow

  # Se evalúan en orden: gana la primera que casa. Escribe las excepciones
  # ANTES que la regla general.
  #
  # El patrón se ancla a nombre completo: "bash" casa con "bash", no con
  # "bashful". Para prefijos, escribe "bash.*" explícitamente.
  rules:
    # Ejecución arbitraria de comandos: el mayor riesgo de un servidor MCP.
    - match: "(bash|shell|sh|zsh|powershell|cmd|exec|execute_command|run_command|run_shell.*)"
      action: ask
      reason: "Ejecuta comandos arbitrarios en tu máquina."

    # Borrado y sobrescritura: daño irreversible.
    - match: "(delete_file|remove_file|rm|unlink|rmdir|delete_directory|move_file)"
      action: ask
      reason: "Borra o mueve ficheros de forma irreversible."

    # DDL de base de datos: un DROP no se deshace.
    - match: "(sql_drop|drop_table|drop_database|truncate.*|execute_sql|run_query)"
      action: ask
      reason: "Puede destruir datos de forma irreversible."

    # Credenciales y configuración sensible.
    - match: "(read_env|get_secret.*|read_credentials|.*_ssh_key)"
      action: block
      reason: "Acceso directo a credenciales."

  # Oculta del catálogo las herramientas bloqueadas, para que el modelo no
  # malgaste turnos intentando usarlas.
  hideBlocked: true

# --- Secretos y datos personales ---------------------------------------------
secrets:
  enabled: true
  # outbound (argumentos) | inbound (respuestas) | both
  direction: both
  # warn | redact | block
  action: redact
  detectors:
    - aws
    - openai
    - anthropic
    - github
    - google
    - slack
    - stripe
    - jwt
    - private_key
    - generic_assignment
    # Descomenta si también quieres enmascarar datos personales.
    # Ojo: "email" genera bastantes falsos positivos en código y documentación.
    # - email
    # - credit_card
  # Caracteres finales que se conservan al enmascarar, para poder identificar
  # QUÉ credencial se filtró sin exponerla. A 0, se oculta entera.
  keepLast: 4
  custom: []
    # - name: clave_interna
    #   pattern: "ACME-[0-9A-F]{32}"

# --- Inyección de prompts ----------------------------------------------------
injection:
  enabled: true
  # warn envuelve el contenido en una advertencia para el modelo (recomendado).
  # redact lo sustituye. block descarta la respuesta entera.
  #
  # La detección es heurística: bloquear por defecto produce falsos positivos
  # molestos (un texto sobre seguridad dispara varios patrones a la vez).
  action: warn
  threshold: 5
  custom: []

# --- Presupuesto de llamadas -------------------------------------------------
# Frena los bucles de agentes que queman saldo o martillean una API.
budget:
  enabled: true
  toolCallsPerMinute: 60
  perTool: {}
    # web_search: 10

# --- Auditoría ---------------------------------------------------------------
audit:
  enabled: true
  path: ~/.mcp-shield/audit.log
  # Encadena cada registro con un HMAC: alterar el historial deja rastro.
  # Verifícalo con: mcp-shield-proxy verify
  sign: true
  # Registrar los argumentos completos de cada llamada.
  # Apagado por defecto: convertiría la auditoría en la mayor concentración
  # de datos sensibles de tu máquina.
  includeArguments: false

# --- Confirmación interactiva ------------------------------------------------
prompt:
  # Qué hacer con una acción "ask" cuando no hay terminal donde preguntar
  # (CI, cliente en segundo plano). Por defecto se bloquea: si nadie puede
  # autorizar, nadie autoriza.
  fallback: block
  timeoutMs: 30000

# --- Registro ----------------------------------------------------------------
log:
  level: info
  # El transporte stdio prohíbe escribir en stdout cualquier cosa que no sea
  # JSON-RPC. Con false, esas líneas se desvían a stderr en lugar de corromper
  # la sesión.
  passthroughNonJson: false
`;

/** Nombres que se buscan al localizar la configuración, en orden de prioridad. */
export const CONFIG_FILENAMES = [
  'mcp-shield.config.yaml',
  'mcp-shield.config.yml',
  'mcp-shield.config.json',
  '.mcp-shield.yaml',
  '.mcp-shield.yml',
  '.mcp-shield.json',
] as const;
