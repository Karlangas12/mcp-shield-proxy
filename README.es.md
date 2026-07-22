# mcp-shield-proxy

**Cortafuegos local para servidores MCP.** Se interpone entre tu cliente
(Claude Code, Claude Desktop, Cursor) y cualquier servidor MCP de terceros:
inspecciona las llamadas a herramientas antes de que se ejecuten, enmascara
credenciales, detecta inyecciones de prompts en lo que devuelven las
herramientas y deja constancia de todo en un registro verificable.

```
cliente MCP  ⇄  [ mcp-shield-proxy ]  ⇄  servidor MCP de terceros
                        │
                        └─→ ~/.mcp-shield/audit.log  (encadenado con HMAC)
```

## El problema

Un servidor MCP corre **en tu máquina, con tus permisos**. Cuando instalas uno
de terceros le estás concediendo, de hecho, lo mismo que a cualquier programa
que ejecutes: leer tus ficheros, lanzar comandos, hablar con la red. Y hay un
riesgo añadido que no existe en el software normal: el contenido que devuelve
una herramienta entra en el contexto del modelo, así que un fichero o una
página web pueden llevar instrucciones dirigidas al agente.

Este proxy no elimina ese riesgo, pero pone una barrera entre los dos y deja
rastro de lo que pasa.

## Instalación

```bash
npx @motor3/mcp-shield-proxy init      # crea mcp-shield.config.yaml
```

Luego envuelve el servidor en la configuración de tu cliente:

```jsonc
// claude_desktop_config.json  /  .cursor/mcp.json
{
  "mcpServers": {
    "mi-servidor": {
      "command": "npx",
      "args": ["-y", "@motor3/mcp-shield-proxy", "--", "node", "/ruta/servidor.js"]
    }
  }
}
```

En Claude Code:

```bash
claude mcp add mi-servidor -- npx -y @motor3/mcp-shield-proxy -- node /ruta/servidor.js
```

## Qué hace

### 1. Control de herramientas

Permitir, pedir confirmación o bloquear, por expresión regular. Las reglas se
evalúan en orden y gana la primera que casa, así que las excepciones van antes
que la regla general.

```yaml
tools:
  default: allow
  rules:
    - match: "git_status"      # excepción, primero
      action: allow
    - match: "git_.*"
      action: ask
    - match: "(bash|exec|execute_command)"
      action: block
      reason: "Ejecuta comandos arbitrarios."
  hideBlocked: true            # las bloqueadas ni aparecen en el catálogo
```

El patrón se **ancla a nombre completo**: `bash` casa con `bash`, no con
`bashful_helper`. Para prefijos, escribe `bash.*`.

Cuando se bloquea una llamada, el modelo recibe un resultado con `isError` que
explica el motivo, no un error de protocolo. Así entiende qué ha pasado y no
reintenta a ciegas.

### 2. Enmascarado de credenciales

Detecta y enmascara en **ambos sentidos**: en los argumentos (para que una
credencial no salga de tu máquina) y en las respuestas (para que una herramienta
que ha leído un `.env` no vuelque la clave en el contexto).

| Detector | Cubre |
| --- | --- |
| `aws` | `AKIA…`, `ASIA…` y demás prefijos |
| `openai` / `anthropic` | `sk-…`, `sk-proj-…`, `sk-ant-…` |
| `github` / `google` / `slack` / `stripe` | tokens con formato propio |
| `jwt` | tokens de tres bloques base64url |
| `private_key` | bloques PEM completos |
| `generic_assignment` | `API_KEY = "…"` como última red |
| `email` / `credit_card` | PII (desactivados por defecto) |

El enmascarado conserva la cola: `[REDACTADO:aws_access_key_id…MPLE]`. Suficiente
para saber *qué* credencial se filtró, inútil para quien la reciba.

La tarjeta de crédito se valida con Luhn, para no marcar cualquier número de
pedido de 16 cifras.

### 3. Detección de inyección de prompts

Analiza el texto que devuelven las herramientas antes de que llegue al modelo.
Puntuación acumulativa sobre una docena de patrones: órdenes de ignorar
instrucciones previas, suplantación de turnos de sistema, exfiltración por URL o
por imagen Markdown, caracteres invisibles, marcas de dirección Unicode,
instrucciones escondidas en comentarios HTML.

Por defecto **avisa en lugar de bloquear**: envuelve el contenido en una
advertencia que le indica al modelo que lo trate como datos y no como
instrucciones. El contenido sigue llegando, porque puede ser legítimo y
necesario.

> **Límite honesto:** esto es una heurística. Detecta los ataques publicados y
> los descuidados; un atacante que conozca estas reglas las esquiva. Su valor
> está en subir el coste del ataque y en dejar rastro, no en ser infranqueable.

### 4. Presupuesto de llamadas

Tope global y por herramienta. Frena los bucles de agentes que queman saldo o
martillean una API de pago.

```yaml
budget:
  toolCallsPerMinute: 60
  perTool:
    web_search: 10
```

### 5. Auditoría verificable

JSONL en `~/.mcp-shield/audit.log`. Cada registro incorpora el hash del
anterior, encadenado con HMAC-SHA256, de modo que alterar o borrar una línea
pasada rompe la cadena:

```bash
mcp-shield-proxy verify
# ✓ Auditoría íntegra: 1.284 registro(s) verificado(s).
```

Los argumentos de las llamadas **no** se registran por defecto: hacerlo
convertiría la auditoría en la mayor concentración de datos sensibles de tu
máquina. Actívalo con `audit.includeArguments` si lo necesitas.

> Qué garantiza: nadie edita el historial sin dejar rastro.
> Qué no garantiza: quien pueda leer `audit.key` puede reescribir la cadena
> entera y volver a firmarla. Es a prueba de manipulación encubierta, no de un
> atacante con root.

## Comandos

```bash
mcp-shield-proxy -- node servidor.js       # vigilar por stdio
mcp-shield-proxy --command "node srv.js"   # equivalente
mcp-shield-proxy --url https://host/mcp    # vigilar por HTTP/SSE
mcp-shield-proxy init                      # crear configuración
mcp-shield-proxy check                     # validar y mostrar la política
mcp-shield-proxy verify                    # verificar la auditoría
```

| Opción | Efecto |
| --- | --- |
| `--config <ruta>` | Fichero concreto (por defecto se busca solo) |
| `-n, --name <n>` | Nombre del servidor en la auditoría |
| `-p, --port <n>` | Puerto local en modo HTTP (por defecto 8231) |
| `--no-audit` | Desactiva el registro |

La configuración se busca en el directorio actual, subiendo por el árbol, y
luego en `~/.mcp-shield/`. Así conviven una política global y una más estricta
por proyecto.

## Rendimiento

La inspección se ejecuta en el camino crítico de cada mensaje, así que el
presupuesto es estricto: **menos de 5 ms por mensaje**. Medido en el equipo de
desarrollo (Node 22, Windows 11):

| Operación | media | p50 | p99 |
| --- | --- | --- | --- |
| Llamada permitida | 0,004 ms | 0,003 ms | 0,016 ms |
| Llamada bloqueada | 0,001 ms | 0,001 ms | 0,004 ms |
| Respuesta ~4 KB | 0,062 ms | 0,057 ms | 0,143 ms |
| Respuesta ~4 KB con secreto | 0,083 ms | 0,071 ms | 0,237 ms |

Unas 20 veces por debajo del presupuesto en el peor caso medido. Los tests
comprueban el p99, no la media: un proxy que se atasca una vez de cada cien
produce tirones visibles que la media esconde.

## Decisiones de diseño

**Se falla cerrado.** Si una acción `ask` no encuentra terminal donde preguntar
(cliente en segundo plano, CI), se bloquea. Si nadie puede autorizar, nadie
autoriza. Configurable con `prompt.fallback`.

**La confirmación no usa stdin.** En el transporte stdio, stdin y stdout son las
tuberías del protocolo. El proxy abre la terminal de control directamente
(`/dev/tty`, `CONIN$`), que es un canal distinto.

**Se arregla el stdout del servidor.** El transporte prohíbe escribir en stdout
cualquier cosa que no sea JSON-RPC, pero muchos servidores registran ahí sus
trazas y corrompen la sesión. El proxy las desvía a stderr.

**Sin configuración, no bloquea nada por defecto.** Un cortafuegos que estorba
desde el minuto uno acaba desinstalado, y entonces no protege de nada. El
saneado de secretos y la auditoría sí están activos. Ejecuta `init` para
endurecer la política.

## Uso como librería

```ts
import { createInspector, loadConfig } from '@motor3/mcp-shield-proxy';

const { config } = await loadConfig();
const inspector = createInspector({ config });

const inspection = await inspector.inspectOutbound(mensaje);
if (inspection.verdict === 'blocked') { /* ... */ }
```

## Estado

v0.1.0. Transporte stdio completo y probado de extremo a extremo. El transporte
HTTP/SSE está implementado pero **sólo cubierto por tests unitarios**: falta
validarlo contra servidores remotos reales antes de recomendarlo en producción.

## Licencia

MIT
