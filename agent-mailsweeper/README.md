# MailSweeper

Agente de línea de comandos que revisa tu correo (por IMAP o a través de Outlook de escritorio), clasifica cada mensaje con Claude y limpia la bandeja:

| Categoría | Acción por defecto |
|---|---|
| `phishing` | **cuarentena** en la carpeta `MailSweeper/Phishing` (nunca se borra) |
| `spam` | papelera |
| `publicidad` | papelera |
| `newsletter`, `notificacion`, `personal`, `otro` | no se tocan |

Todo es configurable en `config.toml`.

## Cómo funciona

1. **Busca** correos recientes (sin marcarlos como leídos) y se salta los destacados con estrella o bandera.
2. **Analiza señales técnicas sin IA**: resultados SPF/DKIM/DMARC, nombre visible que muestra otra dirección, `Reply-To` de otro dominio, enlaces que dicen ir a un sitio y llevan a otro, enlaces a IPs o punycode, acortadores y adjuntos peligrosos (`.exe`, `.html`, `factura.pdf.exe`...).
3. **Clasifica con Claude** (`claude-opus-5-5`, esfuerzo `low`, salida JSON validada) usando el correo y esas señales.
4. **Decide**: aplica la acción de la categoría solo si la confianza supera `min_confidence` (0.80 por defecto). Los correos dudosos quedan donde están y salen en el informe para que los revises tú.
5. **Informa**: muestra el phishing con sus indicios, lo que va a la papelera, los dudosos y los remitentes de publicidad más frecuentes (indicando cuáles tienen enlace de baja).

### Medidas de seguridad

- **Simulación por defecto.** Sin `--apply` no se toca nada. Con `--apply` primero muestra el plan y pide confirmación.
- **Nada se borra para siempre**: todo va a la papelera o a la carpeta de cuarentena.
- **Se puede deshacer**: `mailsweeper restore` devuelve los correos a su carpeta. Un correo restaurado no se vuelve a tocar.
- **Lista de confianza a prueba de suplantación**: si un remitente de confianza falla SPF/DKIM/DMARC, se analiza igualmente.
- **Resistente a inyección de instrucciones**: el contenido del correo se le pasa a Claude como datos no confiables. Un correo que intente dar órdenes al clasificador se trata como indicio de fraude.
- Las credenciales se quedan en tu PC (`.env`). A Claude solo se envían las cabeceras, los enlaces y hasta 6000 caracteres del cuerpo de cada correo analizado.

## Instalación

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
copy .env.example .env
copy config.example.toml config.toml
```

### 1. Correo (`.env`)

Elige el conector con `MAIL_BACKEND`.

#### Opción A: IMAP (`MAIL_BACKEND=imap`)

Pon `MAIL_BACKEND=imap`, quita el `#` de las líneas `IMAP_*` y rellena `IMAP_HOST`, `IMAP_USER` e `IMAP_PASSWORD`. Usa una **contraseña de aplicación**, no tu contraseña normal:

- **Gmail**: activa la verificación en dos pasos y crea la contraseña en <https://myaccount.google.com/apppasswords>. Servidor `imap.gmail.com`.
- **Yahoo** (`imap.mail.yahoo.com`), **iCloud** (`imap.mail.me.com`), **Zoho**, **Fastmail** y la mayoría de hostings también permiten contraseñas de aplicación.
- **Outlook.com / Microsoft 365 no funcionan por IMAP**: Microsoft solo acepta OAuth2. Para esas cuentas usa la opción B.

#### Opción B: Outlook de escritorio (`MAIL_BACKEND=outlook`, solo Windows)

MailSweeper controla el **Outlook clásico** instalado en tu PC: Outlook ya tiene tu sesión iniciada, así que no hace falta contraseña, Azure ni OAuth.

1. Abre Outlook y, si está activado, **desactiva el interruptor "Nuevo Outlook"** (arriba a la derecha). El nuevo Outlook no permite que otros programas lo controlen.
2. Comprueba que tu cuenta de Outlook.com o Microsoft 365 aparece en el Outlook clásico.
3. En `.env` pon `MAIL_BACKEND=outlook`. Si tienes varias cuentas, añade `OUTLOOK_ACCOUNT=tu_correo@outlook.com`.

Notas:
- La carpeta `INBOX` de la configuración es tu Bandeja de entrada.
- La papelera es "Elementos eliminados".
- `MailSweeper/Phishing` se crea en la raíz de la cuenta.
- Puedes indicar otras carpetas por su ruta, por ejemplo `"Bandeja de entrada/Promos"`.
- La primera vez Outlook puede mostrar el aviso "un programa intenta acceder a tu correo". Con un antivirus activo (Windows Defender cuenta) no suele aparecer.

Comprueba la conexión y la papelera detectada:

```powershell
mailsweeper folders
```

### 2. Claude

Con `CLAUDE_BACKEND` en `.env` eliges quién paga la clasificación:

| `CLAUDE_BACKEND` | Se cobra a | Necesita |
|---|---|---|
| `api` (por defecto) | saldo de API en la Console de Claude | API key o `ant auth login` |
| `max` | límites de uso de tu plan Claude Max/Pro, sin coste en dinero | Claude Code instalado y con sesión iniciada |

#### Modo `max`: tu plan a través de Claude Code

MailSweeper ejecuta el `claude` oficial (`claude -p`) con tu sesión, usando el mismo prompt y el mismo esquema JSON que el modo `api`.

- **Credencial (recomendado)**: en PowerShell ejecuta `claude setup-token` e inicia sesión con tu cuenta Max. Copia el token que muestra en tu `.env` como `CLAUDE_CODE_OAUTH_TOKEN=...`. Es de tu plan, dura un año y está pensado para scripts. No lo compartas ni lo pegues en ningún chat.
- **Alternativa**: ejecuta `claude`, escribe `/login` y sal con `/exit`. En algunos casos la sesión caduca y `claude -p` responde "OAuth access token has expired"; si te pasa, usa el token de arriba.
- **Seguridad**: Claude Code se ejecuta sin herramientas, sin MCP, con permisos denegados por defecto, en una carpeta vacía y sin guardar sesiones.
- **Nunca usa tu API key en este modo**: se la quita al proceso de Claude Code, que de lo contrario la usaría en vez de tu plan.
- **Límites compartidos**: lo que gasta sale de los límites de tu plan, los mismos que usas en Claude Code. Para gastar menos, pon en `config.toml` `max_model = "claude-sonnet-5-5"`.
- **Es más lento** que la API: cada correo arranca Claude Code y se lanzan como máximo 2 a la vez.
- **Si llegas al límite** de tu plan (de la sesión o de la semana), se detiene sin perder lo ya clasificado y reintenta el resto en la siguiente ejecución.
- **Uso personal**: las condiciones de Anthropic permiten usar el Claude Code oficial con tu propia suscripción, pero no ofrecerlo a otras personas. No distribuyas este modo.

#### Modo `api`

Opción recomendada: inicia sesión con la CLI `ant`, sin crear ninguna clave.

```powershell
ant auth login
```

En Windows, `ant` se instala con `go install github.com/anthropics/anthropic-cli/v2/cmd/ant@latest` o desde el zip de <https://github.com/anthropics/anthropic-cli/releases>.

Alternativa: crea una API key en <https://platform.claude.com/settings/keys> y ponla en `.env` como `ANTHROPIC_API_KEY=...`.

El uso de la API se cobra a tu organización de la Console de Claude, no a tu plan de claude.ai.

> Si usas Claude Code en la misma máquina y te avisa de que su `/login` va a caducar o ha caducado, ejecuta `/login` antes de continuar. Si no lo haces, Claude Code puede cambiar a esta sesión de `ant` sin preguntarte, y la conversación se cobraría a la organización de la Console.

## Uso

```powershell
# Simulación: analiza y muestra qué haría (no toca nada)
mailsweeper scan

# Opciones útiles
mailsweeper scan --limit 20 --since 7 --unread --folder INBOX

# Aplicar (reutiliza lo clasificado en la simulación, así que no vuelve a pagar a Claude)
mailsweeper scan --apply

# Aplicar exactamente lo revisado en la simulación N: no clasifica ni toca correos
# que llegaron después, y salta los que cambiaron (movidos, restaurados, etc.)
mailsweeper scan --apply --from-run 17

# Historial y detalle de una ejecución
mailsweeper history
mailsweeper history --run 3

# Deshacer la última ejecución aplicada (o una concreta)
mailsweeper restore
mailsweeper restore --run 3
```

Si un correo ya se trató en una ejecución aplicada, no se vuelve a analizar. Los que dieron error se reintentan en la siguiente ejecución.

## Coste aproximado

Medido con correo real: 10 correos costaron unos **0,24 USD**, es decir, unos **2–3 centavos de dólar por correo** con `claude-opus-5-5`. Cada correo usa unos 4.000 tokens de entrada (cabeceras, enlaces y hasta 6000 caracteres del cuerpo) y unos 200 de salida. El prompt de sistema se reutiliza desde la caché.

Para gastar menos:
- `max_body_chars = 3000` en `config.toml` reduce la entrada casi a la mitad.
- `model = "claude-haiku-5-5"` cuesta unas 40 veces menos, pero tiene menos criterio en los casos dudosos.
- Clasificar un correo una vez basta: `scan --apply` reutiliza lo que ya se clasificó en la simulación.

Al final de cada ejecución se muestra el total de tokens.

## Configuración (`config.toml`)

- `[actions]`: qué hacer con cada categoría: `"none"`, `"trash"` o `"move:Carpeta/Sub"`. Por ejemplo, para mover las newsletters a una carpeta: `newsletter = "move:MailSweeper/Newsletters"`.
- `[lists] allow`: remitentes que nunca se tocan, como `"jefe@empresa.com"` o `"@mibanco.com"`.
- `[lists] block`: remitentes que siempre van a la papelera sin consultar a Claude.
- `[classifier] min_confidence`: súbelo para ser más prudente, bájalo para limpiar más.

## Estructura

```
src/mailsweeper/
  cli.py         comandos scan / restore / history / folders
  config.py      config.toml + .env
  mailbox.py     IMAP: buscar, descargar sin marcar como leído, mover
  outlook.py     Outlook clásico vía COM (misma interfaz que mailbox.py)
  parser.py      MIME -> texto, enlaces, adjuntos, Authentication-Results
  heuristics.py  señales técnicas de phishing / correo masivo
  classifier.py  prompt + llamada a la API de Claude con salida JSON
  claude_code.py modo max: misma clasificación vía `claude -p` con tu plan
  sweeper.py     orquestación, decisión, aplicación y restauración
  store.py       historial SQLite (mailsweeper.db)
  report.py      informe en consola
tests/           pruebas sin red (IMAP, Outlook y Claude simulados)
```

```powershell
pytest
```
