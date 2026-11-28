# Guía de uso de SaiRecon

**Versión:** 1.0.0  
**Actualizado:** 2026-11-28  
**Plataformas:** Windows, Linux y macOS

> Esta guía explica cómo instalar SaiRecon, configurar el alcance, lanzar
> escaneos individuales o por lotes y controlar el tráfico de red.
>
> **Aviso legal:** usa SaiRecon únicamente contra dominios que estés
> autorizado a probar (tu propio patrimonio, un contrato de pentest o el
> alcance de un programa de bug bounty). El rate limit protege la red, pero
> **no sustituye la autorización**.

---

## Índice

1. [Qué es SaiRecon](#1-qué-es-sairecon)
2. [Requisitos](#2-requisitos)
3. [Instalación](#3-instalación)
4. [Verificación](#4-verificación)
5. [Configurar el alcance: `outofscope.txt`](#5-configurar-el-alcance-outofscopetxt)
6. [Lista de dominios: `dominios.txt`](#6-lista-de-dominios-dominostxt)
7. [Escaneo individual](#7-escaneo-individual)
8. [Escaneo por lotes](#8-escaneo-por-lotes)
9. [Control de red](#9-control-de-red)
10. [Módulos](#10-módulos)
11. [Resultados y reportes](#11-resultados-y-reportes)
12. [Recetas útiles](#12-recetas-útiles)
13. [Solución de problemas](#13-solución-de-problemas)
14. [Buenas prácticas](#14-buenas-prácticas)
15. [Archivos nuevos](#15-archivos-nuevos)

---

## 1. Qué es SaiRecon

SaiRecon es una CLI que orquesta herramientas de reconocimiento
(subfinder, httpx, dnsx, naabu, katana, gau, ffuf, etc.) en un solo pipeline.
No incluye exploits ni código de ataque: solo descubrimiento y fingerprinting.

Características importantes de esta versión:

- **Instalador integrado** (`sairecon install`).
- **Rate limit global** y flags de concurrencia para cada herramienta.
- **`outofscope.txt`** para excluir dominios antes de generar tráfico.
- **Escaneo por lotes** desde `dominios.txt` con `scan-dominios.bat`.
- **Sin nmap**: el módulo `port_scan` usa únicamente **naabu**.
- **Windows sin crashes de Unicode** en la salida de las herramientas.

---

## 2. Requisitos

| Componente | Versión / nota |
|---|---|
| Python | 3.9 o superior (probado con 3.12) |
| Go | 1.22 o superior, solo para las herramientas Go |
| Git | Opcional, para clonar o actualizar |
| Sistema | Windows 10/11, Linux o macOS |

En Windows, las herramientas Go suelen instalarse en
`%USERPROFILE%\go\bin`. SaiRecon busca ahí aunque esa carpeta no esté en el
`PATH`.

---

## 3. Instalación

### 3.1 Instalación recomendada

Desde la carpeta del proyecto:

```powershell
cd D:\bugbounty\reconproepic\sairecon

# Ver qué falta
sairecon install --check

# Instalar dependencias Python + herramientas Go
sairecon install -y

# Verificar
sairecon doctor
```

Si el comando `sairecon` no se reconoce, usa el Python del proyecto:

```powershell
.\.venv\Scripts\python.exe -m sairecon.cli install -y
.\.venv\Scripts\python.exe -m sairecon.cli doctor
```

### 3.2 Instalación por partes

```powershell
sairecon install --python   # solo pip: requests, dnspython, rich, wafw00f, arjun...
sairecon install --go       # solo go install: subfinder, httpx, naabu, katana...
```

### 3.3 Instaladores clásicos

También existen los scripts originales:

```powershell
# Windows (PowerShell)
.\install_tools_windows.ps1

# Linux / macOS
chmod +x install_tools.sh
./install_tools.sh
```

El instalador de Windows ya no instala nmap.

### 3.4 Si Go no está en el PATH

Añade `%USERPROFILE%\go\bin` al `PATH` y abre una terminal nueva:

```powershell
setx PATH "$env:USERPROFILE\go\bin;$env:PATH"
```

---

## 4. Verificación

```powershell
sairecon doctor
```

Muestra:

- estado de cada herramienta externa;
- si existe `outofscope.txt` y cuántos dominios contiene;
- dependencias Python.

Comprobación rápida sin enviar tráfico:

```powershell
sairecon scan example.com --dry-run
```

El `--dry-run` imprime la configuración y los módulos, pero **no hace ninguna
petición de red**.

---

## 5. Configurar el alcance: `outofscope.txt`

SaiRecon busca `outofscope.txt` en este orden:

1. El directorio actual.
2. La raíz del proyecto.

También puedes indicar otro archivo:

```powershell
sairecon scan example.com --out-of-scope ruta\mi-scope.txt
```

### 5.1 Formato

Un dominio por línea. Las líneas vacías y las que empiezan por `#` se ignoran.
Los comentarios al final de una línea también se ignoran si van precedidos de
espacio y `#`.

```text
# Ejemplo de outofscope.txt
example.com
*.internal.example.com
https://staging.example.com/path
```

Reglas:

- `example.com` excluye `example.com` **y todos sus subdominios**
  (`api.example.com`, `dev.api.example.com`, etc.).
- `*.example.com` y `.example.com` se aceptan y equivalen a `example.com`.
- Una URL completa se reduce a su hostname.
- No se permiten excepciones dentro de un dominio excluido: si excluyes
  `example.com`, no puedes volver a incluir `api.example.com`.

### 5.2 Comportamiento

- Si el **target completo** está en `outofscope.txt`, SaiRecon aborta con
  código 2 y no envía tráfico.
- Si un subdominio descubierto está excluido, se elimina **antes** de DNS,
  HTTP, puertos, crawling y content discovery.
- El informe JSON incluye la lista `out_of_scope` aplicada.

### 5.3 El archivo incluido

El `outofscope.txt` del proyecto viene prellenado con las exclusiones del
VDP de United Airlines (hotels, vacations, cars, uatp, business2, etc.).
Si vas a escanear otro programa, **edítalo** para reflejar su alcance real.

Para desactivar el filtro (peligroso):

```powershell
sairecon scan example.com --no-out-of-scope
```

---

## 6. Lista de dominios: `dominios.txt`

`dominios.txt` es la entrada del escaneo por lotes. Un dominio por línea:

```text
example.com
www.example.com
*.example.com
https://sub.example.com/path
```

Reglas:

- Las líneas que empiezan por `#` se ignoran.
- No pongas comentarios en la misma línea del dominio.
- Se aceptan URLs; SaiRecon extrae el hostname.
- El `.bat` quita automáticamente el BOM UTF-8 si guardaste desde Notepad.
- Si no hay dominios activos, el lote se detiene y te avisa.

El archivo incluido es una plantilla con ejemplos comentados. Descomenta o
añade tus dominios antes de ejecutar.

---

## 7. Escaneo individual

### 7.1 Uso básico

```powershell
sairecon scan example.com
```

La primera vez pide confirmación de autorización. Para automatización:

```powershell
sairecon scan example.com --yes
```

### 7.2 Formatos y salida

```powershell
sairecon scan example.com --format json
sairecon scan example.com --format html
sairecon scan example.com --format markdown
sairecon scan example.com --format all       # por defecto
```

Cada escaneo crea su propia carpeta:

```text
sairecon_output\
  example.com_20261128_101500\
    example.com.html
    example.com.json
    example.com.md
    screenshots\
```

### 7.3 Elegir módulos

```powershell
# Solo módulos concretos
sairecon scan example.com --modules whois_recon,dns_recon,live_recon,port_scan

# Omitir módulos pesados
sairecon scan example.com --skip-modules screenshot,content_discovery,param_discovery
```

### 7.4 Target wildcard o subdominio

```powershell
sairecon scan "*.example.com"
sairecon scan api.example.com
```

### 7.5 Instalar lo que falte antes de escanear

```powershell
sairecon scan example.com --install-missing --yes
```

### 7.6 Solo extracción de subdominios (`--subdomains`)

Este modo ejecuta **únicamente** el módulo de subdominios, con todas las
fuentes pasivas disponibles, y escribe listas de texto en lugar de los
reportes HTML/Markdown:

```powershell
sairecon scan example.com --subdomains --yes
```

Salida:

```text
sairecon_output\example.com_20261128_101500\
  example.com_subdomains.txt      todos los subdominios únicos
  example.com_resolved.txt        hosts resueltos con dnsx
  example.com_subdomains.json     conteos, fuentes y listas completas
```

Opciones específicas:

```powershell
# Sin resolver DNS (más rápido y totalmente pasivo)
sairecon scan example.com --subdomains --no-resolve --yes

# Imprimir todos los nombres por pantalla
sairecon scan example.com --subdomains --print-subdomains --yes

# Aplicar rate limit y alcance
sairecon scan example.com --subdomains --rate 2 --tool-threads 1 --yes
sairecon scan example.com --subdomains --out-of-scope outofscope.txt --yes
```

Fuentes incluidas:

- Herramientas: subfinder, assetfinder, findomain, github-subdomains.
- APIs pasivas: crt.sh, Cert Spotter, AlienVault OTX, Wayback CDX, Anubis,
  HackerTarget, RapidDNS.
- Modo profundo: amass y chaos (si están instalados), VirusTotal (si hay
  `VT_API_KEY`).
- Resolución: dnsx (se puede desactivar con `--no-resolve`).

Claves opcionales en `.env`:

```text
CHAOS_KEY=...
VT_API_KEY=...
```

También funciona en lote:

```powershell
scan-dominios.bat --subdomains --no-resolve
```

---

## 8. Escaneo por lotes

### 8.1 Preparar la lista

Edita `dominios.txt`:

```text
# Producción
example.com
www.example.com

# Laboratorio autorizado
*.lab.example.com
```

### 8.2 Ejecutar

```powershell
scan-dominios.bat
```

El `.bat`:

- lee `dominios.txt`;
- escanea **un dominio cada vez** (sin paralelismo entre dominios);
- usa el Python del proyecto (`.venv\Scripts\python.exe`) si existe;
- aplica `outofscope.txt` a cada dominio;
- si un dominio está fuera de alcance, lo salta y continúa;
- genera una carpeta de salida por dominio.

### 8.3 Pasar opciones a cada escaneo

Cualquier argumento extra se reenvía a `sairecon scan`:

```powershell
scan-dominios.bat --rate 3 --tool-threads 1 --max-hosts 100

scan-dominios.bat --skip-modules screenshot,content_discovery,param_discovery

scan-dominios.bat --modules dns_recon,live_recon,port_scan --format json

scan-dominios.bat --subdomains --no-resolve

scan-dominios.bat --dry-run
```

### 8.4 Salida esperada

```text
[1/3] example.com    ...
[+] example.com completado.

[2/3] hotels.united.com    ...
Target is OUT OF SCOPE: hotels.united.com
[X] hotels.united.com termino con codigo 2 (posible fuera de alcance o error).

[3/3] api.example.com    ...
[+] api.example.com completado.

[OK] Lote completado: 3 dominio(s)
```

---

## 9. Control de red

SaiRecon está configurado para **no saturar** la red por defecto.

| Opción | Valor por defecto | Qué controla |
|---|---:|---|
| `--rate` | `5` req/s | Peticiones HTTP globales (Python y herramientas) |
| `--tool-threads` / `--threads` | `2` | Concurrencia de herramientas externas |
| `--concurrency` | `4` | Hilos del pool de hosts en Python |
| `--max-hosts` | `200` | Tope de hosts para módulos por host |
| `--port-scan-limit` | `200` | Tope de hosts para naabu |

Además, hay topes internos para módulos pesados:

- `content_discovery`: 10 hosts.
- `url_discovery`: 30 hosts.
- `websocket_recon`: 30 hosts.
- `screenshot`: 50 hosts.
- `sensitive_files`: 50 hosts.
- `waf_detect`: 50 hosts.
- `techstack`: 100 hosts.

### 9.1 Perfiles sugeridos

**Pasivo / muy silencioso:**

```powershell
sairecon scan example.com --yes `
  --rate 2 --tool-threads 1 --max-hosts 50 `
  --skip-modules port_scan,content_discovery,param_discovery,screenshot
```

**Normal:**

```powershell
sairecon scan example.com --yes
```

**Profundo (solo si el programa lo permite):**

```powershell
sairecon scan example.com --yes --rate 10 --tool-threads 4 --max-hosts 500
```

> Subir el rate no cambia el alcance ni la autorización. Si el programa
> prohíbe escáneres automatizados, no uses ffuf, naabu ni content discovery,
> aunque el rate sea bajo.

### 9.2 Cómo se aplica el rate

- `httpx`, `subfinder`, `dnsx`, `katana`, `ffuf`, `tlsx`, `naabu`, `arjun` y
  `gowitness` reciben flags de rate/concurrencia.
- Los módulos Python (`techstack`, `sensitive_files`, `security_posture`,
  `wayback_robots`, `js_secrets`, `websocket_recon`, `nvd_correlate`, etc.)
  usan un `RateLimiter` compartido.
- `port_scan` usa naabu con un máximo de 200 paquetes/segundo.
- `nmap` ya no se ejecuta.

---

## 10. Módulos

| # | Clave | Qué hace | Herramientas |
|---|---|---|---|
| 1 | `whois_recon` | WHOIS | `whois` o python-whois |
| 2 | `dns_recon` | Registros DNS y AXFR | `dig` o dnspython |
| 3 | `subdomain_enum` | Subdominios + resolución | subfinder, assetfinder, findomain, github-subdomains, amass, chaos, crt.sh, Cert Spotter, OTX, Wayback, Anubis, HackerTarget, RapidDNS, VirusTotal, dnsx |
| 4 | `asn_cloud_recon` | ASN → CIDR | asnmap, mapcidr |
| 5 | `passive_exposure` | Activos indexados | uncover |
| 6 | `live_recon` | HTTP/S, título, tech, redirects | httpx |
| 7 | `subdomain_takeover` | CNAMEs colgantes | dnspython + HTTP |
| 8 | `port_scan` | Puertos abiertos | **solo naabu** |
| 9 | `ssl_cert` | Certificados TLS | tlsx o ssl stdlib |
| 10 | `techstack` | Fingerprinting web | whatweb o firmas HTTP |
| 11 | `waf_detect` | WAF/CDN | wafw00f |
| 12 | `security_posture` | Cabeceras de seguridad | requests |
| 13 | `websocket_recon` | WebSockets y CSWSH | requests |
| 14 | `email_security` | SPF, DMARC, DKIM | dig o dnspython |
| 15 | `url_discovery` | URLs y endpoints | katana, gau, waybackurls |
| 16 | `content_discovery` | Directorios/archivos | ffuf |
| 17 | `param_discovery` | Parámetros ocultos | arjun |
| 18 | `js_secrets` | Endpoints y secretos en JS | regex |
| 19 | `wayback_robots` | robots.txt / sitemap.xml | requests |
| 20 | `sensitive_files` | `.env`, `.git`, backups | requests |
| 21 | `screenshot` | Capturas | gowitness |
| 22 | `breach_check` | Brechas por dominio | XposedOrNot |
| 23 | `nvd_correlate` | CVEs/CVSS | NVD API + KB offline |

### 10.1 Lista de claves

```text
whois_recon         dns_recon           subdomain_enum
asn_cloud_recon     passive_exposure    live_recon
subdomain_takeover  port_scan           ssl_cert
techstack           waf_detect          security_posture
websocket_recon     email_security      url_discovery
content_discovery   param_discovery     js_secrets
wayback_robots      sensitive_files     screenshot
breach_check        nvd_correlate
```

### 10.2 Nota sobre `port_scan`

`port_scan` ejecuta únicamente:

```text
naabu -silent -json -top-ports 100 -rate <pps> -c <hilos> -retries 1
```

No hay fingerprinting de servicios ni nmap. Si naabu no está instalado, el
módulo se marca como `skipped`.

---

## 11. Resultados y reportes

### 11.1 Estructura del JSON

Campos principales:

```json
{
  "target_raw": "example.com",
  "apex_domain": "example.com",
  "rate_limit": 5.0,
  "tool_threads": 2,
  "out_of_scope": ["hotels.united.com"],
  "resolved_hosts": [],
  "live_hosts": [],
  "modules_status": {"dns_recon": "ok"},
  "findings": []
}
```

`modules_status` puede ser `ok`, `failed` o `skipped`.

### 11.2 Severidades

- `critical`
- `high`
- `medium`
- `low`
- `null` (informativo)

### 11.3 Dónde mirar primero

1. `findings` con severidad `critical` o `high`.
2. `modules_status` con `failed` (herramienta caída o error).
3. `live_hosts` y `resolved_hosts` para ampliar alcance.
4. `auth_protected_paths` en content discovery.
5. `possible_secrets` en JS (pueden ser falsos positivos; verifica).

---

## 12. Recetas útiles

### Reconocimiento pasivo rápido

```powershell
sairecon scan example.com --yes `
  --rate 2 --tool-threads 1 --max-hosts 50 `
  --modules whois_recon,dns_recon,subdomain_enum,live_recon,ssl_cert,techstack,security_posture `
  --skip-modules port_scan,content_discovery,param_discovery,screenshot
```

### Solo puertos

```powershell
sairecon scan example.com --yes --modules port_scan --port-scan-limit 50 --rate 3
```

### Solo subdominios

```powershell
# Lista completa + resolución
sairecon scan example.com --subdomains --yes

# Lista rápida sin DNS
sairecon scan example.com --subdomains --no-resolve --yes

# Ver todo por pantalla
sairecon scan example.com --subdomains --print-subdomains --no-resolve --yes
```

### Solo puertos web (naabu + httpx)

`scan_web_ports.py` descubre puertos con **naabu** y valida HTTP/HTTPS con
**httpx**. Es la combinación correcta: naabu encuentra puertos; httpx dice
cuáles son servicios web y captura status, título, servidor y tecnología.

```powershell
# Lista de dominios/subdominios en dominios.txt
python scan_web_ports.py dominios.txt

# Plan sin enviar tráfico
python scan_web_ports.py dominios.txt --dry-run

# Rate conservador
python scan_web_ports.py dominios.txt --rate 50 --http-rate 5 --threads 2 --http-threads 2

# Puertos concretos
python scan_web_ports.py dominios.txt --ports 80,443,8080,8443

# Sin naabu: solo probar HTTP en los puertos indicados
python scan_web_ports.py dominios.txt --httpx-only --ports 80,443,8080,8443
```

Salida en `web-ports_<fecha>/`:

```text
open-ports.txt        host:puerto
web-services.txt      URL [status] título | servidor | tecnología
web-services.tsv      tabla para Excel
web-services.jsonl    salida JSON de httpx
summary.json          contadores y configuración
```

Aplica `outofscope.txt` por defecto y salta wildcards; usa una lista de
subdominios concretos para escanear un wildcard.

### Resolver listas de dominios (`resolver.py`)

`resolver.py` resuelve A, AAAA y CNAME por defecto; permite añadir MX, NS,
TXT y SOA. Usa dnspython, rate limit global y concurrencia acotada.

```powershell
# Lista de dominios/subdominios
python resolver.py dominios.txt

# Plan sin consultar DNS
python resolver.py dominios.txt --dry-run

# Tipos adicionales
python resolver.py dominios.txt --types A,AAAA,CNAME,MX

# Nameservers concretos y rate conservador
python resolver.py dominios.txt --nameservers 1.1.1.1,8.8.8.8 --threads 3 --rate 10
```

Salida en `resolver_<fecha>/`:

```text
resolved.txt      hosts con A, AAAA o CNAME
exists.txt        hosts con cualquier registro
unresolved.txt    NXDOMAIN, timeout, error o sin respuesta
results.tsv       tabla host/status/A/AAAA/CNAME/MX/NS/TXT/SOA
results.jsonl     un JSON por host
summary.json      contadores y configuración
```

### Batch de varios dominios con salida JSON

```powershell
scan-dominios.bat --format json --rate 3 --max-hosts 100
```

### Revisar el plan sin tocar la red

```powershell
sairecon scan example.com --dry-run
scan-dominios.bat --dry-run
```

### Excluir un dominio concreto

Añade a `outofscope.txt`:

```text
api.example.com
```

Y comprueba:

```powershell
sairecon scan api.example.com --dry-run
# Target is OUT OF SCOPE
```

---

## 13. Solución de problemas

| Problema | Solución |
|---|---|
| `sairecon` no se reconoce | Usa `.\.venv\Scripts\python.exe -m sairecon.cli ...` o ejecuta `sairecon install` |
| Herramientas Go no aparecen | Añade `%USERPROFILE%\go\bin` al PATH y abre otra terminal |
| `wafw00f` o `arjun` faltan | `sairecon install --python -y` |
| Error `UnicodeDecodeError` | Corregido en esta versión; actualiza el proyecto |
| `Target is OUT OF SCOPE` | Edita `outofscope.txt` o usa `--no-out-of-scope` (no recomendado) |
| `dominios.txt` vacío | Añade al menos un dominio activo |
| El lote no encuentra `scan_one` | Corregido; usa el `scan-dominios.bat` actual |
| El escaneo tarda demasiado | Baja `--max-hosts`, usa `--skip-modules` o `--rate` más bajo |
| `subdomain_enum` tarda mucho | Omítelo (`--skip-modules subdomain_enum`) o reduce el alcance |
| `--subdomains` devuelve 0 | Revisa `sources_failed`/`sources_skipped` en el JSON; algunas APIs bloquean la IP o piden clave |
| `--subdomains` tarda en acabar | Usa `--no-resolve`; amass/chaos solo corren en modo profundo |
| Un módulo sale `skipped` | Falta la herramienta; revisa `sairecon doctor` |
| Se creó un `<dominio>.txt` | Corregido: findomain se ejecuta en un directorio temporal |

### Comprobar que el rate limit funciona

```powershell
sairecon scan example.com --modules sensitive_files --rate 2 --max-hosts 1
```

Tarda aproximadamente `n_paths / rate` segundos. Si baja de eso, revisa la
configuración.

---

## 14. Buenas prácticas

1. **Autorización primero.** No escanees nada que no esté en tu alcance.
2. **Empieza pasivo.** `--dry-run`, WHOIS, DNS y subdominios antes de puertos
   o content discovery.
3. **Respeta el programa.** Si el VDP prohíbe ffuf, naabu o escáneres
   automatizados, no los uses.
4. **No modifiques datos.** Este proyecto es de reconocimiento, no de
   explotación.
5. **Revisa `outofscope.txt`** antes de cada programa.
6. **Guarda evidencia** de los hallazgos en la carpeta del escaneo.
7. **Rota credenciales** si usaste sesiones o cuentas de prueba.
8. **No publiques** resultados sin permiso del programa.

---

## 15. Archivos nuevos

| Archivo | Función |
|---|---|
| `sairecon/installer.py` | Instalador Python/Go de `sairecon install` |
| `outofscope.txt` | Dominios excluidos (prellenado con United VDP) |
| `dominios.txt` | Lista de dominios para el modo lote |
| `scan-dominios.bat` | Lanzador del escaneo por lotes |
| `scan_web_ports.py` | Puertos web con naabu + httpx para un archivo de dominios |
| `resolver.py` | Resolución DNS masiva de una lista de dominios |
| `GUIA-USO.md` | Esta guía |

Cambios destacados en archivos existentes:

- `sairecon/cli.py`: comandos `install`, `--rate`, `--tool-threads`,
  `--max-hosts`, `--out-of-scope`, `--subdomains`, `--no-resolve`,
  `--print-subdomains`, `--dry-run`, `--install-missing`.
- `sairecon/utils.py`: `RateLimiter`, parser de `outofscope.txt`, subprocess
  UTF-8.
- `sairecon/core/base.py`: filtro de hosts, `http_get` con rate limit,
  redacción correcta de `-t`.
- `sairecon/core/orchestrator.py`: rate compartido, filtro de alcance y topes.
- `sairecon/modules/subdomain_enum_mod.py`: fuentes pasivas adicionales y
  modo profundo para `--subdomains`.
- `sairecon/modules/port_scan_mod.py`: solo naabu, sin nmap.
- Resto de módulos: flags de rate/concurrencia y `http_get`.

---

## Referencia rápida

```powershell
# Instalar
sairecon install --check
sairecon install -y
sairecon doctor

# Un dominio
sairecon scan example.com --yes

# Sin red
sairecon scan example.com --dry-run

# Lote
# 1) editar dominios.txt
scan-dominios.bat

# Lote con opciones
scan-dominios.bat --rate 3 --tool-threads 1 --max-hosts 100 --format json

# Alcance
sairecon scan example.com --out-of-scope outofscope.txt
sairecon scan example.com --no-out-of-scope

# Módulos
sairecon scan example.com --modules dns_recon,live_recon,port_scan
sairecon scan example.com --skip-modules screenshot,content_discovery

# Solo subdominios
sairecon scan example.com --subdomains --yes
sairecon scan example.com --subdomains --no-resolve --print-subdomains --yes
scan-dominios.bat --subdomains --no-resolve
```
