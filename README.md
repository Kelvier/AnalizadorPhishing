# PhishCheck

Analizador local de correos 0.eml0 para triaje inicial de phishing. Proyecto de portfolio en Python, sin dependencias externas.

![Vista previa del informe de PhishCheck](phishcheck-preview.svg)

## Funcionalidades

- Lee cabeceras, texto, HTML, enlaces y adjuntos con la librería estándar 0email0.
- Expone SPF, DKIM y DMARC de 0Authentication-Results0; usa 0Received-SPF0 como alternativa para SPF. No valida firmas ni DNS por su cuenta.
- Detecta diferencias entre 0From0 y 0Reply-To0, dominios parecidos a marcas, nombres visibles que mencionan una marca con otro dominio y enlaces cuyo texto parece una URL distinta al destino.
- Calcula SHA-256 de los adjuntos y puede consultar hashes y URLs en VirusTotal. Nunca sube archivos.
- Da una puntuación de 0 a 100, explica cada regla activada y recomienda una acción.
- Incluye una interfaz web local de arrastrar y soltar. Limita los archivos a 10 MB.
- Incluye pruebas de regresión sin acceso de red.

## Requisitos

Python 3.10 o posterior. No hay paquetes que instalar.

## Uso desde terminal

```powershell
python phishcheck.py correo-sospechoso.eml
python phishcheck.py correo-sospechoso.eml --json
```

## Interfaz web local

```powershell
python web.py
```

Abre <http://127.0.0.1:8000>. El servidor escucha solo en loopback y no está pensado para publicarse directamente en Internet.

## VirusTotal opcional

La clave es personal de tu cuenta y no se puede generar desde este proyecto. Créala o consulta la sección API key de tu cuenta de [VirusTotal](https://www.virustotal.com/gui/my-apikey) y guárdala en la variable de entorno 0VT_API_KEY0; no la pongas en el código ni en Git.

```powershell
# PhishCheck

Analizador local de correos `.eml` para triaje inicial de phishing. Proyecto de portfolio en Python, sin dependencias externas.

![Vista previa del informe de PhishCheck](phishcheck-preview.svg)

## Funcionalidades

- Lee cabeceras, texto, HTML, enlaces y adjuntos con la librería estándar `email`.
- Expone SPF, DKIM y DMARC de `Authentication-Results`; usa `Received-SPF` como alternativa para SPF. No valida firmas ni DNS por su cuenta.
- Detecta diferencias entre `From` y `Reply-To`, dominios parecidos a marcas, nombres visibles que mencionan una marca con otro dominio y enlaces cuyo texto parece una URL distinta al destino.
- Calcula SHA-256 de los adjuntos y puede consultar hashes y URLs en VirusTotal. Nunca sube archivos.
- Da una puntuación de 0 a 100, explica cada regla activada y recomienda una acción.
- Incluye una interfaz web local de arrastrar y soltar. Limita los archivos a 10 MB.
- Incluye pruebas de regresión sin acceso de red.

## Requisitos

Python 3.10 o posterior. No hay paquetes que instalar.

## Uso desde terminal

```powershell
python phishcheck.py correo-sospechoso.eml
python phishcheck.py correo-sospechoso.eml --json
```

## Interfaz web local

```powershell
python web.py
```

Abre <http://127.0.0.1:8000>. El servidor escucha solo en loopback y no está pensado para publicarse directamente en Internet.

## VirusTotal opcional

La clave es personal de tu cuenta y no se puede generar desde este proyecto. Créala o consulta la sección API key de tu cuenta de [VirusTotal](https://www.virustotal.com/gui/my-apikey) y guárdala en la variable de entorno `VT_API_KEY`; no la pongas en el código ni en Git.

```powershell
$env:VT_API_KEY = "tu-clave"
python phishcheck.py correo-sospechoso.eml --virustotal
```

En PowerShell, la variable también está disponible para `web.py` si se inicia desde esa misma sesión. Se consultan como máximo cuatro indicadores por análisis para moderar el uso de cuota; un límite anterior de tu cuenta puede seguir provocando un HTTP 429. VirusTotal recibe hashes y URLs, nunca el contenido del correo ni los adjuntos. Sus [documentos de API](https://docs.virustotal.com/reference/scan-url) advierten que los indicadores consultados o enviados pueden incorporarse al conjunto de datos y quedar accesibles a la comunidad. No consultes URLs, hashes u otros indicadores confidenciales sin autorización de tu organización.

## Interpretación y límites

La puntuación es una ayuda explicable para priorizar, no una probabilidad ni un veredicto definitivo. Los datos SPF/DKIM/DMARC se leen de la cabecera recibida, que puede faltar o haber sido manipulada si el mensaje no se obtuvo de una fuente de confianza. La detección de dominios parecidos usa una lista corta y heurísticas, así que puede omitir variantes y producir falsos positivos. No se descargan ni visitan los enlaces. Un hash o URL sin informe en VirusTotal no significa que sea seguro.

## Estructura

- `phishcheck.py`: analizador y CLI.
- `web.py`: interfaz HTTP local de un solo proceso.
- `test_phishcheck.py`: pruebas de regresión.

## Pruebas

```powershell
python -m unittest -v
```
