<div align="center">

# 🐂 LA HERRAMIENTA MÁS TORA

### Reconocimiento con cabeza. Alcance bajo control.

**CT logs · DNS · HTTP · JavaScript público · Informes en Markdown**

![Node.js 22+](https://img.shields.io/badge/Node.js-22%2B-43853D?style=for-the-badge&logo=node.js&logoColor=white)
![Sin dependencias](https://img.shields.io/badge/dependencias-0-00C2A8?style=for-the-badge)
[![Licencia MIT](https://img.shields.io/badge/licencia-MIT-F5B700?style=for-the-badge)](LICENSE)

Un solo archivo. Sin build. Sin `npm install`. Con carácter.

[Arranque rápido](#-arranque-rápido) · [Configuración](#-configurá-el-alcance) · [Comandos](#-comandos-y-opciones) · [Resultados](#-qué-te-llevás)

</div>

---

**La Herramienta Más Tora** (`vdp-recon` en la CLI) organiza el reconocimiento de activos web para programas de divulgación responsable de vulnerabilidades (VDP). Reúne nombres públicos, resuelve DNS, observa respuestas HTTP y lee JavaScript público para dejarte un inventario y pistas que revisar.

Nació para el VDP del Gobierno Autónomo Departamental de Santa Cruz. El alcance se configura en JSON; la clasificación y algunos textos del informe todavía están orientados a ese programa.

> **Modo toro: mirar bien antes de embestir.** Una coincidencia de patrón es una pista, no una vulnerabilidad confirmada.

## ⚡ Qué hay bajo el capó

| Fase | Qué hace | Contacto de red |
| --- | --- | --- |
| `pasivo` | Consulta Certificate Transparency en crt.sh, filtra nombres y resuelve registros DNS. | crt.sh y resolución DNS; sin HTTP al objetivo. |
| `nombres` | Resuelve por DNS una lista curada de nombres ([`candidatos.txt`](candidatos.txt)) y la fusiona con el inventario. Detecta DNS comodín. | Solo resolución DNS; sin HTTP al objetivo. |
| `http` | Lee estado, redirecciones, cabeceras, cookies, tecnologías, enlaces y formularios. | GET a la raíz HTTPS de cada host y seguimiento acotado de redirecciones. |
| `js` | Lee HTML y archivos JS en alcance; extrae rutas, endpoints y posibles secretos. | GET al HTML y a los scripts seleccionados. |
| `report` | Consolida los archivos guardados en `out/INFORME.md`. | Ninguno. |

**HTTP y JS son fases activas de lectura.** Requieren `--si` y un alias configurado. La herramienta no envía payloads, no hace fuzzing, no prueba credenciales ni envía formularios.

## 🚀 Arranque rápido

Necesitás **Node.js 22 o posterior** y Git para clonar el repositorio.

~~~bash
git clone https://github.com/alejondr3/laherramientamastora.git
cd laherramientamastora
node --version
node recon.mjs ayuda
~~~

Antes de ejecutar reconocimiento, editá `scope.json` con tu alias y los activos que estés autorizado a evaluar. El archivo incluido apunta al programa original; revisalo antes de usarlo.

Una vez configurado:

~~~bash
# 1. Inventario desde certificados públicos y DNS
node recon.mjs pasivo

# 1b. Nombres que no aparecen en Certificate Transparency
node recon.mjs nombres

# 2. Lectura HTTP de los hosts descubiertos
node recon.mjs http --si

# 3. Lectura del HTML y JavaScript público
node recon.mjs js --si

# 4. Informe local con los resultados disponibles
node recon.mjs report
~~~

Para ejecutar el flujo completo:

~~~bash
node recon.mjs todo --si
~~~

## 🎯 Configurá el alcance

La configuración vive en [`scope.json`](scope.json), junto a `recon.mjs`. Este ejemplo usa un dominio reservado: reemplazalo por tu alcance autorizado.

~~~json
{
  "programa": "Mi programa autorizado",
  "sitio": "https://example.com",
  "contacto": "seguridad@example.com",
  "inScope": ["*.example.com"],
  "hostsExcluidos": ["terceros.example.com"],
  "researcher": "tu-alias-publico",
  "email": "tu-alias@example.com",
  "rateMs": 1200,
  "maxPeticiones": 80,
  "maxHosts": 25,
  "timeoutMs": 15000
}
~~~

| Campo | Comportamiento |
| --- | --- |
| `inScope` | Hosts exactos o patrones `*.dominio`. En esta herramienta, el comodín incluye el dominio raíz y sus subdominios. |
| `hostsExcluidos` | Dominios excluidos y sus subdominios, sin `*.`. Tienen prioridad sobre `inScope`. |
| `researcher` | Alias enviado en `X-Bug-Bounty` y en el `User-Agent`. `CAMBIAR-ALIAS` bloquea `http`, `js` y `todo`. |
| `rateMs` | Intervalo entre peticiones activas. Predeterminado: 1200 ms; mínimo aplicado: 800 ms. |
| `maxPeticiones` | Presupuesto de peticiones **por fase activa**. Predeterminado: 80. Las redirecciones también consumen presupuesto. |
| `maxHosts` | Tope de hosts procesados por fase activa. Predeterminado: 25. |
| `timeoutMs` | Tiempo de espera de cada petición activa. Predeterminado: 15000 ms. |
| `sitio` / `contacto` | Datos usados en las instrucciones de reporte del informe. |
| `programa` / `email` | Datos descriptivos de la configuración; no cambian el alcance ni se usan para autenticar peticiones. |
| `fueraDeAlcance` | Notas descriptivas. **No bloquea hosts**: traducí las exclusiones técnicas a `hostsExcluidos`. |

> Cambiar el JSON adapta los hosts, pero no reescribe las reglas de clasificación del código. Revisá las reglas vigentes de tu programa antes de interpretar el informe.

## 🕹️ Comandos y opciones

| Comando | Para qué sirve |
| --- | --- |
| `ayuda` | Muestra la ayuda de la CLI. También acepta `--help` o `--ayuda`. |
| `pasivo` | Genera el inventario con CT y DNS. |
| `nombres` | Resuelve [`candidatos.txt`](candidatos.txt) por DNS y lo fusiona con el inventario. Detecta DNS comodín y acepta `--dominio`. |
| `http --si` | Observa los hosts del inventario, o uno indicado con `--host`. |
| `js --si` | Usa los resultados HTTP; si no existen, usa el inventario pasivo. También acepta `--host`. |
| `report` | Genera el informe con los resultados que haya en disco. |
| `todo --si` | Ejecuta `pasivo → http → js → report`. |

| Opción | Efecto |
| --- | --- |
| `--si` | Habilita las peticiones activas. No sustituye la autorización del programa. |
| `--host <fqdn>` | Selecciona un host en las fases HTTP y JS; debe estar en alcance. |
| `--dominio <dominio>` | Define el dominio base de CT; por defecto se toma del primer patrón `*.` del alcance. |
| `--max-hosts <n>` | Cambia el tope de hosts de las fases activas. |
| `--max-peticiones <n>` | Cambia el presupuesto de cada fase activa. |
| `--rate <ms>` | Cambia el intervalo entre peticiones; se mantiene el piso de 800 ms. |

Por ejemplo, para revisar un único host autorizado sin generar antes el inventario:

~~~bash
node recon.mjs http --si --host app.example.com --max-peticiones 10
node recon.mjs js --si --host app.example.com --max-peticiones 10
node recon.mjs report
~~~

Usá enteros positivos para los límites. `--host` no restringe la enumeración de `pasivo`: selecciona objetivos en HTTP y JS. En `todo`, HTTP y JS tienen presupuestos separados.

## 📦 Qué te llevás

~~~text
out/
├── subdominios.json        Inventario con información DNS
├── subdominios.txt         Nombres que resuelven
├── todos-los-nombres.txt   Todos los nombres encontrados en alcance
├── http.json               Respuestas, metadatos y candidatos por host
├── js.json                 Rutas, endpoints y posibles secretos
├── peticiones.log          Registro de peticiones activas, una entrada JSON por línea
└── INFORME.md              Informe consolidado
~~~

Los resultados estructurados se sobrescriben al repetir su fase; `peticiones.log` acumula entradas. Archivá los resultados que quieras conservar antes de otra corrida. `report` combina los archivos disponibles, que pueden proceder de ejecuciones distintas.

**`out/` está excluido de Git:** puede contener inventarios y valores sensibles. Revisá y redactá esos datos antes de compartir un informe.

## 🛡️ Controles que ya trae

- **Alcance por petición:** verifica el hostname antes de cada GET y de seguir cada redirección.
- **Exclusiones prioritarias:** un dominio excluido no se habilita por coincidir con un comodín.
- **Confirmación explícita:** las fases activas requieren `--si`; además, el alias inicial debe reemplazarse.
- **Ritmo y presupuesto:** aplica una espera mínima y cuenta las peticiones de cada fase activa.
- **Identificación y trazabilidad:** envía el alias en cabeceras y registra respuestas o errores de red.

Estos controles acotan la ejecución. El alcance y las reglas de compromiso los definís vos con la autorización correspondiente.

## 🔎 Cómo leer las pistas

Los candidatos por nombres de parámetros, las cabeceras ausentes y las coincidencias de secretos **necesitan revisión humana**. La herramienta no verifica explotación ni demuestra impacto.

El informe incluye categorías de referencia del programa original, como problemas de acceso, inyecciones o exposición de secretos. Esa lista no significa que la CLI detecte o confirme esas vulnerabilidades.

Para trabajar con los resultados:

1. Revisá el inventario y confirmá que cada activo pertenece al alcance autorizado.
2. Separá observaciones informativas de candidatos que merecen revisión.
3. Validá únicamente lo permitido por el programa, con cuentas y datos de prueba propios.
4. Documentá evidencia mínima, impacto y pasos reproducibles; detenete cuando alcance.
5. Usá el canal de divulgación y el formato que pida el programa.

## 🧭 Límites, sin humo

- **CT no es un inventario completo.** Solo muestra nombres presentes en los registros consultados.
- **`nombres` prueba solo lo que está en la lista.** Lo que no esté en `candidatos.txt` no se descubre solo; ampliá el archivo según el programa.
- **DNS es una observación puntual.** Que un nombre no resuelva ahora no demuestra que haya dejado de existir.
- **No hay navegador integrado.** Analiza HTML y texto JS; no ejecuta una SPA ni recorre interacciones.
- **Los extractores usan patrones.** Pueden omitir rutas, confundir valores públicos con secretos y generar falsos positivos.
- **HTTP puede hacer varios GET por host.** Parte de la raíz y sigue redirecciones en alcance; no garantiza una sola petición total.
- **JS tiene lectura acotada.** Procesa hasta ocho scripts seleccionados por host y recorta el texto analizado; no audita todo el frontend.
- **La clasificación sigue vinculada al GADSC.** Cambiar `scope.json` no adapta todos los textos ni criterios del informe.
- **El JSON admite BOM.** La lectura de configuración contempla archivos guardados con BOM en Windows.

## 🗂️ El proyecto, de un vistazo

~~~text
.
├── recon.mjs        CLI, controles de alcance, fases y generación de informes
├── scope.json       Configuración del programa y límites
├── candidatos.txt   Nombres candidatos para la fase nombres
├── .gitignore       Excluye resultados locales
├── LICENSE          Licencia MIT
└── README.md        Estás acá
~~~

## 🤝 Aportá al corral

¿Encontraste un fallo o una mejora? [Abrí un issue](https://github.com/alejondr3/laherramientamastora/issues) con el comportamiento esperado, lo que ocurrió y pasos para reproducirlo. Para proponer cambios, enviá un pull request con una explicación y cómo lo verificaste.

Usá ejemplos ficticios y eliminá secretos, datos personales e inventarios sensibles de capturas y logs.

## 📜 Licencia y uso

Distribuido bajo la [licencia MIT](LICENSE). Usalo sobre activos propios o con autorización explícita, respetando el alcance y las reglas del programa.

---

<div align="center">

**Hecha para mirar fino. 🐂**

Si te sirvió, dejale una ⭐ al repo.

</div>
