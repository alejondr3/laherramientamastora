# vdp-recon — reconocimiento pasivo para el VDP del GADSC

Herramienta de **reconocimiento pasivo** para el Programa de Divulgación Responsable de
Vulnerabilidades del Gobierno Autónomo Departamental de Santa Cruz
(`https://seguridad.santacruz.gob.bo`).

Node 22 o posterior. **Cero dependencias, cero `npm install`.**

---

## Qué hace y qué no hace

| Hace | No hace |
|---|---|
| Enumera nombres con Certificate Transparency (crt.sh) | No envía payloads ni pruebas de inyección |
| Resuelve DNS | No hace fuzzing de rutas ni de directorios |
| Una petición GET por host (estado, cabeceras, cadena de redirecciones) | No intenta autenticarse ni probar credenciales |
| Lee HTML y JS públicos y extrae endpoints/posibles secretos | No modifica, sube ni borra nada |
| Clasifica cada observación según las reglas del programa | No hace pruebas de carga, ni fuerza bruta, ni escaneo agresivo |
| Registra cada petición en `out/peticiones.log` | No toca hosts fuera del alcance declarado |

Los candados están en el código, no en la documentación:

- `enAlcance()` se ejecuta en **cada** petición y en **cada** salto de redirección. Un host
  fuera de `*.santacruz.gob.bo` produce `BLOQUEADO fuera de alcance` y no sale ningún paquete.
- Las fases activas (`http`, `js`) **no corren sin `--si`**.
- Ritmo mínimo de 800 ms entre peticiones (por defecto 1200 ms) y presupuesto tope de peticiones.
- Toda petición lleva `X-Bug-Bounty: <tu-alias>` y tu alias en el `User-Agent`, como exige el programa.

---

## Configuración (una sola vez)

Editá `scope.json` y cambiá **dos** campos:

```json
"researcher": "tu-alias-publico",
"email": "tu@correo.com"
```

`researcher` es el alias que verá el equipo de triaje y el que aparecerá en el Hall of Fame.
Las fases activas se niegan a correr mientras siga en `CAMBIAR-ALIAS`.

---

## Uso

```powershell
# 1. Superficie: CT logs + DNS. No toca los sistemas del GADSC.
node recon.mjs pasivo

# 1b. Nombres que no aparecen en Certificate Transparency.
node recon.mjs nombres

# 2. Cabeceras, formularios, parámetros y candidatos. Una petición por host.
node recon.mjs http --si

# 3. Endpoints y posibles secretos en el JS público.
node recon.mjs js --si

# 4. Informe consolidado.
node recon.mjs report

# Todo de una, o apuntando a un solo host:
node recon.mjs todo --si
node recon.mjs http --si --host tramites.santacruz.gob.bo
```

### Opciones

| Opción | Efecto |
|---|---|
| `--si` | Obligatoria para las fases que envían peticiones |
| `--host <fqdn>` | Limita la corrida a un host (verifica alcance) |
| `--dominio <d>` | Dominio base para la enumeración |
| `--max-hosts <n>` | Tope de hosts en fases activas (por defecto 25) |
| `--max-peticiones <n>` | Presupuesto total de peticiones (por defecto 80) |
| `--rate <ms>` | Espera entre peticiones; nunca por debajo de 800 ms |

### Salidas

```
out/
  subdominios.json        inventario con DNS
  subdominios.txt         solo los que resuelven
  todos-los-nombres.txt   todos los nombres en alcance
  http.json               cabeceras, formularios, candidatos por host
  js.json                 endpoints y posibles secretos por host
  peticiones.log          registro auditable de cada petición (método, URL, hora, estado)
  INFORME.md              informe consolidado y clasificado
```

---

## Cómo clasifica lo que encuentra

El informe separa explícitamente lo que el programa acepta de lo que cierra sin triaje,
para no gastar tiempo redactando reportes que van a ser rechazados.

**Califica:** RCE · SQLi/NoSQLi/inyección de comandos · bypass de autenticación y privesc ·
IDOR · XSS almacenado/reflejado con impacto · SSRF · LFI/RFI · exposición de secretos reales.

**No reportar:** cabeceras de seguridad ausentes sin impacto · output crudo de escáneres ·
enumeración de usuarios (caso por caso) · clickjacking/autocomplete sin acción sensible ·
software desactualizado o CVE sin PoC · SPF/DKIM/DMARC · credenciales de infostealers ·
DoS y pruebas de carga · ingeniería social · portales municipales y terceros.

El diccionario de parámetros (`PARAM_IDOR`, `PARAM_SSRF`, `PARAM_XSS`) no busca
vulnerabilidades: solo marca **dónde mirar a mano**. Un parámetro `id=` es una pista,
no un hallazgo.

---

## Flujo recomendado

1. `pasivo` → entendé qué superficie existe realmente.
2. `http` → mirá qué hosts responden, con qué tecnología y qué formularios/parámetros exponen.
3. `js` → leé los endpoints que el frontend ya revela.
4. **Manual:** elegí un candidato y verificá con tu propia cuenta de prueba.
5. Detenete apenas el impacto esté demostrado.
6. Reportá un hallazgo por reporte, con pasos reproducibles y CVSS 3.1.

La herramienta te lleva hasta la puerta del hallazgo. La verificación y el reporte son tuyos:
el programa marca como rechazado todo lo que no tenga PoC propia y validada por una persona.

---

## Límites conocidos

- crt.sh solo conoce lo que se publicó en Certificate Transparency: subdominios con
  certificado emitido y no archivados. No descubre hosts internos ni sin TLS.
- Los enlaces y formularios que se extraen son los del HTML servido. En una SPA, el contenido
  real está en el JS: por eso la fase `js` importa tanto.
- Los "posibles secretos" son coincidencias de patrón. Hay falsos positivos; el informe los
  presenta como *revisar a mano*, nunca como hallazgo.
- Que un host no resuelva hoy no significa que no exista: puede estar detrás de un balanceador
  o tener solo registro interno.

---

## Aviso

Uso exclusivo sobre los activos en alcance del programa, respetando sus reglas de compromiso:
cuentas de prueba propias, acceso mínimo, sin tocar datos de terceros, sin degradar el servicio
y sin divulgación anticipada.

Contacto del programa: `seguridad@santacruz.gob.bo`
