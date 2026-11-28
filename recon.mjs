#!/usr/bin/env node
/**
 * vdp-recon 1.1 — reconocimiento PASIVO y acotado para el VDP del GADSC
 * https://seguridad.santacruz.gob.bo
 *
 * Principio de diseño: esta herramienta NO explota nada.
 *   - No envía payloads, no hace fuzzing, no prueba credenciales.
 *   - No escribe ni borra nada en los activos.
 *   - Solo lee: CT logs, DNS, respuestas HTTP normales y JS público.
 *   - Toda petición al objetivo va identificada con X-Bug-Bounty + alias en el User-Agent,
 *     como exige el programa, y respeta un límite de ritmo y un presupuesto de peticiones.
 *   - Verifica el alcance (*.santacruz.gob.bo) en CADA petición y en CADA salto de redirección.
 *
 * Uso:
 *   node recon.mjs pasivo                 # CT logs + DNS (no toca los objetivos)
 *   node recon.mjs http --si              # cabeceras y metadatos de respuesta
 *   node recon.mjs js --si                # endpoints y posibles secretos en JS público
 *   node recon.mjs report                 # informe markdown consolidado
 *   node recon.mjs todo --si              # las tres fases seguidas
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import dns from 'node:dns/promises';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DIR_OUT = path.join(HERE, 'out');
const ARCH_SCOPE = path.join(HERE, 'scope.json');

const AYUDA = `
vdp-recon — reconocimiento pasivo para el VDP del GADSC

COMANDOS
  pasivo     Enumera subdominios con Certificate Transparency (crt.sh) y los resuelve por DNS.
             No envía ni una petición a los sistemas del GADSC.
  http       Una sola petición GET por host: estado, cadena de redirecciones, cabeceras,
             formularios, parámetros y candidatos a revisar a mano.
  js         Descarga el HTML público y los JS propios; extrae endpoints y posibles secretos.
  report     Genera out/INFORME.md con todo lo recolectado y la clasificación según reglas.
  nombres    Resuelve por DNS una lista de nombres candidatos (candidatos.txt).
  todo       pasivo + http + js + report.

OPCIONES
  --si                  Confirma que querés ejecutar peticiones contra los objetivos.
  --host <fqdn>         Limita la fase a un solo host (debe estar en alcance).
  --dominio <d>         Dominio base para la enumeración (por defecto se deduce del scope).
  --max-hosts <n>       Tope de hosts a procesar en las fases activas.
  --max-peticiones <n>  Presupuesto total de peticiones en la corrida.
  --rate <ms>           Espera mínima entre peticiones (nunca por debajo de 800 ms).

SEGURIDAD
  Se niega a tocar cualquier host que no cumpla el alcance declarado en scope.json.
  Cada petición se registra en out/peticiones.log para poder demostrar buena fe.
`;

/* ------------------------------------------------------------------ */
/* Reglas del programa, codificadas para clasificar hallazgos          */
/* ------------------------------------------------------------------ */

const CALIFICA = [
  'Remote Code Execution (RCE)',
  'SQL / NoSQL / OS Command Injection (SQLi, NoSQLi)',
  'Authentication Bypass & Privilege Escalation (privesc)',
  'Insecure Direct Object Reference (IDOR)',
  'Stored / Reflected Cross-Site Scripting (XSS)',
  'Server-Side Request Forgery (SSRF)',
  'Local / Remote File Inclusion (LFI / RFI)',
  'Secrets Exposure (leaked secrets)'
];

const NO_CALIFICA = [
  'Missing Security Headers (sin impacto demostrado)',
  'Unverified Scanner Output',
  'User Enumeration (se valora caso por caso)',
  'Clickjacking / Autocomplete sin acción sensible',
  'Outdated Software / CVE without PoC',
  'Email Policy Misconfiguration (SPF/DKIM/DMARC)',
  'Leaked Credentials de infostealers',
  'Denegación de servicio / pruebas de carga',
  'Ingeniería social, phishing, acceso físico',
  'Portales municipales y proveedores de terceros'
];

const CABECERAS_SEGURIDAD = [
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy'
];

// Nombres de parámetro que sugieren superficies de alto valor.
const PARAM_IDOR = /^(id|ids|cod|codigo|codigo_?solicitud|nro|numero|expediente|tramite|tramites|solicitud|usuario|user|uid|cuenta|cliente|file|archivo|doc|documento|registro|item|ref)$/i;
const PARAM_SSRF = /^(url|uri|link|path|ruta|destino|target|host|src|source|feed|wms|wmts|proxy|callback|next|redirect|return|import|importar|endpoint|servicio|service)$/i;
const PARAM_XSS = /^(q|query|buscar|busqueda|search|nombre|name|mensaje|comentario|observacion|observaciones|texto|titulo|descripcion|motivo|asunto)$/i;

/* ------------------------------------------------------------------ */
/* Utilidades                                                          */
/* ------------------------------------------------------------------ */

const argv = process.argv.slice(2);
const comando = argv.find((a) => !a.startsWith('-')) ?? 'ayuda';
const tiene = (n) => argv.includes('--' + n);
const valor = (n, porDefecto) => {
  const i = argv.indexOf('--' + n);
  if (i < 0) return porDefecto;
  const v = argv[i + 1];
  return v && !v.startsWith('--') ? v : porDefecto;
};

const dormir = (ms) => new Promise((r) => setTimeout(r, ms));

async function asegurarOut() {
  await fs.mkdir(DIR_OUT, { recursive: true });
}

async function leerJson(ruta, porDefecto = null) {
  try {
    const txt = await fs.readFile(ruta, 'utf8');
    const limpio = txt.charCodeAt(0) === 0xfeff ? txt.slice(1) : txt;
    return JSON.parse(limpio);
  } catch {
    return porDefecto;
  }
}

async function escribirJson(ruta, datos) {
  await asegurarOut();
  await fs.writeFile(ruta, JSON.stringify(datos, null, 2), 'utf8');
}

async function cargarScope() {
  const scope = await leerJson(ARCH_SCOPE);
  if (!scope) throw new Error('No se pudo leer scope.json');
  scope.rateMs = Math.max(800, Number(valor('rate', scope.rateMs ?? 1200)) || 1200);
  scope.maxPeticiones = Number(valor('max-peticiones', scope.maxPeticiones ?? 80)) || 80;
  scope.maxHosts = Number(valor('max-hosts', scope.maxHosts ?? 25)) || 25;
  scope.timeoutMs = Number(scope.timeoutMs ?? 15000) || 15000;
  return scope;
}

function enAlcance(host, scope) {
  const h = String(host).toLowerCase().replace(/\.$/, '');
  if (!h || h.includes('/') || h.includes(':')) return false;
  for (const excl of scope.hostsExcluidos ?? []) {
    const e = String(excl).toLowerCase();
    if (h === e || h.endsWith('.' + e)) return false;
  }
  for (const patron of scope.inScope ?? []) {
    const p = String(patron).toLowerCase();
    if (p.startsWith('*.')) {
      const base = p.slice(2);
      if (h === base || h.endsWith('.' + base)) return true;
    } else if (h === p) {
      return true;
    }
  }
  return false;
}

function dominioBase(scope) {
  const dado = valor('dominio', null);
  if (dado) return dado.toLowerCase();
  for (const p of scope.inScope ?? []) {
    const s = String(p).toLowerCase();
    if (s.startsWith('*.')) return s.slice(2);
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* Contexto de red: presupuesto, ritmo, registro                       */
/* ------------------------------------------------------------------ */

function nuevoContexto(scope) {
  return { scope, usadas: 0, log: [], ultima: 0 };
}

function userAgent(scope) {
  const alias = scope.researcher && scope.researcher !== 'CAMBIAR-ALIAS' ? scope.researcher : 'sin-alias';
  return 'Mozilla/5.0 (compatible; vdp-recon/1.1; VDP GADSC; investigador: ' + alias + ')';
}

async function registrar(ctx, entrada) {
  ctx.log.push(entrada);
  await asegurarOut();
  await fs.appendFile(path.join(DIR_OUT, 'peticiones.log'), JSON.stringify(entrada) + '\n', 'utf8');
}

async function pedir(url, ctx) {
  const u = new URL(url);
  if (!enAlcance(u.hostname, ctx.scope)) {
    throw new Error('BLOQUEADO fuera de alcance: ' + u.hostname);
  }
  if (ctx.usadas >= ctx.scope.maxPeticiones) {
    throw new Error('Presupuesto de peticiones agotado (' + ctx.scope.maxPeticiones + ')');
  }

  const desde = Date.now() - ctx.ultima;
  if (desde < ctx.scope.rateMs) await dormir(ctx.scope.rateMs - desde);

  ctx.usadas++;
  ctx.ultima = Date.now();

  const cabeceras = {
    'User-Agent': userAgent(ctx.scope),
    'X-Bug-Bounty': ctx.scope.researcher || 'sin-alias',
    Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
    'Accept-Language': 'es-BO,es;q=0.9'
  };

  let res;
  try {
    res = await fetch(u.toString(), {
      method: 'GET',
      headers: cabeceras,
      redirect: 'manual',
      signal: AbortSignal.timeout(ctx.scope.timeoutMs)
    });
  } catch (e) {
    await registrar(ctx, { ts: new Date().toISOString(), url: u.toString(), error: String(e.message || e) });
    throw e;
  }

  await registrar(ctx, {
    ts: new Date().toISOString(),
    url: u.toString(),
    status: res.status,
    location: res.headers.get('location') || null
  });
  return res;
}

/** Sigue redirecciones a mano para poder validar el alcance en cada salto. */
async function traer(url, ctx, maxSaltos = 3) {
  const cadena = [];
  let actual = url;
  for (let i = 0; i <= maxSaltos; i++) {
    const res = await pedir(actual, ctx);
    cadena.push({ url: actual, status: res.status, location: res.headers.get('location') || null });
    const esRedireccion = res.status >= 300 && res.status < 400 && res.headers.get('location');
    if (!esRedireccion) return { res, final: actual, cadena };
    const siguiente = new URL(res.headers.get('location'), actual).toString();
    if (!enAlcance(new URL(siguiente).hostname, ctx.scope)) {
      cadena.push({ url: siguiente, status: null, location: null, nota: 'redirección fuera de alcance: no seguida' });
      return { res, final: actual, cadena };
    }
    actual = siguiente;
  }
  return { res: null, final: actual, cadena };
}

async function leerTexto(res, maxBytes = 400000) {
  const buf = Buffer.from(await res.arrayBuffer());
  return { texto: buf.subarray(0, maxBytes).toString('utf8'), bytes: buf.length };
}

/* ------------------------------------------------------------------ */
/* Fase 1 — pasivo: CT logs + DNS                                      */
/* ------------------------------------------------------------------ */

async function consultarCrtsh(base) {
  // OJO: el comodín se envía como "%." y encodeURIComponent lo convierte en "%25."
  // Si se codificara dos veces, crt.sh devuelve una respuesta que no es JSON.
  const url = 'https://crt.sh/?q=' + encodeURIComponent('%.' + base) + '&output=json';
  let ultimoError = null;

  for (let intento = 1; intento <= 3; intento++) {
    try {
      const res = await fetch(url, {
        headers: {
          'User-Agent': 'vdp-recon/1.1 (enumeracion pasiva Certificate Transparency)',
          Accept: 'application/json'
        },
        signal: AbortSignal.timeout(60000)
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);

      const crudo = await res.text();
      let datos;
      try {
        datos = JSON.parse(crudo);
      } catch {
        throw new Error('respuesta no JSON (inicio: ' + JSON.stringify(crudo.slice(0, 120)) + ')');
      }
      if (!Array.isArray(datos)) throw new Error('respuesta JSON inesperada');

      return datos.map((fila) => ({
        host: String(fila.name_value || ''),
        emisor: String(fila.issuer_name || ''),
        entrada: fila.entry_timestamp || null
      }));
    } catch (e) {
      ultimoError = e;
      if (intento < 3) await dormir(4000 * intento);
    }
  }
  throw new Error('crt.sh no respondió correctamente: ' + (ultimoError?.message || ultimoError));
}

async function resolverDns(host) {
  const salida = { a: [], aaaa: [], ok: false, error: null };
  try {
    salida.a = await dns.resolve4(host);
  } catch (e) {
    salida.error = salida.error ?? (e.code || 'ERR');
  }
  try {
    salida.aaaa = await dns.resolve6(host);
  } catch {
    /* sin AAAA es normal */
  }
  salida.ok = salida.a.length > 0 || salida.aaaa.length > 0;
  return salida;
}

async function cmdPasivo(scope) {
  const base = dominioBase(scope);
  if (!base) throw new Error('No se pudo deducir el dominio base del alcance.');

  console.log('\n[1/3] Enumeración pasiva con Certificate Transparency');
  console.log('      Dominio base: ' + base);
  console.log('      Fuente: https://crt.sh (registros públicos de certificados)\n');

  const filas = await consultarCrtsh(base);
  const unicos = new Map();
  let descartados = 0;

  for (const f of filas) {
    for (const bruto of f.host.split('\n')) {
      const host = bruto.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
      if (!host) continue;
      if (!enAlcance(host, scope)) {
        descartados++;
        continue;
      }
      if (!unicos.has(host)) unicos.set(host, { host, emisor: f.emisor, primeraVez: f.entrada });
    }
  }

  const hosts = [...unicos.values()].sort((a, b) => a.host.localeCompare(b.host));
  console.log('      Nombres encontrados: ' + filas.length);
  console.log('      En alcance únicos:   ' + hosts.length);
  console.log('      Descartados:         ' + descartados + ' (fuera de alcance)\n');

  console.log('[2/3] Resolución DNS');
  for (const h of hosts) {
    h.dns = await resolverDns(h.host);
    const marca = h.dns.ok ? (h.dns.a[0] || h.dns.aaaa[0]) : 'sin registro (' + h.dns.error + ')';
    console.log('      ' + (h.dns.ok ? '[vivo] ' : '[ -- ] ') + h.host.padEnd(45) + ' ' + marca);
  }

  const vivos = hosts.filter((h) => h.dns.ok);
  await escribirJson(path.join(DIR_OUT, 'subdominios.json'), {
    generado: new Date().toISOString(),
    fuente: 'crt.sh',
    base,
    total: hosts.length,
    vivos: vivos.length,
    hosts
  });
  await fs.writeFile(path.join(DIR_OUT, 'subdominios.txt'), vivos.map((h) => h.host).join('\n') + (vivos.length ? '\n' : ''), 'utf8');
  await fs.writeFile(path.join(DIR_OUT, 'todos-los-nombres.txt'), hosts.map((h) => h.host).join('\n') + (hosts.length ? '\n' : ''), 'utf8');

  console.log('\n[3/3] Guardado');
  console.log('      out/subdominios.json      (detalle + DNS)');
  console.log('      out/subdominios.txt       (solo los que resuelven)');
  console.log('      out/todos-los-nombres.txt (todos los nombres en alcance)\n');
  return hosts;
}

/* ------------------------------------------------------------------ */
/* Fase 2 — cabeceras y metadatos de respuesta                         */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Fase 1b - nombres candidatos por DNS                                */
/* ------------------------------------------------------------------ */

async function cmdNombres(scope) {
  const base = dominioBase(scope);
  if (!base) throw new Error('No se pudo deducir el dominio base del alcance.');

  let crudo;
  try {
    crudo = await fs.readFile(path.join(HERE, 'candidatos.txt'), 'utf8');
  } catch {
    throw new Error('Falta candidatos.txt junto a recon.mjs');
  }

  const nombres = crudo.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));

  console.log('\nFase nombres - resolucion DNS de candidatos');
  console.log('      Dominio base: ' + base);
  console.log('      Candidatos:   ' + nombres.length + '\n');

  const nonce = 'zz' + Math.random().toString(36).slice(2, 10);
  const comodin = await resolverDns(nonce + '.' + base);
  if (comodin.ok) {
    console.log('      [!] Hay DNS comodin: *.' + base + ' responde a cualquier nombre.');
    console.log('          Los resultados de esta fase no son fiables.\n');
  }

  const encontrados = [];
  for (const n of nombres) {
    const host = (n + '.' + base).toLowerCase();
    if (!enAlcance(host, scope)) continue;
    const dns = await resolverDns(host);
    if (dns.ok) {
      encontrados.push({ host, dns });
      console.log('      [vivo] ' + host.padEnd(45) + ' ' + (dns.a[0] || dns.aaaa[0]));
    }
    await dormir(150);
  }

  const previo = await leerJson(path.join(DIR_OUT, 'subdominios.json'), { hosts: [] });
  const mapa = new Map((previo.hosts || []).map((h) => [h.host, h]));
  let nuevos = 0;
  for (const e of encontrados) {
    if (!mapa.has(e.host)) {
      mapa.set(e.host, { host: e.host, fuente: 'diccionario', dns: e.dns });
      nuevos++;
    }
  }

  const hosts = [...mapa.values()].sort((a, b) => a.host.localeCompare(b.host));
  const vivos = hosts.filter((h) => h.dns && h.dns.ok);
  await escribirJson(path.join(DIR_OUT, 'subdominios.json'), {
    generado: new Date().toISOString(),
    fuente: 'crt.sh + candidatos.txt',
    base,
    total: hosts.length,
    vivos: vivos.length,
    hosts
  });
  await fs.writeFile(path.join(DIR_OUT, 'subdominios.txt'), vivos.map((h) => h.host).join('\n'), 'utf8');
  await fs.writeFile(path.join(DIR_OUT, 'todos-los-nombres.txt'), hosts.map((h) => h.host).join('\n'), 'utf8');

  console.log('\n      Candidatos encontrados: ' + encontrados.length);
  console.log('      Nuevos (no estaban en CT): ' + nuevos);
  console.log('      Inventario total: ' + hosts.length + ' nombres, ' + vivos.length + ' vivos\n');
  return encontrados;
}
function detectarTecnologias(cabeceras, html) {
  const tec = new Set();
  const xp = (cabeceras.get('x-powered-by') || '').toLowerCase();
  const server = (cabeceras.get('server') || '').toLowerCase();
  if (xp.includes('express')) tec.add('Express');
  if (xp.includes('php')) tec.add('PHP');
  if (xp.includes('asp.net')) tec.add('ASP.NET');
  if (server.includes('nginx')) tec.add('nginx');
  if (server.includes('apache')) tec.add('Apache');
  if (server.includes('iis')) tec.add('IIS');
  if (server.includes('cloudflare')) tec.add('Cloudflare');
  const h = (html || '').slice(0, 20000).toLowerCase();
  if (h.includes('id="root"')) tec.add('SPA (contenedor #root)');
  if (h.includes('react')) tec.add('React');
  if (h.includes('vue')) tec.add('Vue');
  if (h.includes('ng-app') || h.includes('angular')) tec.add('Angular');
  if (h.includes('__next_data__')) tec.add('Next.js');
  if (h.includes('/assets/')) tec.add('Build estático (Vite/webpack)');
  if (h.includes('recaptcha')) tec.add('reCAPTCHA');
  return [...tec];
}

function analizarCookies(res) {
  const lista = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : res.headers.get('set-cookie')
      ? [res.headers.get('set-cookie')]
      : [];
  return lista.map((crudo) => {
    const partes = crudo.split(';').map((p) => p.trim());
    const valor = partes.shift() || '';
    const lc = crudo.toLowerCase();
    return {
      nombre: valor.split('=')[0],
      httpOnly: lc.includes('httponly'),
      secure: lc.includes('secure'),
      sameSite: /samesite=([a-z]+)/i.exec(crudo)?.[1] ?? null
    };
  });
}

function extraerEnlaces(html, baseUrl) {
  const salida = [];
  const re = /<a\b[^>]*href=["']([^"'#][^"']*)["']/gi;
  let m;
  while ((m = re.exec(html)) && salida.length < 400) {
    try {
      salida.push(new URL(m[1], baseUrl).toString());
    } catch {
      /* href inválido */
    }
  }
  return [...new Set(salida)];
}

function extraerFormularios(html, baseUrl) {
  const formularios = [];
  const re = /<form\b([^>]*)>([\s\S]{0,4000}?)<\/form>/gi;
  let m;
  while ((m = re.exec(html)) && formularios.length < 40) {
    const attrs = m[1];
    const cuerpo = m[2];
    const accion = /action=["']([^"']*)["']/i.exec(attrs)?.[1] ?? '';
    const metodo = (/method=["']([^"']*)["']/i.exec(attrs)?.[1] ?? 'GET').toUpperCase();
    const campos = [];
    const rc = /<(?:input|select|textarea)\b[^>]*name=["']([^"']+)["'][^>]*>/gi;
    let c;
    while ((c = rc.exec(cuerpo)) && campos.length < 60) campos.push(c[1]);
    let urlAccion = baseUrl;
    try {
      urlAccion = new URL(accion || baseUrl, baseUrl).toString();
    } catch {
      /* acción inválida */
    }
    formularios.push({ accion: urlAccion, metodo, campos });
  }
  return formularios;
}

function candidatosDesde(urls) {
  const idor = new Set();
  const ssrf = new Set();
  const xss = new Set();
  for (const u of urls) {
    let parsed;
    try {
      parsed = new URL(u);
    } catch {
      continue;
    }
    for (const nombre of parsed.searchParams.keys()) {
      const etiqueta = parsed.pathname + '?' + nombre + '=';
      if (PARAM_IDOR.test(nombre)) idor.add(etiqueta);
      if (PARAM_SSRF.test(nombre)) ssrf.add(etiqueta);
      if (PARAM_XSS.test(nombre)) xss.add(etiqueta);
    }
  }
  return { idor: [...idor], ssrf: [...ssrf], xss: [...xss] };
}

async function cmdHttp(scope, hostsEntrada) {
  if (!tiene('si')) {
    console.log('\n[!] La fase "http" envía una petición GET a cada objetivo.');
    console.log('    El programa lo permite identificándote con X-Bug-Bounty.');
    console.log('    Volvé a ejecutar con --si para confirmarlo.\n');
    return [];
  }

  let hosts = hostsEntrada;
  const solo = valor('host', null);
  if (solo) {
    if (!enAlcance(solo, scope)) throw new Error('El host indicado está fuera de alcance: ' + solo);
    hosts = [{ host: solo.toLowerCase(), dns: { ok: true } }];
  }
  hosts = hosts.filter((h) => h.dns?.ok !== false).slice(0, scope.maxHosts);

  const ctx = nuevoContexto(scope);
  const resultados = [];

  console.log('\nFase HTTP — 1 petición por host, ' + scope.rateMs + ' ms de espera');
  console.log('Identificación: X-Bug-Bounty: ' + scope.researcher + '\n');

  for (const h of hosts) {
    const url = 'https://' + h.host + '/';
    const item = {
      host: h.host,
      url,
      cadena: [],
      status: null,
      final: null,
      titulo: null,
      server: null,
      poweredBy: null,
      tecnologias: [],
      cabecerasPresentes: {},
      cabecerasAusentes: [],
      cookies: [],
      enlaces: [],
      formularios: [],
      candidatos: { idor: [], ssrf: [], xss: [] },
      error: null,
      notas: []
    };
    try {
      const { res, final, cadena } = await traer(url, ctx);
      item.cadena = cadena;
      item.final = final;
      if (!res) throw new Error('sin respuesta final');
      item.status = res.status;
      item.server = res.headers.get('server');
      item.poweredBy = res.headers.get('x-powered-by');

      for (const c of CABECERAS_SEGURIDAD) {
        const v = res.headers.get(c);
        if (v) item.cabecerasPresentes[c] = v.slice(0, 180);
        else item.cabecerasAusentes.push(c);
      }

      item.cookies = analizarCookies(res);

      const { texto } = await leerTexto(res);
      item.titulo = (/<title[^>]*>([\s\S]{0,200}?)<\/title>/i.exec(texto)?.[1] || '').trim() || null;
      item.tecnologias = detectarTecnologias(res.headers, texto);
      item.enlaces = extraerEnlaces(texto, final);
      item.formularios = extraerFormularios(texto, final);
      item.candidatos = candidatosDesde([...item.enlaces, ...item.formularios.map((f) => f.accion)]);

      if (new URL(final).protocol === 'http:') item.notas.push('Sirve por HTTP sin TLS.');
      for (const c of item.cookies) {
        if (!c.httpOnly || !c.secure) {
          const faltan = [c.httpOnly ? null : 'HttpOnly', c.secure ? null : 'Secure'].filter(Boolean).join(' ni ');
          item.notas.push('Cookie "' + c.nombre + '" sin ' + faltan + ' (informativo: no reportable por sí solo).');
        }
      }
    } catch (e) {
      item.error = String(e.message || e);
    }

    resultados.push(item);
    console.log('  ' + h.host.padEnd(45) + ' ' + (item.error ? 'ERROR' : String(item.status)).padEnd(6) + ' ' + (item.titulo || item.error || ''));
  }

  await escribirJson(path.join(DIR_OUT, 'http.json'), {
    generado: new Date().toISOString(),
    peticiones: ctx.usadas,
    resultados
  });

  console.log('\nPeticiones realizadas: ' + ctx.usadas + ' (registradas en out/peticiones.log)\n');
  return resultados;
}

/* ------------------------------------------------------------------ */
/* Fase 3 — JS público: endpoints y posibles secretos                  */
/* ------------------------------------------------------------------ */

const RE_SECRETO = /(?:api[_-]?key|apikey|secret|token|passwd|password|authorization|bearer|private[_-]?key|access[_-]?key)["'\s]{0,4}[:=]{1,3}\s*["']([A-Za-z0-9_\-./+=]{16,120})["']/gi;

function esClavePublicaConocida(valor) {
  // Claves de sitio de reCAPTCHA: son públicas por diseño, no son un secreto.
  return /^6L[A-Za-z0-9_\-]{20,}$/.test(valor);
}

function extraerDeJs(texto) {
  const endpoints = new Set();
  const urls = new Set();
  const secretos = [];

  let m;
  const reApi = /["'`](\/api\/[A-Za-z0-9_\-./{}:?=&%$]{1,90})["'`]/g;
  while ((m = reApi.exec(texto))) endpoints.add(m[1]);

  const reRuta = /["'`](\/[A-Za-z0-9_\-]+(?:\/[A-Za-z0-9_\-{}$:]+){1,5})["'`]/g;
  while ((m = reRuta.exec(texto))) {
    const r = m[1];
    if (/\.(?:js|css|png|jpe?g|svg|woff2?|map|ico)$/i.test(r)) continue;
    if (/^\/(?:static|assets|images|fonts)\//.test(r)) continue;
    endpoints.add(r);
  }

  const reUrl = /https?:\/\/[A-Za-z0-9_.\-]+(?::\d+)?\/[A-Za-z0-9_\-./?=&%#]{0,90}/g;
  while ((m = reUrl.exec(texto))) urls.add(m[0]);

  RE_SECRETO.lastIndex = 0;
  while ((m = RE_SECRETO.exec(texto))) {
    const v = m[1];
    secretos.push({
      valor: v,
      contexto: texto.slice(Math.max(0, m.index - 60), m.index + 90).replace(/\s+/g, ' '),
      publicoPorDiseno: esClavePublicaConocida(v)
    });
  }

  return { endpoints: [...endpoints].sort(), urls: [...urls].sort(), secretos };
}

function scriptsPropios(html, baseUrl, scope) {
  const lista = [];
  const re = /<script\b[^>]*src=["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html))) {
    try {
      const abs = new URL(m[1], baseUrl);
      if (enAlcance(abs.hostname, scope)) lista.push(abs.toString());
    } catch {
      /* src inválido */
    }
  }
  return [...new Set(lista)];
}

async function cmdJs(scope) {
  if (!tiene('si')) {
    console.log('\n[!] La fase "js" descarga HTML y archivos JS públicos de cada host.');
    console.log('    Volvé a ejecutar con --si para confirmarlo.\n');
    return [];
  }

  const previo = await leerJson(path.join(DIR_OUT, 'http.json'));
  let objetivos = [];
  const solo = valor('host', null);

  if (solo) {
    if (!enAlcance(solo, scope)) throw new Error('El host indicado está fuera de alcance: ' + solo);
    const u = 'https://' + solo.toLowerCase() + '/';
    objetivos = [{ host: solo.toLowerCase(), url: u, final: u }];
  } else if (previo) {
    objetivos = (previo.resultados || []).filter((r) => !r.error && r.status && r.status < 400);
  } else {
    const pasivo = await leerJson(path.join(DIR_OUT, 'subdominios.json'));
    if (!pasivo) throw new Error('Corré primero "pasivo" o "http".');
    objetivos = (pasivo.hosts || [])
      .filter((h) => h.dns?.ok)
      .map((h) => ({ host: h.host, url: 'https://' + h.host + '/', final: 'https://' + h.host + '/' }));
  }

  objetivos = objetivos.slice(0, scope.maxHosts);
  const ctx = nuevoContexto(scope);
  const resultados = [];

  console.log('\nFase JS — lectura de assets públicos');
  console.log('Identificación: X-Bug-Bounty: ' + scope.researcher + '\n');

  for (const obj of objetivos) {
    const item = { host: obj.host, html: obj.final, scripts: [], endpoints: [], urls: [], secretos: [], error: null };
    try {
      const { res, final } = await traer(obj.url || 'https://' + obj.host + '/', ctx);
      if (!res) throw new Error('sin respuesta');
      const { texto } = await leerTexto(res);

      const propios = scriptsPropios(texto, final, scope);
      const mismoHost = new URL(final).hostname;
      item.scripts = [
        ...propios.filter((s) => new URL(s).hostname === mismoHost).slice(0, 8),
        ...propios.filter((s) => new URL(s).hostname !== mismoHost).slice(0, 4)
      ];

      const acumulado = extraerDeJs(texto);
      item.endpoints.push(...acumulado.endpoints);
      item.urls.push(...acumulado.urls);
      item.secretos.push(...acumulado.secretos);

      for (const s of item.scripts.slice(0, 8)) {
        try {
          const r2 = await traer(s, ctx, 1);
          if (!r2.res) continue;
          const { texto: js } = await leerTexto(r2.res, 900000);
          const e = extraerDeJs(js);
          item.endpoints.push(...e.endpoints);
          item.urls.push(...e.urls);
          item.secretos.push(...e.secretos);
        } catch (err) {
          item.endpoints.push('!error al leer ' + s + ': ' + (err.message || err));
        }
      }

      item.endpoints = [...new Set(item.endpoints)].sort();
      item.urls = [...new Set(item.urls)].sort();
      item.secretos = item.secretos.filter((s) => !s.publicoPorDiseno).slice(0, 40);
    } catch (e) {
      item.error = String(e.message || e);
    }

    resultados.push(item);
    console.log(
      '  ' + obj.host.padEnd(45) +
      ' scripts:' + String(item.scripts.length).padEnd(3) +
      ' endpoints:' + String(item.endpoints.length).padEnd(4) +
      (item.error || '')
    );
  }

  await escribirJson(path.join(DIR_OUT, 'js.json'), {
    generado: new Date().toISOString(),
    peticiones: ctx.usadas,
    resultados
  });

  console.log('\nPeticiones realizadas: ' + ctx.usadas + ' (registradas en out/peticiones.log)\n');
  return resultados;
}

/* ------------------------------------------------------------------ */
/* Informe                                                             */
/* ------------------------------------------------------------------ */

function tabla(filas, cabeceras) {
  if (!filas.length) return '_Sin datos._\n';
  const out = ['| ' + cabeceras.join(' | ') + ' |', '|' + cabeceras.map(() => '---').join('|') + '|'];
  for (const f of filas) out.push('| ' + f.map((c) => String(c ?? '').replace(/\|/g, '\\|')).join(' | ') + ' |');
  return out.join('\n') + '\n';
}

async function cmdReport(scope) {
  const sub = await leerJson(path.join(DIR_OUT, 'subdominios.json'));
  const http = await leerJson(path.join(DIR_OUT, 'http.json'));
  const js = await leerJson(path.join(DIR_OUT, 'js.json'));

  const L = [];
  L.push('# Reconocimiento VDP GADSC — informe automático\n');
  L.push('Generado: `' + new Date().toISOString() + '`  ');
  L.push('Investigador: `' + (scope.researcher || 'sin alias') + '`  ');
  L.push('Alcance: `' + (scope.inScope || []).join('`, `') + '`  ');
  L.push('Contacto del programa: `' + (scope.contacto || 'seguridad@santacruz.gob.bo') + '`\n');
  L.push('> Reconocimiento pasivo. No se enviaron payloads, no se probaron credenciales y no se modificó ningún activo.\n');

  L.push('## Resumen\n');
  L.push(tabla(
    [
      ['Nombres en alcance', sub ? sub.total : '—'],
      ['Hosts que resuelven', sub ? sub.vivos : '—'],
      ['Hosts sondeados por HTTP', http ? (http.resultados || []).filter((r) => !r.error).length : '—'],
      ['Hosts con JS analizado', js ? (js.resultados || []).filter((r) => !r.error).length : '—'],
      ['Peticiones registradas', (http?.peticiones || 0) + (js?.peticiones || 0)]
    ],
    ['Métrica', 'Valor']
  ));

  if (sub?.hosts?.length) {
    L.push('## Inventario de superficie\n');
    L.push(tabla(
      sub.hosts.map((h) => ['`' + h.host + '`', h.dns?.ok ? 'sí' : 'no', h.dns?.a?.[0] || h.dns?.aaaa?.[0] || '—', h.dns?.ok ? 'candidato' : 'descartar']),
      ['Host', 'Resuelve', 'IP', 'Estado']
    ));
  }

  if (http?.resultados?.length) {
    L.push('## Detalle HTTP\n');
    for (const r of http.resultados) {
      L.push('### `' + r.host + '`\n');
      if (r.error) {
        L.push('- **Error:** ' + r.error + '\n');
        continue;
      }
      L.push('- Estado: **' + r.status + '** → `' + r.final + '`');
      if (r.titulo) L.push('- Título: ' + r.titulo);
      if (r.server) L.push('- Server: `' + r.server + '`');
      if (r.poweredBy) L.push('- X-Powered-By: `' + r.poweredBy + '`');
      if (r.tecnologias.length) L.push('- Tecnologías: ' + r.tecnologias.join(', '));
      if (r.cadena.length > 1) L.push('- Cadena: ' + r.cadena.map((c) => c.status + ' ' + c.url).join(' → '));
      L.push('');

      if (r.cabecerasAusentes.length) {
        L.push('**Cabeceras ausentes** (informativo — *no califica por sí solo*):');
        L.push(r.cabecerasAusentes.map((c) => '`' + c + '`').join(', ') + '\n');
      }

      if (r.formularios.length) {
        L.push('**Formularios** (' + r.formularios.length + '):\n');
        L.push(tabla(r.formularios.map((f) => ['`' + f.metodo + '`', '`' + f.accion + '`', f.campos.slice(0, 12).join(', ') || '—']), ['Método', 'Acción', 'Campos']));
      }

      const c = r.candidatos || { idor: [], ssrf: [], xss: [] };
      if (c.idor.length + c.ssrf.length + c.xss.length) {
        L.push('**Candidatos a probar manualmente** (parámetros observados):\n');
        if (c.idor.length) L.push('- IDOR / acceso directo a objetos: ' + c.idor.slice(0, 15).map((x) => '`' + x + '`').join(', '));
        if (c.ssrf.length) L.push('- SSRF / inclusión remota: ' + c.ssrf.slice(0, 15).map((x) => '`' + x + '`').join(', '));
        if (c.xss.length) L.push('- XSS / inyección de texto: ' + c.xss.slice(0, 15).map((x) => '`' + x + '`').join(', '));
        L.push('');
      }
      if (r.notas.length) {
        L.push('**Notas:**\n');
        for (const n of r.notas) L.push('- ' + n);
        L.push('');
      }
      L.push('---\n');
    }
  }

  if (js?.resultados?.length) {
    L.push('## JavaScript público\n');
    for (const r of js.resultados) {
      if (r.error || (!r.endpoints.length && !r.secretos.length)) continue;
      L.push('### `' + r.host + '`\n');
      if (r.endpoints.length) {
        L.push('**Endpoints y rutas detectadas** (' + r.endpoints.length + '):\n');
        L.push(r.endpoints.slice(0, 120).map((e) => '- `' + e + '`').join('\n') + '\n');
      }
      if (r.secretos.length) {
        L.push('**Posibles secretos** — revisar a mano antes de reportar\n');
        L.push(tabla(r.secretos.map((s) => ['`' + s.valor.slice(0, 48) + '`', '`' + s.contexto.slice(0, 110) + '`']), ['Valor', 'Contexto']));
        L.push('> Solo constituye hallazgo válido si el secreto es **real, de producción y otorga acceso**. Claves públicas, IDs de cliente y valores de demostración no califican.\n');
      }
      L.push('---\n');
    }
  }

  L.push('## Qué califica como hallazgo\n');
  for (const c of CALIFICA) L.push('- ' + c);
  L.push('\n## Qué NO reportar (se cierra sin triaje)\n');
  for (const c of NO_CALIFICA) L.push('- ' + c);

  L.push('\n## Checklist de verificación manual\n');
  L.push('1. Elegí **un** candidato y **un** hallazgo por reporte.');
  L.push('2. Reproducilo con tu propia cuenta de prueba; nunca con datos de un tercero.');
  L.push('3. Documentá el mínimo necesario y detenete apenas quede demostrado el impacto.');
  L.push('4. Calculá CVSS 3.1 (≥9,0 crítica · ≥7,0 alta · ≥4,0 media) con la calculadora del propio portal.');
  L.push('5. Redactá pasos que un tercero pueda repetir sin información adicional.');
  L.push('6. Enviá en `' + (scope.sitio || 'https://seguridad.santacruz.gob.bo') + '/reportar` y guardá tu código `VDP-2026-XXXX`.\n');
  L.push('**Recordatorio operativo:** cabecera `X-Bug-Bounty: ' + (scope.researcher || 'tu-alias') + '` y alias en el User-Agent en todo momento.\n');

  const ruta = path.join(DIR_OUT, 'INFORME.md');
  await fs.writeFile(ruta, L.join('\n'), 'utf8');
  console.log('\nInforme escrito en: out/INFORME.md\n');
  return ruta;
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

async function main() {
  if (comando === 'ayuda' || tiene('help') || tiene('ayuda')) {
    console.log(AYUDA);
    return;
  }

  const scope = await cargarScope();
  await asegurarOut();

  if (scope.researcher === 'CAMBIAR-ALIAS' && (comando === 'http' || comando === 'js' || comando === 'todo')) {
    console.log('\n[!] Editá scope.json y poné tu alias real en "researcher".');
    console.log('    Ese alias va en la cabecera X-Bug-Bounty y en el User-Agent.\n');
    return;
  }

  if (comando === 'pasivo') {
    await cmdPasivo(scope);
  } else if (comando === 'nombres') {
    await cmdNombres(scope);
  } else if (comando === 'http') {
    const sub = await leerJson(path.join(DIR_OUT, 'subdominios.json'));
    if (!sub && !valor('host', null)) throw new Error('Corré primero "pasivo" o indicá --host.');
    await cmdHttp(scope, sub?.hosts ?? []);
  } else if (comando === 'js') {
    await cmdJs(scope);
  } else if (comando === 'report') {
    await cmdReport(scope);
  } else if (comando === 'todo') {
    await cmdPasivo(scope);
    const sub = await leerJson(path.join(DIR_OUT, 'subdominios.json'));
    await cmdHttp(scope, sub?.hosts ?? []);
    await cmdJs(scope);
    await cmdReport(scope);
  } else {
    console.log('Comando desconocido: ' + comando);
    console.log(AYUDA);
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error('\nError: ' + (e.message || e) + '\n');
  process.exitCode = 1;
});
