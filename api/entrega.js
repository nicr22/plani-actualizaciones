// Servicio intermedio de PLANI Planillas.
// Recibe: texto con tres lineas  l=<codigo de activacion>  e=<codigo del equipo>  f=<archivo>
// Valida la licencia (firma ECDSA P-256 del proveedor + vencimiento) y solo entonces entrega el archivo o la clave de la base.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const CLAVE_PUBLICA_LICENCIAS = 'RUNTMSAAAADFsnqSdNgaw+hTk7EKk4pvcWE23jcKk2OYAu3XxXSP2ul66F2OTnv+HRPf1eKqdLdfpHcEVXJCgk2tAw+RsLy+';   // EccPublicBlob (publica)
const ARCHIVOS = { 'version.txt': 'text/plain', 'PLANI-App.xlsm': 'application/octet-stream', 'PLANI-Base.accdb': 'application/octet-stream' };
const ALFABETO = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

function llavePublica() {
  const b = Buffer.from(CLAVE_PUBLICA_LICENCIAS, 'base64');          // magic(4) cbKey(4) X(32) Y(32)
  return crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b.subarray(8, 40).toString('base64url'), y: b.subarray(40, 72).toString('base64url') }, format: 'jwk' });
}

function validarLicencia(codigoCrudo, equipo) {
  const cod = String(codigoCrudo || '').replace(/[\s"'\u00a0]/g, '');
  if (cod.length !== 100) return { ok: false, motivo: 'FIRMA_INVALIDA' };
  const b = Buffer.from(cod, 'base64');
  if (b.length !== 75 || b[0] !== 2) return { ok: false, motivo: 'FIRMA_INVALIDA' };
  if (!/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(equipo || '')) return { ok: false, motivo: 'FIRMA_INVALIDA' };
  const dias = b[1] * 256 + b[2];
  const fin = new Date(Date.UTC(2020, 0, 1) + dias * 86400000);
  const hasta = fin.toISOString().slice(0, 10).replace(/-/g, '');
  const semilla = b.subarray(3, 11).toString('hex');
  const mensaje = 'PLANI2|' + equipo + '|' + hasta + '|' + semilla;
  const ok = crypto.verify('sha256', Buffer.from(mensaje, 'ascii'), { key: llavePublica(), dsaEncoding: 'ieee-p1363' }, b.subarray(11, 75));
  if (!ok) return { ok: false, motivo: 'FIRMA_INVALIDA' };
  const hoy = new Date(Date.now() - 5 * 3600000).toISOString().slice(0, 10).replace(/-/g, '');   // hora de Peru
  if (hoy > hasta) return { ok: false, motivo: 'VENCIDA' };
  const bloqueadas = (process.env.SEMILLAS_BLOQUEADAS || '').split(',').map(s => s.trim()).filter(Boolean);
  if (bloqueadas.includes(semilla)) return { ok: false, motivo: 'REVOCADA' };
  return { ok: true, semilla, hasta };
}

// Clave de la base: HMAC con un secreto que solo existe en este servidor (variable de entorno CLAVE_SERVIDOR).
function claveBase(semilla) {
  const h = crypto.createHmac('sha256', process.env.CLAVE_SERVIDOR).update('PLANI-BASE|' + semilla).digest();
  let r = '';
  for (let i = 0; i < 20; i++) r += ALFABETO[h[i] % ALFABETO.length];
  return r;
}

function leerCuerpo(req) {
  return new Promise((res, rej) => {
    const p = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > 4096) { rej(new Error('grande')); req.destroy(); } else p.push(c); });
    req.on('end', () => res(Buffer.concat(p).toString('utf8')));
    req.on('error', rej);
  });
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const fin = (codigo, texto) => { res.statusCode = codigo; res.setHeader('Content-Type', 'text/plain; charset=utf-8'); res.end(texto); };
  if (req.method !== 'POST') return fin(404, 'No encontrado');
  if (!process.env.CLAVE_SERVIDOR) return fin(500, 'SERVICIO_SIN_CONFIGURAR');
  let campos = {};
  try { for (const l of (await leerCuerpo(req)).split(/\r?\n/)) { const i = l.indexOf('='); if (i > 0) campos[l.slice(0, i).trim()] = l.slice(i + 1).trim(); } }
  catch (e) { return fin(400, 'PETICION_INVALIDA'); }
  const v = validarLicencia(campos.l, (campos.e || '').toUpperCase());
  const pedido = campos.f || '';
  console.log(JSON.stringify({ ts: new Date().toISOString(), semilla: v.semilla || null, equipo: campos.e || null, pedido, resultado: v.ok ? 'OK' : v.motivo }));
  if (!v.ok) return fin(403, v.motivo);
  if (pedido === 'clave') return fin(200, claveBase(v.semilla));
  if (!Object.prototype.hasOwnProperty.call(ARCHIVOS, pedido)) return fin(404, 'ARCHIVO_NO_EXISTE');
  try {
    const datos = fs.readFileSync(path.join(process.cwd(), 'release', pedido));
    res.statusCode = 200; res.setHeader('Content-Type', ARCHIVOS[pedido]); res.setHeader('Content-Length', datos.length); res.end(datos);
  } catch (e) { fin(500, 'ARCHIVO_NO_DISPONIBLE'); }
};
