// D2STREAMING Clientes - servidor de licencas e assinatura Pix (Mercado Pago)
// Node.js apenas com modulos nativos. Sem dependencias externas.
//
// Variaveis de ambiente:
//   PORT            porta HTTP (padrao 3000; Render/Railway definem sozinhos)
//   MP_ACCESS_TOKEN Access Token de PRODUCAO do Mercado Pago (obrigatorio p/ Pix real)
//   BASE_URL        URL publica do servidor, ex.: https://d2-clientes.onrender.com
//   PRECO           preco mensal em reais (padrao 15.00)
//   DIAS_TESTE      dias gratis de teste (padrao 7)
//   DIAS_PLANO      dias adicionados a cada pagamento (padrao 30)
//
// MODO TESTE: se MP_ACCESS_TOKEN estiver vazio ou comecar com "TEST-", o /pagar
// gera um Pix FICTICIO (marcado como teste) e o /webhook aprova esse pagamento
// ficticio, para testar o fluxo inteiro sem dinheiro real. NAO use em producao.
//
// COMPROVANTE ASSINADO (v2): cada resposta de licenca leva um licenca_token
// assinado (HMAC) com aparelho + validade. O app guarda esse comprovante e
// apresenta de volta; se o licencas.json for apagado (ex.: plano gratis do
// Render reinicia/reimplanta e o disco e temporario), o servidor confere a
// assinatura e restaura a licenca com a mesma validade, sem dar teste novo
// nem cortar quem ja pagou. A chave da assinatura deriva do MP_ACCESS_TOKEN,
// entao nao precisa de variavel nova. Limite: se o comprador limpar os dados
// do app E o servidor tiver perdido a lista, o comprovante some junto.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const MP_ACCESS_TOKEN = (process.env.MP_ACCESS_TOKEN || '').trim();
const BASE_URL = (process.env.BASE_URL || '').replace(/\/+$/, '');
const PRECO = parseFloat(process.env.PRECO || '15.00');
const DIAS_TESTE = parseInt(process.env.DIAS_TESTE || '7', 10);
const DIAS_PLANO = parseInt(process.env.DIAS_PLANO || '30', 10);
const MODO_TESTE = !MP_ACCESS_TOKEN || MP_ACCESS_TOKEN.startsWith('TEST-');
const DIA_MS = 24 * 60 * 60 * 1000;
const DB_FILE = path.join(__dirname, 'licencas.json');

// ---------- persistencia ----------
let db = { licencas: {}, pagamentos_processados: [], pagamentos_teste: {} };
try {
  if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
} catch (e) { console.error('Erro lendo licencas.json:', e.message); }
db.licencas = db.licencas || {};
db.pagamentos_processados = db.pagamentos_processados || [];
db.pagamentos_teste = db.pagamentos_teste || {};

let salvando = false, salvarPendente = false;
function salvar() {
  if (salvando) { salvarPendente = true; return; }
  salvando = true;
  const tmp = DB_FILE + '.tmp';
  fs.writeFile(tmp, JSON.stringify(db, null, 2), (err) => {
    if (!err) { try { fs.renameSync(tmp, DB_FILE); } catch (e) { console.error(e); } }
    salvando = false;
    if (salvarPendente) { salvarPendente = false; salvar(); }
  });
}

// ---------- comprovante assinado da licenca ----------
const CHAVE_ASSINATURA = MP_ACCESS_TOKEN || 'd2-clientes-modo-teste';

function assinarLicenca(lic) {
  const payload = Buffer.from(JSON.stringify({
    d: lic.device_id, e: lic.expira_em, p: lic.pagou ? 1 : 0,
  }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', CHAVE_ASSINATURA)
    .update(payload).digest('base64url');
  return payload + '.' + sig;
}

// Devolve {expira_em, pagou} se o comprovante for valido E for deste aparelho.
function conferirComprovante(token, deviceId) {
  try {
    if (!token || typeof token !== 'string') return null;
    const partes = token.split('.');
    if (partes.length !== 2) return null;
    const esperado = crypto.createHmac('sha256', CHAVE_ASSINATURA)
      .update(partes[0]).digest('base64url');
    const a = Buffer.from(partes[1]);
    const b = Buffer.from(esperado);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const dados = JSON.parse(Buffer.from(partes[0], 'base64url').toString('utf8'));
    if (dados.d !== deviceId || !Number.isFinite(dados.e) || dados.e <= 0) return null;
    return { expira_em: dados.e, pagou: dados.p === 1 };
  } catch (e) { return null; }
}

// Se a lista do servidor foi apagada (disco temporario), restaura a licenca
// a partir do comprovante assinado que o app apresenta. Nunca encurta uma
// validade que o servidor ja conhece; so estende/restaura.
function restaurarDoComprovante(deviceId, token) {
  const comp = conferirComprovante(token, deviceId);
  if (!comp) return null;
  let lic = db.licencas[deviceId];
  if (!lic) {
    lic = {
      device_id: deviceId, nome: '', criado_em: Date.now(),
      expira_em: comp.expira_em, pagou: comp.pagou,
    };
    db.licencas[deviceId] = lic;
    salvar();
    console.log('Licenca restaurada do comprovante:', deviceId);
  } else if (comp.expira_em > (lic.expira_em || 0)) {
    lic.expira_em = comp.expira_em;
    lic.pagou = lic.pagou || comp.pagou;
    salvar();
  }
  return lic;
}

// ---------- licencas ----------
function statusLicenca(lic) {
  if (!lic) return { status: 'novo', expira_em: null, dias_restantes: 0 };
  const agora = Date.now();
  const dias = Math.ceil((lic.expira_em - agora) / DIA_MS);
  const base = {
    expira_em: new Date(lic.expira_em).toISOString(),
    licenca_token: assinarLicenca(lic),
  };
  if (lic.expira_em > agora) {
    return Object.assign(base, {
      status: lic.pagou ? 'ativo' : 'teste',
      dias_restantes: dias,
    });
  }
  return Object.assign(base, { status: 'vencido', dias_restantes: 0 });
}

function estenderLicenca(deviceId) {
  let lic = db.licencas[deviceId];
  if (!lic) {
    lic = { device_id: deviceId, nome: '', criado_em: Date.now(), expira_em: 0, pagou: false };
    db.licencas[deviceId] = lic;
  }
  const base = Math.max(Date.now(), lic.expira_em || 0);
  lic.expira_em = base + DIAS_PLANO * DIA_MS;
  lic.pagou = true;
  salvar();
  return lic;
}

// ---------- Mercado Pago ----------
function mpRequest(method, caminho, body, extraHeaders) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const req = https.request({
      hostname: 'api.mercadopago.com',
      path: caminho,
      method,
      headers: Object.assign({
        'Authorization': 'Bearer ' + MP_ACCESS_TOKEN,
        'Content-Type': 'application/json',
      }, extraHeaders || {}),
    }, (res) => {
      let chunks = '';
      res.on('data', (c) => chunks += c);
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(chunks); } catch (e) {}
        resolve({ status: res.statusCode, json, raw: chunks });
      });
    });
    req.on('error', reject);
    req.setTimeout(20000, () => req.destroy(new Error('timeout')));
    if (data) req.write(data);
    req.end();
  });
}

async function criarPagamentoPix(deviceId) {
  if (MODO_TESTE) {
    const id = 'teste-' + crypto.randomUUID();
    db.pagamentos_teste[id] = { device_id: deviceId, valor: PRECO, criado_em: Date.now() };
    salvar();
    return {
      payment_id: id,
      qr_code: 'PIX-FICTICIO-DE-TESTE-' + id,
      qr_code_base64: '',
      teste: true,
      valor: PRECO,
    };
  }
  const body = {
    transaction_amount: PRECO,
    description: 'D2STREAMING Clientes - assinatura mensal',
    payment_method_id: 'pix',
    external_reference: deviceId,
    payer: { email: 'cliente@d2streaming.app' },
  };
  if (BASE_URL) body.notification_url = BASE_URL + '/webhook';
  const r = await mpRequest('POST', '/v1/payments', body, {
    'X-Idempotency-Key': crypto.randomUUID(),
  });
  if (r.status < 200 || r.status >= 300 || !r.json) {
    throw new Error('Mercado Pago recusou a cobranca (HTTP ' + r.status + '): ' + r.raw.slice(0, 300));
  }
  const tx = (r.json.point_of_interaction || {}).transaction_data || {};
  return {
    payment_id: String(r.json.id),
    qr_code: tx.qr_code || '',
    qr_code_base64: tx.qr_code_base64 || '',
    teste: false,
    valor: PRECO,
  };
}

async function processarPagamento(paymentId) {
  // Retorna true se estendeu a licenca agora; false se ja processado/nao aprovado.
  if (db.pagamentos_processados.includes(String(paymentId))) return false;

  let deviceId = null, valor = 0, aprovado = false;
  if (MODO_TESTE && db.pagamentos_teste[paymentId]) {
    deviceId = db.pagamentos_teste[paymentId].device_id;
    valor = db.pagamentos_teste[paymentId].valor;
    aprovado = true;
  } else {
    if (MODO_TESTE) return false; // id desconhecido em modo teste
    const r = await mpRequest('GET', '/v1/payments/' + encodeURIComponent(paymentId));
    if (r.status !== 200 || !r.json) return false;
    aprovado = r.json.status === 'approved';
    valor = parseFloat(r.json.transaction_amount || 0);
    deviceId = r.json.external_reference;
  }
  if (!aprovado || !deviceId) return false;
  if (valor + 0.001 < PRECO) {
    console.warn('Pagamento', paymentId, 'com valor menor que o preco:', valor);
    return false;
  }
  db.pagamentos_processados.push(String(paymentId));
  estenderLicenca(deviceId);
  console.log('Pagamento aprovado', paymentId, '-> licenca estendida para', deviceId);
  return true;
}

// ---------- HTTP ----------
function sendJson(res, code, obj) {
  const data = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve) => {
    let chunks = '';
    req.on('data', (c) => { chunks += c; if (chunks.length > 1e6) req.destroy(); });
    req.on('end', () => {
      try { resolve(chunks ? JSON.parse(chunks) : {}); } catch (e) { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<h1>D2STREAMING Clientes - servidor online</h1><p>Assinatura: R$ ' +
        PRECO.toFixed(2).replace('.', ',') + '/mes, ' + DIAS_TESTE + ' dias gratis de teste.' +
        (MODO_TESTE ? ' <b>(MODO TESTE - Pix ficticio)</b>' : '') + '</p>');
      return;
    }

    if (req.method === 'POST' && url.pathname === '/registrar') {
      const body = await readBody(req);
      const deviceId = String(body.device_id || '').trim();
      if (!deviceId) return sendJson(res, 400, { erro: 'device_id obrigatorio' });
      // Lista apagada no servidor? O comprovante assinado restaura a licenca
      // antes de pensar em dar um teste novo.
      let lic = restaurarDoComprovante(deviceId, body.licenca_token)
        || db.licencas[deviceId];
      if (!lic) {
        lic = {
          device_id: deviceId,
          nome: String(body.nome || ''),
          criado_em: Date.now(),
          expira_em: Date.now() + DIAS_TESTE * DIA_MS,
          pagou: false,
        };
        db.licencas[deviceId] = lic;
        salvar();
        console.log('Novo aparelho registrado (teste):', deviceId);
      } else if (body.nome && !lic.nome) {
        lic.nome = String(body.nome); salvar();
      }
      return sendJson(res, 200, statusLicenca(lic));
    }

    if (req.method === 'GET' && url.pathname === '/status') {
      const deviceId = String(url.searchParams.get('device_id') || '').trim();
      if (!deviceId) return sendJson(res, 400, { erro: 'device_id obrigatorio' });
      const lic = restaurarDoComprovante(deviceId, url.searchParams.get('licenca_token'))
        || db.licencas[deviceId];
      return sendJson(res, 200, statusLicenca(lic));
    }

    if (req.method === 'POST' && url.pathname === '/pagar') {
      const body = await readBody(req);
      const deviceId = String(body.device_id || '').trim();
      if (!deviceId) return sendJson(res, 400, { erro: 'device_id obrigatorio' });
      if (!db.licencas[deviceId]) {
        db.licencas[deviceId] = {
          device_id: deviceId, nome: '', criado_em: Date.now(), expira_em: 0, pagou: false,
        };
        salvar();
      }
      const pag = await criarPagamentoPix(deviceId);
      return sendJson(res, 200, pag);
    }

    if (req.method === 'POST' && url.pathname === '/webhook') {
      const body = await readBody(req);
      // Formatos do Mercado Pago: {type:"payment", data:{id}} ou query ?data.id=&type=payment
      let paymentId = null;
      if (body && body.data && body.data.id) paymentId = String(body.data.id);
      else if (url.searchParams.get('data.id')) paymentId = url.searchParams.get('data.id');
      else if (body && body.id && (body.type === 'payment' || body.topic === 'payment')) paymentId = String(body.id);
      if (paymentId) {
        // Responde rapido e processa; erro aqui nao deve derrubar o webhook.
        processarPagamento(paymentId).catch((e) => console.error('webhook:', e.message));
      }
      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { erro: 'rota nao encontrada' });
  } catch (e) {
    console.error(e);
    return sendJson(res, 500, { erro: e.message });
  }
});

server.listen(PORT, () => {
  console.log('Servidor D2STREAMING Clientes na porta ' + PORT +
    (MODO_TESTE ? ' (MODO TESTE - Pix ficticio)' : ' (producao, Mercado Pago)'));
});
