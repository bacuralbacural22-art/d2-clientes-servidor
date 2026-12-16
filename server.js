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
//
// CONTA COM E-MAIL E SENHA (v2.5): POST /conta/registrar e /conta/login.
// A senha e guardada so como hash scrypt com salt (nunca texto puro). A
// licenca passa a ser da CONTA: trocou de celular, loga e recupera a
// assinatura. O login devolve um sessao_token assinado (HMAC, 180 dias) que
// o app guarda e manda em /registrar, /status e /pagar. Ao criar conta (ou
// logar) num aparelho que ja tem licenca (teste/pago), a validade do aparelho
// e migrada/fundida na conta (vale a maior, sem perder dias) e o aparelho
// fica vinculado a conta. Sem conta, o fluxo antigo por device_id continua
// igual. O comprovante assinado tambem existe para a conta (payload com o
// id da conta): se o licencas.json for apagado, o app logado apresenta
// sessao + comprovante e o servidor recria a conta com a mesma validade
// (sem a senha; a pessoa redefine a senha registrando o mesmo e-mail de
// novo). Limite: se o servidor perdeu a lista E a pessoa trocou de celular
// sem sessao guardada, o login por e-mail/senha nao encontra a conta ate o
// aparelho antigo abrir o app de novo (a sessao dele recria a conta).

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
let db = { licencas: {}, contas: {}, pagamentos_processados: [], pagamentos_teste: {} };
try {
  if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
} catch (e) { console.error('Erro lendo licencas.json:', e.message); }
db.licencas = db.licencas || {};
db.contas = db.contas || {}; // chave: e-mail em minusculas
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

// ---------- tokens assinados (comprovante de licenca e sessao) ----------
const CHAVE_ASSINATURA = MP_ACCESS_TOKEN || 'd2-clientes-modo-teste';

function assinarPayload(dados) {
  const payload = Buffer.from(JSON.stringify(dados), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', CHAVE_ASSINATURA)
    .update(payload).digest('base64url');
  return payload + '.' + sig;
}

// Devolve o payload se a assinatura conferir; senao null.
function conferirPayload(token) {
  try {
    if (!token || typeof token !== 'string') return null;
    const partes = token.split('.');
    if (partes.length !== 2) return null;
    const esperado = crypto.createHmac('sha256', CHAVE_ASSINATURA)
      .update(partes[0]).digest('base64url');
    const a = Buffer.from(partes[1]);
    const b = Buffer.from(esperado);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    return JSON.parse(Buffer.from(partes[0], 'base64url').toString('utf8'));
  } catch (e) { return null; }
}

function assinarLicenca(lic) {
  return assinarPayload({ d: lic.device_id, e: lic.expira_em, p: lic.pagou ? 1 : 0 });
}

function assinarLicencaConta(conta) {
  return assinarPayload({ c: conta.id, e: conta.expira_em, p: conta.pagou ? 1 : 0 });
}

// Devolve {expira_em, pagou} se o comprovante for valido E for deste aparelho.
function conferirComprovante(token, deviceId) {
  const dados = conferirPayload(token);
  if (!dados || dados.d !== deviceId || !Number.isFinite(dados.e) || dados.e <= 0) return null;
  return { expira_em: dados.e, pagou: dados.p === 1 };
}

// Idem, para o comprovante da conta (payload com o id da conta).
function conferirComprovanteConta(token, contaId) {
  const dados = conferirPayload(token);
  if (!dados || dados.c !== contaId || !Number.isFinite(dados.e) || dados.e <= 0) return null;
  return { expira_em: dados.e, pagou: dados.p === 1 };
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

// ---------- contas (e-mail + senha) ----------
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function normalizarEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function hashSenha(senha, salt) {
  return crypto.scryptSync(String(senha), salt, 64).toString('hex');
}

function definirSenha(conta, senha) {
  conta.salt = crypto.randomBytes(16).toString('hex');
  conta.senha_hash = hashSenha(senha, conta.salt);
}

function senhaConfere(conta, senha) {
  if (!conta.senha_hash || !conta.salt) return false;
  const a = Buffer.from(hashSenha(senha, conta.salt), 'hex');
  const b = Buffer.from(conta.senha_hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function contaPorId(id) {
  for (const email of Object.keys(db.contas)) {
    if (db.contas[email].id === id) return db.contas[email];
  }
  return null;
}

const SESSAO_DIAS = 180;
function assinarSessao(conta) {
  return assinarPayload({
    t: 'sessao', c: conta.id, email: conta.email,
    exp: Date.now() + SESSAO_DIAS * DIA_MS,
  });
}

// Valida o sessao_token e devolve a conta. Se a lista do servidor foi
// apagada, recria a conta (sem senha) com a validade do comprovante da
// conta, para quem ja pagou nao perder o acesso.
function contaDaSessao(sessaoToken, licencaToken) {
  const dados = conferirPayload(sessaoToken);
  if (!dados || dados.t !== 'sessao' || !dados.c || !dados.email) return null;
  if (!Number.isFinite(dados.exp) || dados.exp < Date.now()) return null;
  let conta = contaPorId(dados.c);
  if (!conta) {
    const comp = conferirComprovanteConta(licencaToken, dados.c);
    conta = {
      id: dados.c, email: dados.email, salt: null, senha_hash: null,
      criado_em: Date.now(),
      expira_em: comp ? comp.expira_em : 0,
      pagou: comp ? comp.pagou : false,
      restaurada: true,
    };
    db.contas[dados.email] = conta;
    salvar();
    console.log('Conta restaurada da sessao:', dados.email);
  } else {
    const comp = conferirComprovanteConta(licencaToken, conta.id);
    if (comp && comp.expira_em > (conta.expira_em || 0)) {
      conta.expira_em = comp.expira_em;
      conta.pagou = conta.pagou || comp.pagou;
      salvar();
    }
  }
  return conta;
}

// Tentativas de login erradas: trava simples em memoria (some no reinicio).
const tentativasLogin = {}; // email -> {n, ate}
function loginBloqueado(email) {
  const t = tentativasLogin[email];
  return !!(t && t.ate > Date.now());
}
function registrarFalhaLogin(email) {
  const t = tentativasLogin[email] || { n: 0, ate: 0 };
  t.n++;
  if (t.n >= 10) { t.ate = Date.now() + 10 * 60 * 1000; t.n = 0; }
  tentativasLogin[email] = t;
}

// Migra/funde a licenca do aparelho na conta (vale a maior validade, sem
// perder dias) e vincula o aparelho a conta. So funde se o aparelho ainda
// nao estiver vinculado a OUTRA conta.
function vincularAparelho(conta, deviceId, licencaToken) {
  if (!deviceId) return;
  const lic = restaurarDoComprovante(deviceId, licencaToken) || db.licencas[deviceId];
  if (lic && (!lic.conta_email || lic.conta_email === conta.email)) {
    if ((lic.expira_em || 0) > (conta.expira_em || 0)) {
      conta.expira_em = lic.expira_em;
      conta.pagou = conta.pagou || lic.pagou;
    }
    lic.conta_email = conta.email;
    // Aparelho vinculado enxerga a validade da conta nas proximas consultas.
    lic.expira_em = Math.max(lic.expira_em || 0, conta.expira_em || 0);
    lic.pagou = lic.pagou || conta.pagou;
  } else if (!lic) {
    db.licencas[deviceId] = {
      device_id: deviceId, nome: '', criado_em: Date.now(),
      expira_em: conta.expira_em || 0, pagou: !!conta.pagou,
      conta_email: conta.email,
    };
  }
  salvar();
}

// ---------- licencas ----------
function statusDe(expiraEm, pagou, licencaToken, extra) {
  const agora = Date.now();
  const base = Object.assign({
    expira_em: expiraEm ? new Date(expiraEm).toISOString() : null,
    licenca_token: licencaToken,
  }, extra || {});
  if (expiraEm && expiraEm > agora) {
    return Object.assign(base, {
      status: pagou ? 'ativo' : 'teste',
      dias_restantes: Math.ceil((expiraEm - agora) / DIA_MS),
    });
  }
  if (!expiraEm) return Object.assign(base, { status: 'novo', dias_restantes: 0 });
  return Object.assign(base, { status: 'vencido', dias_restantes: 0 });
}

function statusLicenca(lic) {
  if (!lic) return { status: 'novo', expira_em: null, dias_restantes: 0 };
  // Aparelho vinculado a uma conta: a validade que vale e a da conta.
  if (lic.conta_email && db.contas[lic.conta_email]) {
    return statusConta(db.contas[lic.conta_email]);
  }
  return statusDe(lic.expira_em, lic.pagou, assinarLicenca(lic));
}

function statusConta(conta) {
  return statusDe(conta.expira_em, conta.pagou, assinarLicencaConta(conta), {
    conta: true, email: conta.email,
  });
}

function estenderLicenca(deviceId) {
  let lic = db.licencas[deviceId];
  if (!lic) {
    lic = { device_id: deviceId, nome: '', criado_em: Date.now(), expira_em: 0, pagou: false };
    db.licencas[deviceId] = lic;
  }
  // Pagamento de aparelho vinculado estende a conta.
  if (lic.conta_email && db.contas[lic.conta_email]) {
    return estenderLicencaConta(db.contas[lic.conta_email]);
  }
  const base = Math.max(Date.now(), lic.expira_em || 0);
  lic.expira_em = base + DIAS_PLANO * DIA_MS;
  lic.pagou = true;
  salvar();
  return lic;
}

function estenderLicencaConta(conta) {
  const base = Math.max(Date.now(), conta.expira_em || 0);
  conta.expira_em = base + DIAS_PLANO * DIA_MS;
  conta.pagou = true;
  // Mantem os aparelhos vinculados em sincronia.
  for (const id of Object.keys(db.licencas)) {
    const lic = db.licencas[id];
    if (lic.conta_email === conta.email) {
      lic.expira_em = Math.max(lic.expira_em || 0, conta.expira_em);
      lic.pagou = true;
    }
  }
  salvar();
  return conta;
}

// ---------- Mercado Pago ----------
// referencia: device_id (fluxo antigo) ou "conta:<id>" (conta logada).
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

async function criarPagamentoPix(referencia, emailPagador) {
  if (MODO_TESTE) {
    const id = 'teste-' + crypto.randomUUID();
    db.pagamentos_teste[id] = { device_id: referencia, valor: PRECO, criado_em: Date.now() };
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
    external_reference: referencia,
    payer: { email: emailPagador || 'cliente@d2streaming.app' },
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

  let referencia = null, valor = 0, aprovado = false;
  if (MODO_TESTE && db.pagamentos_teste[paymentId]) {
    referencia = db.pagamentos_teste[paymentId].device_id;
    valor = db.pagamentos_teste[paymentId].valor;
    aprovado = true;
  } else {
    if (MODO_TESTE) return false; // id desconhecido em modo teste
    const r = await mpRequest('GET', '/v1/payments/' + encodeURIComponent(paymentId));
    if (r.status !== 200 || !r.json) return false;
    aprovado = r.json.status === 'approved';
    valor = parseFloat(r.json.transaction_amount || 0);
    referencia = r.json.external_reference;
  }
  if (!aprovado || !referencia) return false;
  if (valor + 0.001 < PRECO) {
    console.warn('Pagamento', paymentId, 'com valor menor que o preco:', valor);
    return false;
  }
  db.pagamentos_processados.push(String(paymentId));
  if (String(referencia).startsWith('conta:')) {
    const conta = contaPorId(String(referencia).slice('conta:'.length));
    if (conta) estenderLicencaConta(conta);
    else console.warn('Pagamento', paymentId, 'para conta desconhecida:', referencia);
  } else {
    estenderLicenca(referencia);
  }
  console.log('Pagamento aprovado', paymentId, '-> licenca estendida para', referencia);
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

    // ----- conta: cadastro -----
    if (req.method === 'POST' && url.pathname === '/conta/registrar') {
      const body = await readBody(req);
      const email = normalizarEmail(body.email);
      const senha = String(body.senha || '');
      if (!EMAIL_RE.test(email)) {
        return sendJson(res, 400, { erro: 'Digite um e-mail válido.', codigo: 'email_invalido' });
      }
      if (senha.length < 6) {
        return sendJson(res, 400, { erro: 'A senha precisa ter pelo menos 6 caracteres.', codigo: 'senha_curta' });
      }
      let conta = db.contas[email];
      if (conta && conta.senha_hash) {
        return sendJson(res, 409, {
          erro: 'Este e-mail já tem conta. Toque em "Entrar" e use sua senha.',
          codigo: 'email_existente',
        });
      }
      if (!conta) {
        conta = {
          id: crypto.randomUUID(), email, salt: null, senha_hash: null,
          criado_em: Date.now(), expira_em: 0, pagou: false,
        };
        db.contas[email] = conta;
        console.log('Nova conta criada:', email);
      } else {
        // Conta restaurada apos perda da lista (sem senha): registrar de
        // novo com o mesmo e-mail redefine a senha e mantem a validade.
        delete conta.restaurada;
        console.log('Senha redefinida para conta restaurada:', email);
      }
      definirSenha(conta, senha);
      salvar();
      // Migra a licenca atual do aparelho (teste/pago) para a conta.
      vincularAparelho(conta, String(body.device_id || '').trim(), body.licenca_token);
      if (!conta.expira_em) {
        // Conta nova sem licenca de aparelho: comeca os dias gratis.
        conta.expira_em = Date.now() + DIAS_TESTE * DIA_MS;
        salvar();
      }
      return sendJson(res, 200, Object.assign(statusConta(conta), {
        sessao_token: assinarSessao(conta),
      }));
    }

    // ----- conta: login -----
    if (req.method === 'POST' && url.pathname === '/conta/login') {
      const body = await readBody(req);
      const email = normalizarEmail(body.email);
      const senha = String(body.senha || '');
      if (!EMAIL_RE.test(email) || !senha) {
        return sendJson(res, 400, { erro: 'Digite seu e-mail e sua senha.', codigo: 'dados_faltando' });
      }
      if (loginBloqueado(email)) {
        return sendJson(res, 429, {
          erro: 'Muitas tentativas erradas. Aguarde 10 minutos e tente de novo.',
          codigo: 'bloqueado',
        });
      }
      const conta = db.contas[email];
      if (!conta || !conta.senha_hash) {
        return sendJson(res, 404, {
          erro: 'Não achei conta com este e-mail. Confira o e-mail ou crie uma conta.',
          codigo: 'nao_encontrado',
        });
      }
      if (!senhaConfere(conta, senha)) {
        registrarFalhaLogin(email);
        return sendJson(res, 401, {
          erro: 'Senha errada. Confira e tente de novo.',
          codigo: 'senha_errada',
        });
      }
      delete tentativasLogin[email];
      // Aparelho com validade maior (ex.: pagou sem conta) funde na conta.
      vincularAparelho(conta, String(body.device_id || '').trim(), body.licenca_token);
      return sendJson(res, 200, Object.assign(statusConta(conta), {
        sessao_token: assinarSessao(conta),
      }));
    }

    if (req.method === 'POST' && url.pathname === '/registrar') {
      const body = await readBody(req);
      const deviceId = String(body.device_id || '').trim();
      // Logado: a licenca e a da conta.
      const conta = contaDaSessao(body.sessao_token, body.licenca_token);
      if (conta) {
        if (deviceId) vincularAparelho(conta, deviceId, body.licenca_token);
        return sendJson(res, 200, statusConta(conta));
      }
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
      const conta = contaDaSessao(
        url.searchParams.get('sessao_token'), url.searchParams.get('licenca_token'));
      if (conta) return sendJson(res, 200, statusConta(conta));
      const deviceId = String(url.searchParams.get('device_id') || '').trim();
      if (!deviceId) return sendJson(res, 400, { erro: 'device_id obrigatorio' });
      const lic = restaurarDoComprovante(deviceId, url.searchParams.get('licenca_token'))
        || db.licencas[deviceId];
      return sendJson(res, 200, statusLicenca(lic));
    }

    if (req.method === 'POST' && url.pathname === '/pagar') {
      const body = await readBody(req);
      const conta = contaDaSessao(body.sessao_token, body.licenca_token);
      if (conta) {
        const pag = await criarPagamentoPix('conta:' + conta.id, conta.email);
        return sendJson(res, 200, pag);
      }
      const deviceId = String(body.device_id || '').trim();
      if (!deviceId) return sendJson(res, 400, { erro: 'device_id obrigatorio' });
      if (!db.licencas[deviceId]) {
        db.licencas[deviceId] = {
          device_id: deviceId, nome: '', criado_em: Date.now(), expira_em: 0, pagou: false,
        };
        salvar();
      }
      const pag = await criarPagamentoPix(deviceId, null);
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
