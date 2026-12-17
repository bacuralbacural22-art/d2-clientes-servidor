// D2STREAMING Clientes - servidor de licencas e assinatura Pix (Mercado Pago)
// Node.js apenas com modulos nativos. Sem dependencias externas.
//
// Variaveis de ambiente:
//   PORT            porta HTTP (padrao 3000; Render/Railway definem sozinhos)
//   MP_ACCESS_TOKEN Access Token de PRODUCAO do Mercado Pago (obrigatorio p/ Pix real)
//   BASE_URL        URL publica do servidor, ex.: https://d2-clientes.onrender.com
//   PRECO           preco mensal inicial em reais (padrao 15.00)
//   DIAS_TESTE      dias gratis de teste inicial (padrao 7)
//   DIAS_PLANO      dias por pagamento inicial (padrao 30)
//                   (depois de salvar no painel /admin, vale o valor
//                   guardado no licencas.json, nao mais o da variavel)
//   BREVO_API_KEY   chave API do Brevo (envio do codigo de confirmacao)
//   EMAIL_REMETENTE e-mail remetente verificado no Brevo
//   ADMIN_SENHA     senha do painel do dono em /admin (quantos assinantes
//                   tem, situacao de cada conta). Sem ela, o painel fica
//                   bloqueado. Nunca coloque a senha neste arquivo.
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
//
// CODIGO DE CONFIRMACAO POR E-MAIL (v3.2): POST /conta/codigo gera um
// codigo de 6 digitos (guardado so como hash HMAC, vale 10 minutos, maximo
// 5 tentativas, reenvio apos 60s e no maximo 5 envios por e-mail/hora) e
// envia pela API do Brevo (BREVO_API_KEY + EMAIL_REMETENTE verificado).
// /conta/registrar exige o codigo da finalidade "cadastro"; o mesmo
// mecanismo atende "esqueci minha senha" (finalidade "senha" +
// POST /conta/redefinir-senha, que invalida as sessoes antigas). Contas ja
// existentes e o login NAO pedem codigo. Sem BREVO_API_KEY/EMAIL_REMETENTE:
// em modo teste (local) o codigo e logado no console para testar; em
// producao o /conta/codigo responde que o envio nao esta configurado e
// nenhum cadastro novo e criado ate configurar. O codigo nunca vai na
// resposta HTTP.
//
// BACKUP NA NUVEM (v3.5): POST /backup/enviar e /backup/baixar, sempre
// autenticados pelo sessao_token da conta (sem sessao valida, 401). O app
// envia a lista de clientes (JSON) e o servidor guarda em conta.backup,
// associado a conta; baixar devolve so o backup da propria conta.
// ATENCAO: o backup contem as senhas dos clientes do dono em texto puro
// dentro do JSON (igual ao backup manual do app). Ele viaja so via HTTPS
// e fica no licencas.json do servidor: quem tem acesso ao servidor/arquivo
// consegue ler. Nao exponha o licencas.json. No plano gratis do Render o
// disco e temporario: um reinicio/reimplante pode apagar os backups junto
// com as contas (a sessao/comprovante recria a conta, mas nao o backup);
// o app reenvia sozinho na proxima alteracao/abertura.
//
// VALOR DO PLANO NO PAINEL (v3.6): no /admin o dono altera o preco mensal
// (e os dias do plano/teste). A configuracao fica em db.config, no mesmo
// licencas.json, e vale na hora: novos Pix, pagina inicial e receita
// estimada usam o valor novo. Assinatura ja paga nao muda; Pix ja gerado
// no valor antigo continua valendo (o valor esperado fica guardado em
// db.pagamentos_pendentes e o webhook confere contra ele). As respostas
// de status levam preco/dias_plano/dias_teste para o app mostrar o valor
// certo sem precisar atualizar. Se o licencas.json for apagado (plano
// gratis do Render), a configuracao volta ao padrao das variaveis
// PRECO/DIAS_PLANO/DIAS_TESTE ate o dono salvar de novo no painel.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const MP_ACCESS_TOKEN = (process.env.MP_ACCESS_TOKEN || '').trim();
const BASE_URL = (process.env.BASE_URL || '').replace(/\/+$/, '');
// Padroes iniciais; depois de salvar no painel /admin, vale db.config.
const PRECO_PADRAO = parseFloat(process.env.PRECO || '15.00');
const DIAS_TESTE_PADRAO = parseInt(process.env.DIAS_TESTE || '7', 10);
const DIAS_PLANO_PADRAO = parseInt(process.env.DIAS_PLANO || '30', 10);
const MODO_TESTE = !MP_ACCESS_TOKEN || MP_ACCESS_TOKEN.startsWith('TEST-');
const BREVO_API_KEY = (process.env.BREVO_API_KEY || '').trim();
const EMAIL_REMETENTE = (process.env.EMAIL_REMETENTE || '').trim();
const EMAIL_CONFIGURADO = !!(BREVO_API_KEY && EMAIL_REMETENTE);
const ADMIN_SENHA = (process.env.ADMIN_SENHA || '').trim();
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
db.pagamentos_pendentes = db.pagamentos_pendentes || {};
db.config = db.config || {};

// ---------- valor do plano (editavel no painel /admin) ----------
function precoAtual() {
  const p = parseFloat(db.config.preco);
  return (Number.isFinite(p) && p > 0 && p <= 1000) ? p : PRECO_PADRAO;
}
function diasPlano() {
  const d = parseInt(db.config.dias_plano, 10);
  return (Number.isFinite(d) && d >= 1 && d <= 366) ? d : DIAS_PLANO_PADRAO;
}
function diasTeste() {
  const d = parseInt(db.config.dias_teste, 10);
  return (Number.isFinite(d) && d >= 0 && d <= 90) ? d : DIAS_TESTE_PADRAO;
}
// Aceita formato brasileiro: "19,90", "1.234,56", "19.90", "R$ 20".
// Devolve numero com 2 casas ou null se nao der para entender.
function parseValorBR(texto) {
  let s = String(texto == null ? '' : texto).trim()
    .replace(/^R\$\s*/i, '').replace(/\s+/g, '');
  if (!s) return null;
  if (s.includes(',')) {
    s = s.replace(/\./g, '').replace(',', '.');
  } else if (/^\d{1,3}(\.\d{3})+$/.test(s)) {
    s = s.replace(/\./g, ''); // "1.000" = mil, nao um real
  }
  if (!/^\d+(\.\d{1,2})?$/.test(s)) return null;
  const v = parseFloat(s);
  return Number.isFinite(v) ? Math.round(v * 100) / 100 : null;
}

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
    // v: versao da sessao. Redefinir a senha incrementa e invalida as
    // sessoes antigas (tokens com v diferente sao recusados).
    v: conta.sessao_versao || 0,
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
      sessao_versao: dados.v || 0,
      restaurada: true,
    };
    db.contas[dados.email] = conta;
    salvar();
    console.log('Conta restaurada da sessao:', dados.email);
  } else {
    // Sessao emitida antes de uma redefinicao de senha: recusada.
    if ((dados.v || 0) !== (conta.sessao_versao || 0)) return null;
    const comp = conferirComprovanteConta(licencaToken, conta.id);
    if (comp && comp.expira_em > (conta.expira_em || 0)) {
      conta.expira_em = comp.expira_em;
      conta.pagou = conta.pagou || comp.pagou;
      salvar();
    }
  }
  return conta;
}

// Sessao com assinatura valida mas emitida antes de uma redefinicao de
// senha: o app deve sair da conta e pedir login de novo.
function sessaoInvalidada(sessaoToken) {
  const dados = conferirPayload(sessaoToken);
  if (!dados || dados.t !== 'sessao' || !dados.c) return false;
  const conta = contaPorId(dados.c);
  return !!conta && (dados.v || 0) !== (conta.sessao_versao || 0);
}

const ERRO_SESSAO_INVALIDA = {
  erro: 'Sua senha foi redefinida. Entre de novo com seu e-mail e a nova senha.',
  codigo: 'sessao_invalida',
};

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

// ---------- codigo de confirmacao por e-mail (v3.2) ----------
// Codigos vivem so em memoria (somem no reinicio; basta pedir outro).
// Guardamos apenas o hash HMAC, nunca o codigo em texto puro.
// CODIGO_VALIDADE_SEGUNDOS existe so para teste automatizado; padrao 10 min.
const CODIGO_VALIDADE_MS = (parseInt(process.env.CODIGO_VALIDADE_SEGUNDOS || '600', 10) || 600) * 1000;
const CODIGO_REENVIO_MS = 60 * 1000;
const CODIGO_MAX_TENTATIVAS = 5;
const CODIGO_MAX_ENVIOS_HORA = 5;
const codigos = {};        // "email|finalidade" -> {hash, expira_em, tentativas, ultimo_envio}
const enviosCodigo = {};   // email -> [timestamps dos envios na ultima hora]

function hashCodigo(email, finalidade, codigo) {
  return crypto.createHmac('sha256', CHAVE_ASSINATURA)
    .update(email + '|' + finalidade + '|' + codigo).digest('hex');
}

function gerarCodigo(email, finalidade) {
  const codigo = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  codigos[email + '|' + finalidade] = {
    hash: hashCodigo(email, finalidade, codigo),
    expira_em: Date.now() + CODIGO_VALIDADE_MS,
    tentativas: 0,
    ultimo_envio: Date.now(),
  };
  const agora = Date.now();
  enviosCodigo[email] = (enviosCodigo[email] || [])
    .filter((t) => agora - t < 60 * 60 * 1000);
  enviosCodigo[email].push(agora);
  return codigo;
}

// Confere e CONSOME o codigo (uso unico). Devolve null se ok, ou
// {http, erro, codigo} com a mensagem pronta para o app.
function conferirCodigo(email, finalidade, codigoDigitado) {
  const chave = email + '|' + finalidade;
  const reg = codigos[chave];
  const digitado = String(codigoDigitado || '').trim();
  if (!reg || reg.expira_em < Date.now()) {
    delete codigos[chave];
    return {
      http: 400, codigo: 'codigo_expirado',
      erro: 'Este código expirou ou não foi pedido. Toque em "Reenviar código" para receber um novo.',
    };
  }
  const a = Buffer.from(hashCodigo(email, finalidade, digitado), 'hex');
  const b = Buffer.from(reg.hash, 'hex');
  if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
    delete codigos[chave];
    return null;
  }
  reg.tentativas++;
  if (reg.tentativas >= CODIGO_MAX_TENTATIVAS) {
    delete codigos[chave];
    return {
      http: 429, codigo: 'codigo_tentativas',
      erro: 'Muitas tentativas erradas com este código. Toque em "Reenviar código" para receber um novo.',
    };
  }
  return {
    http: 400, codigo: 'codigo_errado',
    erro: 'Código errado. Confira os 6 números que chegaram no seu e-mail e tente de novo.',
  };
}

function enviarEmailBrevo(para, assunto, texto) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify({
      sender: { name: 'D2STREAMING Clientes', email: EMAIL_REMETENTE },
      to: [{ email: para }],
      subject: assunto,
      textContent: texto,
      htmlContent: '<div style="font-family:Arial,sans-serif;font-size:16px;color:#222">'
        + texto.split('\n').map((l) => '<p>' + l.replace(/</g, '&lt;') + '</p>').join('')
        + '</div>',
    });
    const req = https.request({
      hostname: 'api.brevo.com',
      path: '/v3/smtp/email',
      method: 'POST',
      headers: {
        'api-key': BREVO_API_KEY,
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
    }, (res) => {
      let chunks = '';
      res.on('data', (c) => chunks += c);
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) resolve();
        else reject(new Error('Brevo recusou o envio (HTTP ' + res.statusCode + '): '
          + chunks.slice(0, 200)));
      });
    });
    req.on('error', reject);
    req.setTimeout(20000, () => req.destroy(new Error('timeout')));
    req.write(data);
    req.end();
  });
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
    // Valor atual do plano: o app mostra sem precisar atualizar.
    preco: precoAtual(), dias_plano: diasPlano(), dias_teste: diasTeste(),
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

function estenderLicenca(deviceId, dias) {
  let lic = db.licencas[deviceId];
  if (!lic) {
    lic = { device_id: deviceId, nome: '', criado_em: Date.now(), expira_em: 0, pagou: false };
    db.licencas[deviceId] = lic;
  }
  // Pagamento de aparelho vinculado estende a conta.
  if (lic.conta_email && db.contas[lic.conta_email]) {
    return estenderLicencaConta(db.contas[lic.conta_email], dias);
  }
  const base = Math.max(Date.now(), lic.expira_em || 0);
  lic.expira_em = base + (dias || diasPlano()) * DIA_MS;
  lic.pagou = true;
  salvar();
  return lic;
}

function estenderLicencaConta(conta, dias) {
  const base = Math.max(Date.now(), conta.expira_em || 0);
  conta.expira_em = base + (dias || diasPlano()) * DIA_MS;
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
  const preco = precoAtual();
  const dias = diasPlano();
  if (MODO_TESTE) {
    const id = 'teste-' + crypto.randomUUID();
    db.pagamentos_teste[id] = {
      device_id: referencia, valor: preco, dias, criado_em: Date.now(),
    };
    salvar();
    return {
      payment_id: id,
      qr_code: 'PIX-FICTICIO-DE-TESTE-' + id,
      qr_code_base64: '',
      teste: true,
      valor: preco,
      dias_plano: dias,
    };
  }
  const body = {
    transaction_amount: preco,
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
  // Guarda o valor/dias deste Pix: se o dono mudar o preco depois de
  // gerar o QR, quem pagar o valor antigo ainda renova normalmente.
  db.pagamentos_pendentes[String(r.json.id)] = {
    referencia, valor: preco, dias, criado_em: Date.now(),
  };
  // Limpa pendentes velhos (mais de 30 dias) para o arquivo nao crescer.
  const limite = Date.now() - 30 * DIA_MS;
  for (const id of Object.keys(db.pagamentos_pendentes)) {
    if ((db.pagamentos_pendentes[id].criado_em || 0) < limite) {
      delete db.pagamentos_pendentes[id];
    }
  }
  salvar();
  return {
    payment_id: String(r.json.id),
    qr_code: tx.qr_code || '',
    qr_code_base64: tx.qr_code_base64 || '',
    teste: false,
    valor: preco,
    dias_plano: dias,
  };
}

async function processarPagamento(paymentId) {
  // Retorna true se estendeu a licenca agora; false se ja processado/nao aprovado.
  if (db.pagamentos_processados.includes(String(paymentId))) return false;

  let referencia = null, valor = 0, aprovado = false, dias = null;
  let valorEsperado = null;
  if (MODO_TESTE && db.pagamentos_teste[paymentId]) {
    referencia = db.pagamentos_teste[paymentId].device_id;
    valor = db.pagamentos_teste[paymentId].valor;
    valorEsperado = valor; // valor da epoca em que o Pix foi gerado
    dias = db.pagamentos_teste[paymentId].dias || null;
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
  // Pix gerado antes de uma mudanca de preco vale pelo valor da epoca.
  const pendente = db.pagamentos_pendentes[String(paymentId)];
  if (valorEsperado === null) {
    valorEsperado = pendente ? pendente.valor : precoAtual();
  }
  if (pendente && pendente.dias) dias = pendente.dias;
  if (valor + 0.001 < valorEsperado) {
    console.warn('Pagamento', paymentId, 'com valor menor que o esperado:', valor);
    return false;
  }
  db.pagamentos_processados.push(String(paymentId));
  delete db.pagamentos_pendentes[String(paymentId)];
  if (String(referencia).startsWith('conta:')) {
    const conta = contaPorId(String(referencia).slice('conta:'.length));
    if (conta) estenderLicencaConta(conta, dias);
    else console.warn('Pagamento', paymentId, 'para conta desconhecida:', referencia);
  } else {
    estenderLicenca(referencia, dias);
  }
  console.log('Pagamento aprovado', paymentId, '-> licenca estendida para', referencia);
  return true;
}


// ---------- painel do dono (/admin) ----------
// So o dono entra, com a senha da variavel ADMIN_SENHA. A sessao vai num
// cookie assinado (HMAC com chave derivada da propria senha: trocou a
// senha, as sessoes antigas param de valer), httpOnly, 8 horas.
const ADMIN_SESSAO_MS = 8 * 60 * 60 * 1000;
const ADMIN_MAX_TENTATIVAS = 5;
const ADMIN_BLOQUEIO_MS = 10 * 60 * 1000;
const tentativasAdmin = {}; // ip -> {n, ate}

function chaveAdmin() {
  return crypto.createHmac('sha256', CHAVE_ASSINATURA)
    .update('admin:' + ADMIN_SENHA).digest();
}

function assinarSessaoAdmin() {
  const payload = Buffer.from(JSON.stringify(
    { t: 'admin', exp: Date.now() + ADMIN_SESSAO_MS }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', chaveAdmin())
    .update(payload).digest('base64url');
  return payload + '.' + sig;
}

function sessaoAdminValida(req) {
  if (!ADMIN_SENHA) return false;
  try {
    const cookies = {};
    for (const parte of String(req.headers.cookie || '').split(';')) {
      const i = parte.indexOf('=');
      if (i > 0) cookies[parte.slice(0, i).trim()] = parte.slice(i + 1).trim();
    }
    const token = cookies.admin_sessao || '';
    const partes = token.split('.');
    if (partes.length !== 2) return false;
    const esperado = crypto.createHmac('sha256', chaveAdmin())
      .update(partes[0]).digest('base64url');
    const a = Buffer.from(partes[1]);
    const b = Buffer.from(esperado);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
    const dados = JSON.parse(Buffer.from(partes[0], 'base64url').toString('utf8'));
    return dados.t === 'admin' && Number.isFinite(dados.exp) && dados.exp > Date.now();
  } catch (e) { return false; }
}

// Comparacao em tempo constante (hash dos dois lados, mesmo tamanho).
function senhaAdminConfere(digitada) {
  const a = crypto.createHash('sha256').update(String(digitada || '')).digest();
  const b = crypto.createHash('sha256').update(ADMIN_SENHA).digest();
  return crypto.timingSafeEqual(a, b);
}

function ipDoPedido(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'desconhecido';
}

function escaparHtml(texto) {
  return String(texto == null ? '' : texto)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function formatarData(ms) {
  if (!ms) return '-';
  const d = new Date(ms);
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  return dd + '/' + mm + '/' + d.getFullYear();
}

function formatarReais(valor) {
  return 'R$ ' + valor.toFixed(2).replace('.', ',');
}

// Dados do painel: SO assinatura (e-mail, situacao, prazos). Nunca senha,
// token, chave ou backup de clientes.
function dadosAdmin() {
  const agora = Date.now();
  const contas = Object.keys(db.contas).map((email) => {
    const conta = db.contas[email];
    const expira = conta.expira_em || 0;
    const situacao = expira > agora ? (conta.pagou ? 'ativo' : 'teste') : 'vencido';
    return {
      email: conta.email || email,
      situacao,
      dias_restantes: expira > agora ? Math.ceil((expira - agora) / DIA_MS) : 0,
      expira_em: expira || null,
      criado_em: conta.criado_em || null,
    };
  }).sort((a, b) => (a.expira_em || 0) - (b.expira_em || 0));
  const totais = {
    contas: contas.length,
    teste: contas.filter((c) => c.situacao === 'teste').length,
    ativos: contas.filter((c) => c.situacao === 'ativo').length,
    vencidos: contas.filter((c) => c.situacao === 'vencido').length,
  };
  return {
    totais,
    preco: precoAtual(),
    dias_plano: diasPlano(),
    dias_teste: diasTeste(),
    // Estimativa pelos prazos (ativos pagos x preco), nao extrato.
    receita_estimada_mes: totais.ativos * precoAtual(),
    contas,
    gerado_em: agora,
  };
}

const ADMIN_CSS = '<style>'
  + 'body{font-family:Arial,sans-serif;background:#141014;color:#f5eef2;margin:0;padding:16px}'
  + 'h1{color:#ff4da6;font-size:22px;margin:4px 0 2px}'
  + '.sub{color:#c9b8c4;font-size:14px;margin:0 0 16px}'
  + '.cartoes{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:14px}'
  + '.cartao{background:#241a21;border:1px solid #4a2b3d;border-radius:12px;'
  + 'padding:12px 14px;min-width:120px;flex:1}'
  + '.cartao .n{font-size:28px;font-weight:bold;color:#fff}'
  + '.cartao .r{font-size:13px;color:#c9b8c4}'
  + '.aviso{background:#2b1d12;border:1px solid #6b4a1f;border-radius:10px;'
  + 'padding:10px 12px;font-size:14px;margin-bottom:14px}'
  + '.erro{background:#3a1420;border:1px solid #8a2447;border-radius:10px;'
  + 'padding:10px 12px;font-size:14px;margin-bottom:14px}'
  + 'form.busca{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}'
  + 'input,select{font-size:16px;padding:10px;border-radius:10px;'
  + 'border:1px solid #4a2b3d;background:#241a21;color:#fff}'
  + 'input[type=search]{flex:1;min-width:160px}'
  + 'button,a.botao{font-size:16px;padding:10px 16px;border-radius:10px;border:0;'
  + 'background:#ff4da6;color:#fff;font-weight:bold;cursor:pointer;'
  + 'text-decoration:none;display:inline-block}'
  + 'a.botao.sec,button.sec{background:#3a2a34}'
  + 'table{width:100%;border-collapse:collapse;font-size:14px}'
  + 'th,td{text-align:left;padding:9px 6px;border-bottom:1px solid #3a2a34;'
  + 'word-break:break-all}'
  + 'th{color:#c9b8c4;font-size:12px;text-transform:uppercase}'
  + '.selo{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:bold;'
  + 'white-space:nowrap}'
  + '.selo.ativo{background:#14532d;color:#86efac}'
  + '.selo.teste{background:#574408;color:#fde68a}'
  + '.selo.vencido{background:#5b1a24;color:#fca5a5}'
  + '.rodape{color:#c9b8c4;font-size:13px;margin-top:16px;line-height:1.5}'
  + '.plano{background:#241a21;border:1px solid #4a2b3d;border-radius:12px;'
  + 'padding:14px;margin-bottom:14px}'
  + '.plano h2{font-size:18px;margin:0 0 4px;color:#fff}'
  + '.plano form{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;'
  + 'margin-top:10px}'
  + '.plano label{font-size:13px;color:#c9b8c4;display:flex;'
  + 'flex-direction:column;gap:4px}'
  + '.plano input{width:130px;box-sizing:border-box}'
  + '.ok{background:#12351f;border:1px solid #1f6b3a;border-radius:10px;'
  + 'padding:10px 12px;font-size:14px;margin-bottom:14px}'
  + '.login{max-width:360px;margin:8vh auto 0}'
  + '.login input{width:100%;box-sizing:border-box;margin-bottom:10px}'
  + '.login button{width:100%}'
  + '</style>';

function paginaAdmin(titulo, corpo) {
  return '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<meta name="robots" content="noindex,nofollow">'
    + '<title>' + escaparHtml(titulo) + '</title>' + ADMIN_CSS
    + '</head><body>' + corpo + '</body></html>';
}

function sendHtml(res, code, html, extraHeaders) {
  res.writeHead(code, Object.assign(
    { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
    extraHeaders || {}));
  res.end(html);
}

function paginaLoginAdmin(mensagemErro) {
  return paginaAdmin('Painel do dono — D2STREAMING Clientes',
    '<div class="login"><h1>🔐 Painel do dono</h1>'
    + '<p class="sub">D2STREAMING Clientes — quantos assinantes você tem</p>'
    + (mensagemErro ? '<div class="erro">' + escaparHtml(mensagemErro) + '</div>' : '')
    + '<form method="POST" action="/admin/login">'
    + '<input type="password" name="senha" placeholder="Senha do painel" '
    + 'autocomplete="current-password" autofocus required>'
    + '<button type="submit">Entrar</button></form>'
    + '<p class="rodape">Só o dono entra aqui. A senha é a que você colocou '
    + 'na variável ADMIN_SENHA no Render.</p></div>');
}

function paginaPainelAdmin(url, aviso) {
  aviso = aviso || {};
  const dados = dadosAdmin();
  const q = String(url.searchParams.get('q') || '').trim().toLowerCase();
  const situacao = String(url.searchParams.get('situacao') || '').trim();
  const lista = dados.contas.filter((c) =>
    (!q || c.email.toLowerCase().includes(q))
    && (!situacao || c.situacao === situacao));
  const rotulo = { ativo: '✅ Ativo pago', teste: '🎁 Teste grátis', vencido: '⛔ Vencido' };
  const linhas = lista.map((c) => '<tr><td>' + escaparHtml(c.email) + '</td>'
    + '<td><span class="selo ' + c.situacao + '">' + rotulo[c.situacao] + '</span></td>'
    + '<td>' + (c.situacao === 'vencido' ? '-' : c.dias_restantes + ' dia(s)') + '</td>'
    + '<td>' + formatarData(c.expira_em) + '</td>'
    + '<td>' + formatarData(c.criado_em) + '</td></tr>').join('');
  const opcao = (valor, texto) => '<option value="' + valor + '"'
    + (situacao === valor ? ' selected' : '') + '>' + texto + '</option>';
  return paginaAdmin('Painel do dono — D2STREAMING Clientes',
    '<h1>📊 Painel do dono</h1>'
    + '<p class="sub">D2STREAMING Clientes — seus assinantes do aplicativo</p>'
    + '<div class="cartoes">'
    + '<div class="cartao"><div class="n">' + dados.totais.contas + '</div>'
    + '<div class="r">contas cadastradas</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.ativos + '</div>'
    + '<div class="r">✅ assinantes ativos pagos</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.teste + '</div>'
    + '<div class="r">🎁 em teste grátis</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.vencidos + '</div>'
    + '<div class="r">⛔ vencidos</div></div>'
    + '<div class="cartao"><div class="n">' + formatarReais(dados.receita_estimada_mes) + '</div>'
    + '<div class="r">receita estimada/mês (' + dados.totais.ativos + ' × '
    + formatarReais(dados.preco) + ')</div></div>'
    + '</div>'
    + '<div class="aviso">💡 A receita é uma <b>estimativa</b> pelos prazos '
    + '(assinantes ativos × preço), não é o extrato do Mercado Pago.</div>'
    + (aviso.ok ? '<div class="ok">' + escaparHtml(aviso.ok) + '</div>' : '')
    + (aviso.erro ? '<div class="erro">' + escaparHtml(aviso.erro) + '</div>' : '')
    + '<div class="plano"><h2>💰 Valor do plano</h2>'
    + '<p class="sub" style="margin:0">Hoje: <b>' + formatarReais(dados.preco)
    + '</b> por ' + dados.dias_plano + ' dias, com ' + dados.dias_teste
    + ' dia(s) de teste grátis. Mudou aqui, vale na hora para os próximos '
    + 'Pix — quem já pagou não muda, e Pix já gerado no valor antigo '
    + 'continua valendo.</p>'
    + '<form method="POST" action="/admin/preco" '
    + 'onsubmit="return confirm(\'Salvar o novo valor do plano? '
    + 'Ele vale na hora para os próximos Pix.\')">'
    + '<label>Valor mensal (R$)<input type="text" name="preco" '
    + 'inputmode="decimal" required value="'
    + dados.preco.toFixed(2).replace('.', ',') + '"></label>'
    + '<label>Dias do plano<input type="number" name="dias_plano" '
    + 'min="1" max="366" required value="' + dados.dias_plano + '"></label>'
    + '<label>Dias de teste grátis<input type="number" name="dias_teste" '
    + 'min="0" max="90" required value="' + dados.dias_teste + '"></label>'
    + '<button type="submit">Salvar valor</button></form></div>'
    + '<form class="busca" method="GET" action="/admin">'
    + '<input type="search" name="q" placeholder="Buscar por e-mail" value="'
    + escaparHtml(url.searchParams.get('q') || '') + '">'
    + '<select name="situacao">'
    + opcao('', 'Todas as situações') + opcao('ativo', '✅ Ativos pagos')
    + opcao('teste', '🎁 Teste grátis') + opcao('vencido', '⛔ Vencidos')
    + '</select><button type="submit">Buscar</button>'
    + '<a class="botao sec" href="/admin">🔄 Atualizar</a></form>'
    + '<p class="sub">Mostrando ' + lista.length + ' de ' + dados.totais.contas
    + ' conta(s), ordenadas pelo vencimento (quem vence primeiro, no topo).</p>'
    + (lista.length
      ? '<table><tr><th>E-mail</th><th>Situação</th><th>Restam</th>'
        + '<th>Vence em</th><th>Cadastro</th></tr>' + linhas + '</table>'
      : '<p>Nenhuma conta encontrada com esse filtro.</p>')
    + '<p class="rodape">Atualizado agora. Se o servidor reiniciar e apagar '
    + 'a lista (plano grátis do Render), as contas voltam a aparecer conforme '
    + 'cada comprador abre o aplicativo.</p>'
    + '<form method="POST" action="/admin/sair">'
    + '<button class="sec" type="submit">Sair do painel</button></form>');
}

function readForm(req) {
  return new Promise((resolve) => {
    let chunks = '';
    req.on('data', (c) => { chunks += c; if (chunks.length > 1e5) req.destroy(); });
    req.on('end', () => {
      const dados = {};
      for (const [k, v] of new URLSearchParams(chunks)) dados[k] = v;
      resolve(dados);
    });
    req.on('error', () => resolve({}));
  });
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
    req.on('data', (c) => { chunks += c; if (chunks.length > 8e6) req.destroy(); });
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
        precoAtual().toFixed(2).replace('.', ',') + '/mes, ' + diasTeste() + ' dias gratis de teste.' +
        (MODO_TESTE ? ' <b>(MODO TESTE - Pix ficticio)</b>' : '') + '</p><p>Confirmacao por e-mail: ' +
        (EMAIL_CONFIGURADO ? 'ativa.' : 'ainda nao configurada.') +
        '</p><p>Backup na nuvem: ativo.</p><p>Painel do dono (/admin): ' +
        (ADMIN_SENHA ? 'ativo.' : 'ainda nao configurado.') + '</p>');
      return;
    }


    // ----- painel do dono (/admin) -----
    if (url.pathname === '/admin' || url.pathname === '/admin/login'
        || url.pathname === '/admin/sair' || url.pathname === '/admin/dados'
        || url.pathname === '/admin/preco') {
      if (!ADMIN_SENHA) {
        if (url.pathname === '/admin/dados') {
          return sendJson(res, 503, {
            erro: 'O painel do dono ainda não foi configurado (falta a variável ADMIN_SENHA no servidor).',
            codigo: 'admin_nao_configurado',
          });
        }
        return sendHtml(res, 503, paginaAdmin('Painel do dono — D2STREAMING Clientes',
          '<div class="login"><h1>🔐 Painel do dono</h1>'
          + '<div class="aviso">O painel ainda não foi configurado. '
          + 'Adicione a variável <b>ADMIN_SENHA</b> no Render (Environment), '
          + 'com uma senha inventada por você, e salve para o servidor reiniciar.</div></div>'));
      }
      if (req.method === 'POST' && url.pathname === '/admin/login') {
        const ip = ipDoPedido(req);
        const tent = tentativasAdmin[ip] || { n: 0, ate: 0 };
        if (tent.ate > Date.now()) {
          const minutos = Math.ceil((tent.ate - Date.now()) / 60000);
          return sendHtml(res, 429, paginaLoginAdmin(
            'Muitas senhas erradas. Aguarde ' + minutos + ' minuto(s) e tente de novo.'));
        }
        const form = await readForm(req);
        if (!senhaAdminConfere(form.senha)) {
          tent.n++;
          if (tent.n >= ADMIN_MAX_TENTATIVAS) {
            tent.ate = Date.now() + ADMIN_BLOQUEIO_MS;
            tent.n = 0;
          }
          tentativasAdmin[ip] = tent;
          console.warn('Senha do painel errada (IP ' + ip + ')');
          return sendHtml(res, 401, paginaLoginAdmin('Senha errada. Confira e tente de novo.'));
        }
        delete tentativasAdmin[ip];
        const seguro = BASE_URL.startsWith('https://')
          || String(req.headers['x-forwarded-proto'] || '') === 'https';
        res.writeHead(303, {
          Location: '/admin',
          'Set-Cookie': 'admin_sessao=' + assinarSessaoAdmin()
            + '; HttpOnly; Path=/admin; SameSite=Lax; Max-Age='
            + Math.floor(ADMIN_SESSAO_MS / 1000) + (seguro ? '; Secure' : ''),
        });
        return res.end();
      }
      if (req.method === 'POST' && url.pathname === '/admin/sair') {
        res.writeHead(303, {
          Location: '/admin',
          'Set-Cookie': 'admin_sessao=; HttpOnly; Path=/admin; SameSite=Lax; Max-Age=0',
        });
        return res.end();
      }
      if (req.method === 'GET' && url.pathname === '/admin/dados') {
        if (!sessaoAdminValida(req)) {
          return sendJson(res, 401, {
            erro: 'Entre no painel do dono para ver os dados.',
            codigo: 'admin_sem_sessao',
          });
        }
        return sendJson(res, 200, dadosAdmin());
      }
      if (req.method === 'POST' && url.pathname === '/admin/preco') {
        // Alterar o valor do plano: so o dono, logado no painel.
        if (!sessaoAdminValida(req)) {
          return sendHtml(res, 401, paginaLoginAdmin(
            'Entre no painel para alterar o valor do plano.'));
        }
        const form = await readForm(req);
        const preco = parseValorBR(form.preco);
        const diasP = parseInt(form.dias_plano, 10);
        const diasT = parseInt(form.dias_teste, 10);
        let erro = '';
        if (preco === null || preco <= 0 || preco > 1000) {
          erro = 'Valor inválido: digite um valor maior que zero e até '
            + 'R$ 1.000,00, por exemplo 19,90.';
        } else if (!Number.isFinite(diasP) || diasP < 1 || diasP > 366) {
          erro = 'Dias do plano inválidos: digite um número de 1 a 366.';
        } else if (!Number.isFinite(diasT) || diasT < 0 || diasT > 90) {
          erro = 'Dias de teste inválidos: digite um número de 0 a 90.';
        }
        if (erro) return sendHtml(res, 400, paginaPainelAdmin(url, { erro }));
        db.config = {
          preco, dias_plano: diasP, dias_teste: diasT,
          alterado_em: Date.now(),
        };
        salvar();
        console.log('Valor do plano alterado no painel: R$ '
          + preco.toFixed(2) + ' / ' + diasP + ' dias, teste ' + diasT + ' dias');
        return sendHtml(res, 200, paginaPainelAdmin(url, {
          ok: '✅ Valor salvo: ' + formatarReais(preco) + ' por ' + diasP
            + ' dias, teste grátis de ' + diasT + ' dia(s). '
            + 'Já vale para os próximos Pix.',
        }));
      }
      if (req.method === 'GET' && url.pathname === '/admin') {
        if (!sessaoAdminValida(req)) return sendHtml(res, 200, paginaLoginAdmin(''));
        return sendHtml(res, 200, paginaPainelAdmin(url));
      }
      return sendJson(res, 404, { erro: 'rota nao encontrada' });
    }

    // ----- conta: pedir codigo de confirmacao (cadastro / senha) -----
    if (req.method === 'POST' && url.pathname === '/conta/codigo') {
      const body = await readBody(req);
      const email = normalizarEmail(body.email);
      const finalidade = String(body.finalidade || '');
      if (!EMAIL_RE.test(email)) {
        return sendJson(res, 400, { erro: 'Digite um e-mail válido.', codigo: 'email_invalido' });
      }
      if (finalidade !== 'cadastro' && finalidade !== 'senha') {
        return sendJson(res, 400, { erro: 'Finalidade inválida.', codigo: 'finalidade_invalida' });
      }
      const contaExistente = db.contas[email];
      if (finalidade === 'cadastro' && contaExistente && contaExistente.senha_hash) {
        return sendJson(res, 409, {
          erro: 'Este e-mail já tem conta. Toque em "Entrar" e use sua senha.',
          codigo: 'email_existente',
        });
      }
      if (finalidade === 'senha' && (!contaExistente || !contaExistente.senha_hash)) {
        return sendJson(res, 404, {
          erro: 'Não achei conta com este e-mail. Confira o e-mail ou crie uma conta.',
          codigo: 'nao_encontrado',
        });
      }
      if (!EMAIL_CONFIGURADO && !MODO_TESTE) {
        return sendJson(res, 503, {
          erro: 'O envio do código de confirmação ainda não está configurado. Fale com o suporte.',
          codigo: 'email_nao_configurado',
        });
      }
      const agora = Date.now();
      const anterior = codigos[email + '|' + finalidade];
      if (anterior && agora - anterior.ultimo_envio < CODIGO_REENVIO_MS) {
        const espera = Math.ceil((CODIGO_REENVIO_MS - (agora - anterior.ultimo_envio)) / 1000);
        return sendJson(res, 429, {
          erro: 'Aguarde ' + espera + 's para pedir outro código.',
          codigo: 'aguarde_reenvio', espera_segundos: espera,
        });
      }
      const enviosRecentes = (enviosCodigo[email] || [])
        .filter((t) => agora - t < 60 * 60 * 1000);
      enviosCodigo[email] = enviosRecentes;
      if (enviosRecentes.length >= CODIGO_MAX_ENVIOS_HORA) {
        return sendJson(res, 429, {
          erro: 'Muitos códigos pedidos para este e-mail. Aguarde uma hora e tente de novo.',
          codigo: 'limite_envios',
        });
      }
      const codigo = gerarCodigo(email, finalidade);
      if (!EMAIL_CONFIGURADO) {
        // Modo teste (local): nao envia e-mail; o codigo vai so para o
        // console do servidor, para testar o fluxo. Nunca na resposta.
        console.log('[MODO TESTE] Codigo de confirmacao (' + finalidade + ') para '
          + email + ': ' + codigo);
        return sendJson(res, 200, {
          ok: true, teste: true,
          aviso: 'Envio de e-mail não configurado (modo teste): código gerado no servidor.',
        });
      }
      const assunto = finalidade === 'cadastro'
        ? 'Seu código de confirmação — D2STREAMING Clientes'
        : 'Código para redefinir sua senha — D2STREAMING Clientes';
      const texto = 'Olá!\n'
        + (finalidade === 'cadastro'
          ? 'Seu código de confirmação do D2STREAMING Clientes é ' + codigo + '.\n'
          : 'Seu código para redefinir a senha do D2STREAMING Clientes é ' + codigo + '.\n')
        + 'Vale por 10 minutos. Digite ele no aplicativo para continuar.\n'
        + 'Se não foi você que pediu, ignore este e-mail.';
      try {
        await enviarEmailBrevo(email, assunto, texto);
      } catch (e) {
        // Nao recebeu: apaga o codigo e libera pedir de novo na hora.
        delete codigos[email + '|' + finalidade];
        enviosCodigo[email] = (enviosCodigo[email] || []).slice(0, -1);
        console.error('Erro enviando codigo para', email + ':', e.message);
        return sendJson(res, 502, {
          erro: 'Não consegui enviar o código para o seu e-mail agora. Confira o e-mail e tente de novo.',
          codigo: 'envio_falhou',
        });
      }
      console.log('Codigo de confirmacao (' + finalidade + ') enviado para', email);
      return sendJson(res, 200, { ok: true });
    }

    // ----- conta: cadastro (exige codigo de confirmacao) -----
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
      // v3.2: cadastro so com o codigo que chegou no e-mail. App antigo
      // (sem o campo codigo) recebe o aviso para atualizar; login antigo
      // continua funcionando normalmente.
      if (!String(body.codigo || '').trim()) {
        return sendJson(res, 400, {
          erro: 'O cadastro agora precisa do código de confirmação enviado ao e-mail. '
            + 'Atualize o aplicativo para a versão mais nova e tente de novo.',
          codigo: 'codigo_faltando',
        });
      }
      const erroCodigo = conferirCodigo(email, 'cadastro', body.codigo);
      if (erroCodigo) {
        return sendJson(res, erroCodigo.http,
          { erro: erroCodigo.erro, codigo: erroCodigo.codigo });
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
        // Desde a v3.2 isso exige o codigo enviado ao e-mail, entao so o
        // dono do e-mail consegue.
        delete conta.restaurada;
        console.log('Senha redefinida para conta restaurada:', email);
      }
      definirSenha(conta, senha);
      salvar();
      // Migra a licenca atual do aparelho (teste/pago) para a conta.
      vincularAparelho(conta, String(body.device_id || '').trim(), body.licenca_token);
      if (!conta.expira_em) {
        // Conta nova sem licenca de aparelho: comeca os dias gratis.
        conta.expira_em = Date.now() + diasTeste() * DIA_MS;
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

    // ----- conta: esqueci minha senha (codigo por e-mail) -----
    if (req.method === 'POST' && url.pathname === '/conta/redefinir-senha') {
      const body = await readBody(req);
      const email = normalizarEmail(body.email);
      const novaSenha = String(body.nova_senha || '');
      if (!EMAIL_RE.test(email)) {
        return sendJson(res, 400, { erro: 'Digite um e-mail válido.', codigo: 'email_invalido' });
      }
      if (novaSenha.length < 6) {
        return sendJson(res, 400, { erro: 'A senha precisa ter pelo menos 6 caracteres.', codigo: 'senha_curta' });
      }
      const conta = db.contas[email];
      if (!conta || !conta.senha_hash) {
        return sendJson(res, 404, {
          erro: 'Não achei conta com este e-mail. Confira o e-mail ou crie uma conta.',
          codigo: 'nao_encontrado',
        });
      }
      if (!String(body.codigo || '').trim()) {
        return sendJson(res, 400, {
          erro: 'Digite o código de 6 números que chegou no seu e-mail.',
          codigo: 'codigo_faltando',
        });
      }
      const erroCodigo = conferirCodigo(email, 'senha', body.codigo);
      if (erroCodigo) {
        return sendJson(res, erroCodigo.http,
          { erro: erroCodigo.erro, codigo: erroCodigo.codigo });
      }
      definirSenha(conta, novaSenha);
      // Invalida as sessoes antigas (outros aparelhos precisam logar de
      // novo) e desvincula os aparelhos; o aparelho atual revincula abaixo.
      conta.sessao_versao = (conta.sessao_versao || 0) + 1;
      for (const id of Object.keys(db.licencas)) {
        if (db.licencas[id].conta_email === conta.email) {
          delete db.licencas[id].conta_email;
        }
      }
      delete tentativasLogin[email];
      salvar();
      vincularAparelho(conta, String(body.device_id || '').trim(), body.licenca_token);
      console.log('Senha redefinida via codigo:', email);
      return sendJson(res, 200, Object.assign(statusConta(conta), {
        sessao_token: assinarSessao(conta),
      }));
    }


    // ----- backup na nuvem da conta (v3.5) -----
    if (req.method === 'POST'
        && (url.pathname === '/backup/enviar' || url.pathname === '/backup/baixar')) {
      const body = await readBody(req);
      if (body.sessao_token && sessaoInvalidada(body.sessao_token)) {
        return sendJson(res, 401, ERRO_SESSAO_INVALIDA);
      }
      // So a propria conta, autenticada pela sessao: sem sessao valida
      // nao envia nem baixa backup de ninguem.
      const conta = contaDaSessao(body.sessao_token, body.licenca_token);
      if (!conta) {
        return sendJson(res, 401, {
          erro: 'Entre na sua conta para usar o backup na nuvem.',
          codigo: 'sem_sessao',
        });
      }
      if (url.pathname === '/backup/baixar') {
        return sendJson(res, 200, {
          ok: true,
          backup: conta.backup
            ? { dados: conta.backup.dados, atualizado_em: conta.backup.atualizado_em }
            : null,
        });
      }
      const dados = typeof body.dados === 'string' ? body.dados : '';
      if (!dados) {
        return sendJson(res, 400, { erro: 'Backup vazio.', codigo: 'backup_vazio' });
      }
      if (dados.length > 4000000) {
        return sendJson(res, 413, {
          erro: 'Backup muito grande para enviar.', codigo: 'backup_grande',
        });
      }
      let lista;
      try { lista = JSON.parse(dados); } catch (e) { lista = null; }
      if (!Array.isArray(lista)) {
        return sendJson(res, 400, {
          erro: 'Backup inválido: não é uma lista de clientes.',
          codigo: 'backup_invalido',
        });
      }
      conta.backup = {
        dados,
        atualizado_em: Date.now(),
        clientes: lista.length,
      };
      salvar();
      return sendJson(res, 200, {
        ok: true,
        backup: { atualizado_em: conta.backup.atualizado_em, clientes: lista.length },
      });
    }

    if (req.method === 'POST' && url.pathname === '/registrar') {
      const body = await readBody(req);
      const deviceId = String(body.device_id || '').trim();
      if (body.sessao_token && sessaoInvalidada(body.sessao_token)) {
        return sendJson(res, 401, ERRO_SESSAO_INVALIDA);
      }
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
          expira_em: Date.now() + diasTeste() * DIA_MS,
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
      if (url.searchParams.get('sessao_token')
          && sessaoInvalidada(url.searchParams.get('sessao_token'))) {
        return sendJson(res, 401, ERRO_SESSAO_INVALIDA);
      }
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
      if (body.sessao_token && sessaoInvalidada(body.sessao_token)) {
        return sendJson(res, 401, ERRO_SESSAO_INVALIDA);
      }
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
    (MODO_TESTE ? ' (MODO TESTE - Pix ficticio)' : ' (producao, Mercado Pago)') +
    (EMAIL_CONFIGURADO ? ' | codigo por e-mail: Brevo configurado'
      : ' | codigo por e-mail: NAO configurado (BREVO_API_KEY/EMAIL_REMETENTE)')
    + (ADMIN_SENHA ? ' | painel /admin: ativo'
      : ' | painel /admin: NAO configurado (ADMIN_SENHA)'));
});
