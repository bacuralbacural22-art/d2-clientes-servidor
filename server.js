// D2STREAMING Clientes - servidor de licencas e assinatura Pix (Mercado Pago)
// Modulos nativos + dependencia "pg" (so usada se DATABASE_URL existir).
//
// Variaveis de ambiente:
//   PORT            porta HTTP (padrao 3000; Render/Railway definem sozinhos)
//   MP_ACCESS_TOKEN Access Token de PRODUCAO do Mercado Pago (obrigatorio p/ Pix real)
//   BASE_URL        URL publica do servidor, ex.: https://d2-clientes.onrender.com
//   PRECO           preco mensal inicial em reais (padrao 11.00)
//   DIAS_TESTE      dias gratis de teste inicial (padrao 3)
//   DIAS_PLANO      dias por pagamento inicial (padrao 30)
//                   (depois de salvar no painel /admin, vale o valor
//                   guardado no licencas.json, nao mais o da variavel)
//   BREVO_API_KEY   chave API do Brevo (envio do codigo de confirmacao)
//   EMAIL_REMETENTE e-mail remetente verificado no Brevo
//   ADMIN_SENHA     senha inicial do painel do dono em /admin. Na tela
//                   de entrada tem "Esqueci minha senha": um codigo de
//                   6 digitos vai pro e-mail do dono (EMAIL_DONO ou
//                   EMAIL_REMETENTE) e a nova senha fica guardada como
//                   hash scrypt no estado (db.admin_senha). Depois de
//                   redefinir, vale a senha guardada e a ADMIN_SENHA
//                   deixa de valer (mudar a variavel nao troca a senha
//                   de novo; use a recuperacao outra vez).
//                   tem, situacao de cada conta). Sem ela, o painel fica
//                   bloqueado. Nunca coloque a senha neste arquivo.
//   DATABASE_URL    (recomendado) connection string do PostgreSQL gratis
//                   do Neon (neon.tech). Com ela, TODO o estado (contas,
//                   licencas, config, cupons, historico, backups, aviso)
//                   fica no banco externo e NAO some quando o Render
//                   reinicia/apaga o disco: as contas aparecem direto no
//                   painel, sempre. Sem ela, vale o arquivo licencas.json
//                   local (disco temporario no plano gratis do Render).
//                   A connection string e segredo: so na variavel do
//                   Render, nunca neste arquivo nem na conversa.
//   EMAIL_DONO      (opcional) e-mail que recebe os avisos do painel
//                   (conta nova / pagamento aprovado). Sem ela, os avisos
//                   vao para o EMAIL_REMETENTE.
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
// ESQUECI MINHA SENHA POS-WIPE (v3.9): pedir codigo da finalidade "senha"
// NAO exige mais que a conta exista no servidor. Antes, se o plano gratis
// do Render apagava o licencas.json, a conta sumia e o fluxo morria com
// "nao achei conta com este e-mail" antes mesmo de enviar o codigo.
// Agora o codigo e enviado para qualquer e-mail valido (com os mesmos
// limites de reenvio/envios por hora) e quem digita o codigo certo prova
// que e dono do e-mail: se a conta existe, troca a senha como antes; se
// ela esta restaurada sem senha, define a senha mantendo validade/id; se
// ela sumiu de vez, a conta e recriada nesse momento, herdando a validade
// do aparelho/comprovante quando houver, ou comecando os dias gratis de
// teste quando nao houver. Equilibrio anti-abuso: recriar exige o codigo
// enviado ao e-mail e equivale ao cadastro normal (que tambem daria o
// teste para esse e-mail se a conta nao existisse), entao nao abre brecha
// nova de teste infinito; conta que existe e venceu continua existindo e
// nao ganha teste de novo por esse caminho. De quebra, nao revelar se o
// e-mail tem conta ou nao.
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
// FUNCOES DO PAINEL DO DONO (v3.7): no /admin o dono edita os dias de
// uma conta so pelo campo da quantidade (ja preenchido com os dias
// restantes) + botao Salvar: o numero digitado vira o total exato de
// dias restantes (0 a 3650; 0 vence na hora, sem apagar nada; a rota
// ainda aceita aumentar/diminuir de formularios antigos; ajuste
// manual nao e pagamento e nao
// entra no historico/receita), ver QUANTOS clientes cada comprador tem
// (contagem tirada do backup na nuvem da conta, nos dois formatos:
// lista antiga ou {clientes, servicos}; so a contagem aparece no
// painel, nunca nome/senha/dado dos clientes do comprador) e
// bloquear/desbloquear contas (conta.bloqueada; o status vira
// "bloqueado", o login continua respondendo 200 com sessao valida para o
// app mostrar a tela de bloqueio, e o /pagar recusa com 403
// conta_bloqueada sem gerar Pix). Toda resposta de status leva tambem
// "bloqueada" (true/false) e "aviso" ({id, texto} ou null): o aviso aos
// compradores e escrito no painel, com ligar/desligar e validade
// opcional; o id muda a cada salvamento (hash do texto + hora da
// edicao), para o app mostrar de novo quando o texto mudar. O painel
// tem ainda: historico de pagamentos aprovados (registrado no webhook,
// idempotente, com total do mes atual/anterior; so conta desta versao
// em diante), aviso por e-mail pro dono em conta nova e pagamento
// aprovado (Brevo; EMAIL_DONO ou EMAIL_REMETENTE; liga/desliga no
// painel, padrao ligado; falha nunca quebra cadastro/pagamento),
// grafico de contas novas por semana (ultimas 8 semanas, barras
// HTML/CSS) e cupons de desconto (% ou valor fixo, validade e limite
// de usos opcionais, ativo/inativo). O /pagar aceita "cupom": valido
// gera Pix com desconto (minimo R$ 1,00) e devolve valor /
// valor_original / desconto / cupom; invalido/expirado/inativo/
// esgotado/ja usado pela conta recusa 400 cupom_invalido SEM gerar
// Pix. O uso do cupom so conta quando o pagamento e APROVADO
// (webhook); Pix gerados e ainda nao pagos contam como reserva para o
// limite (por referencia diferente), para gerar varios Pix nao furar
// o limite de forma grosseira. Limitacao conhecida: se a mesma conta
// gerar dois Pix com o mesmo cupom e pagar OS DOIS, os dois dao
// desconto (pagou duas vezes, recebe os dias duas vezes). Tudo fica no
// licencas.json (historico_pagamentos, cupons, aviso_compradores,
// notificacoes_dono): se o arquivo for apagado (plano gratis do
// Render), historico/cupons/aviso/bloqueios somem junto com as contas
// (a sessao/comprovante recria a conta, mas nao essas coisas).
//
// AVISO DE ATUALIZACAO DO APP (v3.9; padrao 4.0/22 desde a v4.0,
// que tambem poe a faixa "Atualizar" fixa na tela principal): a config persistida (db.config)
// ganha versao_app / versao_codigo_app / link_download_app, editaveis
// no painel /admin (secao "Atualizacao do aplicativo", POST
// /admin/atualizacao, so com sessao admin). Padrao inicial 4.0 /
// codigo 22 / link do GitHub, para ninguem receber aviso a toa; se o
// licencas.json for apagado (wipe do Render), volta a esse padrao ate
// o dono salvar de novo. Toda resposta de status/login/cadastro leva
// tambem versao_mais_nova, versao_codigo_mais_nova e link_download:
// o app compara o codigo interno dele com versao_codigo_mais_nova e,
// se o dele for menor, mostra o aviso com o link de download.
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
const PRECO_PADRAO = parseFloat(process.env.PRECO || '11.00');
const DIAS_TESTE_PADRAO = parseInt(process.env.DIAS_TESTE || '3', 10);
const DIAS_PLANO_PADRAO = parseInt(process.env.DIAS_PLANO || '30', 10);
// Aviso de atualizacao (v3.9): padroes ate o dono salvar no painel.
const VERSAO_APP_PADRAO = '4.0';
const VERSAO_CODIGO_APP_PADRAO = 22;
const LINK_DOWNLOAD_APP_PADRAO = 'https://github.com/bacuralbacural22-art/'
  + 'd2streaming-clientes-app/raw/main/D2STREAMING-Clientes.apk';
const MODO_TESTE = !MP_ACCESS_TOKEN || MP_ACCESS_TOKEN.startsWith('TEST-');
const BREVO_API_KEY = (process.env.BREVO_API_KEY || '').trim();
const EMAIL_REMETENTE = (process.env.EMAIL_REMETENTE || '').trim();
const EMAIL_CONFIGURADO = !!(BREVO_API_KEY && EMAIL_REMETENTE);
const ADMIN_SENHA = (process.env.ADMIN_SENHA || '').trim();
const EMAIL_DONO = (process.env.EMAIL_DONO || '').trim();
const DIA_MS = 24 * 60 * 60 * 1000;
const DB_FILE = path.join(__dirname, 'licencas.json');
const DATABASE_URL = (process.env.DATABASE_URL || '').trim();

// ---------- anti-travamento (502 de 2026-12-18) ----------
// Naquele dia o processo travou duas vezes sem cair: o servico aparecia
// "Live" no Render, mas respondia 502 e nem log novo saia; Restart nao
// resolveu, so o deploy manual. Este bloco faz o processo se recuperar
// sozinho: erro fatal ou travamento = encerrar com codigo 1, e o Render
// sobe um processo novo em segundos, em vez de ficar pendurado no 502.
// Limites ajustaveis por variavel de ambiente (o Daniel nao precisa
// mexer; os padroes ja sao seguros pro plano gratis de 512 MB).
// v515: memoria NAO reinicia mais o processo. Log do Render
// 2026-12-19 13:05: RSS 510 MB (limite 480) e instancia
// reiniciada 13:06 — no plano gratis de 512 MB quem mata e o
// proprio Render (OOM), e reiniciar por vigia so alimenta o
// ciclo cai/volta (502/200). A defesa real e nao chegar la:
// teto de heap no package.json (--max-old-space-size=320,
// forca o GC bem antes dos 512 MB) + dieta do socket Baileys
// (sem sync de historico/app-state) + socket fechado fora de
// envio. Acima de 480 MB o vigia so registra no log.
const VIGIA_MEMORIA_MB = parseInt(process.env.VIGIA_MEMORIA_MB || '480', 10);
const VIGIA_MEMORIA_LEITURAS = parseInt(
  process.env.VIGIA_MEMORIA_LEITURAS || '4', 10);
const VIGIA_MEMORIA_INTERVALO_MS = parseInt(
  process.env.VIGIA_MEMORIA_INTERVALO_MS || '30000', 10);
const VIGIA_LOOP_MS = parseInt(process.env.VIGIA_LOOP_MS || '60000', 10);
let encerrando = false;
function reiniciarProcesso(motivo) {
  if (encerrando) return;
  encerrando = true;
  console.error('[' + new Date().toISOString() + '] REINICIANDO o processo: '
    + motivo + ' (o Render sobe um novo sozinho).');
  // Da um instante pro log sair antes de encerrar.
  setTimeout(() => process.exit(1), 250);
}
process.on('uncaughtException', (e) => {
  console.error('Erro fatal nao tratado:', (e && e.stack) || e);
  reiniciarProcesso('excecao nao capturada');
});
// v514: rejeicao sem tratamento NAO derruba mais o processo.
// A biblioteca do WhatsApp (Baileys) emite rejeicoes internas ao
// fechar/reconectar socket; tratar isso como fatal fazia o
// servidor cair e voltar (502/200) a cada tentativa de envio ou
// sincronizacao. Registra no log e segue: rotas HTTP tem
// try/catch proprio e devolvem JSON. Excecao nao capturada
// (uncaughtException, acima) continua fatal, porque ai o estado
// do processo e desconhecido.
process.on('unhandledRejection', (e) => {
  console.error('Promessa rejeitada sem tratamento (segue no ar):',
    String((e && e.message) || e).slice(0, 300));
});
// Vigia do loop de eventos num processinho separado (shell, quase sem
// memoria): o servidor "bate o coracao" num arquivo a cada 5s; se o
// batimento parar por mais de VIGIA_LOOP_MS (loop travado de verdade,
// nem setInterval roda), o vigia encerra o processo e o Render sobe um
// novo. Exige 2 leituras seguidas de batimento parado, pra nao matar o
// processo logo apos a instancia gratis acordar do sono (aí o batimento
// volta em segundos). Se o vigia nao conseguir iniciar, o servidor segue
// sem ele (os outros mecanismos continuam valendo).
try {
  const { spawn } = require('child_process');
  const os = require('os');
  const arquivoBatimento = path.join(os.tmpdir(), 'd2-vigia-' + process.pid);
  fs.writeFileSync(arquivoBatimento, 'ok');
  const limiteSeg = Math.max(15, Math.round(VIGIA_LOOP_MS / 1000));
  const scriptVigia = 'arq="$1"; pai="$2"; limite="$3"; seguidas=0;'
    + 'while kill -0 "$pai" 2>/dev/null; do'
    + '  m=$(stat -c %Y "$arq" 2>/dev/null) || exit 0;'
    + '  parado=$(( $(date +%s) - m ));'
    + '  if [ "$parado" -gt "$limite" ]; then seguidas=$((seguidas + 1));'
    + '    if [ "$seguidas" -ge 2 ]; then'
    + '      echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] REINICIANDO o processo:'
    + ' loop de eventos travado ha ${parado}s (o Render sobe um novo'
    + ' sozinho)." >&2;'
    + '      kill -9 "$pai" 2>/dev/null; exit 0; fi;'
    + '  else seguidas=0; fi;'
    + '  sleep 5; done';
  const vigia = spawn('/bin/sh',
    ['-c', scriptVigia, 'd2-vigia', arquivoBatimento,
      String(process.pid), String(limiteSeg)],
    { stdio: 'inherit' });
  vigia.unref();
  vigia.on('error', (e) => console.error(
    'Vigia do loop falhou (segue sem ele):', e.message));
  setInterval(() => {
    try {
      const agora = new Date();
      fs.utimesSync(arquivoBatimento, agora, agora);
    } catch (e) { /* sem batimento, o vigia decide */ }
  }, 5000).unref();
} catch (e) {
  console.error('Vigia do loop nao iniciou (segue sem ele):', e.message);
}
// Vigia de memoria + log leve a cada 10 minutos (memoria e tempo no ar),
// pra diagnostico futuro sem poluir os logs.
let memoriaAltaSeguida = 0;
let ciclosVigia = 0;
setInterval(() => {
  const uso = process.memoryUsage();
  const rssMb = Math.round(uso.rss / 1048576);
  ciclosVigia++;
  if (ciclosVigia % 20 === 0) { // 20 x 30s = 10 min
    console.log('[' + new Date().toISOString() + '] no ar ha '
      + Math.round(process.uptime() / 60) + ' min | memoria RSS ' + rssMb
      + ' MB | heap ' + Math.round(uso.heapUsed / 1048576) + ' MB');
  }
  if (rssMb > VIGIA_MEMORIA_MB) {
    memoriaAltaSeguida++;
    console.error('Memoria alta: RSS ' + rssMb + ' MB (limite '
      + VIGIA_MEMORIA_MB + ' MB), leitura seguida '
      + memoriaAltaSeguida + ' (so registro, sem reiniciar).');
    // v515: so log (ver acima). Sem reinicio por memoria: o
    // teto de heap + dieta do socket e que seguram o RSS.
  } else {
    memoriaAltaSeguida = 0;
  }
}, VIGIA_MEMORIA_INTERVALO_MS).unref();

// ---------- persistencia ----------
// O estado inteiro fica no objeto `db`. Com DATABASE_URL (PostgreSQL do
// Neon), ele e guardado numa tabela chave-valor JSONB (linha 'principal')
// fora do Render, entao reinicio/redeploy nao apaga contas nem config:
// o painel mostra todo mundo direto, sempre. Sem DATABASE_URL, vale o
// arquivo licencas.json local, como antes (disco temporario no Render
// gratis). Na primeira subida com banco vazio e licencas.json com dados,
// o arquivo e importado pro banco automaticamente.
let db = { licencas: {}, contas: {}, pagamentos_processados: [], pagamentos_teste: {} };
let dbDoArquivo = false;
try {
  if (fs.existsSync(DB_FILE)) {
    db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    dbDoArquivo = true;
  }
} catch (e) { console.error('Erro lendo licencas.json:', e.message); }
function normalizarDb() {
  db.licencas = db.licencas || {};
  db.contas = db.contas || {}; // chave: e-mail em minusculas
  db.pagamentos_processados = db.pagamentos_processados || [];
  db.pagamentos_teste = db.pagamentos_teste || {};
  db.pagamentos_pendentes = db.pagamentos_pendentes || {};
  db.config = db.config || {};
  // v3.7 (painel do dono): historico, cupons, aviso e notificacoes.
  db.historico_pagamentos = Array.isArray(db.historico_pagamentos)
    ? db.historico_pagamentos : [];
  db.cupons = db.cupons || {}; // chave: codigo em maiusculas
  db.aviso_compradores = db.aviso_compradores || {};
  db.notificacoes_dono = db.notificacoes_dono || {};
  // Senha do painel redefinida pela recuperacao (hash scrypt + salt).
  db.admin_senha = db.admin_senha || {};
  // v5.15: ids de contas excluidas (lapide). Sem isto, a sessao antiga
  // de outro aparelho recriaria a conta apagada em contaDaSessao.
  db.contas_excluidas = Array.isArray(db.contas_excluidas)
    ? db.contas_excluidas : [];
}
normalizarDb();
function dbTemDados() {
  return Object.keys(db.contas).length > 0
    || Object.keys(db.licencas).length > 0
    || Object.keys(db.config).length > 0
    || Object.keys(db.cupons).length > 0
    || db.historico_pagamentos.length > 0;
}

// Banco externo (Neon/PostgreSQL). bancoEstado: 'sem-config' (sem
// DATABASE_URL), 'ativo' (gravando no banco), 'erro' (DATABASE_URL
// existe mas nao conectou/gravou; arquivo local segura as pontas e as
// gravacoes continuam tentando o banco).
let bancoEstado = DATABASE_URL ? 'erro' : 'sem-config';
let poolBanco = null;
// Descreve o erro do banco SEM a connection string/senha (so codigo e
// mensagem), pra diagnostico nos logs do Render sem vazar segredo.
function descreverErroBanco(e) {
  let msg = String((e && e.message) || e || 'erro desconhecido');
  msg = msg.replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[connection string omitida]');
  msg = msg.replace(/password=[^\s&'"]+/gi, 'password=[omitida]');
  const codigo = e && e.code ? ' [' + e.code + ']' : '';
  return msg + codigo;
}
// A connection string do Neon termina com
// "?sslmode=require&channel_binding=require". O driver pg nao entende
// channel_binding (parametro do libpq) e a conexao cai; sslmode na URL
// tambem pode brigar com a opcao ssl do Pool. Entao: le o sslmode pra
// decidir o SSL, remove TODOS os parametros da URL (o pg recebe host,
// usuario, senha e banco limpos) e passa o SSL pela opcao ssl do Pool.
function prepararConexaoBanco(urlBruta) {
  let usarSsl = true; // Neon exige SSL
  let connectionString = urlBruta;
  try {
    const u = new URL(urlBruta);
    const sslmode = (u.searchParams.get('sslmode') || '').toLowerCase();
    if (sslmode === 'disable') usarSsl = false;
    else if (u.hostname === 'localhost' || u.hostname === '127.0.0.1') {
      usarSsl = sslmode === 'require' || sslmode.startsWith('verify');
    }
    u.search = '';
    u.hash = '';
    connectionString = u.toString();
  } catch (e) { /* URL estranha: mantem como veio, com SSL */ }
  return { connectionString, usarSsl };
}
if (DATABASE_URL) {
  try {
    const { Pool } = require('pg');
    const conexao = prepararConexaoBanco(DATABASE_URL);
    poolBanco = new Pool({
      connectionString: conexao.connectionString,
      ssl: conexao.usarSsl ? { rejectUnauthorized: false } : false,
      max: 3,
      connectionTimeoutMillis: 10000,
      // Sem timeout de query, uma conexao morta com o Neon (que dorme no
      // plano gratis) pendurava a subida do servidor e as gravacoes pra
      // sempre: processo vivo, mas sem responder (502). Agora a query
      // desiste em 15s, o erro e logado e o arquivo local segura.
      query_timeout: 15000,
      statement_timeout: 15000,
      idleTimeoutMillis: 30000,
      keepAlive: true,
      keepAliveInitialDelayMillis: 10000,
    });
    poolBanco.on('error', (e) => console.error('Banco (pool):',
      descreverErroBanco(e)));
  } catch (e) {
    console.error('DATABASE_URL existe mas a dependencia pg nao esta '
      + 'instalada (suba o package.json novo junto):',
      descreverErroBanco(e));
  }
}
const SQL_CRIAR_TABELA = 'CREATE TABLE IF NOT EXISTS d2_estado ('
  + 'chave TEXT PRIMARY KEY, valor JSONB NOT NULL, '
  + 'atualizado_em TIMESTAMPTZ NOT NULL DEFAULT now())';
const SQL_LER = "SELECT valor FROM d2_estado WHERE chave = 'principal'";
const SQL_GRAVAR = 'INSERT INTO d2_estado (chave, valor, atualizado_em) '
  + "VALUES ('principal', $1::jsonb, now()) "
  + 'ON CONFLICT (chave) DO UPDATE SET valor = EXCLUDED.valor, '
  + 'atualizado_em = now()';

// Carrega o estado do banco antes de abrir a porta. Retenta algumas
// vezes (o Neon gratis "acorda" em segundos). Se nao conectar, o
// servidor sobe com o arquivo local mesmo assim (nada quebra) e o
// salvar() continua tentando gravar no banco a cada mudanca.
async function carregarDoBanco() {
  if (!poolBanco) return;
  let ultimoErro = null;
  for (let tentativa = 1; tentativa <= 4; tentativa++) {
    try {
      await poolBanco.query(SQL_CRIAR_TABELA);
      const r = await poolBanco.query(SQL_LER);
      if (r.rows.length > 0 && r.rows[0].valor
          && typeof r.rows[0].valor === 'object') {
        db = r.rows[0].valor;
        normalizarDb();
        console.log('Banco de dados: estado carregado do Neon ('
          + Object.keys(db.contas).length + ' conta(s)).');
      } else if (dbDoArquivo && dbTemDados()) {
        await poolBanco.query(SQL_GRAVAR, [JSON.stringify(db)]);
        console.log('Banco de dados: licencas.json importado pro Neon ('
          + Object.keys(db.contas).length + ' conta(s)).');
      } else {
        await poolBanco.query(SQL_GRAVAR, [JSON.stringify(db)]);
        console.log('Banco de dados: comecando vazio no Neon.');
      }
      bancoEstado = 'ativo';
      return;
    } catch (e) {
      ultimoErro = e;
      console.error('Banco de dados: tentativa ' + tentativa
        + ' falhou:', descreverErroBanco(e));
      if (tentativa < 4) {
        await new Promise((ok) => setTimeout(ok, tentativa * 2000));
      }
    }
  }
  console.error('Banco de dados: NAO conectou ('
    + descreverErroBanco(ultimoErro) + '). Subindo com o arquivo '
    + 'local; confira a DATABASE_URL no Render.');
}

// ---------- planos (v5.14, editaveis no painel /admin) ----------
// Quatro planos com limite de cadastros. Guardados em db.config.planos;
// sem nada guardado valem os padroes do Daniel (Base usa o preco antigo
// db.config.preco, se houver, para nao mudar o valor de quem ja pagava).
// App antigo (sem escolher plano) = Base, preco de sempre.
const PLANOS_PADRAO = [
  { id: 'base', nome: 'Base', preco: 11.00, limite: 50 },
  { id: 'start', nome: 'Start', preco: 14.99, limite: 100 },
  { id: 'basic', nome: 'Basic', preco: 19.99, limite: 250 },
  { id: 'control', nome: 'Control', preco: 29.99, limite: 500 },
];
function planosAtual() {
  const guardados = Array.isArray(db.config.planos) ? db.config.planos : [];
  return PLANOS_PADRAO.map((padrao) => {
    const g = guardados.find((x) => x && x.id === padrao.id) || {};
    let preco = parseFloat(g.preco);
    if (!(Number.isFinite(preco) && preco > 0 && preco <= 1000)) {
      preco = padrao.id === 'base' ? precoLegado() : padrao.preco;
    }
    let limite = parseInt(g.limite, 10);
    if (!(Number.isFinite(limite) && limite >= 1 && limite <= 100000)) {
      limite = padrao.limite;
    }
    const nome = String(g.nome || '').trim().slice(0, 30) || padrao.nome;
    return { id: padrao.id, nome, preco: Math.round(preco * 100) / 100, limite };
  });
}
function precoLegado() {
  const p = parseFloat(db.config.preco);
  return (Number.isFinite(p) && p > 0 && p <= 1000) ? p : PRECO_PADRAO;
}
function planoPorId(id) {
  const planos = planosAtual();
  return planos.find((x) => x.id === String(id || '').trim().toLowerCase())
    || planos[0];
}
// Preco "de sempre" (Base): app antigo e pagina inicial usam este.
function precoAtual() { return planosAtual()[0].preco; }
// Campos de plano de uma conta/licenca para as respostas de status.
// Grandfather: conta paga antiga sem plano gravado nao e travada pelo
// limite ate renovar ESCOLHENDO um plano (app novo sempre manda o
// plano_id no Pix; pagamento aprovado grava e o limite passa a valer).
// Teste gratis: limite null (sem limite, como sempre foi).
function camposPlano(dono) {
  const definido = !!(dono && dono.plano_id);
  const plano = planoPorId(definido ? dono.plano_id : 'base');
  const pagou = !!(dono && dono.pagou);
  return {
    planos: planosAtual(),
    plano_atual: plano,
    plano_definido: definido,
    grandfather: pagou && !definido,
    limite_cadastros: (pagou && definido) ? plano.limite : null,
  };
}
function diasPlano() {
  const d = parseInt(db.config.dias_plano, 10);
  return (Number.isFinite(d) && d >= 1 && d <= 366) ? d : DIAS_PLANO_PADRAO;
}
function diasTeste() {
  const d = parseInt(db.config.dias_teste, 10);
  return (Number.isFinite(d) && d >= 0 && d <= 90) ? d : DIAS_TESTE_PADRAO;
}
// ---------- aviso de atualizacao do app (v3.9) ----------
// Valores guardados em db.config (licencas.json); valor ausente ou
// invalido cai no padrao 4.0/22/link do GitHub (ex.: apos wipe).
function versaoAppValida(texto) {
  return /^\d+\.\d+(\.\d+)?$/.test(String(texto || '').trim());
}
function linkDownloadValido(texto) {
  try {
    const u = new URL(String(texto || '').trim());
    return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.hostname;
  } catch (e) { return false; }
}
function versaoAppAtual() {
  const v = String(db.config.versao_app || '').trim();
  return versaoAppValida(v) ? v : VERSAO_APP_PADRAO;
}
function versaoCodigoAppAtual() {
  const c = db.config.versao_codigo_app;
  const n = (typeof c === 'string' && /^\d+$/.test(c.trim()))
    ? parseInt(c.trim(), 10) : c;
  return (Number.isInteger(n) && n > 0) ? n : VERSAO_CODIGO_APP_PADRAO;
}
function linkDownloadAppAtual() {
  const l = String(db.config.link_download_app || '').trim();
  return linkDownloadValido(l) ? l : LINK_DOWNLOAD_APP_PADRAO;
}
// Campos do aviso que vao em toda resposta de status/login/cadastro.
function camposAtualizacao() {
  return {
    versao_mais_nova: versaoAppAtual(),
    versao_codigo_mais_nova: versaoCodigoAppAtual(),
    link_download: linkDownloadAppAtual(),
  };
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

// Gravacoes serializadas: uma de cada vez, sempre com o estado mais
// novo (mudancas durante a gravacao disparam outra em seguida), pra
// nenhuma escrita concorrente perder dados. Grava no banco (se houver)
// e tambem no arquivo local, que serve de reserva.
let salvando = false, salvarPendente = false;
function salvar() {
  if (salvando) { salvarPendente = true; return; }
  salvando = true;
  const foto = JSON.stringify(db);
  const terminar = () => {
    salvando = false;
    if (salvarPendente) { salvarPendente = false; salvar(); }
  };
  const gravarArquivo = () => {
    const tmp = DB_FILE + '.tmp';
    fs.writeFile(tmp, foto, (err) => {
      if (!err) {
        try { fs.renameSync(tmp, DB_FILE); } catch (e) { console.error(e); }
      }
      terminar();
    });
  };
  if (!poolBanco) { gravarArquivo(); return; }
  poolBanco.query(SQL_GRAVAR, [foto]).then(() => {
    if (bancoEstado !== 'ativo') {
      bancoEstado = 'ativo';
      console.log('Banco de dados: gravacao no Neon funcionando.');
    }
    gravarArquivo();
  }).catch((e) => {
    bancoEstado = 'erro';
    console.error('Banco de dados: erro gravando (arquivo local '
      + 'guardou):', descreverErroBanco(e));
    gravarArquivo();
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
// a partir do comprovante assinado que o app apresenta. SO restaura se o
// aparelho nao existe mais no servidor: se ele existe, o servidor manda
// (v5.4). Antes, um comprovante antigo com validade maior estendia a
// licenca de volta — e desfazia a diminuicao de dias feita pelo dono no
// painel assim que o app consultava o status.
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
  // v5.15: conta excluida nao renasce da sessao antiga.
  if ((db.contas_excluidas || []).includes(dados.c)) return null;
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
    // Conta existe no servidor: ela manda (v5.4). O comprovante antigo
    // do app NAO estende a validade — era isso que desfazia a
    // diminuicao de dias feita pelo dono no painel: o app consultava
    // o status apresentando o comprovante velho (validade maior) e o
    // servidor voltava a conta para os dias antigos. Comprovante so
    // restaura conta que sumiu (ramo acima).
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
const CODIGO_REENVIO_MS = (parseInt(process.env.CODIGO_REENVIO_SEGUNDOS || '60', 10) || 60) * 1000;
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

// ---------- aviso aos compradores + aviso pro dono (v3.7) ----------
// Aviso escrito pelo dono no painel. Devolve {id, texto} ou null
// (desligado, vazio ou vencido). O id muda a cada salvamento no painel,
// para o app mostrar o aviso de novo quando o texto mudar.
function avisoAtual() {
  const a = db.aviso_compradores || {};
  const texto = String(a.texto || '').trim();
  if (!a.ativo || !texto) return null;
  if (a.validade && a.validade <= Date.now()) return null;
  const id = crypto.createHash('sha256')
    .update(texto + '|' + (a.atualizado_em || 0)).digest('hex').slice(0, 16);
  return { id, texto };
}

function notificacoesDonoAtivas() {
  // Padrao ligado: so desliga se o dono desligar no painel.
  return !(db.notificacoes_dono && db.notificacoes_dono.ativo === false);
}

// Aviso por e-mail pro dono (conta nova / pagamento aprovado).
// Fire-and-forget: falha de envio NUNCA quebra cadastro nem pagamento.
function notificarDono(assunto, texto) {
  try {
    if (!notificacoesDonoAtivas()) return;
    const destino = EMAIL_DONO || EMAIL_REMETENTE;
    if (!EMAIL_CONFIGURADO) {
      // Modo teste local (sem Brevo): loga no console em vez de enviar.
      console.log('[MODO TESTE] Aviso pro dono'
        + (destino ? ' (' + destino + ')' : '') + ': ' + assunto + ' - ' + texto);
      return;
    }
    enviarEmailBrevo(destino, assunto, texto).catch((e) => {
      console.error('Erro no aviso pro dono:', e.message);
    });
  } catch (e) {
    console.error('Erro no aviso pro dono:', e.message);
  }
}

// ---------- cupons de desconto (v3.7) ----------
function normalizarCupom(codigo) {
  return String(codigo || '').trim().toUpperCase();
}

// Pix gerados com cupom e ainda nao pagos contam como reserva para o
// limite de usos (referencias diferentes da atual), para gerar varios
// Pix nao furar o limite de forma grosseira. Reserva velha (mais de
// 7 dias) nao conta mais.
function reservasCupom(codigo, referenciaAtual) {
  const limite = Date.now() - 7 * DIA_MS;
  const refs = new Set();
  const olhar = (reg, ref) => {
    if (reg && reg.cupom === codigo && ref && ref !== referenciaAtual
        && (reg.criado_em || 0) > limite) refs.add(ref);
  };
  for (const id of Object.keys(db.pagamentos_pendentes)) {
    olhar(db.pagamentos_pendentes[id], db.pagamentos_pendentes[id].referencia);
  }
  for (const id of Object.keys(db.pagamentos_teste)) {
    if (db.pagamentos_processados.includes(String(id))) continue;
    olhar(db.pagamentos_teste[id], db.pagamentos_teste[id].device_id);
  }
  return refs.size;
}

// Valida o cupom para esta referencia/conta. Devolve null se nao veio
// cupom, {cupom, valor_final, desconto} se valido, ou {mensagem} com o
// motivo da recusa (pt-BR, para mostrar no app).
function validarCupom(codigoBruto, referencia, emailConta, precoPlano) {
  const codigo = normalizarCupom(codigoBruto);
  if (!codigo) return null;
  const cupom = db.cupons[codigo];
  if (!cupom) {
    return { mensagem: 'Cupom inválido. Confira o código e tente de novo.' };
  }
  if (!cupom.ativo) {
    return { mensagem: 'Este cupom não está ativo. Confira o código ou fale com o suporte.' };
  }
  if (cupom.validade && cupom.validade <= Date.now()) {
    return { mensagem: 'Este cupom já venceu. Confira o código ou fale com o suporte.' };
  }
  const usos = Array.isArray(cupom.usos) ? cupom.usos : [];
  const jaUsou = usos.some((u) => u.referencia === referencia
    || (emailConta && u.conta_email === emailConta));
  if (jaUsou) {
    return { mensagem: 'Você já usou este cupom. Ele vale uma vez por conta.' };
  }
  if (cupom.limite_usos && usos.length + reservasCupom(codigo, referencia)
      >= cupom.limite_usos) {
    return { mensagem: 'Este cupom já esgotou (limite de usos atingido).' };
  }
  const preco = (Number.isFinite(precoPlano) && precoPlano > 0)
    ? precoPlano : precoAtual();
  let descontoBruto = cupom.tipo === 'percentual'
    ? preco * (parseFloat(cupom.valor) || 0) / 100
    : (parseFloat(cupom.valor) || 0);
  // Minimo de R$ 1,00 no Pix (se o preco ja for <= R$ 1, nao mexe).
  let valorFinal = preco <= 1 ? preco : Math.max(1, preco - descontoBruto);
  valorFinal = Math.round(valorFinal * 100) / 100;
  const desconto = Math.round((preco - valorFinal) * 100) / 100;
  return { cupom, valor_final: valorFinal, desconto };
}

// Vincula o aparelho a conta. Conta que ja tem validade no servidor
// manda (v5.4): o aparelho acompanha a conta nos dois sentidos, para a
// diminuicao de dias do painel valer na hora. So herda a validade do
// aparelho quando a conta ainda nao tem nenhuma (conta nova migrando a
// licenca do aparelho, sem perder dias). So vincula se o aparelho ainda
// nao estiver vinculado a OUTRA conta.
function vincularAparelho(conta, deviceId, licencaToken) {
  if (!deviceId) return;
  const lic = restaurarDoComprovante(deviceId, licencaToken) || db.licencas[deviceId];
  if (lic && (!lic.conta_email || lic.conta_email === conta.email)) {
    if (!conta.expira_em && (lic.expira_em || 0) > 0) {
      conta.expira_em = lic.expira_em;
      conta.pagou = conta.pagou || lic.pagou;
    }
    lic.conta_email = conta.email;
    // Aparelho vinculado enxerga exatamente a validade da conta.
    lic.expira_em = conta.expira_em || 0;
    lic.pagou = !!conta.pagou;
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
// v3.8: dias restantes = diferenca de DATAS (fuso America/Fortaleza,
// -03) entre hoje e o dia do vencimento. Antes era ceil do tempo que
// faltava: 6 dias e algumas horas ainda mostrava "7 dias restantes" e
// parecia que a contagem nao diminuia. Agora: criou a conta hoje com
// 7 dias de teste -> mostra 7; amanha -> 6; ... no dia do vencimento
// -> 0 e horas_restantes diz quanto falta ("vence hoje, faltam Xh").
// Vale p/ qualquer duracao do painel (teste 2, 3, 7 dias...) e p/
// assinatura paga. Nenhum caminho aqui empurra expira_em: so leitura.
const FUSO_MS = -3 * 60 * 60 * 1000;
function diaCivil(ms) { return Math.floor((ms + FUSO_MS) / DIA_MS); }
function diasRestantesDe(expiraEm, agora) {
  if (!expiraEm || expiraEm <= agora) return 0;
  return Math.max(0, diaCivil(expiraEm) - diaCivil(agora));
}
function horasRestantesDe(expiraEm, agora) {
  if (!expiraEm || expiraEm <= agora) return 0;
  return Math.ceil((expiraEm - agora) / (60 * 60 * 1000));
}
function statusDe(expiraEm, pagou, licencaToken, extra, bloqueada) {
  const agora = Date.now();
  const base = Object.assign({
    expira_em: expiraEm ? new Date(expiraEm).toISOString() : null,
    licenca_token: licencaToken,
    // Valor atual do plano: o app mostra sem precisar atualizar.
    preco: precoAtual(), dias_plano: diasPlano(), dias_teste: diasTeste(),
    planos: planosAtual(),
    // v3.7: bloqueio da conta e aviso do dono (contrato com o app).
    bloqueada: !!bloqueada,
    aviso: avisoAtual(),
    // v3.9: aviso de atualizacao (versao_mais_nova etc.).
  }, camposAtualizacao(), extra || {});
  if (bloqueada) {
    // Conta bloqueada pelo dono: status proprio (app antigo cai na tela
    // de bloqueio/vencido), validade preservada para o desbloqueio.
    return Object.assign(base, {
      status: 'bloqueado',
      dias_restantes: diasRestantesDe(expiraEm, agora),
      horas_restantes: horasRestantesDe(expiraEm, agora),
    });
  }
  if (expiraEm && expiraEm > agora) {
    return Object.assign(base, {
      status: pagou ? 'ativo' : 'teste',
      dias_restantes: diasRestantesDe(expiraEm, agora),
      horas_restantes: horasRestantesDe(expiraEm, agora),
    });
  }
  if (!expiraEm) return Object.assign(base, { status: 'novo', dias_restantes: 0, horas_restantes: 0 });
  return Object.assign(base, { status: 'vencido', dias_restantes: 0, horas_restantes: 0 });
}

function statusLicenca(lic) {
  if (!lic) {
    return {
      status: 'novo', expira_em: null, dias_restantes: 0, horas_restantes: 0,
      preco: precoAtual(), dias_plano: diasPlano(), dias_teste: diasTeste(),
      planos: planosAtual(), plano_atual: planosAtual()[0],
      plano_definido: false, grandfather: false, limite_cadastros: null,
      bloqueada: false, aviso: avisoAtual(),
      versao_mais_nova: versaoAppAtual(),
      versao_codigo_mais_nova: versaoCodigoAppAtual(),
      link_download: linkDownloadAppAtual(),
    };
  }
  // Aparelho vinculado a uma conta: a validade que vale e a da conta.
  if (lic.conta_email && db.contas[lic.conta_email]) {
    return statusConta(db.contas[lic.conta_email]);
  }
  return statusDe(lic.expira_em, lic.pagou, assinarLicenca(lic),
    camposPlano(lic));
}

function statusConta(conta) {
  return statusDe(conta.expira_em, conta.pagou, assinarLicencaConta(conta),
    Object.assign({ conta: true, email: conta.email }, camposPlano(conta)),
    !!conta.bloqueada);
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
  // Mantem os aparelhos vinculados em sincronia (exatamente a conta).
  for (const id of Object.keys(db.licencas)) {
    const lic = db.licencas[id];
    if (lic.conta_email === conta.email) {
      lic.expira_em = conta.expira_em;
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

// cupomInfo (opcional, ja validado): {cupom, valor_final, desconto}.
// plano (v5.14): plano escolhido no app; sem plano_id no corpo (app
// antigo) quem chama passa null e vale o Base, sem gravar plano na
// conta (grandfather preservado ate renovar escolhendo plano).
async function criarPagamentoPix(referencia, emailPagador, cupomInfo, plano) {
  const preco = plano ? plano.preco : precoAtual();
  const valor = cupomInfo ? cupomInfo.valor_final : preco;
  const dias = diasPlano();
  const extraCupom = Object.assign(cupomInfo ? {
    valor_original: preco, desconto: cupomInfo.desconto,
    cupom: cupomInfo.cupom.codigo,
  } : {}, plano ? { plano_id: plano.id, plano_nome: plano.nome } : {});
  if (MODO_TESTE) {
    const id = 'teste-' + crypto.randomUUID();
    db.pagamentos_teste[id] = Object.assign({
      device_id: referencia, valor, dias, criado_em: Date.now(),
    }, extraCupom);
    salvar();
    return Object.assign({
      payment_id: id,
      qr_code: 'PIX-FICTICIO-DE-TESTE-' + id,
      qr_code_base64: '',
      teste: true,
      valor,
      dias_plano: dias,
    }, extraCupom);
  }
  const body = {
    transaction_amount: valor,
    description: 'D2STREAMING Clientes - assinatura mensal'
      + (plano ? ' plano ' + plano.nome : '')
      + (cupomInfo ? ' (cupom ' + cupomInfo.cupom.codigo + ')' : ''),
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
  db.pagamentos_pendentes[String(r.json.id)] = Object.assign({
    referencia, valor, dias, criado_em: Date.now(),
  }, extraCupom);
  // Limpa pendentes velhos (mais de 30 dias) para o arquivo nao crescer.
  const limite = Date.now() - 30 * DIA_MS;
  for (const id of Object.keys(db.pagamentos_pendentes)) {
    if ((db.pagamentos_pendentes[id].criado_em || 0) < limite) {
      delete db.pagamentos_pendentes[id];
    }
  }
  salvar();
  return Object.assign({
    payment_id: String(r.json.id),
    qr_code: tx.qr_code || '',
    qr_code_base64: tx.qr_code_base64 || '',
    teste: false,
    valor,
    dias_plano: dias,
  }, extraCupom);
}

async function processarPagamento(paymentId) {
  // Retorna true se estendeu a licenca agora; false se ja processado/nao aprovado.
  if (db.pagamentos_processados.includes(String(paymentId))) return false;

  let referencia = null, valor = 0, aprovado = false, dias = null;
  let valorEsperado = null, cupomCodigo = null, planoId = null;
  if (MODO_TESTE && db.pagamentos_teste[paymentId]) {
    referencia = db.pagamentos_teste[paymentId].device_id;
    valor = db.pagamentos_teste[paymentId].valor;
    valorEsperado = valor; // valor da epoca em que o Pix foi gerado
    dias = db.pagamentos_teste[paymentId].dias || null;
    cupomCodigo = db.pagamentos_teste[paymentId].cupom || null;
    planoId = db.pagamentos_teste[paymentId].plano_id || null;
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
  if (pendente && pendente.cupom) cupomCodigo = pendente.cupom;
  if (pendente && pendente.plano_id) planoId = pendente.plano_id;
  if (valor + 0.001 < valorEsperado) {
    console.warn('Pagamento', paymentId, 'com valor menor que o esperado:', valor);
    return false;
  }
  db.pagamentos_processados.push(String(paymentId));
  delete db.pagamentos_pendentes[String(paymentId)];
  const diasConcedidos = dias || diasPlano();
  let emailConta = null;
  if (String(referencia).startsWith('conta:')) {
    const conta = contaPorId(String(referencia).slice('conta:'.length));
    if (conta) {
      emailConta = conta.email;
      if (planoId) conta.plano_id = planoPorId(planoId).id;
      estenderLicencaConta(conta, dias);
    }
    else console.warn('Pagamento', paymentId, 'para conta desconhecida:', referencia);
  } else {
    const lic = db.licencas[referencia];
    if (lic && lic.conta_email) emailConta = lic.conta_email;
    if (planoId && lic && lic.conta_email && db.contas[lic.conta_email]) {
      db.contas[lic.conta_email].plano_id = planoPorId(planoId).id;
    } else if (planoId && lic) {
      lic.plano_id = planoPorId(planoId).id;
    }
    estenderLicenca(referencia, dias);
  }
  // v3.7: historico de pagamentos (idempotente pelo payment_id: webhook
  // repetido ja caiu no pagamentos_processados la em cima).
  if (!db.historico_pagamentos.some((h) => h.payment_id === String(paymentId))) {
    const agora = Date.now();
    db.historico_pagamentos.push({
      payment_id: String(paymentId),
      data: new Date(agora).toISOString(),
      timestamp: agora,
      email: emailConta,
      referencia: String(referencia),
      valor: Math.round(valor * 100) / 100,
      dias: diasConcedidos,
      cupom: cupomCodigo || null,
      plano_id: planoId || null,
    });
  }
  // v3.7: o uso do cupom so conta agora, com o pagamento aprovado.
  if (cupomCodigo && db.cupons[cupomCodigo]) {
    const cupom = db.cupons[cupomCodigo];
    cupom.usos = Array.isArray(cupom.usos) ? cupom.usos : [];
    if (!cupom.usos.some((u) => u.payment_id === String(paymentId))) {
      cupom.usos.push({
        conta_email: emailConta, referencia: String(referencia),
        payment_id: String(paymentId), usado_em: Date.now(),
      });
    }
  }
  salvar();
  console.log('Pagamento aprovado', paymentId, '-> licenca estendida para', referencia);
  notificarDono('💰 Pagamento aprovado — D2STREAMING Clientes',
    'Pagamento Pix aprovado de ' + formatarReais(valor) + ' (' + diasConcedidos
    + ' dias) para ' + (emailConta || ('aparelho ' + referencia))
    + (cupomCodigo ? ' com o cupom ' + cupomCodigo : '') + '.');
  return true;
}


// ---------- painel do dono (/admin) ----------
// So o dono entra. A senha inicial e a da variavel ADMIN_SENHA; na tela
// de entrada, "Esqueci minha senha" manda um codigo de 6 digitos pro
// e-mail do dono e a nova senha fica guardada como hash scrypt em
// db.admin_senha. Depois de redefinir, vale SO a senha guardada (a
// ADMIN_SENHA deixa de valer, para nao confundir). A sessao vai num
// cookie assinado (HMAC com chave derivada da senha vigente + versao:
// trocou a senha, as sessoes antigas param de valer), httpOnly, 8 horas.
const ADMIN_SESSAO_MS = 8 * 60 * 60 * 1000;
const ADMIN_MAX_TENTATIVAS = 5;
const ADMIN_BLOQUEIO_MS = 10 * 60 * 1000;
const tentativasAdmin = {}; // ip -> {n, ate}
const enviosRecuperacaoAdmin = {}; // ip -> [timestamps na ultima hora]

function senhaAdminGuardada() {
  const g = db.admin_senha || {};
  return (g.salt && g.hash) ? g : null;
}

function painelConfigurado() {
  return !!(ADMIN_SENHA || senhaAdminGuardada());
}

// E-mail que recebe o codigo de recuperacao e os avisos do dono.
function emailDonoDestino() {
  if (EMAIL_DONO && EMAIL_RE.test(EMAIL_DONO)) return EMAIL_DONO;
  return EMAIL_REMETENTE;
}

// d•••@gmail.com — pista do destino sem mostrar o e-mail inteiro.
function mascararEmail(email) {
  const e = String(email || '');
  const i = e.indexOf('@');
  if (i < 1) return 'seu e-mail';
  return e[0] + '•••' + e.slice(i);
}

function definirSenhaAdmin(novaSenha) {
  const salt = crypto.randomBytes(16).toString('hex');
  db.admin_senha = {
    salt,
    hash: hashSenha(novaSenha, salt),
    sessao_versao: ((db.admin_senha || {}).sessao_versao || 0) + 1,
    alterada_em: Date.now(),
  };
  salvar();
}

function chaveAdmin() {
  const g = senhaAdminGuardada();
  const base = g ? ('guardada:' + g.hash + ':' + (g.sessao_versao || 0))
    : ('env:' + ADMIN_SENHA);
  return crypto.createHmac('sha256', CHAVE_ASSINATURA)
    .update('admin:' + base).digest();
}

function assinarSessaoAdmin() {
  const payload = Buffer.from(JSON.stringify(
    { t: 'admin', exp: Date.now() + ADMIN_SESSAO_MS }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', chaveAdmin())
    .update(payload).digest('base64url');
  return payload + '.' + sig;
}

function sessaoAdminValida(req) {
  if (!painelConfigurado()) return false;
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

// Comparacao em tempo constante. Com senha guardada (recuperacao),
// confere o hash scrypt; senao, a senha da variavel ADMIN_SENHA.
function senhaAdminConfere(digitada) {
  const g = senhaAdminGuardada();
  if (g) {
    const a = Buffer.from(hashSenha(String(digitada || ''), g.salt), 'hex');
    const b = Buffer.from(g.hash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  const a = crypto.createHash('sha256').update(String(digitada || '')).digest();
  const b = crypto.createHash('sha256').update(ADMIN_SENHA).digest();
  return crypto.timingSafeEqual(a, b);
}

function ipDoPedido(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'desconhecido';
}


// ---------- localizacao aproximada do comprador (cidade/UF) ----------
// Escolha do Daniel (2026-12-18): cidade aproximada pela internet, sem
// pedir permissao e sem GPS. Quando uma conta AUTENTICADA fala com o
// servidor (login, status, sincronizar/backup), o IP da conexao e
// resolvido em cidade/UF/pais pelo ip-api.com (gratuito, sem chave;
// plano gratis so em HTTP e ~45 consultas/min). Cuidados:
//  - roda em segundo plano: nunca segura a resposta ao aplicativo;
//  - no maximo 1 consulta por conta a cada 6h, e so se o IP mudou ou
//    a consulta esta velha; espacamento global de 1,5s entre consultas;
//  - o IP em si NAO fica guardado: so um hash dele (pra saber se
//    mudou), junto de cidade/UF/pais e da ultima vez vista;
//  - IP privado/local nao gera consulta; falha/timeout e silencioso.
const GEOIP_BASE = process.env.GEOIP_URL_BASE || 'http://ip-api.com/json/';
const GEOIP_INTERVALO_MS = 6 * 60 * 60 * 1000;
const geoEmAndamento = new Set();
let geoUltimaConsulta = 0;

function ipPublico(ip) {
  let v = String(ip || '').trim().toLowerCase();
  if (v.startsWith('::ffff:')) v = v.slice(7);
  v = v.split('%')[0];
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const o = m.slice(1).map(Number);
    if (o.some((n) => n > 255)) return null;
    const [a, b] = o;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return null;
    if (a === 169 && b === 254) return null;
    if (a === 172 && b >= 16 && b <= 31) return null;
    if (a === 192 && (b === 168 || b === 0)) return null;
    if (a === 100 && b >= 64 && b <= 127) return null;
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return null;
    if (a === 203 && b === 0) return null;
    return v;
  }
  if (v.includes(':') && /^[0-9a-f:]+$/.test(v)) {
    if (v === '::1' || v === '::') return null;
    if (v.startsWith('fe8') || v.startsWith('fe9')
        || v.startsWith('fea') || v.startsWith('feb')) return null;
    if (v.startsWith('fc') || v.startsWith('fd')) return null;
    return v;
  }
  return null;
}

function registrarLocalizacao(conta, req) {
  try {
    if (!conta || !conta.email) return;
    const ip = ipPublico(ipDoPedido(req));
    if (!ip) return;
    const agora = Date.now();
    const hash = crypto.createHash('sha256').update(ip).digest('hex').slice(0, 32);
    const loc = conta.localizacao || null;
    if (loc && loc.ip_hash === hash) {
      // Mesmo IP: so atualiza o "visto em" de hora em hora, pra nao
      // gravar no banco a cada abertura do aplicativo.
      if (loc.cidade && agora - (loc.visto_em || 0) > 60 * 60 * 1000) {
        loc.visto_em = agora;
        salvar();
      }
      if (agora - (loc.consultado_em || 0) < GEOIP_INTERVALO_MS) return;
    }
    if (geoEmAndamento.has(conta.email)) return;
    if (agora - geoUltimaConsulta < 1500) return; // tenta na proxima abertura
    geoUltimaConsulta = agora;
    geoEmAndamento.add(conta.email);
    const urlGeo = GEOIP_BASE + encodeURIComponent(ip)
      + '?fields=status,country,regionName,region,city';
    const pedido = http.get(urlGeo, (resposta) => {
      let corpo = '';
      resposta.on('data', (c) => { corpo += c; });
      resposta.on('end', () => {
        geoEmAndamento.delete(conta.email);
        let dados = null;
        try { dados = JSON.parse(corpo); } catch (e) { dados = null; }
        if (dados && dados.status === 'success' && dados.city) {
          conta.localizacao = {
            cidade: String(dados.city).slice(0, 80),
            uf: String(dados.region || dados.regionName || '').slice(0, 40),
            pais: String(dados.country === 'Brazil' ? 'Brasil' : (dados.country || '')).slice(0, 60),
            visto_em: Date.now(),
            consultado_em: Date.now(),
            ip_hash: hash,
          };
        } else {
          // Falha: marca a tentativa pra nao consultar de novo por 6h,
          // mantendo a cidade anterior se ja havia uma.
          conta.localizacao = Object.assign({}, loc || {}, {
            consultado_em: Date.now(), ip_hash: hash,
          });
        }
        salvar();
      });
    });
    pedido.setTimeout(4000, () => pedido.destroy(new Error('timeout')));
    pedido.on('error', () => {
      geoEmAndamento.delete(conta.email);
      conta.localizacao = Object.assign({}, loc || {}, {
        consultado_em: Date.now(), ip_hash: hash,
      });
      salvar();
    });
  } catch (e) { /* localizacao nunca pode quebrar o aplicativo */ }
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

// Dados do painel: assinatura (e-mail, situacao, prazos), a CONTAGEM
// de clientes/servicos e os TIPOS de servico (nome do tipo + quantos
// clientes nele) do backup na nuvem de cada comprador. Nunca senha,
// token, chave nem dados dos clientes do comprador (nome, usuario,
// senha, celular, custo, venda e lucro nao aparecem no painel nem em
// log). O app ja envia o backup quando o comprador adiciona/edita
// cliente e no sincronizar, entao o painel reflete na proxima abertura.
function nomeTipoServico(valor) {
  const nome = String(valor == null ? '' : valor)
    .replace(/\s+/g, ' ').trim().slice(0, 40);
  return nome || 'sem tipo';
}
function resumoBackup(conta) {
  const b = conta && conta.backup;
  if (!b || !b.dados) return null;
  let parsed = null;
  try { parsed = JSON.parse(b.dados); } catch (e) { parsed = null; }
  let clientes = null;
  let servicos = null;
  if (Array.isArray(parsed)) {
    clientes = parsed;
  } else if (parsed && typeof parsed === 'object'
      && Array.isArray(parsed.clientes)) {
    clientes = parsed.clientes;
    servicos = Array.isArray(parsed.servicos) ? parsed.servicos : null;
  }
  if (!clientes) {
    // Backup ilegivel: usa a contagem guardada no envio, se houver.
    if (Number.isFinite(b.clientes)) {
      return { clientes: b.clientes, servicos: null, tipos: [],
        cadastrados_sem_cliente: [],
        atualizado_em: b.atualizado_em || null };
    }
    return null;
  }
  // Contagem por tipo (campo "servico" de cada cliente do app 5.x),
  // agrupando maiusculas/minusculas e ignorando clientes na lixeira.
  const porTipo = new Map();
  for (const cliente of clientes) {
    if (!cliente || typeof cliente !== 'object' || cliente.deletado) continue;
    const nome = nomeTipoServico(cliente.servico);
    const chave = nome.toLocaleLowerCase('pt-BR');
    const atual = porTipo.get(chave) || { nome, clientes: 0 };
    atual.clientes++;
    porTipo.set(chave, atual);
  }
  const tipos = Array.from(porTipo.values())
    .sort((a, b2) => b2.clientes - a.clientes
      || a.nome.localeCompare(b2.nome, 'pt-BR'));
  // Servicos cadastrados em "Meus servicos" (campo "nome") que ainda
  // nao tem nenhum cliente: so o nome do tipo, sem custo/venda.
  const cadastradosSemCliente = [];
  if (servicos) {
    const vistos = new Set();
    for (const servico of servicos) {
      if (!servico || typeof servico !== 'object') continue;
      const nome = nomeTipoServico(servico.nome);
      const chave = nome.toLocaleLowerCase('pt-BR');
      if (nome === 'sem tipo' || porTipo.has(chave) || vistos.has(chave)) continue;
      vistos.add(chave);
      cadastradosSemCliente.push(nome);
    }
    cadastradosSemCliente.sort((a, b2) => a.localeCompare(b2, 'pt-BR'));
  }
  return {
    clientes: clientes.length,
    servicos: servicos ? servicos.length : null,
    tipos,
    cadastrados_sem_cliente: cadastradosSemCliente,
    atualizado_em: b.atualizado_em || null,
  };
}
function formatarDataHora(ms) {
  if (!ms) return '-';
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  return formatarData(ms) + ' ' + hh + ':' + mi;
}

// Contas novas por semana, ultimas 8 semanas (semana de segunda a
// domingo; a atual e parcial). Contas sem data de cadastro ficam de
// fora e sao contadas em sem_data para a nota no painel.
function graficoCrescimento() {
  const agora = new Date();
  const segunda = new Date(agora.getFullYear(), agora.getMonth(), agora.getDate());
  const diaSemana = (segunda.getDay() + 6) % 7; // 0 = segunda
  segunda.setDate(segunda.getDate() - diaSemana);
  const semanas = [];
  for (let i = 7; i >= 0; i--) {
    const ini = new Date(segunda);
    ini.setDate(ini.getDate() - i * 7);
    semanas.push({
      inicio: ini.getTime(), fim: ini.getTime() + 7 * DIA_MS, contas: 0,
    });
  }
  let semData = 0;
  for (const email of Object.keys(db.contas)) {
    const criado = db.contas[email].criado_em;
    if (!criado) { semData++; continue; }
    for (const sem of semanas) {
      if (criado >= sem.inicio && criado < sem.fim) { sem.contas++; break; }
    }
  }
  return { semanas, sem_data: semData };
}

function dadosAdmin() {
  const agora = Date.now();
  const contas = Object.keys(db.contas).map((email) => {
    const conta = db.contas[email];
    const expira = conta.expira_em || 0;
    const situacao = conta.bloqueada ? 'bloqueado'
      : (expira > agora ? (conta.pagou ? 'ativo' : 'teste') : 'vencido');
    const backup = resumoBackup(conta);
    return {
      email: conta.email || email,
      situacao,
      bloqueada: !!conta.bloqueada,
      dias_restantes: diasRestantesDe(expira, agora),
      horas_restantes: horasRestantesDe(expira, agora),
      expira_em: expira || null,
      criado_em: conta.criado_em || null,
      // Contagens e tipos de servico do backup na nuvem (null = sem
      // backup ainda). So nome do tipo + contagem, nada dos clientes.
      clientes_backup: backup ? backup.clientes : null,
      servicos_backup: backup ? backup.servicos : null,
      tipos_servicos: backup ? backup.tipos : [],
      servicos_sem_cliente: backup ? backup.cadastrados_sem_cliente : [],
      backup_em: backup ? backup.atualizado_em : null,
      // WhatsApp automatico (v5.9 teste): so conectado sim/nao,
      // nunca sessao, numero nem conversa no painel.
      whatsapp_conectado: !!conta.whatsapp_conectado,
      plano: planoPorId(conta.plano_id || 'base'),
      plano_definido: !!conta.plano_id,
      grandfather: !!conta.pagou && !conta.plano_id,
      // Localizacao aproximada pela internet (cidade/UF/pais + visto
      // em); null enquanto a conta nao abrir o aplicativo de novo.
      localizacao: (conta.localizacao && conta.localizacao.cidade)
        ? {
          cidade: conta.localizacao.cidade,
          uf: conta.localizacao.uf || '',
          pais: conta.localizacao.pais || '',
          visto_em: conta.localizacao.visto_em || null,
        } : null,
    };
  }).sort((a, b) => (a.expira_em || 0) - (b.expira_em || 0));
  const totais = {
    contas: contas.length,
    teste: contas.filter((c) => c.situacao === 'teste').length,
    ativos: contas.filter((c) => c.situacao === 'ativo').length,
    vencidos: contas.filter((c) => c.situacao === 'vencido').length,
    bloqueadas: contas.filter((c) => c.situacao === 'bloqueado').length,
    // Soma dos clientes de todos os compradores, so das contas que ja
    // tem backup na nuvem (quem nao tem fica fora da soma).
    clientes_compradores: contas.reduce(
      (acc, c) => acc + (c.clientes_backup || 0), 0),
    contas_com_backup: contas.filter((c) => c.clientes_backup !== null).length,
  };
  // Historico de pagamentos (v3.7): mais recentes primeiro, exibicao
  // limitada; totais do mes atual e do mes anterior pelo relogio do
  // servidor.
  const historico = (db.historico_pagamentos || []).slice()
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0));
  const hoje = new Date();
  const somaMes = (ano, mes) => Math.round(historico
    .filter((h) => {
      const d = new Date(h.timestamp || h.data);
      return d.getFullYear() === ano && d.getMonth() === mes;
    })
    .reduce((acc, h) => acc + (parseFloat(h.valor) || 0), 0) * 100) / 100;
  const mesAnterior = new Date(hoje.getFullYear(), hoje.getMonth() - 1, 1);
  const cupons = Object.keys(db.cupons).map((codigo) => {
    const c = db.cupons[codigo];
    return {
      codigo: c.codigo || codigo, tipo: c.tipo, valor: c.valor,
      validade: c.validade || null, validade_data: c.validade_data || null,
      limite_usos: c.limite_usos || null, ativo: !!c.ativo,
      usos_feitos: Array.isArray(c.usos) ? c.usos.length : 0,
      criado_em: c.criado_em || null,
    };
  }).sort((a, b) => (b.criado_em || 0) - (a.criado_em || 0));
  // Compradores por cidade (localizacao aproximada), top 8.
  const porCidade = {};
  for (const c of contas) {
    if (!c.localizacao) continue;
    const chave = c.localizacao.cidade
      + (c.localizacao.uf ? ' - ' + c.localizacao.uf : '');
    porCidade[chave] = (porCidade[chave] || 0) + 1;
  }
  const cidadesCompradores = Object.keys(porCidade)
    .map((nome) => ({ nome, contas: porCidade[nome] }))
    .sort((a, b) => b.contas - a.contas || a.nome.localeCompare(b.nome))
    .slice(0, 8);
  // Tipos de servicos somando os clientes de todos os compradores
  // (so nome do tipo + contagem), top 12.
  const porTipoGeral = new Map();
  for (const c of contas) {
    for (const tipo of c.tipos_servicos || []) {
      const chave = tipo.nome.toLocaleLowerCase('pt-BR');
      const atual = porTipoGeral.get(chave)
        || { nome: tipo.nome, clientes: 0 };
      atual.clientes += tipo.clientes;
      porTipoGeral.set(chave, atual);
    }
  }
  const tiposServicosGeral = Array.from(porTipoGeral.values())
    .sort((a, b) => b.clientes - a.clientes
      || a.nome.localeCompare(b.nome, 'pt-BR'))
    .slice(0, 12);
  const avisoCfg = db.aviso_compradores || {};
  return {
    totais,
    preco: precoAtual(),
    planos: planosAtual(),
    dias_plano: diasPlano(),
    dias_teste: diasTeste(),
    versao_app: versaoAppAtual(),
    versao_codigo_app: versaoCodigoAppAtual(),
    link_download_app: linkDownloadAppAtual(),
    // Estimativa pelos prazos: soma do preco do plano de cada conta
    // ativa paga (sem plano gravado = Base), nao extrato.
    receita_estimada_mes: Math.round(contas
      .filter((c) => c.situacao === 'ativo')
      .reduce((acc, c) => acc + c.plano.preco, 0) * 100) / 100,
    contas,
    historico: historico.slice(0, 100),
    historico_total: historico.length,
    recebido_mes_atual: somaMes(hoje.getFullYear(), hoje.getMonth()),
    recebido_mes_anterior: somaMes(mesAnterior.getFullYear(), mesAnterior.getMonth()),
    cupons,
    aviso_compradores: {
      texto: avisoCfg.texto || '', ativo: !!avisoCfg.ativo,
      validade: avisoCfg.validade || null,
      validade_texto: avisoCfg.validade_texto || '',
      atualizado_em: avisoCfg.atualizado_em || null,
      exibido_agora: !!avisoAtual(),
    },
    notificacoes_dono_ativo: notificacoesDonoAtivas(),
    grafico: graficoCrescimento(),
    cidades_compradores: cidadesCompradores,
    tipos_servicos_geral: tiposServicosGeral,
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
  + 'table{width:100%;min-width:920px;border-collapse:collapse;font-size:14px}'
  + 'th,td{text-align:left;padding:9px 6px;border-bottom:1px solid #3a2a34;'
  + 'vertical-align:top}'
  + 'td.email{word-break:break-all;min-width:180px}'
  + '.nowrap{white-space:nowrap}'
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
  + '.selo.bloqueado{background:#3b0764;color:#d8b4fe}'
  + '.acoes{display:flex;flex-wrap:wrap;gap:6px;align-items:center;min-width:360px}'
  + '.editar-dias{width:100%;font-weight:bold;font-size:14px;margin:2px 0}'
  + '.acoes form{display:inline-flex;gap:4px;align-items:center;margin:0}'
  + 'button.mini{font-size:13px;padding:6px 10px}'
  + 'button.perigo{background:#8a2447}'
  + 'button.menos{background:#6b4a1f}'
  + '.acoes input[type=number]{width:64px;padding:6px;font-size:14px}'
  + '.acoes form.form-salvar-dias{flex-wrap:wrap}'
  + 'button.salvar-dias{font-size:15px;font-weight:bold;padding:8px 16px}'
  + 'textarea{width:100%;box-sizing:border-box;font-size:16px;padding:10px;'
  + 'border-radius:10px;border:1px solid #4a2b3d;background:#241a21;color:#fff;'
  + 'font-family:Arial,sans-serif}'
  + '.plano label.check{flex-direction:row;align-items:center;gap:8px;'
  + 'font-size:15px;color:#f5eef2}'
  + '.plano input[type=checkbox]{width:20px;height:20px}'
  + '.grafico{display:flex;align-items:flex-end;gap:8px;height:150px;'
  + 'margin-top:12px}'
  + '.grafico .col{flex:1;display:flex;flex-direction:column;'
  + 'align-items:center;justify-content:flex-end;height:100%}'
  + '.grafico .barra{width:100%;max-width:44px;background:#ff4da6;'
  + 'border-radius:6px 6px 0 0;min-height:2px}'
  + '.grafico .valor{font-weight:bold;font-size:14px;margin-bottom:4px}'
  + '.grafico .rotulo{font-size:11px;color:#c9b8c4;margin-top:4px;'
  + 'text-align:center}'
  + '.pequeno{font-size:12px;color:#c9b8c4}'
  + '.layout{display:flex;gap:18px;align-items:flex-start;max-width:1280px;margin:0 auto}'
  + '.lateral{position:sticky;top:16px;width:232px;flex:0 0 232px;'
  + 'background:#1d1319;border:1px solid #4a2b3d;border-radius:14px;padding:14px 10px}'
  + '.lateral .marca{font-size:19px;font-weight:bold;color:#ff4da6;padding:2px 10px 0}'
  + '.lateral .marca-sub{font-size:12px;color:#c9b8c4;padding:2px 10px 12px;'
  + 'border-bottom:1px solid #3a2a34;margin-bottom:10px}'
  + '.menu{display:flex;flex-direction:column;gap:4px}'
  + '.menu a{display:flex;justify-content:space-between;align-items:center;gap:8px;'
  + 'color:#f5eef2;text-decoration:none;font-size:15px;padding:11px 10px;'
  + 'border-radius:10px}'
  + '.menu a:hover{background:#2c1e27}'
  + '.menu a.ativa{background:#ff4da6;color:#fff;font-weight:bold}'
  + '.menu .cont{background:#3a2a34;color:#f5eef2;border-radius:999px;'
  + 'font-size:12px;padding:1px 8px;font-weight:bold}'
  + '.menu a.ativa .cont{background:rgba(255,255,255,.25)}'
  + '.lateral .sair{margin-top:12px;border-top:1px solid #3a2a34;padding-top:12px}'
  + '.lateral .sair button{width:100%}'
  + '.conteudo{flex:1;min-width:0}'
  + '.barra-topo,.fundo-menu,.borda-menu{display:none}'
  + '.secao{display:none}'
  + '.secao.ativa{display:block}'
  + '.secao>h2:first-child{margin-top:2px}'
  + '.tabela-rola{overflow-x:auto}'
  // Celular (em pe ou deitado): menu ESCONDIDO do lado esquerdo,
  // so aparece puxando da borda ou tocando no botao de menu (drawer,
  // igual ao aplicativo). Conteudo ocupa a tela toda.
  + '@media (max-width:760px){'
  + 'body{padding:8px}'
  + '.layout{display:block}'
  + '.barra-topo{display:flex;align-items:center;gap:10px;'
  + 'margin:2px 0 12px}'
  + '.botao-menu{background:#1d1319;border:1px solid #4a2b3d;color:#fff;'
  + 'font-size:20px;line-height:1;padding:9px 13px;border-radius:10px;'
  + 'cursor:pointer}'
  + '.barra-topo .titulo{font-size:17px;font-weight:bold;color:#ff4da6}'
  + '.borda-menu{display:block;position:fixed;left:0;top:0;bottom:0;'
  + 'width:26px;z-index:55;touch-action:pan-y}'
  + '.fundo-menu{display:block;position:fixed;inset:0;z-index:58;'
  + 'background:rgba(0,0,0,.55);opacity:0;pointer-events:none;'
  + 'transition:opacity .25s}'
  + 'body.menu-aberto .fundo-menu{opacity:1;pointer-events:auto}'
  + '.lateral{position:fixed;left:0;top:0;bottom:0;z-index:60;'
  + 'width:min(78vw,300px);box-sizing:border-box;overflow-y:auto;'
  + '-webkit-overflow-scrolling:touch;touch-action:pan-y;'
  + 'border-radius:0 14px 14px 0;border-left:0;'
  + 'box-shadow:6px 0 24px rgba(0,0,0,.5);padding:16px 12px;'
  + 'transform:translateX(-105%);visibility:hidden;'
  + 'transition:transform .25s ease,visibility 0s .25s}'
  + 'body.menu-aberto .lateral,body.menu-arrastando .lateral{'
  + 'visibility:visible;transition:transform .25s ease,visibility 0s 0s}'
  + 'body.menu-aberto .lateral{transform:translateX(0)}'
  + 'body.menu-arrastando .lateral{transition:none}'
  + 'body.menu-arrastando .fundo-menu{transition:none}'
  + '.lateral .marca{font-size:19px;padding:2px 10px 0}'
  + '.lateral .marca-sub{font-size:12px;padding:2px 10px 12px;'
  + 'margin-bottom:10px}'
  + '.menu{flex-direction:column}'
  + '.menu a{white-space:normal;font-size:15px;padding:12px 10px}'
  + '.menu a>span:first-child{min-width:0;overflow-wrap:break-word}'
  + '.lateral .sair{margin-top:12px;padding-top:12px}'
  + '.lateral .sair button{width:100%}'
  + '.conteudo{min-width:0}'
  + '.cartoes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));'
  + 'gap:8px}'
  + '.cartao{min-width:0;box-sizing:border-box;padding:10px}'
  + '.cartao .n{font-size:21px;overflow-wrap:anywhere}'
  + '.cartao .r{font-size:12px;line-height:1.35}'
  + '.plano{box-sizing:border-box;padding:12px}'
  + '.plano form{flex-direction:column;align-items:stretch}'
  + '.plano label{width:100%;min-width:0!important;box-sizing:border-box}'
  + '.plano input,.plano select{width:100%;box-sizing:border-box}'
  + '.plano input[type=checkbox]{width:20px;flex:0 0 auto}'
  + '.plano button{width:100%}'
  + 'form.busca{flex-direction:column;align-items:stretch}'
  + 'form.busca input[type=search]{min-width:0;width:100%;box-sizing:border-box}'
  + 'form.busca select,form.busca button,form.busca a.botao{width:100%;'
  + 'box-sizing:border-box;text-align:center}'
  + '.grafico{gap:4px}'
  + '.grafico .rotulo{font-size:10px}'
  + '.tabela-rola{max-width:100%}'
  + 'table{min-width:620px}'
  + 'table.tabela-contas{min-width:0}'
  + 'table.tabela-contas thead{display:none}'
  + 'table.tabela-contas,table.tabela-contas tbody,'
  + 'table.tabela-contas tr,table.tabela-contas td{display:block;width:100%;'
  + 'box-sizing:border-box}'
  + 'table.tabela-contas tr{background:#1d1319;border:1px solid #4a2b3d;'
  + 'border-radius:12px;padding:10px 12px;margin-bottom:12px}'
  + 'table.tabela-contas td{border-bottom:0;padding:6px 0}'
  + 'table.tabela-contas td::before{content:attr(data-label);display:block;'
  + 'font-size:11px;text-transform:uppercase;color:#c9b8c4;margin-bottom:3px}'
  + 'table.tabela-contas td.email{font-weight:bold;font-size:15px;min-width:0}'
  + '.acoes{min-width:0}'
  + '.acoes form.form-salvar-dias{display:grid;width:100%;'
  + 'grid-template-columns:1fr 96px;gap:8px}'
  + '.acoes input[type=number]{width:100%;box-sizing:border-box;'
  + 'font-size:16px;padding:10px}'
  + 'button.salvar-dias{width:100%;padding:10px 8px}'
  + '}'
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

function paginaLoginAdmin(mensagemErro, mensagemOk) {
  return paginaAdmin('Painel do dono — D2STREAMING Clientes',
    '<div class="login"><h1>🔐 Painel do dono</h1>'
    + '<p class="sub">D2STREAMING Clientes — quantos assinantes você tem</p>'
    + (mensagemErro ? '<div class="erro">' + escaparHtml(mensagemErro) + '</div>' : '')
    + (mensagemOk ? '<div class="aviso">' + escaparHtml(mensagemOk) + '</div>' : '')
    + '<form method="POST" action="/admin/login">'
    + '<input type="password" name="senha" placeholder="Senha do painel" '
    + 'autocomplete="current-password" autofocus required>'
    + '<button type="submit">Entrar</button></form>'
    + '<p class="rodape" style="text-align:center">'
    + '<a href="/admin/recuperar">Esqueci minha senha</a></p>'
    + '<p class="rodape">Só o dono entra aqui. '
    + (senhaAdminGuardada()
      ? 'A senha é a que você definiu na recuperação de senha.'
      : 'A senha é a que você colocou na variável ADMIN_SENHA no Render.')
    + '</p></div>');
}

function paginaRecuperarAdmin(mensagemErro, mensagemOk) {
  const destino = emailDonoDestino();
  return paginaAdmin('Recuperar senha — Painel do dono',
    '<div class="login"><h1>🔑 Recuperar senha</h1>'
    + '<p class="sub">Painel do dono — D2STREAMING Clientes</p>'
    + (mensagemErro ? '<div class="erro">' + escaparHtml(mensagemErro) + '</div>' : '')
    + (mensagemOk ? '<div class="aviso">' + escaparHtml(mensagemOk) + '</div>' : '')
    + '<p class="rodape" style="margin-top:0"><b>Passo 1:</b> peça o código. '
    + 'Ele vai pro seu e-mail'
    + (destino ? ' (<b>' + escaparHtml(mascararEmail(destino)) + '</b>)' : '')
    + ' e vale por 10 minutos. Confira também a caixa de spam.</p>'
    + '<form method="POST" action="/admin/recuperar/enviar">'
    + '<button type="submit">📧 Enviar código pro meu e-mail</button></form>'
    + '<p class="rodape"><b>Passo 2:</b> digite o código que chegou e a '
    + 'nova senha do painel (pelo menos 8 caracteres).</p>'
    + '<form method="POST" action="/admin/recuperar/redefinir">'
    + '<input type="text" name="codigo" placeholder="Código de 6 números" '
    + 'inputmode="numeric" autocomplete="one-time-code" maxlength="6" required>'
    + '<input type="password" name="nova_senha" placeholder="Nova senha" '
    + 'autocomplete="new-password" required>'
    + '<input type="password" name="confirmar_senha" '
    + 'placeholder="Repita a nova senha" autocomplete="new-password" required>'
    + '<button type="submit">💾 Salvar nova senha</button></form>'
    + '<p class="rodape" style="text-align:center">'
    + '<a href="/admin">← Voltar pra tela de entrada</a></p></div>');
}

function paginaPainelAdmin(url, aviso) {
  aviso = aviso || {};
  const dados = dadosAdmin();
  const q = String(url.searchParams.get('q') || '').trim().toLowerCase();
  const situacao = String(url.searchParams.get('situacao') || '').trim();
  const lista = dados.contas.filter((c) =>
    (!q || c.email.toLowerCase().includes(q))
    && (!situacao || c.situacao === situacao));
  const rotulo = {
    ativo: '✅ Ativo pago', teste: '🎁 Teste grátis',
    vencido: '⛔ Vencido', bloqueado: '🚫 Bloqueada',
  };
  // Acoes por conta (v3.7): aumentar/diminuir dias e bloquear. O
  // confirmar mostra e-mail, dias atuais e como fica (data-atual /
  // data-expira alimentam o script no fim da pagina).
  const acoesConta = (c) => {
    const emailOculto = '<input type="hidden" name="email" value="'
      + escaparHtml(c.email) + '">';
    const dadosConfirmar = ' data-email="' + escaparHtml(c.email) + '"'
      + ' data-atual="' + c.dias_restantes + '"'
      + ' data-expira="' + (c.expira_em || 0) + '"';
    // So o campo da quantidade (ja preenchido com os dias restantes)
    // + Salvar: o numero digitado vira o total de dias restantes.
    return '<div class="acoes"><div class="editar-dias">✏️ Editar dias</div>'
      + '<form method="POST" action="/admin/conta/dias" '
      + 'class="form-dias form-salvar-dias"' + dadosConfirmar + '>'
      + emailOculto
      + '<input type="hidden" name="acao" value="definir">'
      + '<input type="number" name="dias" min="0" max="3650" '
      + 'inputmode="numeric" value="'
      + Math.max(0, c.dias_restantes || 0) + '" '
      + 'required aria-label="Quantidade de dias restantes">'
      + '<button class="salvar-dias" type="submit">💾 Salvar</button>'
      + '</form>'
      + (c.bloqueada
        ? '<form method="POST" action="/admin/conta/bloquear" '
          + 'onsubmit="return confirm(\'Desbloquear esta conta? '
          + 'Ela volta com o prazo que tinha.\')">' + emailOculto
          + '<input type="hidden" name="acao" value="desbloquear">'
          + '<button class="mini" type="submit">🔓 Desbloquear</button></form>'
        : '<form method="POST" action="/admin/conta/bloquear" '
          + 'onsubmit="return confirm(\'Bloquear esta conta? A pessoa perde '
          + 'o acesso na hora e nao consegue pagar ate voce desbloquear.\')">'
          + emailOculto
          + '<input type="hidden" name="acao" value="bloquear">'
          + '<button class="mini perigo" type="submit">🚫 Bloquear</button></form>')
      + '</div>';
  };
  const celulaClientes = (c) => {
    if (c.clientes_backup === null) {
      return '<span class="pequeno">sem backup na nuvem ainda</span>';
    }
    const tipos = c.tipos_servicos || [];
    const tiposVisiveis = tipos.slice(0, 12);
    const linhaTipos = tipos.length
      ? '<div>🛠️ Serviços: ' + tiposVisiveis.map((tipo) =>
          '<b>' + escaparHtml(tipo.nome) + '</b> (' + tipo.clientes
          + (tipo.clientes === 1 ? ' cliente' : ' clientes') + ')')
          .join(' • ')
        + (tipos.length > tiposVisiveis.length
          ? ' • +' + (tipos.length - tiposVisiveis.length) + ' tipo(s)'
          : '')
        + '</div>'
      : '';
    const semCliente = c.servicos_sem_cliente || [];
    const linhaSemCliente = semCliente.length
      ? '<div class="pequeno">cadastrados sem cliente: '
        + semCliente.slice(0, 12).map(escaparHtml).join(', ')
        + (semCliente.length > 12
          ? ' +' + (semCliente.length - 12) + ' outro(s)' : '')
        + '</div>'
      : '';
    return '👥 <b>' + c.clientes_backup + '</b> cliente(s)'
      + (c.servicos_backup !== null
        ? ' • 🛠️ ' + c.servicos_backup + ' serviço(s)' : '')
      + linhaTipos + linhaSemCliente
      + (c.backup_em
        ? '<div class="pequeno">backup de ' + formatarDataHora(c.backup_em)
          + ' — atualiza quando o comprador adiciona cliente no '
          + 'aplicativo dele</div>'
        : '');
  };
  const celulaLocalizacao = (c) => {
    if (!c.localizacao) {
      return '<span class="pequeno">📍 localização ainda não vista</span>';
    }
    const visto = c.localizacao.visto_em
      ? formatarDataHora(c.localizacao.visto_em) : '';
    return '📍 ' + escaparHtml(c.localizacao.cidade)
      + (c.localizacao.uf ? ' - ' + escaparHtml(c.localizacao.uf) : '')
      + (visto
        ? '<div class="pequeno">visto em ' + visto.slice(0, 5)
          + ' ' + visto.slice(11) + '</div>' : '');
  };
  const linhas = lista.map((c) => '<tr><td class="email" data-label="E-mail">'
    + escaparHtml(c.email) + '</td>'
    + '<td data-label="Situação"><span class="selo ' + c.situacao + '">'
    + rotulo[c.situacao] + '</span></td>'
    + '<td class="nowrap" data-label="Restam">'
    + (c.situacao === 'vencido' ? '-' : c.dias_restantes + ' dia(s)') + '</td>'
    + '<td class="nowrap" data-label="Vence em">' + formatarData(c.expira_em) + '</td>'
    + '<td data-label="Plano">📋 <b>' + escaparHtml(c.plano.nome) + '</b> '
    + formatarReais(c.plano.preco) + '/mês<br><span class="pequeno">até '
    + c.plano.limite + ' cadastros'
    + (c.grandfather ? ' • conta antiga, limite só após renovar escolhendo plano'
      : (c.plano_definido ? '' : ' • ainda não escolheu (teste/sem pagamento)'))
    + '</span></td>'
    + '<td data-label="Clientes do comprador">' + celulaClientes(c) + '</td>'
    + '<td data-label="Localização">' + celulaLocalizacao(c) + '</td>'
    + '<td class="nowrap" data-label="Cadastro">' + formatarData(c.criado_em) + '</td>'
    + '<td data-label="Ações">' + acoesConta(c) + '</td></tr>').join('');
  const opcao = (valor, texto) => '<option value="' + valor + '"'
    + (situacao === valor ? ' selected' : '') + '>' + texto + '</option>';

  // Grafico de crescimento: barras HTML/CSS, ultimas 8 semanas.
  const maxGrafico = Math.max(1, ...dados.grafico.semanas.map((sem) => sem.contas));
  const barras = dados.grafico.semanas.map((sem) => {
    const altura = Math.round(sem.contas / maxGrafico * 100);
    const d = new Date(sem.inicio);
    const rot = String(d.getDate()).padStart(2, '0') + '/'
      + String(d.getMonth() + 1).padStart(2, '0');
    return '<div class="col"><div class="valor">' + sem.contas + '</div>'
      + '<div class="barra" style="height:' + altura + '%"></div>'
      + '<div class="rotulo">sem. ' + rot + '</div></div>';
  }).join('');

  // Historico de pagamentos (mais recentes primeiro).
  const linhasHistorico = dados.historico.map((h) => '<tr>'
    + '<td>' + formatarDataHora(h.timestamp) + '</td>'
    + '<td>' + escaparHtml(h.email || ('aparelho ' + (h.referencia || '-'))) + '</td>'
    + '<td>' + formatarReais(parseFloat(h.valor) || 0) + '</td>'
    + '<td>' + (h.dias || '-') + ' dia(s)</td>'
    + '<td>' + (h.cupom ? escaparHtml(h.cupom) : '-') + '</td>'
    + '<td class="pequeno">' + escaparHtml(h.payment_id) + '</td></tr>').join('');

  // Cupons.
  const linhasCupons = dados.cupons.map((c) => {
    const desconto = c.tipo === 'percentual'
      ? (String(c.valor).replace('.', ',') + '% de desconto')
      : (formatarReais(parseFloat(c.valor) || 0) + ' de desconto');
    const codigoOculto = '<input type="hidden" name="codigo" value="'
      + escaparHtml(c.codigo) + '">';
    return '<tr><td><b>' + escaparHtml(c.codigo) + '</b></td>'
      + '<td>' + desconto + '</td>'
      + '<td>' + (c.validade_data
        ? formatarData(c.validade) : 'sem validade') + '</td>'
      + '<td>' + c.usos_feitos + (c.limite_usos ? ' / ' + c.limite_usos : '')
      + ' uso(s)</td>'
      + '<td><span class="selo ' + (c.ativo ? 'ativo' : 'vencido') + '">'
      + (c.ativo ? '✅ Ativo' : '⛔ Inativo') + '</span></td>'
      + '<td><div class="acoes">'
      + '<form method="POST" action="/admin/cupom/alternar">' + codigoOculto
      + '<button class="mini sec" type="submit">'
      + (c.ativo ? 'Desativar' : 'Ativar') + '</button></form>'
      + '<form method="POST" action="/admin/cupom/excluir" '
      + 'onsubmit="return confirm(\'Excluir este cupom de vez? '
      + 'Quem ja usou nao perde os dias.\')">' + codigoOculto
      + '<button class="mini perigo" type="submit">Excluir</button></form>'
      + '</div></td></tr>';
  }).join('');

  const avisoCfg = dados.aviso_compradores;

  // Menu lateral (pedido do Daniel): cada opcao mostra so a sua secao.
  // A secao aberta vem de ?secao= (ou da acao que acabou de salvar);
  // busca/filtro de contas abre direto em Contas.
  const SECOES = [
    ['visao', '📊 Visão geral'],
    ['contas', '👥 Contas'],
    ['plano', '📋 Planos'],
    ['pagamentos', '🧾 Pagamentos'],
    ['cupons', '🏷️ Cupons'],
    ['aviso', '📣 Aviso pros compradores'],
    ['atualizacao', '🔄 Atualização do aplicativo'],
    ['config', '⚙️ Configurações'],
  ];
  let secaoAtual = String(aviso.secao || url.searchParams.get('secao') || '');
  if (q || situacao) secaoAtual = 'contas';
  if (!SECOES.some(([id]) => id === secaoAtual)) secaoAtual = 'visao';
  const contagemMenu = {
    contas: dados.totais.contas,
    cupons: dados.cupons.length,
  };
  const menu = SECOES.map(([id, rotulo]) =>
    '<a href="/admin?secao=' + id + '" data-secao="' + id + '"'
    + (id === secaoAtual ? ' class="ativa"' : '') + '><span>' + rotulo
    + '</span>' + (contagemMenu[id] != null
      ? '<span class="cont">' + contagemMenu[id] + '</span>' : '')
    + '</a>').join('');
  const secao = (id, corpo) => '<section class="secao'
    + (id === secaoAtual ? ' ativa' : '') + '" id="secao-' + id + '">'
    + corpo + '</section>';

  const secVisao =
    '<h2 style="font-size:20px;margin:0 0 12px">📊 Visão geral</h2>'
    + '<div class="cartoes">'
    + '<div class="cartao"><div class="n">' + dados.totais.contas + '</div>'
    + '<div class="r">contas cadastradas</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.ativos + '</div>'
    + '<div class="r">✅ assinantes ativos pagos</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.teste + '</div>'
    + '<div class="r">🎁 em teste grátis</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.vencidos + '</div>'
    + '<div class="r">⛔ vencidos</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.bloqueadas + '</div>'
    + '<div class="r">🚫 contas bloqueadas</div></div>'
    + '<div class="cartao"><div class="n">' + formatarReais(dados.receita_estimada_mes) + '</div>'
    + '<div class="r">receita estimada/mês (soma dos planos dos '
    + dados.totais.ativos + ' ativos)</div></div>'
    + '<div class="cartao"><div class="n">' + formatarReais(dados.recebido_mes_atual) + '</div>'
    + '<div class="r">💰 recebido neste mês (Pix aprovados)</div></div>'
    + '<div class="cartao"><div class="n">' + formatarReais(dados.recebido_mes_anterior) + '</div>'
    + '<div class="r">💰 recebido no mês anterior</div></div>'
    + '<div class="cartao"><div class="n">' + dados.totais.clientes_compradores + '</div>'
    + '<div class="r">👥 clientes de todos os compradores (soma dos '
    + 'backups na nuvem, ' + dados.totais.contas_com_backup + ' de '
    + dados.totais.contas + ' conta(s) com backup)</div></div>'
    + '</div>'
    + '<div class="plano"><h2>📍 Compradores por cidade</h2>'
    + (dados.cidades_compradores.length
      ? '<p class="sub" style="margin:0">'
        + dados.cidades_compradores.map((cidade) =>
          '📍 <b>' + escaparHtml(cidade.nome) + '</b> — ' + cidade.contas
          + ' conta(s)').join('<br>')
        + '</p>'
      : '<p class="sub" style="margin:0">Ainda sem localização: ela '
        + 'aparece quando cada comprador abrir o aplicativo de novo.</p>')
    + '<p class="sub" style="margin:8px 0 0">Localização aproximada '
    + 'pela internet, sem GPS — pode mostrar uma cidade vizinha.</p></div>'
    + '<div class="plano"><h2>🛠️ Tipos de serviços dos compradores</h2>'
    + (dados.tipos_servicos_geral.length
      ? '<p class="sub" style="margin:0">'
        + dados.tipos_servicos_geral.map((tipo) =>
          '🛠️ <b>' + escaparHtml(tipo.nome) + '</b> — ' + tipo.clientes
          + (tipo.clientes === 1 ? ' cliente' : ' clientes')).join('<br>')
        + '</p>'
      : '<p class="sub" style="margin:0">Ainda sem tipos de serviços: '
        + 'eles aparecem quando cada comprador adicionar clientes no '
        + 'aplicativo dele.</p>')
    + '<p class="sub" style="margin:8px 0 0">Só o nome do tipo e a '
    + 'quantidade de clientes, somando todas as contas. Atualiza '
    + 'quando o comprador adiciona cliente no aplicativo dele.</p></div>'
    + '<div class="aviso">💡 A receita é uma <b>estimativa</b> pelos prazos '
    + '(assinantes ativos × preço), não é o extrato do Mercado Pago.</div>'
    + '<div class="plano"><h2>📈 Crescimento — contas novas por semana</h2>'
    + '<p class="sub" style="margin:0">Últimas 8 semanas (a atual ainda '
    + 'está correndo), pela data de cadastro.'
    + (dados.grafico.sem_data
      ? ' ' + dados.grafico.sem_data + ' conta(s) sem data de cadastro '
        + 'ficaram fora do gráfico.'
      : '')
    + '</p><div class="grafico">' + barras + '</div></div>';

  const secContas =
    '<h2 style="font-size:20px;margin:0 0 8px">👥 Contas</h2>'
    + '<p class="sub" style="margin:0 0 10px">👥 A coluna de clientes '
    + 'mostra quantos clientes cada comprador tem e os tipos de '
    + 'serviços que ele adicionou, pela cópia que o aplicativo dele '
    + 'guarda na nuvem (só quantidade e nome do tipo, sem ver os dados '
    + 'dos clientes dele). Atualiza quando o comprador adiciona '
    + 'cliente no aplicativo dele. Pra mexer nos dias: digite a '
    + 'quantidade de dias '
    + 'restantes no campo da conta e toque em 💾 Salvar — o número '
    + 'digitado vira o total (0 vence na hora, sem apagar nada). '
    + '🚫 Bloquear corta o acesso e impede o pagamento até desbloquear; '
    + 'desbloquear volta com o prazo que tinha. 📍 A localização é '
    + 'aproximada pela internet do comprador (cidade/UF), sem GPS: '
    + 'pode mostrar uma cidade vizinha.</p>'
    + '<form class="busca" method="GET" action="/admin">'
    + '<input type="hidden" name="secao" value="contas">'
    + '<input type="search" name="q" placeholder="Buscar por e-mail" value="'
    + escaparHtml(url.searchParams.get('q') || '') + '">'
    + '<select name="situacao">'
    + opcao('', 'Todas as situações') + opcao('ativo', '✅ Ativos pagos')
    + opcao('teste', '🎁 Teste grátis') + opcao('vencido', '⛔ Vencidos')
    + opcao('bloqueado', '🚫 Bloqueadas')
    + '</select><button type="submit">Buscar</button>'
    + '<a class="botao sec" href="/admin?secao=contas">🔄 Atualizar</a></form>'
    + '<p class="sub">Mostrando ' + lista.length + ' de ' + dados.totais.contas
    + ' conta(s), ordenadas pelo vencimento (quem vence primeiro, no topo).</p>'
    + (lista.length
      ? '<div class="tabela-rola"><table class="tabela-contas"><thead><tr>'
        + '<th>E-mail</th><th>Situação</th>'
        + '<th>Restam</th><th>Vence em</th><th>Plano</th>'
    + '<th>Clientes do comprador</th>'
        + '<th>Localização</th>'
        + '<th>Cadastro</th><th>Ações</th></tr></thead><tbody>'
        + linhas + '</tbody></table></div>'
      : '<p>Nenhuma conta encontrada com esse filtro.</p>');

  const camposPlanos = dados.planos.map((pl, i) =>
    '<div style="border:1px solid #4a2b3d;border-radius:10px;padding:10px;'
    + 'margin-top:10px"><b>📋 Plano ' + (i + 1) + '</b>'
    + '<div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:8px">'
    + '<label>Nome<input type="text" name="plano' + i + '_nome" maxlength="30"'
    + ' required value="' + escaparHtml(pl.nome) + '"></label>'
    + '<label>Valor mensal (R$)<input type="text" name="plano' + i + '_preco"'
    + ' inputmode="decimal" required value="'
    + pl.preco.toFixed(2).replace('.', ',') + '"></label>'
    + '<label>Limite de cadastros<input type="number" name="plano' + i
    + '_limite" min="1" max="100000" required value="' + pl.limite
    + '"></label></div></div>').join('');
  const secPlano =
    '<div class="plano"><h2>📋 Planos</h2>'
    + '<p class="sub" style="margin:0">Planos que o comprador escolhe no '
    + 'aplicativo antes de pagar o Pix. Mudou aqui, vale na hora para os '
    + 'próximos Pix — quem já pagou não muda, e Pix já gerado no valor '
    + 'antigo continua valendo. Conta antiga paga, de antes dos planos, '
    + 'não é travada pelo limite até renovar escolhendo um plano. No '
    + 'teste grátis não há limite de cadastros.</p>'
    + '<form method="POST" action="/admin/preco" '
    + 'onsubmit="return confirm(\'Salvar os planos? Eles valem na hora '
    + 'para os próximos Pix.\')" style="display:block">'
    + camposPlanos
    + '<div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:12px;'
    + 'align-items:flex-end">'
    + '<label>Dias do plano<input type="number" name="dias_plano" '
    + 'min="1" max="366" required value="' + dados.dias_plano + '"></label>'
    + '<label>Dias de teste grátis<input type="number" name="dias_teste" '
    + 'min="0" max="90" required value="' + dados.dias_teste + '"></label>'
    + '<button type="submit">Salvar planos</button></div></form></div>';

  const secPagamentos =
    '<div class="plano"><h2>🧾 Histórico de pagamentos</h2>'
    + '<p class="sub" style="margin:0">Pix aprovados, mais recentes '
    + 'primeiro (mostrando ' + dados.historico.length + ' de '
    + dados.historico_total + '). Recebido neste mês: <b>'
    + formatarReais(dados.recebido_mes_atual) + '</b> · mês anterior: <b>'
    + formatarReais(dados.recebido_mes_anterior) + '</b>.</p>'
    + '<div class="aviso" style="margin:10px 0 0">ℹ️ O histórico começa a '
    + 'contar desta versão do servidor: pagamentos anteriores não aparecem aqui.</div>'
    + (dados.historico.length
      ? '<div class="tabela-rola"><table style="margin-top:10px"><tr>'
        + '<th>Data/hora</th><th>Conta</th><th>Valor</th><th>Dias</th>'
        + '<th>Cupom</th><th>Pagamento</th></tr>'
        + linhasHistorico + '</table></div>'
      : '<p class="sub" style="margin:10px 0 0">Nenhum pagamento registrado ainda.</p>')
    + '</div>';

  const secCupons =
    '<div class="plano"><h2>🏷️ Cupons de desconto</h2>'
    + '<p class="sub" style="margin:0">O comprador digita o código na hora '
    + 'de pagar e o Pix já sai com desconto (mínimo R$ 1,00). Cada conta '
    + 'usa o mesmo cupom uma vez só; o uso conta quando o pagamento é '
    + 'aprovado.</p>'
    + '<form method="POST" action="/admin/cupom/criar">'
    + '<label>Código<input type="text" name="codigo" required maxlength="30" '
    + 'placeholder="Ex.: NATAL10" style="text-transform:uppercase"></label>'
    + '<label>Tipo<select name="tipo">'
    + '<option value="percentual">% de desconto</option>'
    + '<option value="fixo">R$ de desconto</option></select></label>'
    + '<label>Valor<input type="text" name="valor" inputmode="decimal" '
    + 'required placeholder="Ex.: 10 ou 5,00"></label>'
    + '<label>Validade (opcional)<input type="date" name="validade"></label>'
    + '<label>Limite de usos (opcional)<input type="number" name="limite_usos" '
    + 'min="1" placeholder="sem limite"></label>'
    + '<button type="submit">Criar cupom</button></form>'
    + (dados.cupons.length
      ? '<div class="tabela-rola"><table style="margin-top:12px"><tr>'
        + '<th>Código</th><th>Desconto</th><th>Validade</th><th>Usos</th>'
        + '<th>Situação</th><th>Ações</th></tr>'
        + linhasCupons + '</table></div>'
      : '<p class="sub" style="margin:10px 0 0">Nenhum cupom criado ainda.</p>')
    + '</div>';

  const secAviso =
    '<div class="plano"><h2>📣 Aviso pros compradores</h2>'
    + '<p class="sub" style="margin:0">Texto que aparece no aplicativo de '
    + 'quem assina (ex.: promoção, manutenção, recado). '
    + (avisoCfg.exibido_agora
      ? 'Agora está <b>aparecendo</b> no app.'
      : 'Agora <b>não</b> está aparecendo (desligado, vazio ou vencido).')
    + ' Salvou texto novo, o app mostra de novo.</p>'
    + '<form method="POST" action="/admin/aviso" style="flex-direction:column;'
    + 'align-items:stretch">'
    + '<textarea name="texto" rows="3" maxlength="500" '
    + 'placeholder="Ex.: Promoção de Natal: use o cupom NATAL10 e ganhe 10% de desconto!">'
    + escaparHtml(avisoCfg.texto) + '</textarea>'
    + '<div style="display:flex;flex-wrap:wrap;gap:14px;align-items:flex-end">'
    + '<label class="check"><input type="checkbox" name="ativo" value="1"'
    + (avisoCfg.ativo ? ' checked' : '') + '> Mostrar no aplicativo</label>'
    + '<label>Validade (opcional)<input type="datetime-local" name="validade" '
    + 'value="' + escaparHtml(avisoCfg.validade_texto) + '"></label>'
    + '<button type="submit">Salvar aviso</button></div></form></div>';

  const secAtualizacao =
    '<div class="plano"><h2>🔄 Atualização do aplicativo</h2>'
    + '<p class="sub" style="margin:0">Versão mais nova hoje: <b>'
    + escaparHtml(dados.versao_app) + '</b> (código '
    + dados.versao_codigo_app + '). Quem estiver com versão antiga '
    + 'recebe o aviso ao abrir o aplicativo, com o link de download.</p>'
    + '<p class="sub" style="margin:8px 0 0">Quando lançar versão nova: '
    + 'suba o APK novo no GitHub com o mesmo nome '
    + '(D2STREAMING-Clientes.apk) e mude o número aqui. Quem tiver '
    + 'versão antiga recebe o aviso ao abrir o aplicativo.</p>'
    + '<form method="POST" action="/admin/atualizacao" '
    + 'onsubmit="return confirm(\'Salvar a versão mais nova do aplicativo? '
    + 'Quem tiver versão antiga vai receber o aviso ao abrir o aplicativo.\')">'
    + '<label>Número da versão<input type="text" name="versao_app" '
    + 'required placeholder="Ex.: 3.9" value="'
    + escaparHtml(dados.versao_app) + '"></label>'
    + '<label>Código da versão<input type="number" name="versao_codigo_app" '
    + 'min="1" step="1" required value="' + dados.versao_codigo_app + '">'
    + '<span class="pequeno">É o número interno que sobe a cada versão: '
    + '4.0 = 22, próxima 23, depois 24...</span></label>'
    + '<label style="flex:1;min-width:240px">Link de download do APK'
    + '<input type="url" name="link_download_app" required '
    + 'style="width:100%" value="'
    + escaparHtml(dados.link_download_app) + '"></label>'
    + '<button type="submit">Salvar atualização</button></form></div>';

  const secConfig =
    '<div class="plano"><h2>🔔 Aviso pro dono</h2>'
    + '<p class="sub" style="margin:0">E-mail para você quando uma conta '
    + 'nova é criada e quando um pagamento é aprovado. '
    + (dados.notificacoes_dono_ativo
      ? 'Agora está <b>ligado</b>.' : 'Agora está <b>desligado</b>.')
    + '</p><form method="POST" action="/admin/notificacoes">'
    + '<input type="hidden" name="ativo" value="'
    + (dados.notificacoes_dono_ativo ? '0' : '1') + '">'
    + '<button class="sec" type="submit">'
    + (dados.notificacoes_dono_ativo ? 'Desligar avisos' : 'Ligar avisos')
    + '</button></form></div>'
    + '<div class="plano"><h2>🔐 Senha do painel</h2>'
    + '<p class="sub" style="margin:0">Esqueceu a senha? Na tela de entrada '
    + 'do painel tem <b>Esqueci minha senha</b>: um código vai pro seu '
    + 'e-mail e você define uma nova. '
    + (senhaAdminGuardada()
      ? 'Hoje vale a senha que você definiu na recuperação — a variável '
        + 'ADMIN_SENHA do Render não vale mais.'
      : 'Hoje vale a senha da variável ADMIN_SENHA do Render; depois da '
        + 'primeira recuperação, passa a valer só a nova senha.')
    + '</p></div>'
    + '<p class="rodape">Se o servidor reiniciar e apagar a lista (plano '
    + 'grátis do Render), as contas voltam a aparecer conforme cada '
    + 'comprador abre o aplicativo — mas histórico, cupons, aviso e '
    + 'bloqueios se perdem junto com o arquivo.</p>';

  // Troca de secao sem recarregar; sem JavaScript, os links do menu
  // recarregam a pagina ja na secao certa (?secao=).
  const scriptMenu = '<script>(function(){'
    + 'var links=document.querySelectorAll(".menu a[data-secao]");'
    + 'function mostrar(id){'
    + 'document.querySelectorAll(".secao").forEach(function(s){'
    + 's.classList.toggle("ativa",s.id==="secao-"+id);});'
    + 'links.forEach(function(a){'
    + 'a.classList.toggle("ativa",a.getAttribute("data-secao")===id);});'
    + 'try{history.replaceState(null,"","/admin?secao="+id);}catch(e){}'
    + 'window.scrollTo(0,0);}'
    + 'links.forEach(function(a){a.addEventListener("click",function(ev){'
    + 'ev.preventDefault();fecharMenu();'
    + 'mostrar(a.getAttribute("data-secao"));});});'
    // Confirmar salvar dias (total digitado) como fica.
    + 'document.querySelectorAll("form.form-dias").forEach(function(f){'
    + 'f.addEventListener("submit",function(ev){'
    + 'var campoAcao=f.querySelector("input[name=acao]");'
    + 'var acao=campoAcao?campoAcao.value:"definir";'
    + 'var campo=f.querySelector("input[name=dias]");'
    + 'var dias=parseInt(campo&&campo.value,10);'
    + 'if(isNaN(dias)||dias<0||(acao!=="definir"&&dias<1)){return;}'
    + 'var atual=parseInt(f.getAttribute("data-atual"),10)||0;'
    + 'var expira=parseInt(f.getAttribute("data-expira"),10)||0;'
    + 'var agora=Date.now(),DIA=86400000;'
    + 'var nova=acao==="definir"?agora+dias*DIA:acao==="diminuir"'
    + '?(expira||agora)-dias*DIA:Math.max(agora,expira)+dias*DIA;'
    + 'var data=new Date(nova).toLocaleDateString("pt-BR");'
    + 'var resto=nova>agora?Math.max(0,'
    + 'Math.floor((nova-10800000)/DIA)-Math.floor((agora-10800000)/DIA)):0;'
    + 'var msg=(acao==="definir"'
    + '?"Deixar o total de dias restantes em "+dias'
    + ':acao==="diminuir"?"Diminuir "+dias+" dia(s)":"Aumentar "+dias'
    + '+" dia(s)")+" da conta "+f.getAttribute("data-email")+"?\\n"'
    + '+"Hoje restam "+atual+" dia(s). Vai ficar: "'
    + '+(nova>agora?resto+" dia(s), vencendo em "+data'
    + ':"VENCIDA (sem acesso ate pagar ou voce aumentar)");'
    + 'if(!confirm(msg)){ev.preventDefault();}});});'
    // Menu escondido no celular: puxar da borda esquerda ou tocar
    // no botao; fecha puxando pra esquerda, tocando fora, numa
    // opcao ou no voltar. No computador o menu fica fixo (CSS).
    + 'var lateral=document.getElementById("menu-lateral");'
    + 'var fundo=document.querySelector(".fundo-menu");'
    + 'var botaoMenu=document.getElementById("botao-menu");'
    + 'var mqCelular=window.matchMedia("(max-width:760px)");'
    + 'function menuAberto(){return document.body.classList'
    + '.contains("menu-aberto");}'
    + 'function abrirMenu(){if(!mqCelular.matches||menuAberto())return;'
    + 'document.body.classList.add("menu-aberto");'
    + 'botaoMenu.setAttribute("aria-expanded","true");'
    + 'try{history.pushState({menuPainel:1},"");}catch(e){}}'
    + 'function fecharMenu(){if(!menuAberto())return;'
    + 'document.body.classList.remove("menu-aberto");'
    + 'botaoMenu.setAttribute("aria-expanded","false");'
    + 'lateral.style.transform="";fundo.style.opacity="";}'
    + 'botaoMenu.addEventListener("click",abrirMenu);'
    + 'fundo.addEventListener("click",fecharMenu);'
    + 'document.addEventListener("keydown",function(ev){'
    + 'if(ev.key==="Escape")fecharMenu();});'
    + 'window.addEventListener("popstate",function(){'
    + 'if(menuAberto())fecharMenu();});'
    + 'var toque=null;'
    + 'document.addEventListener("touchstart",function(ev){'
    + 'if(!mqCelular.matches||ev.touches.length!==1)return;'
    + 'var t=ev.touches[0];'
    + 'var naBorda=!menuAberto()&&t.clientX<=28;'
    + 'var noMenu=menuAberto()&&(lateral.contains(ev.target)'
    + '||ev.target===fundo);'
    + 'if(!naBorda&&!noMenu)return;'
    + 'toque={x0:t.clientX,y0:t.clientY,dx:0,ativo:false,'
    + 'largura:lateral.offsetWidth||280,aberto:menuAberto()};'
    + '},{passive:true});'
    + 'document.addEventListener("touchmove",function(ev){'
    + 'if(!toque||ev.touches.length!==1)return;'
    + 'var t=ev.touches[0];var dx=t.clientX-toque.x0;'
    + 'var dy=t.clientY-toque.y0;'
    + 'if(!toque.ativo){'
    + 'if(Math.abs(dy)>Math.abs(dx)&&Math.abs(dy)>10){toque=null;return;}'
    + 'if(Math.abs(dx)<10)return;'
    + 'toque.ativo=true;'
    + 'document.body.classList.add("menu-arrastando");}'
    + 'ev.preventDefault();toque.dx=dx;'
    + 'var base=toque.aberto?0:-toque.largura;'
    + 'var pos=Math.max(-toque.largura,Math.min(0,base+dx));'
    + 'lateral.style.transform="translateX("+pos+"px)";'
    + 'fundo.style.opacity=String(1+pos/toque.largura);'
    + 'fundo.style.pointerEvents="auto";'
    + '},{passive:false});'
    + 'function fimToque(){'
    + 'if(!toque)return;var t=toque;toque=null;'
    + 'document.body.classList.remove("menu-arrastando");'
    + 'lateral.style.transform="";fundo.style.opacity="";'
    + 'fundo.style.pointerEvents="";'
    + 'if(!t.ativo)return;'
    + 'if(t.aberto){if(t.dx<-60)fecharMenu();}'
    + 'else if(t.dx>60)abrirMenu();}'
    + 'document.addEventListener("touchend",fimToque,{passive:true});'
    + 'document.addEventListener("touchcancel",fimToque,{passive:true});'
    + '})();</script>';

  return paginaAdmin('Painel do dono — D2STREAMING Clientes',
    '<div class="layout">'
    + '<div class="borda-menu" aria-hidden="true"></div>'
    + '<div class="fundo-menu" aria-hidden="true"></div>'
    + '<aside class="lateral" id="menu-lateral" aria-label="Menu do painel">'
    + '<div class="marca">📊 Painel do dono</div>'
    + '<div class="marca-sub">D2STREAMING Clientes</div>'
    + '<nav class="menu">' + menu + '</nav>'
    + '<form class="sair" method="POST" action="/admin/sair">'
    + '<button class="sec" type="submit">Sair do painel</button></form>'
    + '</aside>'
    + '<main class="conteudo">'
    + '<div class="barra-topo">'
    + '<button type="button" class="botao-menu" id="botao-menu" '
    + 'aria-label="Abrir menu" aria-controls="menu-lateral" '
    + 'aria-expanded="false">☰</button>'
    + '<span class="titulo">📊 Painel do dono</span></div>'
    + (aviso.ok ? '<div class="ok">' + escaparHtml(aviso.ok) + '</div>' : '')
    + (aviso.erro ? '<div class="erro">' + escaparHtml(aviso.erro) + '</div>' : '')
    + secao('visao', secVisao)
    + secao('contas', secContas)
    + secao('plano', secPlano)
    + secao('pagamentos', secPagamentos)
    + secao('cupons', secCupons)
    + secao('aviso', secAviso)
    + secao('atualizacao', secAtualizacao)
    + secao('config', secConfig)
    + '</main></div>'
    + scriptMenu);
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

// ---------- WhatsApp automatico via QR/codigo (v5.9 TESTE) ----------
// Lembrete de vencimento automatico: o comprador conecta o WhatsApp
// dele escaneando um QR (igual WhatsApp Web) e o servidor manda a
// mensagem do lembrete de cada cliente no dia/horario configurados
// no cadastro. Sem chatbot, sem campanha. DESLIGADO por padrao: so
// usa quem conectar e ativar na tela do app, com aviso de risco
// (metodo nao oficial, numero pode ser restringido/banido).
//
// A sessao (auth state do Baileys) e a "chave" do WhatsApp do
// comprador: fica CRIPTOGRAFADA (AES-256-GCM, chave derivada da
// chave de assinatura do servidor) numa tabela separada do Neon
// (d2_whatsapp), nunca no JSON principal, nunca no painel, nunca em
// log. Sem DATABASE_URL (teste local), vai para um arquivo local
// tambem criptografado. O painel do dono mostra no maximo
// conectado sim/nao por conta (conta.whatsapp_conectado).
//
// O envio conecta sob demanda, manda com freios (intervalo de
// 30-90s entre mensagens, no maximo 30 por dia por conta, horario
// do cliente ou comercial 8h-20h America/Fortaleza, uma vez por
// cliente/dia, nunca bloqueado/deletado/sem celular) e desconecta
// depois. Falha aqui nunca derruba o servidor: tudo em try/catch e
// a biblioteca so e carregada quando alguem usa a funcao.
const WHATSAPP_MOCK = process.env.WHATSAPP_MOCK === '1';
const WHATSAPP_LIMITE_DIA = 30;
const WA_ARQUIVO = path.join(__dirname, 'whatsapp-sessoes.json');
let baileysLib = null;
let baileysErro = '';
function carregarBaileys() {
  if (baileysLib || baileysErro) return baileysLib;
  try {
    baileysLib = require('@whiskeysockets/baileys');
  } catch (e) {
    baileysErro = 'dependencia ausente';
    console.error('WhatsApp: biblioteca @whiskeysockets/baileys nao '
      + 'instalada (suba o package.json novo junto).');
  }
  return baileysLib;
}
const waLogger = {
  level: 'silent',
  trace() {}, debug() {}, info() {}, warn() {}, error() {}, fatal() {},
  child() { return waLogger; },
};
// contaId -> {sock, estado, qr, numero, ultimoErro, aguardando: []}
const waConexoes = new Map();
// contaId -> {ativo, chave_pix, modelo, enviados:{}, contagem_dia:{}}
const waConfigs = new Map();
const waMockEnviados = []; // so no modo WHATSAPP_MOCK (teste local)
let waMockFalhasRestantes = parseInt(
  process.env.WHATSAPP_MOCK_FALHAS || '0', 10) || 0;
let waMockSemConfirmacaoRestantes = parseInt(
  process.env.WHATSAPP_MOCK_SEM_CONFIRMACAO || '0', 10) || 0;
// Diagnostico do agendador por conta (memoria; sem segredos/conteudo):
// ultima verificacao, devidos, enviados hoje e ultimo erro. E o que
// faltava pra saber por que um lembrete nao saiu.
const waDiagAgendador = new Map();
const WA_RETRY_MS = parseInt(process.env.WHATSAPP_RETRY_MS || '', 10) > 0
  ? parseInt(process.env.WHATSAPP_RETRY_MS, 10) : 5 * 60 * 1000;
const WA_MAX_TENTATIVAS = 3;
let waTabelaPronta = false;

function waChaveCripto() {
  return crypto.createHash('sha256')
    .update('d2-whatsapp-sessao:' + CHAVE_ASSINATURA).digest();
}
function waCriptografar(texto) {
  const iv = crypto.randomBytes(12);
  const cifra = crypto.createCipheriv('aes-256-gcm', waChaveCripto(), iv);
  const dados = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
  return [iv.toString('base64'), cifra.getAuthTag().toString('base64'),
    dados.toString('base64')].join('.');
}
function waDescriptografar(texto) {
  const partes = String(texto || '').split('.');
  if (partes.length !== 3) return null;
  try {
    const decifra = crypto.createDecipheriv('aes-256-gcm',
      waChaveCripto(), Buffer.from(partes[0], 'base64'));
    decifra.setAuthTag(Buffer.from(partes[1], 'base64'));
    return Buffer.concat([decifra.update(Buffer.from(partes[2], 'base64')),
      decifra.final()]).toString('utf8');
  } catch (e) { return null; }
}

// Persistencia da sessao/config: Neon (tabela separada) quando ha
// banco; arquivo local criptografado sem banco (teste local).
function waLerArquivo() {
  try {
    if (fs.existsSync(WA_ARQUIVO)) {
      const dados = JSON.parse(fs.readFileSync(WA_ARQUIVO, 'utf8'));
      if (dados && typeof dados === 'object') return dados;
    }
  } catch (e) { /* arquivo ilegivel: comeca vazio */ }
  return {};
}
function waGravarArquivo(dados) {
  const tmp = WA_ARQUIVO + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(dados));
  fs.renameSync(tmp, WA_ARQUIVO);
}
async function waGarantirTabela() {
  if (!poolBanco || waTabelaPronta) return;
  await poolBanco.query('CREATE TABLE IF NOT EXISTS d2_whatsapp ('
    + 'conta_id TEXT PRIMARY KEY, sessao TEXT, config JSONB, '
    + 'atualizado_em TIMESTAMPTZ NOT NULL DEFAULT now())');
  waTabelaPronta = true;
}
// Devolve {sessao: textoCriptografado|null, config: objeto|null}.
async function waCarregarRegistro(contaId) {
  if (poolBanco) {
    await waGarantirTabela();
    const r = await poolBanco.query(
      'SELECT sessao, config FROM d2_whatsapp WHERE conta_id = $1',
      [contaId]);
    if (!r.rows.length) return { sessao: null, config: null };
    return { sessao: r.rows[0].sessao || null, config: r.rows[0].config || null };
  }
  const reg = waLerArquivo()[contaId] || {};
  return { sessao: reg.sessao || null, config: reg.config || null };
}
async function waSalvarRegistro(contaId, sessaoCriptografada, config) {
  if (poolBanco) {
    await waGarantirTabela();
    await poolBanco.query(
      'INSERT INTO d2_whatsapp (conta_id, sessao, config, atualizado_em) '
      + 'VALUES ($1, $2, $3::jsonb, now()) '
      + 'ON CONFLICT (conta_id) DO UPDATE SET sessao = EXCLUDED.sessao, '
      + 'config = EXCLUDED.config, atualizado_em = now()',
      [contaId, sessaoCriptografada,
        config ? JSON.stringify(config) : null]);
    return;
  }
  const dados = waLerArquivo();
  dados[contaId] = { sessao: sessaoCriptografada, config: config || null };
  waGravarArquivo(dados);
}
async function waApagarRegistro(contaId) {
  if (poolBanco) {
    await waGarantirTabela();
    await poolBanco.query('DELETE FROM d2_whatsapp WHERE conta_id = $1',
      [contaId]);
    return;
  }
  const dados = waLerArquivo();
  delete dados[contaId];
  waGravarArquivo(dados);
}
function waConfigPadrao() {
  return { ativo: false, chave_pix: '', modelo: '',
    enviados: {}, contagem_dia: {} };
}
async function waObterConfig(contaId) {
  if (waConfigs.has(contaId)) return waConfigs.get(contaId);
  let config = waConfigPadrao();
  try {
    const reg = await waCarregarRegistro(contaId);
    if (reg.config && typeof reg.config === 'object') {
      config = Object.assign(waConfigPadrao(), reg.config);
      config.enviados = config.enviados || {};
      config.contagem_dia = config.contagem_dia || {};
    }
  } catch (e) {
    console.error('WhatsApp: erro lendo config:', descreverErroBanco(e));
  }
  waConfigs.set(contaId, config);
  return config;
}
async function waSalvarConfig(contaId) {
  const config = waConfigs.get(contaId) || waConfigPadrao();
  // Limpa registros de envio com mais de 40 dias pra nao crescer.
  const corte = Date.now() - 40 * DIA_MS;
  for (const chave of Object.keys(config.enviados)) {
    const reg = config.enviados[chave];
    if (!reg || (reg.ts || 0) < corte) delete config.enviados[chave];
  }
  for (const dia of Object.keys(config.contagem_dia)) {
    if (dia < waDataFortaleza(Date.now() - 40 * DIA_MS)) {
      delete config.contagem_dia[dia];
    }
  }
  try {
    const reg = await waCarregarRegistro(contaId);
    await waSalvarRegistro(contaId, reg.sessao, config);
  } catch (e) {
    console.error('WhatsApp: erro salvando config:', descreverErroBanco(e));
  }
}
// Sessao guardada so conta como conectada se o pareamento terminou
// (creds.me + account/registered). Credencial parcial de uma
// tentativa que falhou (QR escaneado e recusado, codigo vencido)
// NAO e sessao: reutilizar esse material aposentado fazia o
// WhatsApp recusar a tentativa seguinte ("nao foi possivel
// conectar") mesmo com internet boa. Parcial e limpa antes de
// cada tentativa nova, preservando a config do lembrete.
function waCredsPareadas(creds) {
  return !!(creds && creds.me && creds.me.id
    && (creds.registered || creds.account));
}
async function waInfoSessao(contaId) {
  try {
    const reg = await waCarregarRegistro(contaId);
    if (!reg.sessao) return { pareada: false, parcial: false, numero: '' };
    // v515: NAO carrega o Baileys aqui. Esta funcao roda a cada
    // minuto no agendador e a cada abertura da tela de status;
    // o require da biblioteca e pesado e ficava residente mesmo
    // sem nenhum envio. Pra saber se pareou bastam os campos de
    // texto das creds (me.id/registered/account), sem reviver
    // de Buffer. A biblioteca so carrega pra conectar/enviar.
    const texto = waDescriptografar(reg.sessao);
    let guardado = null;
    if (texto) {
      try { guardado = JSON.parse(texto); }
      catch (e) { guardado = null; }
    }
    const creds = guardado && guardado.creds;
    if (waCredsPareadas(creds)) {
      return { pareada: true, parcial: false,
        numero: waNumeroDoJid(creds.me.phoneNumber || creds.me.id) };
    }
    return { pareada: false, parcial: true, numero: '' };
  } catch (e) { return { pareada: false, parcial: false, numero: '' }; }
}
async function waTemSessao(contaId) {
  return (await waInfoSessao(contaId)).pareada;
}
async function waLimparSessaoParcial(contaId) {
  const info = await waInfoSessao(contaId);
  if (!info.parcial) return false;
  try {
    const reg = await waCarregarRegistro(contaId);
    await waSalvarRegistro(contaId, null, reg.config || null);
    console.log('WhatsApp: sessao parcial de tentativa anterior '
      + 'limpa (conta ' + contaId + ').');
    return true;
  } catch (e) { return false; }
}
function waMarcarConectadoPainel(conta, conectado) {
  const valor = !!conectado;
  if (conta.whatsapp_conectado !== valor) {
    conta.whatsapp_conectado = valor;
    salvar();
  }
}

// Auth state do Baileys guardado num blob unico criptografado
// {creds, chaves:{tipo:{id:valor}}} serializado com BufferJSON.
async function waAuthState(contaId, lib) {
  const reg = await waCarregarRegistro(contaId);
  let guardado = null;
  if (reg.sessao) {
    const texto = waDescriptografar(reg.sessao);
    if (texto) {
      try { guardado = JSON.parse(texto, lib.BufferJSON.reviver); }
      catch (e) { guardado = null; }
    }
  }
  const creds = (guardado && guardado.creds) || lib.initAuthCreds();
  const chaves = (guardado && guardado.chaves) || {};
  let timerSalvar = null;
  const gravar = async () => {
      try {
        const texto = JSON.stringify({ creds, chaves },
          lib.BufferJSON.replacer);
        let config = waConfigs.get(contaId) || null;
        if (!config) {
          const regAtual = await waCarregarRegistro(contaId);
          config = regAtual.config || null;
        }
        await waSalvarRegistro(contaId, waCriptografar(texto), config);
      } catch (e) {
        console.error('WhatsApp: erro salvando sessao:',
          descreverErroBanco(e));
      }
  };
  const persistir = (imediato) => {
    // Nao grava credencial parcial: se o pareamento nao terminou,
    // nada vai pro banco (tentativa nova comeca limpa). Ao parear,
    // grava na hora, sem esperar o debounce.
    if (!waCredsPareadas(creds)) return;
    if (imediato) {
      if (timerSalvar) { clearTimeout(timerSalvar); timerSalvar = null; }
      gravar().catch(() => {});
      return;
    }
    if (timerSalvar) return;
    timerSalvar = setTimeout(() => {
      timerSalvar = null;
      gravar().catch(() => {});
    }, 1500);
    if (timerSalvar.unref) timerSalvar.unref();
  };
  const state = {
    creds,
    keys: {
      get: async (tipo, ids) => {
        const saida = {};
        const doTipo = chaves[tipo] || {};
        for (const id of ids) {
          let valor = doTipo[id];
          if (valor && tipo === 'app-state-sync-key' && lib.proto) {
            try {
              valor = lib.proto.Message.AppStateSyncKeyData
                .fromObject(valor);
            } catch (e) { /* mantem como veio */ }
          }
          if (valor !== undefined) saida[id] = valor;
        }
        return saida;
      },
      set: async (dados) => {
        for (const tipo of Object.keys(dados || {})) {
          chaves[tipo] = chaves[tipo] || {};
          for (const id of Object.keys(dados[tipo] || {})) {
            const valor = dados[tipo][id];
            if (valor) chaves[tipo][id] = valor;
            else delete chaves[tipo][id];
          }
        }
        persistir();
      },
    },
  };
  return { state, saveCreds: async () => persistir(waCredsPareadas(creds)),
    persistir,
    tinhaSessao: !!guardado };
}

function waNumeroDoJid(jid) {
  const digitos = String(jid || '').split('@')[0].split(':')[0]
    .replace(/\D/g, '');
  return (digitos.length >= 10 && digitos.length <= 15) ? digitos : '';
}
// v513: resumo dos registros de envio de HOJE pra diagnostico
// (sem numero/nome/conteudo): quantas tentativas e o registro mais
// recente. E o que faltava pra ver por que devidos=0/enviados=1.
function waResumoHoje(config, hojeTexto) {
  const resumo = { tentativas_hoje: 0, ultimo_registro: null };
  if (!config || !config.enviados) return resumo;
  const sufixo = '|' + hojeTexto;
  for (const chave of Object.keys(config.enviados)) {
    if (!chave.endsWith(sufixo)) continue;
    const reg = config.enviados[chave];
    if (!reg || typeof reg !== 'object') continue;
    resumo.tentativas_hoje += (reg.tentativas || 1);
    if (!resumo.ultimo_registro
        || (reg.ts || 0) > (resumo.ultimo_registro.em || 0)) {
      resumo.ultimo_registro = {
        em: reg.ts || 0,
        ok: !!reg.ok,
        ack: reg.ack || '',
        tentativas: reg.tentativas || 1,
        erro: String(reg.erro || '').slice(0, 160),
        destino_tipo: reg.destino_tipo || '',
      };
    }
  }
  return resumo;
}
function waDiagnostico(contaId) {
  const cx = waConexoes.get(contaId);
  // Agendador: junta o diag em memoria com o resumo de hoje da
  // config em cache (aparece mesmo antes da 1a verificacao apos
  // reiniciar o servidor).
  let agendador = waDiagAgendador.get(contaId) || null;
  const configCache = waConfigs.get(contaId);
  if (configCache) {
    const resumo = waResumoHoje(configCache, waDataFortaleza(Date.now()));
    agendador = Object.assign({}, agendador || {}, resumo);
    if (resumo.ultimo_registro && !agendador.ultimo_ack) {
      agendador.ultimo_ack = resumo.ultimo_registro.ack;
      agendador.ultimo_destino_tipo =
        resumo.ultimo_registro.destino_tipo;
      agendador.ultimo_envio = resumo.ultimo_registro.em;
    }
  }
  return {
    biblioteca: 'baileys 7.2.4',
    versao_web: (cx && cx.versaoWeb) || '',
    ultimo_codigo: (cx && cx.ultimoCodigo) || 0,
    ultimo_erro: (cx && cx.ultimoErro) || '',
    qr_gerado_em: (cx && cx.qrEm) || 0,
    tentativas: (cx && cx.tentativas) || 0,
    sessao_parcial_limpa: !!(cx && cx.parcialLimpa),
    ultimo_teste: (cx && cx.ultimoTeste) || null,
    agendador,
  };
}
function waEstadoPublico(contaId, temSessao) {
  const cx = waConexoes.get(contaId);
  const diag = waDiagnostico(contaId);
  if (WHATSAPP_MOCK) {
    return { estado: temSessao ? 'conectado' : 'desconectado',
      qr: null, numero: temSessao ? '5500000000000' : '', mock: true,
      diagnostico: diag };
  }
  if (cx && cx.estado === 'conectado') {
    return { estado: 'conectado', qr: null,
      numero: cx.numero || '', diagnostico: diag };
  }
  if (temSessao) {
    // Sessao pareada guardada: conecta sob demanda na hora de enviar.
    return { estado: 'conectado', qr: null,
      numero: (cx && cx.numero) || '', diagnostico: diag };
  }
  if (cx && cx.estado === 'aguardando_codigo' && cx.codigoPareamento) {
    return { estado: 'aguardando_codigo', qr: null, numero: '',
      codigo_pareamento: cx.codigoPareamento, diagnostico: diag };
  }
  if (cx && cx.estado === 'aguardando_qr' && cx.qr) {
    return { estado: 'aguardando_qr', qr: cx.qr, numero: '',
      diagnostico: diag };
  }
  if (cx && cx.estado === 'conectando') {
    return { estado: 'conectando', qr: null, numero: '',
      diagnostico: diag };
  }
  return { estado: 'desconectado', qr: null, numero: '',
    erro: (cx && cx.ultimoErro) || '', diagnostico: diag };
}

// v514: uma abertura de socket por conta de cada vez. Sem isso,
// agendador + tela de status/teste ao mesmo tempo criavam dois
// sockets Baileys pra mesma sessao (memoria dobrada, listeners
// duplicados, rejeicoes internas) e o processo caia no vigia de
// memoria/rejeicao. Quem chega durante uma abertura espera ela
// terminar e reaproveita o resultado.
const waAbrindo = new Map(); // contaId -> promessa em andamento
async function waAbrirConexao(conta, esperarMs, opcoes) {
  const emAndamento = waAbrindo.get(conta.id);
  if (emAndamento) {
    const resultado = await emAndamento.catch(() => null);
    if (!(opcoes && opcoes.novo)) {
      return resultado
        || waEstadoPublico(conta.id, await waTemSessao(conta.id));
    }
    // Pedido de conexao nova do zero: espera a atual terminar e
    // so entao abre a nova (nunca duas ao mesmo tempo).
  }
  const promessa = waAbrirConexaoInterna(conta, esperarMs, opcoes);
  waAbrindo.set(conta.id, promessa);
  try {
    return await promessa;
  } finally {
    if (waAbrindo.get(conta.id) === promessa) {
      waAbrindo.delete(conta.id);
    }
  }
}
// Abre (ou reaproveita) a conexao da conta. Resolve quando conectar,
// quando o QR aparecer ou quando falhar/timeout — quem chama decide
// o que fazer com cada estado. Nunca lanca excecao pra fora.
async function waAbrirConexaoInterna(conta, esperarMs, opcoes) {
  const forcarNovo = !!(opcoes && opcoes.novo);
  const contaId = conta.id;
  if (WHATSAPP_MOCK) {
    return { estado: 'conectado', numero: '5500000000000', mock: true };
  }
  const lib = carregarBaileys();
  if (!lib) return { estado: 'indisponivel', erro: 'biblioteca ausente' };
  let cx = waConexoes.get(contaId);
  const infoSessao = await waInfoSessao(contaId);
  if (forcarNovo && !infoSessao.pareada
      && !(cx && cx.estado === 'conectado')) {
    // Tentativa nova do zero: fecha socket velho e apaga qualquer
    // credencial parcial da tentativa que falhou.
    if (cx && cx.sock) {
      try { cx.sock.end(undefined); } catch (e) { /* ja fechado */ }
    }
    const limpa = await waLimparSessaoParcial(contaId);
    cx = { sock: null, estado: 'conectando', qr: null, numero: '',
      ultimoErro: '', ultimoCodigo: 0, aguardando: [],
      tentativas: ((cx && cx.tentativas) || 0) + 1,
      parcialLimpa: limpa || !!(cx && cx.parcialLimpa) };
    waConexoes.set(contaId, cx);
  } else if (!infoSessao.pareada && !(cx && cx.sock)) {
    await waLimparSessaoParcial(contaId);
  }
  cx = waConexoes.get(contaId);
  // v514: backoff de reconexao. Se o socket acabou de cair, nao
  // martela o WhatsApp (nem a memoria) reabrindo a cada chamada;
  // espera a janela crescer (15s, 30s, 60s... ate 5 min). Pedido
  // explicito do usuario (novo/teste) ignora a espera.
  if (cx && !cx.sock && !forcarNovo
      && !(opcoes && opcoes.ignorarBackoff)
      && cx.proximaTentativaEm && cx.proximaTentativaEm > Date.now()) {
    return waEstadoPublico(contaId, await waTemSessao(contaId));
  }
  if (cx && cx.sock && (cx.estado === 'conectado'
      || cx.estado === 'aguardando_qr' || cx.estado === 'aguardando_codigo'
      || cx.estado === 'conectando')) {
    if (cx.estado !== 'conectando' || !esperarMs) {
      return waEstadoPublico(contaId, await waTemSessao(contaId));
    }
  } else {
    if (!cx || cx.sock) {
      cx = { sock: null, estado: 'conectando', qr: null, numero: '',
        ultimoErro: '', ultimoCodigo: 0, aguardando: [],
        tentativas: ((cx && cx.tentativas) || 0) + 1 };
      waConexoes.set(contaId, cx);
    } else {
      cx.estado = 'conectando';
    }
    try {
      const { state, saveCreds, persistir: persistirAuth } =
        await waAuthState(contaId, lib);
      cx.credsRef = state.creds;
      let versao;
      try {
        const buscar = lib.fetchLatestWaWebVersion
          || lib.fetchLatestBaileysVersion;
        const info = buscar ? await buscar() : null;
        if (info && info.version) {
          versao = info.version;
          cx.versaoWeb = info.version.join('.');
        }
      } catch (e) { /* sem rede pra versao: usa a da biblioteca */ }
      // v515 dieta de memoria do socket (plano gratis 512 MB;
      // log 2026-12-19: RSS 510 MB e OOM). Nada de historico,
      // app-state nem preview: o servidor so ENVIA lembrete.
      const sock = lib.default({
        auth: state,
        version: versao,
        logger: waLogger,
        printQRInTerminal: false,
        markOnlineOnConnect: false,
        syncFullHistory: false,
        shouldSyncHistoryMessage: () => false,
        generateHighQualityLinkPreview: false,
        // Sem store de mensagens: retry de envio nao precisa
        // reler mensagem antiga; devolver undefined e o padrao
        // leve (nada fica guardado em memoria).
        getMessage: async () => undefined,
        connectTimeoutMs: 30000,
        defaultQueryTimeoutMs: 30000,
        keepAliveIntervalMs: 30000,
        retryRequestDelayMs: 1000,
        maxMsgRetryCount: 2,
        browser: lib.Browsers
          ? lib.Browsers.ubuntu('Chrome')
          : ['Ubuntu', 'Chrome', '22.04'],
      });
      cx.sock = sock;
      sock.ev.on('creds.update', () => {
        saveCreds().catch(() => {});
      });
      sock.ev.on('connection.update', (atualizacao) => {
        try {
          const { connection, lastDisconnect, qr, isNewLogin } =
            atualizacao || {};
          if (isNewLogin) {
            // Pareamento aceito: o WhatsApp pede pra reconectar
            // (515) pra concluir. Marca pareado e grava na hora.
            cx.pareado = true;
            cx.qr = null;
            cx.codigoPareamento = '';
            cx.estado = 'conectando';
            cx.ultimoErro = '';
            if (persistirAuth) persistirAuth(true);
            waResolverAguardando(cx);
          }
          if (qr && !cx.pareado && cx.estado !== 'aguardando_codigo') {
            cx.qr = qr;
            cx.qrEm = Date.now();
            cx.estado = 'aguardando_qr';
            waResolverAguardando(cx);
          }
          if (connection === 'open') {
            cx.estado = 'conectado';
            cx.pareado = true;
            cx.qr = null;
            cx.codigoPareamento = '';
            cx.ultimoErro = '';
            cx.ultimoCodigo = 0;
            cx.reconexoes = 0;
            cx.falhasSeguidas = 0;
            cx.proximaTentativaEm = 0;
            if (persistirAuth) persistirAuth(true);
            const eu = sock.user || {};
            cx.numero = waNumeroDoJid(eu.phoneNumber || eu.id);
            cx.jidProprio = eu.id || '';
            waMarcarConectadoPainel(conta, true);
            waResolverAguardando(cx);
          }
          if (connection === 'close') {
            const codigo = lastDisconnect && lastDisconnect.error
              && lastDisconnect.error.output
              ? lastDisconnect.error.output.statusCode : 0;
            const deslogado = lib.DisconnectReason
              && codigo === lib.DisconnectReason.loggedOut;
            const estavaConectado = cx.estado === 'conectado';
            const pareado = cx.pareado || waCredsPareadas(cx.credsRef);
            cx.sock = null;
            cx.credsRef = null; // v515: libera pro GC
            cx.qr = null;
            cx.codigoPareamento = '';
            cx.ultimoCodigo = codigo || 0;
            console.log('WhatsApp: conexao fechou (conta ' + contaId
              + ', codigo ' + codigo + ', pareado ' + pareado + ').');
            if (deslogado) {
              // WhatsApp deslogou a sessao: apaga tudo e pede QR novo.
              cx.estado = 'desconectado';
              cx.pareado = false;
              cx.numero = '';
              cx.ultimoErro = 'A sessão foi desconectada no WhatsApp. '
                + 'Conecte de novo pelo QR code ou pelo código.';
              waMarcarConectadoPainel(conta, false);
              waSalvarRegistro(contaId, null,
                waConfigs.get(contaId) || null).catch(() => {});
            } else if (pareado) {
              // Pareado mas socket caiu (ex.: 515 logo apos parear):
              // sessao continua valida; reconecta sozinho algumas
              // vezes pra concluir, sem pedir QR de novo.
              cx.estado = estavaConectado ? 'conectado' : 'conectando';
              cx.reconexoes = (cx.reconexoes || 0) + 1;
              cx.falhasSeguidas = (cx.falhasSeguidas || 0) + 1;
              cx.proximaTentativaEm = Date.now() + Math.min(
                300000, 15000 * Math.pow(2, cx.falhasSeguidas - 1));
              if (!estavaConectado && cx.reconexoes <= 3) {
                const t = setTimeout(() => {
                  if (waConexoes.get(contaId) === cx && !cx.sock) {
                    cx.estado = 'desconectado';
                    waAbrirConexao(conta, 20000).catch(() => {});
                  }
                }, 2000);
                if (t.unref) t.unref();
              } else if (!estavaConectado) {
                cx.estado = 'conectado'; // sessao guardada, sob demanda
              }
            } else {
              // Fechou antes de parear: limpa o parcial pra proxima
              // tentativa nao reutilizar material aposentado.
              cx.estado = 'desconectado';
              cx.ultimoErro = 'Não consegui conectar no WhatsApp '
                + 'agora (código ' + (codigo || '?') + '). Tente o '
                + 'código de pareamento ou gere um QR novo.';
              waLimparSessaoParcial(contaId).then((limpa) => {
                if (limpa) cx.parcialLimpa = true;
              }).catch(() => {});
            }
            waResolverAguardando(cx);
          }
        } catch (e) { /* evento estranho nao derruba o servidor */ }
      });
    } catch (e) {
      cx.estado = 'desconectado';
      cx.sock = null;
      cx.ultimoErro = 'Não consegui abrir a conexão com o WhatsApp.';
      console.error('WhatsApp: erro abrindo conexao:',
        String((e && e.message) || e).slice(0, 200));
    }
  }
  if (esperarMs && cx.estado === 'conectando') {
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, esperarMs);
      if (timer.unref) timer.unref();
      cx.aguardando.push(() => { clearTimeout(timer); resolve(); });
    });
  }
  return waEstadoPublico(contaId, await waTemSessao(contaId));
}
function waResolverAguardando(cx) {
  const lista = cx.aguardando.splice(0, cx.aguardando.length);
  for (const resolver of lista) { try { resolver(); } catch (e) {} }
}
// v516: log de memoria em volta da conexao manual, pra foto dos
// Logs mostrar RSS antes/depois do socket (diagnostico do OOM).
function waLogMemoria(rotulo) {
  try {
    const uso = process.memoryUsage();
    console.log('WhatsApp memoria ' + rotulo + ': RSS '
      + Math.round(uso.rss / 1048576) + ' MB | heap '
      + Math.round(uso.heapUsed / 1048576) + ' MB.');
  } catch (e) { /* log nao derruba */ }
}
function waFecharSocket(contaId) {
  const cx = waConexoes.get(contaId);
  if (cx && cx.sock) {
    const sock = cx.sock;
    cx.sock = null;
    // v515: solta listeners e referencias pro GC recolher o
    // socket inteiro (ele segura chaves/store em memoria).
    try { if (sock.ev && sock.ev.removeAllListeners) {
      sock.ev.removeAllListeners();
    } } catch (e) { /* ja fechado */ }
    try { sock.end(undefined); } catch (e) { /* ja fechado */ }
    cx.credsRef = null;
    cx.qr = null;
    // v516: se o Node foi iniciado com --expose-gc, recolhe ja;
    // sem a flag, global.gc nao existe e nada acontece.
    try { if (typeof global.gc === 'function') global.gc(); }
    catch (e) { /* gc opcional */ }
    waLogMemoria('apos fechar socket');
    if (cx.estado === 'conectado') {
      // Sessao continua guardada; so o socket dorme ate o proximo envio.
    } else if (cx.estado !== 'aguardando_qr') {
      cx.estado = 'desconectado';
    }
  }
}
// Garante socket aberto e conectado (reconecta com a sessao guardada,
// sem QR novo). Devolve o socket ou null.
async function waGarantirConectado(conta, timeoutMs, opcoes) {
  if (WHATSAPP_MOCK) return { mock: true };
  waLogMemoria('antes de conectar');
  const limite = Date.now() + (timeoutMs || 60000);
  while (Date.now() < limite) {
    const cx = waConexoes.get(conta.id);
    if (cx && cx.sock && cx.estado === 'conectado') return cx.sock;
    const estado = await waAbrirConexao(conta, 20000,
      { ignorarBackoff: !!(opcoes && opcoes.ignorarBackoff) });
    if (estado.estado === 'conectado') {
      const cx2 = waConexoes.get(conta.id);
      if (cx2 && cx2.sock) return cx2.sock;
      // Conectado pela sessao guardada mas socket fechado: abre de novo.
      const cx3 = waConexoes.get(conta.id);
      if (cx3) cx3.estado = 'desconectado';
      continue;
    }
    if (estado.estado === 'aguardando_qr'
        || estado.estado === 'desconectado'
        || estado.estado === 'indisponivel') {
      return null; // precisa de QR novo ou nao da agora
    }
  }
  return null;
}
function waComTimeout(promessa, ms, rotulo) {
  return Promise.race([promessa, new Promise((_, rejeitar) => {
    const t = setTimeout(() => rejeitar(new Error(rotulo || 'timeout')), ms);
    if (t.unref) t.unref();
  })]);
}
// v513: destino SEMPRE o JID de telefone (numero@s.whatsapp.net).
// Antes resolvia PN->LID (getLIDForPN): no teste do Daniel o envio
// via LID foi registrado como enviado/confirmado mas a mensagem
// nunca apareceu na conversa do numero do cliente. Telefone e a
// conversa que o cliente ve; LID fica fora do caminho.
async function waResolverDestino(sock, numeroDigitos, proprio) {
  return { jid: numeroDigitos + '@s.whatsapp.net', tipo: 'telefone' };
}
// Envia e espera a confirmacao do servidor do WhatsApp
// (messages.update com status >= 2 = SERVER_ACK). Status 0 = erro.
// Se a confirmacao nao voltar em 15s, devolve ack 'sem_confirmacao'.
// NAO e entrega: quem chama registra como falha e tenta de novo
// (v512: antes contava como enviado e o lembrete nunca chegava).
async function waEnviarConfirmado(sock, jid, texto) {
  let msgId = '';
  let resolverAck;
  const promessaAck = new Promise((resolve) => { resolverAck = resolve; });
  const aoAtualizar = (atualizacoes) => {
    for (const u of atualizacoes || []) {
      if (!u || !u.key || !msgId || u.key.id !== msgId) continue;
      const status = u.update && u.update.status;
      if (status === 0) resolverAck('erro');
      else if (typeof status === 'number' && status >= 2) {
        resolverAck('confirmado');
      }
    }
  };
  const podeOuvir = sock && sock.ev
    && typeof sock.ev.on === 'function';
  if (podeOuvir) sock.ev.on('messages.update', aoAtualizar);
  try {
    const enviada = await waComTimeout(
      sock.sendMessage(jid, { text: texto }), 30000, 'envio_timeout');
    msgId = (enviada && enviada.key && enviada.key.id) || '';
    if (!msgId) return { ack: 'sem_confirmacao' };
    const ack = await Promise.race([promessaAck,
      new Promise((resolve) => {
        const t = setTimeout(() => resolve('sem_confirmacao'), 15000);
        if (t.unref) t.unref();
      })]);
    if (ack === 'erro') throw new Error('whatsapp_ack_erro');
    return { ack };
  } finally {
    if (podeOuvir) {
      const remover = sock.ev.off || sock.ev.removeListener;
      if (typeof remover === 'function') {
        try { remover.call(sock.ev, 'messages.update', aoAtualizar); }
        catch (e) { /* listener velho nao derruba */ }
      }
    }
  }
}
async function waEnviarTexto(conta, numeroDigitos, texto, opcoes) {
  if (WHATSAPP_MOCK) {
    if (waMockFalhasRestantes > 0) {
      waMockFalhasRestantes--;
      throw new Error('mock_falha_envio');
    }
    if (waMockSemConfirmacaoRestantes > 0) {
      waMockSemConfirmacaoRestantes--;
      return { ack: 'sem_confirmacao', destino_tipo: 'telefone' };
    }
    waMockEnviados.push({ conta: conta.id, numero: numeroDigitos,
      texto, em: Date.now() });
    console.log('WhatsApp MOCK envio para ' + numeroDigitos + ': ' + texto);
    return { ack: 'confirmado', destino_tipo: 'telefone' };
  }
  const sock = await waGarantirConectado(conta, 60000);
  if (!sock) throw new Error('whatsapp_desconectado');
  const destino = await waResolverDestino(sock, numeroDigitos, false);
  const resultado = await waEnviarConfirmado(sock, destino.jid, texto);
  console.log('WhatsApp: envio para cliente (' + destino.tipo
    + ', ack ' + resultado.ack + ').');
  return { ack: resultado.ack, destino_tipo: destino.tipo };
}

// ----- relogio America/Fortaleza (UTC-3, sem horario de verao) -----
function waAgoraFortaleza(agoraMs) {
  const d = new Date((agoraMs || Date.now()) + FUSO_MS);
  return { ano: d.getUTCFullYear(), mes: d.getUTCMonth(),
    dia: d.getUTCDate(), minutos: d.getUTCHours() * 60 + d.getUTCMinutes() };
}
function waDataFortaleza(ms) {
  const a = waAgoraFortaleza(ms);
  return a.ano + '-' + String(a.mes + 1).padStart(2, '0') + '-'
    + String(a.dia).padStart(2, '0');
}
function waDiaCivilFortaleza(ms) { return diaCivil(ms); }
function waFormatarData(ms) {
  const a = waAgoraFortaleza(ms);
  return String(a.dia).padStart(2, '0') + '/'
    + String(a.mes + 1).padStart(2, '0') + '/' + a.ano;
}
function waFormatarReais(valor) {
  const n = Number.isFinite(valor) ? valor : 0;
  return 'R$ ' + n.toFixed(2).replace('.', ',');
}
function waDiasTexto(vencimentoMs, agoraMs) {
  const d = waDiaCivilFortaleza(vencimentoMs)
    - waDiaCivilFortaleza(agoraMs);
  if (d === 0) return 'vence hoje';
  if (d === 1) return 'vence amanhã';
  if (d > 1) return 'faltam ' + d + ' dias';
  if (d === -1) return 'venceu ontem';
  return 'vencido há ' + (-d) + ' dias';
}
const WA_MODELO_PADRAO = 'Olá, {nome}! Passando pra lembrar que seu '
  + 'plano vence em {vencimento} ({dias}). Valor: {valor}. '
  + 'Para renovar, é só me chamar aqui. Obrigado! 🙏';
function waMontarMensagem(cliente, config, agoraMs) {
  const modelo = String(cliente.lembrete_mensagem || '').trim()
    || String(config.modelo || '').trim() || WA_MODELO_PADRAO;
  const pix = String(config.chave_pix || '').trim();
  let msg = modelo
    .replace(/\{nome\}/g, String(cliente.nome || '').trim())
    .replace(/\{valor\}/g, waFormatarReais(cliente.valor))
    .replace(/\{vencimento\}/g, waFormatarData(cliente.vencimento))
    .replace(/\{dias\}/g, waDiasTexto(cliente.vencimento, agoraMs))
    .replace(/\{pix\}/g, pix);
  msg = msg.replace(/, !/g, '!').replace(/, \./g, '.');
  if (!pix) {
    msg = msg.replace(/^[ \t]*Chave Pix:[ \t]*\r?\n?/gm, '');
  } else if (!modelo.includes('{pix}')) {
    msg = msg.trim() + '\nChave Pix: ' + pix;
  }
  return msg.trim();
}
function waNormalizarNumero(celular) {
  let digitos = String(celular || '').replace(/\D/g, '');
  if (digitos.length === 10 || digitos.length === 11) digitos = '55' + digitos;
  if ((digitos.length === 12 || digitos.length === 13)
      && digitos.startsWith('55')) return digitos;
  return '';
}
function waClientesDoBackup(conta) {
  const b = conta && conta.backup;
  if (!b || !b.dados) return [];
  let parsed = null;
  try { parsed = JSON.parse(b.dados); } catch (e) { return []; }
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.clientes)) return parsed.clientes;
  return [];
}
// Clientes que devem receber o lembrete automatico AGORA.
function waClientesDevidos(conta, config, agoraMs) {
  const agora = waAgoraFortaleza(agoraMs);
  const hojeCivil = waDiaCivilFortaleza(agoraMs);
  const hojeTexto = waDataFortaleza(agoraMs);
  const devidos = [];
  for (const cliente of waClientesDoBackup(conta)) {
    if (!cliente || typeof cliente !== 'object') continue;
    if (cliente.deletado || cliente.bloqueado) continue;
    if (cliente.criar_lembrete === false) continue;
    const vencimento = Number(cliente.vencimento) || 0;
    if (!vencimento) continue;
    const diasBruto = parseInt(cliente.lembrete_dias_antes, 10);
    const diasAntes = Number.isFinite(diasBruto)
      ? Math.max(0, Math.min(30, diasBruto)) : 3;
    const diaLembrete = waDiaCivilFortaleza(vencimento) - diasAntes;
    if (diaLembrete !== hojeCivil) continue;
    let horarioMin = parseInt(cliente.lembrete_horario_min, 10);
    if (!Number.isFinite(horarioMin) || horarioMin < 0
        || horarioMin >= 24 * 60) horarioMin = 9 * 60;
    if (agora.minutos < horarioMin) continue;
    // Horario comercial 8h-20h, salvo horario escolhido pelo usuario
    // fora dessa faixa (ai vale o horario dele, com 2h de tolerancia).
    const comercial = horarioMin >= 8 * 60 && horarioMin <= 20 * 60;
    if (comercial && agora.minutos > 20 * 60) continue;
    if (!comercial && agora.minutos > horarioMin + 120) continue;
    const numero = waNormalizarNumero(cliente.celular);
    if (!numero) continue;
    const chave = String(cliente.id || numero) + '|' + vencimento
      + '|' + hojeTexto;
    const reg = config.enviados[chave];
    // v512: registro antigo ok:true com ack 'sem_confirmacao' NAO foi
    // entregue (contava como enviado e travava o dia). Volta pra fila
    // como falha, respeitando tentativas/intervalo abaixo.
    const fantasma = !!(reg && reg.ok && reg.ack === 'sem_confirmacao');
    if (reg && reg.ok && !fantasma) continue; // ja enviado hoje
    if (reg && (!reg.ok || fantasma)) {
      // Falha NAO trava o dia (era o bug: 1a tentativa falhava e o
      // cliente nunca mais recebia). Tenta de novo apos o intervalo,
      // no maximo WA_MAX_TENTATIVAS vezes no dia.
      if ((reg.tentativas || 1) >= WA_MAX_TENTATIVAS) continue;
      if (agoraMs - (reg.ts || 0) < WA_RETRY_MS) continue;
    }
    devidos.push({ cliente, numero, chave,
      tentativa: reg ? (reg.tentativas || 1) + 1 : 1 });
  }
  return devidos;
}
function waDormir(ms) {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    if (t.unref) t.unref();
  });
}
let waAgendadorRodando = false;
let waAgendadorPendente = false;
let waAgendadorPendenteManual = false;
// v516 PROTECAO DA PRODUCAO: o agendador automatico NAO abre mais
// socket do WhatsApp sozinho. No Render gratis (512 MB) abrir o
// Baileys estourava a memoria (RSS 510 MB no log) e o Render
// reiniciava a instancia em ciclo, derrubando sync/painel/Pix dos
// compradores. Automatico so volta com WA_AGENDADOR_AUTOMATICO=1
// (servidor com mais memoria). Envio manual (teste/reenviar-hoje,
// toque explicito do usuario) continua conectando uma vez.
function waAgendadorAutomaticoLiberado() {
  return process.env.WA_AGENDADOR_AUTOMATICO === '1';
}
async function waRodarAgendador(opcoes) {
  const manual = !!(opcoes && opcoes.manual);
  // v514: pedido durante um lote em andamento (ex.: reenviar-hoje
  // tocado enquanto o lote anterior dorme 5s) nao se perde mais:
  // marca pendente e roda de novo ao terminar, em vez de esperar
  // o proximo minuto (ou parecer que o botao nao fez nada).
  if (waAgendadorRodando) {
    waAgendadorPendente = true;
    if (manual) waAgendadorPendenteManual = true;
    return;
  }
  waAgendadorRodando = true;
  try {
    for (const email of Object.keys(db.contas)) {
      const conta = db.contas[email];
      if (!conta || conta.bloqueada) continue;
      const config = await waObterConfig(conta.id);
      const diag = waDiagAgendador.get(conta.id) || {};
      diag.ultima_verificacao = Date.now();
      diag.ativo = !!config.ativo;
      diag.clientes_backup = waClientesDoBackup(conta).length;
      diag.backup_em = (conta.backup && conta.backup.atualizado_em) || 0;
      Object.assign(diag,
        waResumoHoje(config, waDataFortaleza(Date.now())));
      waDiagAgendador.set(conta.id, diag);
      if (!config.ativo) { diag.motivo = 'desligado'; continue; }
      const temSessao = WHATSAPP_MOCK
        ? !!config.mock_conectado : await waTemSessao(conta.id);
      if (!temSessao) { diag.motivo = 'sem_sessao'; continue; }
      const agoraMs = Date.now();
      const hojeTexto = waDataFortaleza(agoraMs);
      let enviadosHoje = config.contagem_dia[hojeTexto] || 0;
      diag.enviados_hoje = enviadosHoje;
      if (enviadosHoje >= WHATSAPP_LIMITE_DIA) {
        diag.motivo = 'limite_dia'; continue;
      }
      const devidos = waClientesDevidos(conta, config, agoraMs);
      diag.devidos = devidos.length;
      // v516: pausado = calcula diagnostico mas NAO conecta.
      if (!manual && !waAgendadorAutomaticoLiberado()) {
        diag.motivo = devidos.length
          ? 'agendador_pausado_memoria' : 'nenhum_devido';
        continue;
      }
      diag.motivo = devidos.length ? 'enviando' : 'nenhum_devido';
      // v514: nada devido = nenhum socket aberto. O agendador roda
      // a cada minuto, mas so conecta no WhatsApp quando ha
      // lembrete pra enviar (antes o socket podia ficar aberto
      // apos falha e o ciclo seguinte reabria por cima).
      if (!devidos.length) continue;
      try {
      let primeiro = true;
      for (const devido of devidos) {
        if (enviadosHoje >= WHATSAPP_LIMITE_DIA) break;
        if (!primeiro) {
          // Freio anti-spam: 30-90s entre mensagens (teste local pode
          // encurtar via WHATSAPP_INTERVALO_MS).
          const intervalo = parseInt(
            process.env.WHATSAPP_INTERVALO_MS || '', 10);
          await waDormir(Number.isFinite(intervalo) && intervalo >= 0
            ? intervalo : 30000 + Math.random() * 60000);
        }
        primeiro = false;
        const texto = waMontarMensagem(devido.cliente, config, Date.now());
        try {
          const resultado = await waEnviarTexto(
            conta, devido.numero, texto);
          diag.ultimo_ack = (resultado && resultado.ack) || '';
          diag.ultimo_destino_tipo =
            (resultado && resultado.destino_tipo) || '';
          diag.ultimo_envio = Date.now();
          if (!resultado || resultado.ack !== 'confirmado') {
            // sem_confirmacao NAO e entrega: registra falha pra
            // repetir em 5 min (ate 3x/dia), nao trava o dia.
            const e = new Error('sem_confirmacao ('
              + (diag.ultimo_destino_tipo || '?') + ')');
            e.ack = diag.ultimo_ack;
            e.destino_tipo = diag.ultimo_destino_tipo;
            throw e;
          }
          config.enviados[devido.chave] = { ts: Date.now(), ok: true,
            tentativas: devido.tentativa,
            ack: resultado.ack,
            destino_tipo: diag.ultimo_destino_tipo };
          diag.ultimo_erro = '';
          diag.enviados_hoje = enviadosHoje + 1;
          diag.motivo = 'enviado';
          enviadosHoje++;
          config.contagem_dia[hojeTexto] = enviadosHoje;
          console.log('WhatsApp: lembrete enviado (conta '
            + conta.email + ', total hoje ' + enviadosHoje + ').');
        } catch (e) {
          // Registra a falha com contador: nova tentativa apos
          // WA_RETRY_MS, ate WA_MAX_TENTATIVAS no dia (nao trava).
          const detalhe = String((e && e.message) || e).slice(0, 160);
          config.enviados[devido.chave] = { ts: Date.now(), ok: false,
            tentativas: devido.tentativa, erro: detalhe,
            ack: (e && e.ack) || '',
            destino_tipo: (e && e.destino_tipo) || '' };
          diag.ultimo_ack = (e && e.ack) || diag.ultimo_ack || '';
          diag.ultimo_destino_tipo =
            (e && e.destino_tipo) || diag.ultimo_destino_tipo || '';
          diag.ultimo_envio = Date.now();
          diag.ultimo_erro = detalhe;
          diag.motivo = 'falha_envio';
          console.error('WhatsApp: falha enviando lembrete (conta '
            + conta.email + ', tentativa ' + devido.tentativa + '):',
            detalhe);
          await waSalvarConfig(conta.id);
          break;
        }
        await waSalvarConfig(conta.id);
        Object.assign(diag, waResumoHoje(config, hojeTexto));
        // devidos recalculado apos o lote (senao a foto mostra o
        // numero de antes do envio ate a proxima verificacao).
        diag.devidos = waClientesDevidos(conta, config,
          Date.now()).length;
      }
      // Conecta sob demanda e desconecta depois do lote; espera 5s
      // com o socket aberto pra confirmacao nao se perder no fechamento.
      if (enviadosHoje > 0) await waDormir(5000);
      } finally {
        // v514: fecha o socket sempre (sucesso, falha ou excecao),
        // pra nao acumular socket/memoria entre verificacoes.
        waFecharSocket(conta.id);
      }
    }
  } catch (e) {
    console.error('WhatsApp: erro no agendador:',
      String((e && e.message) || e).slice(0, 200));
  } finally {
    waAgendadorRodando = false;
    if (waAgendadorPendente) {
      waAgendadorPendente = false;
      const pendManual = waAgendadorPendenteManual;
      waAgendadorPendenteManual = false;
      const tPend = setTimeout(
        () => { waRodarAgendador({ manual: pendManual })
          .catch(() => {}); }, 500);
      if (tPend.unref) tPend.unref();
    }
  }
}
setTimeout(() => { waRodarAgendador().catch(() => {}); }, 20000).unref();
setInterval(() => { waRodarAgendador().catch(() => {}); }, 60000).unref();

// Rotas /whatsapp/* (autenticadas pela sessao da conta, igual backup).
async function waTratarRota(req, res, url) {
  // v514: a rota inteira dentro do try. Antes, readBody/sessao/
  // config ficavam fora e responderEstado era devolvido sem
  // await: uma rejeicao escapava pro unhandledRejection e, com
  // o handler antigo, derrubava o processo (502/DOCTYPE na tela
  // e "End of input" no aplicativo). Agora sempre JSON.
  try {
  const body = await readBody(req);
  if (body.sessao_token && sessaoInvalidada(body.sessao_token)) {
    return sendJson(res, 401, ERRO_SESSAO_INVALIDA);
  }
  const conta = contaDaSessao(body.sessao_token, body.licenca_token);
  if (!conta) {
    return sendJson(res, 401, {
      erro: 'Entre na sua conta para usar o lembrete automático.',
      codigo: 'sem_sessao',
    });
  }
  registrarLocalizacao(conta, req);
  const config = await waObterConfig(conta.id);
  const responderEstado = async (extra) => {
    const temSessao = WHATSAPP_MOCK
      ? !!(config && config.mock_conectado)
      : await waTemSessao(conta.id);
    const estado = waEstadoPublico(conta.id, temSessao);
    return sendJson(res, 200, Object.assign({
      ok: true,
      estado: estado.estado,
      qr: estado.qr || null,
      codigo_pareamento: estado.codigo_pareamento || null,
      numero: estado.numero || '',
      erro: estado.erro || '',
      diagnostico: estado.diagnostico || null,
      ativo: !!config.ativo,
      limite_dia: WHATSAPP_LIMITE_DIA,
    }, extra || {}));
  };
  try {
    if (url.pathname === '/whatsapp/status') {
      return await responderEstado();
    }
    if (url.pathname === '/whatsapp/conectar') {
      if (WHATSAPP_MOCK) {
        config.mock_conectado = true;
        await waSalvarConfig(conta.id);
        waMarcarConectadoPainel(conta, true);
        return await responderEstado();
      }
      if (!carregarBaileys()) {
        return sendJson(res, 503, {
          erro: 'O servidor ainda não foi atualizado para o lembrete '
            + 'automático (falta a biblioteca do WhatsApp). Suba o '
            + 'server.js e o package.json novos e tente de novo.',
          codigo: 'whatsapp_indisponivel',
        });
      }
      await waAbrirConexao(conta, 25000, { novo: body.novo === true });
      return await responderEstado();
    }
    if (url.pathname === '/whatsapp/pareamento') {
      // Alternativa sem QR: codigo de 8 caracteres digitado no
      // proprio celular (Aparelhos conectados > Conectar com
      // numero de telefone). Resolve QR no mesmo aparelho e
      // contorna QR recusado.
      if (WHATSAPP_MOCK) {
        config.mock_conectado = true;
        await waSalvarConfig(conta.id);
        waMarcarConectadoPainel(conta, true);
        return await responderEstado({ codigo_pareamento: 'TESTE123' });
      }
      if (!carregarBaileys()) {
        return sendJson(res, 503, {
          erro: 'O servidor ainda não foi atualizado para o lembrete '
            + 'automático (falta a biblioteca do WhatsApp). Suba o '
            + 'server.js e o package.json novos e tente de novo.',
          codigo: 'whatsapp_indisponivel',
        });
      }
      const numero = waNormalizarNumero(body.numero);
      if (!numero) {
        return sendJson(res, 400, {
          erro: 'Digite seu número de WhatsApp com DDD, '
            + 'ex.: 98 98452-1715.',
          codigo: 'numero_invalido',
        });
      }
      const info = await waInfoSessao(conta.id);
      if (info.pareada) return await responderEstado();
      let cx = waConexoes.get(conta.id);
      const agora = Date.now();
      if (cx && cx.estado === 'aguardando_codigo'
          && cx.codigoPareamento && cx.codigoEm
          && agora - cx.codigoEm < 90000) {
        return await responderEstado();
      }
      if (cx && cx.ultimoPedidoCodigo
          && agora - cx.ultimoPedidoCodigo < 60000) {
        return sendJson(res, 429, {
          erro: 'Espere um minuto antes de pedir outro código, '
            + 'pra o WhatsApp não bloquear as tentativas.',
          codigo: 'pareamento_rapido_demais',
        });
      }
      // Socket limpo pra pedir o codigo (sem parcial da tentativa
      // anterior, inclusive do QR que falhou).
      await waAbrirConexao(conta, 25000, { novo: true });
      cx = waConexoes.get(conta.id);
      if (!cx || !cx.sock) {
        return sendJson(res, 502, {
          erro: 'Não consegui abrir a conexão com o WhatsApp agora'
            + (cx && cx.ultimoCodigo
              ? ' (código ' + cx.ultimoCodigo + ')' : '')
            + '. Tente de novo em instantes.',
          codigo: 'whatsapp_falha_conexao',
          diagnostico: waDiagnostico(conta.id),
        });
      }
      cx.ultimoPedidoCodigo = agora;
      try {
        const codigo = await cx.sock.requestPairingCode(numero);
        cx.codigoPareamento = String(codigo || '');
        cx.codigoEm = Date.now();
        cx.estado = 'aguardando_codigo';
        cx.qr = null;
        cx.ultimoErro = '';
        console.log('WhatsApp: codigo de pareamento gerado (conta '
          + conta.id + ').');
      } catch (e) {
        const cod = e && e.output ? e.output.statusCode : 0;
        cx.ultimoCodigo = cod || cx.ultimoCodigo || 0;
        cx.ultimoErro = 'O WhatsApp recusou o código de pareamento'
          + (cod ? ' (código ' + cod + ')' : '')
          + '. Confira o número e tente de novo em instantes.';
        console.error('WhatsApp: requestPairingCode falhou (conta '
          + conta.id + ', codigo ' + cod + '):',
          String((e && e.message) || e).slice(0, 160));
        return sendJson(res, 502, {
          erro: cx.ultimoErro,
          codigo: 'whatsapp_falha_pareamento',
          diagnostico: waDiagnostico(conta.id),
        });
      }
      return await responderEstado();
    }
    if (url.pathname === '/whatsapp/desconectar') {
      const cx = waConexoes.get(conta.id);
      if (cx && cx.sock) {
        try { await cx.sock.logout(); } catch (e) { /* ja fora */ }
        waFecharSocket(conta.id);
      }
      waConexoes.delete(conta.id);
      config.ativo = false;
      delete config.mock_conectado;
      await waApagarRegistro(conta.id).catch(() => {});
      await waSalvarConfig(conta.id);
      waMarcarConectadoPainel(conta, false);
      return await responderEstado();
    }
    if (url.pathname === '/whatsapp/config') {
      if (typeof body.ativo === 'boolean') config.ativo = body.ativo;
      if (typeof body.chave_pix === 'string') {
        config.chave_pix = body.chave_pix.trim().slice(0, 200);
      }
      if (typeof body.modelo === 'string') {
        config.modelo = body.modelo.trim().slice(0, 1000);
      }
      await waSalvarConfig(conta.id);
      if (config.ativo) {
        const tCfg = setTimeout(
          () => { waRodarAgendador().catch(() => {}); }, 2000);
        if (tCfg.unref) tCfg.unref();
      }
      return await responderEstado();
    }
    if (url.pathname === '/whatsapp/reenviar-hoje') {
      // v513 (teste/recuperacao): apaga as marcas de envio de HOJE
      // desta conta (registros + contagem do dia) e dispara o
      // agendador na hora, pra lembrete devido de hoje sair de novo
      // mesmo se um envio anterior foi registrado sem chegar.
      const hojeTexto = waDataFortaleza(Date.now());
      const sufixo = '|' + hojeTexto;
      let limpos = 0;
      for (const chave of Object.keys(config.enviados)) {
        if (chave.endsWith(sufixo)) {
          delete config.enviados[chave];
          limpos++;
        }
      }
      delete config.contagem_dia[hojeTexto];
      await waSalvarConfig(conta.id);
      const diag = waDiagAgendador.get(conta.id) || {};
      Object.assign(diag, waResumoHoje(config, hojeTexto));
      diag.enviados_hoje = 0;
      diag.motivo = 'reenvio_solicitado';
      waDiagAgendador.set(conta.id, diag);
      console.log('WhatsApp: reenvio de hoje solicitado (conta '
        + conta.id + ', registros limpos ' + limpos + ').');
      // v516: toque explicito = manual, fura a pausa do automatico.
      const tReenvio = setTimeout(
        () => { waRodarAgendador({ manual: true }).catch(() => {}); },
        500);
      if (tReenvio.unref) tReenvio.unref();
      return await responderEstado({
        reenvio_solicitado: true,
        registros_limpos: limpos,
        mensagem: 'Pronto: apaguei as marcas de envio de hoje ('
          + limpos + ') e pedi pro servidor enviar de novo os '
          + 'lembretes devidos de hoje. Espere 1 a 2 minutos e '
          + 'confira o WhatsApp.',
      });
    }
    if (url.pathname === '/whatsapp/teste') {
      const temSessao = WHATSAPP_MOCK
        ? !!config.mock_conectado : await waTemSessao(conta.id);
      if (!temSessao) {
        return sendJson(res, 400, {
          erro: 'Conecte seu WhatsApp pelo código ou QR code antes de '
            + 'enviar o teste.',
          codigo: 'whatsapp_desconectado',
          diagnostico: waDiagnostico(conta.id),
        });
      }
      const textoTeste = '✅ Teste do D2STREAMING Clientes: o lembrete '
        + 'automático no WhatsApp está funcionando neste número. '
        + 'É só um teste, pode ignorar.';
      const registrarTeste = (ok, detalhe, ack) => {
        let cx = waConexoes.get(conta.id);
        if (!cx) { cx = { sock: null, estado: 'conectado' };
          waConexoes.set(conta.id, cx); }
        cx.ultimoTeste = { em: Date.now(), ok: !!ok,
          detalhe: String(detalhe || '').slice(0, 160),
          ack: ack || '' };
      };
      try {
        if (WHATSAPP_MOCK) {
          const rMock = await waEnviarTexto(
            conta, '5500000000000', textoTeste);
          if (!rMock || rMock.ack !== 'confirmado') {
            registrarTeste(false, 'sem_confirmacao', 'sem_confirmacao');
            return sendJson(res, 502, {
              erro: 'O teste foi enviado mas o WhatsApp não confirmou '
                + 'a entrega (sem_confirmacao). Confira a conversa '
                + 'consigo mesmo; se não chegou, tente de novo.',
              codigo: 'whatsapp_sem_confirmacao',
              teste_ack: 'sem_confirmacao',
              diagnostico: waDiagnostico(conta.id),
            });
          }
          registrarTeste(true, 'mock', 'confirmado');
          return await responderEstado({ teste_enviado: true,
            numero: '5500000000000', teste_ack: 'confirmado' });
        }
        const sock = await waGarantirConectado(conta, 60000,
          { ignorarBackoff: true });
        if (!sock) {
          registrarTeste(false, 'sem_conexao', '');
          return sendJson(res, 400, {
            erro: 'Não consegui conectar no seu WhatsApp agora. '
              + 'Confira se o aparelho continua conectado em '
              + 'WhatsApp > Aparelhos conectados e tente de novo.',
            codigo: 'whatsapp_desconectado',
            diagnostico: waDiagnostico(conta.id),
          });
        }
        const eu = sock.user || {};
        // sock.user.id no Baileys 7 pode ser LID (ou vir com sufixo de
        // aparelho); o teste vai pro JID de telefone, conversa consigo
        // mesmo. phoneNumber traz o numero quando id e LID.
        const cxAtual = waConexoes.get(conta.id);
        const numero = waNumeroDoJid(eu.phoneNumber)
          || (eu.id && String(eu.id).endsWith('@s.whatsapp.net')
            ? waNumeroDoJid(eu.id) : '')
          || (cxAtual && cxAtual.numero) || '';
        if (!numero) throw new Error('sem_numero');
        const destino = await waResolverDestino(sock, numero, true);
        const resultado = await waEnviarConfirmado(
          sock, destino.jid, textoTeste);
        // Mantem o socket aberto 5s: fechar na hora podia matar a
        // entrega/confirmacao da mensagem recem-enviada.
        await waDormir(5000);
        waFecharSocket(conta.id);
        if (!resultado || resultado.ack !== 'confirmado') {
          registrarTeste(false,
            'sem_confirmacao (' + destino.tipo + ')', 'sem_confirmacao');
          console.log('WhatsApp: teste sem confirmacao (conta '
            + conta.id + ', destino ' + destino.tipo + ').');
          return sendJson(res, 502, {
            erro: 'O teste foi enviado mas o WhatsApp não confirmou '
              + 'a entrega. Confira a conversa consigo mesmo; '
              + 'se não chegou, tente de novo em instantes.',
            codigo: 'whatsapp_sem_confirmacao',
            teste_ack: 'sem_confirmacao',
            diagnostico: waDiagnostico(conta.id),
          });
        }
        registrarTeste(true, 'enviado (' + destino.tipo + ')',
          resultado.ack);
        console.log('WhatsApp: teste enviado (conta ' + conta.id
          + ', ack ' + resultado.ack + ').');
        return await responderEstado({ teste_enviado: true, numero,
          teste_ack: resultado.ack });
      } catch (e) {
        waFecharSocket(conta.id);
        const detalhe = String((e && e.message) || e).slice(0, 160);
        registrarTeste(false, detalhe, '');
        console.error('WhatsApp: falha no teste (conta ' + conta.id
          + '):', detalhe);
        return sendJson(res, 502, {
          erro: 'Não consegui enviar o teste agora (' + detalhe + '). '
            + 'Confira a conexão do WhatsApp e tente de novo em '
            + 'instantes.',
          codigo: 'whatsapp_falha_envio',
          diagnostico: waDiagnostico(conta.id),
        });
      }
    }

    return sendJson(res, 404, { erro: 'rota nao encontrada' });
  } catch (e) {
    console.error('WhatsApp: erro na rota ' + url.pathname + ':',
      String((e && e.message) || e).slice(0, 200));
    return sendJson(res, 500, {
      erro: 'Erro no lembrete automático. Tente de novo em instantes.',
      codigo: 'whatsapp_erro',
    });
  }
  } catch (e) {
    console.error('WhatsApp: erro na rota ' + url.pathname + ':',
      String((e && e.message) || e).slice(0, 200));
    return sendJson(res, 500, {
      erro: 'Erro no lembrete automático. Tente de novo em instantes.',
      codigo: 'whatsapp_erro',
    });
  }
}

// ---------- HTTP ----------
function sendJson(res, code, obj) {
  if (res.headersSent) { try { res.end(); } catch (_) {} return; }
  const data = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve) => {
    let chunks = '';
    // Prazo maximo pro corpo chegar inteiro: conexao que para no meio
    // nao fica pendurada ocupando o servidor.
    const prazo = setTimeout(() => { req.destroy(); resolve({}); }, 60000);
    const fim = (valor) => { clearTimeout(prazo); resolve(valor); };
    req.on('data', (c) => { chunks += c; if (chunks.length > 8e6) req.destroy(); });
    req.on('end', () => {
      try { fim(chunks ? JSON.parse(chunks) : {}); } catch (e) { fim({}); }
    });
    req.on('error', () => fim({}));
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<h1>D2STREAMING Clientes - servidor online</h1><p>Assinatura: R$ ' +
        precoAtual().toFixed(2).replace('.', ',') + '/mes, ' + diasTeste() + ' dias gratis de teste.' +
        (MODO_TESTE ? ' <b>(MODO TESTE - Pix ficticio)</b>' : '') + '</p><p>Confirmacao por e-mail: ' +
        (EMAIL_CONFIGURADO ? 'ativa.' : 'ainda nao configurada.') +
        '</p><p>Backup na nuvem: ativo.</p><p>Banco de dados: ' +
        (bancoEstado === 'ativo' ? 'ativo (contas guardadas fora do Render).'
          : bancoEstado === 'erro'
            ? 'configurado, mas com erro de conexao (usando arquivo local).'
            : 'ainda nao configurado (contas no arquivo local).') +
        '</p><p>Painel do dono (/admin): ' +
        (painelConfigurado() ? 'ativo.' : 'ainda nao configurado.') + '</p>');
      return;
    }


    // ----- painel do dono (/admin) -----
    if (url.pathname === '/admin' || url.pathname.startsWith('/admin/')) {
      if (!painelConfigurado()) {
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
      // ----- recuperacao da senha do painel (antes de entrar) -----
      if (req.method === 'GET' && url.pathname === '/admin/recuperar') {
        return sendHtml(res, 200, paginaRecuperarAdmin('', ''));
      }
      if (req.method === 'POST' && url.pathname === '/admin/recuperar/enviar') {
        const destino = emailDonoDestino();
        if (!EMAIL_CONFIGURADO && !MODO_TESTE) {
          return sendHtml(res, 503, paginaRecuperarAdmin(
            'O envio de e-mail da recuperação ainda não está configurado '
            + 'neste servidor. Nesse caso, troque a senha na variável '
            + 'ADMIN_SENHA no Render (Environment) e salve para reiniciar.', ''));
        }
        if (!destino || !EMAIL_RE.test(destino)) {
          return sendHtml(res, 503, paginaRecuperarAdmin(
            'Não há um e-mail do dono configurado para receber o código. '
            + 'Confira as variáveis EMAIL_DONO / EMAIL_REMETENTE no Render.', ''));
        }
        const ip = ipDoPedido(req);
        const agora = Date.now();
        const anterior = codigos[destino + '|admin-recuperar'];
        if (anterior && agora - anterior.ultimo_envio < CODIGO_REENVIO_MS) {
          const espera = Math.ceil(
            (CODIGO_REENVIO_MS - (agora - anterior.ultimo_envio)) / 1000);
          return sendHtml(res, 429, paginaRecuperarAdmin(
            'Aguarde ' + espera + 's para pedir outro código.', ''));
        }
        const enviosEmail = (enviosCodigo[destino] || [])
          .filter((t) => agora - t < 60 * 60 * 1000);
        enviosCodigo[destino] = enviosEmail;
        const enviosIp = (enviosRecuperacaoAdmin[ip] || [])
          .filter((t) => agora - t < 60 * 60 * 1000);
        enviosRecuperacaoAdmin[ip] = enviosIp;
        if (enviosEmail.length >= CODIGO_MAX_ENVIOS_HORA
            || enviosIp.length >= CODIGO_MAX_ENVIOS_HORA) {
          return sendHtml(res, 429, paginaRecuperarAdmin(
            'Muitos códigos pedidos. Aguarde uma hora e tente de novo.', ''));
        }
        const codigo = gerarCodigo(destino, 'admin-recuperar');
        enviosRecuperacaoAdmin[ip].push(agora);
        if (!EMAIL_CONFIGURADO) {
          // Modo teste (local): codigo so no console, nunca na resposta.
          console.log('[MODO TESTE] Codigo de recuperacao do painel para '
            + destino + ': ' + codigo);
          return sendHtml(res, 200, paginaRecuperarAdmin('',
            'Código gerado (modo teste). Digite ele no passo 2.'));
        }
        try {
          await enviarEmailBrevo(destino,
            'Código para recuperar a senha do painel — D2STREAMING Clientes',
            'Olá!\n'
            + 'Seu código para definir uma nova senha do painel do dono é '
            + codigo + '.\n'
            + 'Vale por 10 minutos. Digite ele na tela de recuperação do painel.\n'
            + 'Se não foi você que pediu, ignore este e-mail — sua senha continua a mesma.');
        } catch (e) {
          delete codigos[destino + '|admin-recuperar'];
          enviosCodigo[destino] = (enviosCodigo[destino] || []).slice(0, -1);
          enviosRecuperacaoAdmin[ip] = enviosRecuperacaoAdmin[ip].slice(0, -1);
          console.error('Erro enviando codigo de recuperacao do painel:', e.message);
          return sendHtml(res, 502, paginaRecuperarAdmin(
            'Não consegui enviar o código pro seu e-mail agora. '
            + 'Confira e tente de novo daqui a pouco.', ''));
        }
        console.log('Codigo de recuperacao do painel enviado pro e-mail do dono.');
        return sendHtml(res, 200, paginaRecuperarAdmin('',
          'Código enviado pro seu e-mail (' + mascararEmail(destino)
          + '). Confira a caixa de entrada e o spam, e digite ele no passo 2.'));
      }
      if (req.method === 'POST' && url.pathname === '/admin/recuperar/redefinir') {
        const destino = emailDonoDestino();
        const form = await readForm(req);
        const novaSenha = String(form.nova_senha || '');
        const confirmar = String(form.confirmar_senha || '');
        if (novaSenha.length < 8) {
          return sendHtml(res, 400, paginaRecuperarAdmin(
            'A nova senha precisa ter pelo menos 8 caracteres.', ''));
        }
        if (novaSenha !== confirmar) {
          return sendHtml(res, 400, paginaRecuperarAdmin(
            'As duas senhas não conferem. Digite a mesma senha nos dois campos.', ''));
        }
        if (!destino || !EMAIL_RE.test(destino)) {
          return sendHtml(res, 503, paginaRecuperarAdmin(
            'Não há um e-mail do dono configurado. Confira as variáveis '
            + 'EMAIL_DONO / EMAIL_REMETENTE no Render.', ''));
        }
        const erroCodigo = conferirCodigo(destino, 'admin-recuperar', form.codigo);
        if (erroCodigo) {
          return sendHtml(res, erroCodigo.http, paginaRecuperarAdmin(
            erroCodigo.erro.replace('"Reenviar código"', '"Enviar código"'), ''));
        }
        definirSenhaAdmin(novaSenha);
        delete tentativasAdmin[ipDoPedido(req)];
        console.log('Senha do painel redefinida pela recuperacao por e-mail.');
        notificarDono('🔐 Senha do painel foi alterada',
          'A senha do painel do dono foi redefinida pela recuperação por '
          + 'e-mail. Se não foi você, entre no painel e troque de novo '
          + 'pelo "Esqueci minha senha" agora mesmo.');
        return sendHtml(res, 200, paginaLoginAdmin('',
          '✅ Senha nova salva! Entre com a nova senha. '
          + 'As sessões antigas do painel foram encerradas.'));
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
        // Alterar os planos: so o dono, logado no painel.
        if (!sessaoAdminValida(req)) {
          return sendHtml(res, 401, paginaLoginAdmin(
            'Entre no painel para alterar os planos.'));
        }
        const form = await readForm(req);
        const diasP = parseInt(form.dias_plano, 10);
        const diasT = parseInt(form.dias_teste, 10);
        let erro = '';
        // Formulario novo: plano0..3 nome/preco/limite. Formulario
        // antigo (so preco) continua aceito: vira o preco do Base.
        let novosPlanos = null;
        if (form.plano0_preco !== undefined) {
          novosPlanos = [];
          for (let i = 0; i < PLANOS_PADRAO.length && !erro; i++) {
            const nome = String(form['plano' + i + '_nome'] || '')
              .trim().slice(0, 30);
            const precoPl = parseValorBR(form['plano' + i + '_preco']);
            const limitePl = parseInt(form['plano' + i + '_limite'], 10);
            if (!nome) {
              erro = 'Nome do plano ' + (i + 1) + ' vazio: digite um nome.';
            } else if (precoPl === null || precoPl <= 0 || precoPl > 1000) {
              erro = 'Valor do plano ' + nome + ' inválido: digite um '
                + 'valor maior que zero e até R$ 1.000,00, por exemplo 19,99.';
            } else if (!Number.isFinite(limitePl) || limitePl < 1
                || limitePl > 100000) {
              erro = 'Limite do plano ' + nome + ' inválido: digite um '
                + 'número de 1 a 100000 cadastros.';
            } else {
              novosPlanos.push({
                id: PLANOS_PADRAO[i].id, nome, preco: precoPl, limite: limitePl,
              });
            }
          }
        } else {
          const preco = parseValorBR(form.preco);
          if (preco === null || preco <= 0 || preco > 1000) {
            erro = 'Valor inválido: digite um valor maior que zero e até '
              + 'R$ 1.000,00, por exemplo 19,90.';
          } else {
            novosPlanos = planosAtual();
            novosPlanos[0].preco = preco;
          }
        }
        if (!erro && (!Number.isFinite(diasP) || diasP < 1 || diasP > 366)) {
          erro = 'Dias do plano inválidos: digite um número de 1 a 366.';
        } else if (!erro && (!Number.isFinite(diasT) || diasT < 0 || diasT > 90)) {
          erro = 'Dias de teste inválidos: digite um número de 0 a 90.';
        }
        if (erro) return sendHtml(res, 400, paginaPainelAdmin(url, { erro, secao: 'plano' }));
        db.config = Object.assign({}, db.config, {
          planos: novosPlanos,
          preco: novosPlanos[0].preco, // legado: preco do Base
          dias_plano: diasP, dias_teste: diasT,
          alterado_em: Date.now(),
        });
        salvar();
        console.log('Planos alterados no painel: '
          + novosPlanos.map((x) => x.nome + ' R$ ' + x.preco.toFixed(2)
            + '/' + x.limite).join(', ')
          + ' / ' + diasP + ' dias, teste ' + diasT + ' dias');
        return sendHtml(res, 200, paginaPainelAdmin(url, {
          secao: 'plano',
          ok: '✅ Planos salvos: '
            + novosPlanos.map((x) => x.nome + ' ' + formatarReais(x.preco)
              + '/mês até ' + x.limite + ' cadastros').join(' • ')
            + '. Teste grátis de ' + diasT + ' dia(s). '
            + 'Já vale para os próximos Pix.',
        }));
      }
      // ----- acoes do painel (v3.7): so o dono, logado -----
      const ROTAS_ADMIN_POST = ['/admin/conta/dias', '/admin/conta/bloquear',
        '/admin/notificacoes', '/admin/cupom/criar', '/admin/cupom/alternar',
        '/admin/cupom/excluir', '/admin/aviso', '/admin/atualizacao'];
      if (req.method === 'POST' && ROTAS_ADMIN_POST.includes(url.pathname)) {
        if (!sessaoAdminValida(req)) {
          return sendHtml(res, 401, paginaLoginAdmin(
            'Entre no painel para usar esta função.'));
        }
        const form = await readForm(req);
        const SECAO_DA_ROTA = {
          '/admin/conta/dias': 'contas',
          '/admin/conta/bloquear': 'contas',
          '/admin/notificacoes': 'config',
          '/admin/cupom/criar': 'cupons',
          '/admin/cupom/alternar': 'cupons',
          '/admin/cupom/excluir': 'cupons',
          '/admin/aviso': 'aviso',
          '/admin/atualizacao': 'atualizacao',
        };
        const responder = (ok, erro) => sendHtml(res, erro ? 400 : 200,
          paginaPainelAdmin(new URL('/admin', 'http://localhost'),
            erro ? { erro, secao: SECAO_DA_ROTA[url.pathname] }
              : { ok, secao: SECAO_DA_ROTA[url.pathname] }));

        if (url.pathname === '/admin/conta/dias') {
          const email = normalizarEmail(form.email);
          const conta = db.contas[email];
          const dias = parseInt(form.dias, 10);
          // acao ausente = aumentar (formularios antigos); qualquer
          // outro valor fora dos tres modos e recusado.
          const acao = form.acao === undefined || form.acao === ''
            ? 'aumentar' : form.acao;
          if (!conta) return responder(null, 'Conta não encontrada: ' + email);
          if (acao !== 'aumentar' && acao !== 'diminuir'
              && acao !== 'definir') {
            return responder(null,
              'Ação inválida: escolha Aumentar, Diminuir ou Definir total.');
          }
          const minimo = acao === 'definir' ? 0 : 1;
          if (!Number.isFinite(dias) || dias < minimo || dias > 3650
              || String(form.dias).trim() !== String(dias)) {
            return responder(null, 'Dias inválidos: digite um número '
              + 'inteiro de ' + minimo + ' a 3650.');
          }
          const agora = Date.now();
          if (acao === 'aumentar') {
            // Vencida reativa a partir de hoje; ativa soma no prazo.
            const base = Math.max(agora, conta.expira_em || 0);
            conta.expira_em = base + dias * DIA_MS;
          } else if (acao === 'definir') {
            // Total exato de dias restantes a partir de agora;
            // 0 vence na hora, >0 reativa conta vencida. Nada apagado.
            conta.expira_em = agora + dias * DIA_MS;
          } else {
            // Diminuir: o vencimento volta N dias; se passar de hoje a
            // conta fica vencida (status deriva de expira_em), sem
            // apagar conta, backup nem historico.
            conta.expira_em = (conta.expira_em || agora) - dias * DIA_MS;
          }
          // Aparelhos vinculados acompanham o novo prazo exatamente
          // (nos dois sentidos, para a diminuicao valer tambem neles).
          for (const id of Object.keys(db.licencas)) {
            const lic = db.licencas[id];
            if (lic.conta_email === conta.email) {
              lic.expira_em = conta.expira_em;
            }
          }
          salvar();
          // Ajuste manual nao e pagamento: nada entra no historico.
          console.log('Painel: dias ' + acao + ' ' + dias
            + ' para ' + email);
          const restantes = diasRestantesDe(conta.expira_em, agora);
          return responder((acao === 'definir'
            ? '🎯 Pronto: total definido em ' + dias
              + ' dia(s) restantes para ' + email + '. '
            : (acao === 'aumentar' ? '➕ Pronto: +' : '➖ Pronto: -')
              + dias + ' dia(s) para ' + email + '. ')
            + (conta.expira_em > agora
              ? 'Novo vencimento: ' + formatarData(conta.expira_em)
                + ' (' + restantes + ' dia(s) restantes).'
              : 'A conta ficou VENCIDA (venceu em '
                + formatarData(conta.expira_em) + '); os dados dela '
                + 'continuam guardados.'));
        }

        if (url.pathname === '/admin/conta/bloquear') {
          const email = normalizarEmail(form.email);
          const conta = db.contas[email];
          if (!conta) return responder(null, 'Conta não encontrada: ' + email);
          if (form.acao === 'bloquear') {
            conta.bloqueada = true;
            conta.bloqueado_em = Date.now();
            salvar();
            console.log('Painel: conta bloqueada:', email);
            return responder('🚫 Conta bloqueada: ' + email
              + '. Ela perdeu o acesso e não consegue pagar até você desbloquear.');
          }
          if (form.acao === 'desbloquear') {
            conta.bloqueada = false;
            delete conta.bloqueado_em;
            salvar();
            console.log('Painel: conta desbloqueada:', email);
            return responder('🔓 Conta desbloqueada: ' + email
              + '. Voltou com o prazo que tinha (vence em '
              + formatarData(conta.expira_em) + ').');
          }
          return responder(null, 'Ação inválida.');
        }

        if (url.pathname === '/admin/notificacoes') {
          db.notificacoes_dono = { ativo: form.ativo === '1' };
          salvar();
          return responder(db.notificacoes_dono.ativo
            ? '🔔 Avisos pro dono ligados: conta nova e pagamento aprovado '
              + 'chegam no seu e-mail.'
            : '🔕 Avisos pro dono desligados.');
        }

        if (url.pathname === '/admin/cupom/criar') {
          const codigo = normalizarCupom(form.codigo);
          const tipo = form.tipo === 'fixo' ? 'fixo' : 'percentual';
          const valor = parseValorBR(form.valor);
          const limite = String(form.limite_usos || '').trim()
            ? parseInt(form.limite_usos, 10) : null;
          let validade = null, validadeData = null;
          const validadeTxt = String(form.validade || '').trim();
          if (validadeTxt) {
            const m = validadeTxt.match(/^(\d{4})-(\d{2})-(\d{2})$/);
            if (!m) return responder(null, 'Validade do cupom inválida.');
            // Vale ate o fim do dia escolhido (UTC).
            validade = Date.UTC(+m[1], +m[2] - 1, +m[3], 23, 59, 59, 999);
            validadeData = validadeTxt;
          }
          if (!/^[A-Z0-9_-]{2,30}$/.test(codigo)) {
            return responder(null, 'Código do cupom inválido: use de 2 a 30 '
              + 'letras/números (sem espaço nem acento), ex.: NATAL10.');
          }
          if (db.cupons[codigo]) {
            return responder(null, 'Já existe um cupom com o código ' + codigo + '.');
          }
          if (valor === null || valor <= 0
              || (tipo === 'percentual' && valor > 100)) {
            return responder(null, tipo === 'percentual'
              ? 'Desconto inválido: digite uma porcentagem de 1 a 100.'
              : 'Desconto inválido: digite um valor em reais maior que zero, ex.: 5,00.');
          }
          if (limite !== null && (!Number.isFinite(limite) || limite < 1)) {
            return responder(null,
              'Limite de usos inválido: digite um número a partir de 1, ou deixe vazio.');
          }
          db.cupons[codigo] = {
            codigo, tipo, valor, validade, validade_data: validadeData,
            limite_usos: limite, ativo: true, usos: [], criado_em: Date.now(),
          };
          salvar();
          console.log('Painel: cupom criado:', codigo);
          return responder('🏷️ Cupom ' + codigo + ' criado e ativo: '
            + (tipo === 'percentual'
              ? String(valor).replace('.', ',') + '% de desconto'
              : formatarReais(valor) + ' de desconto') + '.');
        }

        if (url.pathname === '/admin/cupom/alternar'
            || url.pathname === '/admin/cupom/excluir') {
          const codigo = normalizarCupom(form.codigo);
          const cupom = db.cupons[codigo];
          if (!cupom) return responder(null, 'Cupom não encontrado: ' + codigo);
          if (url.pathname === '/admin/cupom/excluir') {
            delete db.cupons[codigo];
            salvar();
            console.log('Painel: cupom excluido:', codigo);
            return responder('🗑️ Cupom ' + codigo + ' excluído.');
          }
          cupom.ativo = !cupom.ativo;
          salvar();
          return responder(cupom.ativo
            ? '✅ Cupom ' + codigo + ' ativado.'
            : '⛔ Cupom ' + codigo + ' desativado: ninguém consegue usar '
              + 'até você ativar de novo.');
        }

        if (url.pathname === '/admin/atualizacao') {
          // v3.9: versao mais nova do app (so o dono, logado; sem
          // sessao ja respondeu 401 la em cima). Invalido = 400, nao salva.
          const versaoApp = String(form.versao_app || '').trim();
          const codigoTxt = String(form.versao_codigo_app || '').trim();
          const linkDownload = String(form.link_download_app || '').trim();
          if (!versaoAppValida(versaoApp)) {
            return responder(null, 'Número da versão inválido: use o '
              + 'formato X.Y ou X.Y.Z, por exemplo 3.9 ou 3.9.1.');
          }
          if (!/^\d+$/.test(codigoTxt)
              || parseInt(codigoTxt, 10) <= 0
              || parseInt(codigoTxt, 10) > 2147483647) {
            return responder(null, 'Código da versão inválido: digite um '
              + 'número inteiro positivo (4.0 = 22, próxima 23...).');
          }
          if (!linkDownloadValido(linkDownload)) {
            return responder(null, 'Link de download inválido: digite um '
              + 'link completo começando com http:// ou https://');
          }
          const codigoApp = parseInt(codigoTxt, 10);
          db.config = Object.assign({}, db.config, {
            versao_app: versaoApp,
            versao_codigo_app: codigoApp,
            link_download_app: linkDownload,
            atualizacao_alterada_em: Date.now(),
          });
          salvar();
          console.log('Painel: atualizacao do app salva: versao '
            + versaoApp + ' (codigo ' + codigoApp + ')');
          return responder('🔄 Atualização salva: versão ' + versaoApp
            + ' (código ' + codigoApp + '). Quem tiver versão antiga '
            + 'recebe o aviso ao abrir o aplicativo.');
        }

        if (url.pathname === '/admin/aviso') {
          const texto = String(form.texto || '').trim().slice(0, 500);
          const ativo = form.ativo === '1';
          const validadeTxt = String(form.validade || '').trim();
          let validade = null;
          if (validadeTxt) {
            validade = Date.parse(validadeTxt);
            if (!Number.isFinite(validade)) {
              return responder(null, 'Validade do aviso inválida.');
            }
          }
          if (ativo && !texto) {
            return responder(null,
              'Escreva o texto do aviso antes de ligar a exibição.');
          }
          db.aviso_compradores = {
            texto, ativo, validade, validade_texto: validadeTxt,
            atualizado_em: Date.now(),
          };
          salvar();
          console.log('Painel: aviso aos compradores salvo (ativo=' + ativo + ')');
          return responder(ativo
            ? '📣 Aviso salvo e aparecendo no aplicativo dos compradores.'
            : '📣 Aviso salvo e desligado: não aparece no aplicativo.');
        }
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
      // v3.9: finalidade "senha" NAO barra e-mail sem conta no servidor.
      // Se o licencas.json foi apagado (plano gratis do Render), a conta
      // some daqui, mas o dono do e-mail ainda prova a posse com o codigo
      // e a conta e recuperada/recriada no /conta/redefinir-senha. Tambem
      // evita revelar quais e-mails tem conta. Os limites de reenvio e de
      // envios por hora abaixo continuam valendo contra abuso.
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
        notificarDono('🎉 Conta nova — D2STREAMING Clientes',
          'Uma conta nova foi criada no D2STREAMING Clientes: ' + email + '.');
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
      registrarLocalizacao(conta, req);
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
          erro: 'Não achei conta com este e-mail. Confira o e-mail, toque em '
            + '"Esqueci minha senha" para recuperar pelo código do e-mail, '
            + 'ou crie uma conta.',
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
      registrarLocalizacao(conta, req);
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
      if (!String(body.codigo || '').trim()) {
        return sendJson(res, 400, {
          erro: 'Digite o código de 6 números que chegou no seu e-mail.',
          codigo: 'codigo_faltando',
        });
      }
      // v3.9: o codigo e conferido ANTES de olhar se a conta existe.
      // Codigo certo = dono do e-mail provado. So entao:
      //  - conta existe com senha: troca a senha (comportamento de antes);
      //  - conta restaurada sem senha (wipe + sessao antiga): define a
      //    senha mantendo id, validade e backup;
      //  - conta sumiu de vez (wipe sem sessao): recria a conta agora.
      //    A validade vem do aparelho/comprovante se houver (vincular
      //    abaixo); sem validade nenhuma, comeca os dias gratis de teste,
      //    igual a um cadastro novo com esse e-mail — sem brecha nova,
      //    porque o cadastro normal ja daria o mesmo teste e conta que
      //    existe (mesmo vencida) nunca cai neste ramo.
      const erroCodigo = conferirCodigo(email, 'senha', body.codigo);
      if (erroCodigo) {
        return sendJson(res, erroCodigo.http,
          { erro: erroCodigo.erro, codigo: erroCodigo.codigo });
      }
      let conta = db.contas[email];
      let contaRecriada = false;
      if (!conta) {
        conta = {
          id: crypto.randomUUID(), email, salt: null, senha_hash: null,
          criado_em: Date.now(), expira_em: 0, pagou: false,
        };
        db.contas[email] = conta;
        contaRecriada = true;
        // O app manda o comprovante assinado da conta (licenca_token):
        // se ele conferir, a validade paga/teste dele e herdada, para
        // quem ja pagou nao cair so nos dias gratis apos o wipe. E o
        // mesmo principio da migracao de licenca do aparelho no login:
        // posse do comprovante + codigo do e-mail.
        const compConta = conferirPayload(body.licenca_token);
        if (compConta && compConta.c && Number.isFinite(compConta.e)
            && compConta.e > 0) {
          conta.expira_em = compConta.e;
          conta.pagou = compConta.p === 1;
        }
        console.log('Conta recriada via esqueci minha senha:', email);
      } else if (!conta.senha_hash) {
        delete conta.restaurada;
        console.log('Senha definida para conta restaurada via codigo:', email);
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
      if (contaRecriada && !conta.expira_em) {
        // Conta recriada sem validade herdada do aparelho: comeca os dias
        // gratis de teste, igual a um cadastro novo (ver nota da v3.9).
        conta.expira_em = Date.now() + diasTeste() * DIA_MS;
        salvar();
      }
      if (contaRecriada) {
        notificarDono('♻️ Conta recuperada — D2STREAMING Clientes',
          'A conta ' + email + ' nao estava mais no servidor (provavel '
          + 'apagamento da lista no plano gratis) e foi recriada pelo '
          + '"esqueci minha senha" com o codigo do e-mail.');
      }
      console.log('Senha redefinida via codigo:', email);
      return sendJson(res, 200, Object.assign(statusConta(conta), {
        sessao_token: assinarSessao(conta),
      }));
    }



    // ----- conta: excluir conta de vez (v5.15) -----
    // Autenticado pela sessao + senha da conta. Apaga a conta (com o
    // backup na nuvem que vive nela), desvincula/apaga licencas de
    // aparelho ligadas a ela, apaga a sessao de WhatsApp guardada e
    // deixa lapide do id para sessao antiga nao recriar a conta.
    // Historico de pagamentos do dono fica, sem o e-mail (anonimizado).
    if (req.method === 'POST' && url.pathname === '/conta/excluir') {
      const body = await readBody(req);
      if (body.sessao_token && sessaoInvalidada(body.sessao_token)) {
        return sendJson(res, 401, ERRO_SESSAO_INVALIDA);
      }
      const conta = contaDaSessao(body.sessao_token, body.licenca_token);
      if (!conta) {
        return sendJson(res, 401, {
          erro: 'Entre na sua conta para excluir.',
          codigo: 'sem_sessao',
        });
      }
      if (loginBloqueado(conta.email)) {
        return sendJson(res, 429, {
          erro: 'Muitas tentativas erradas. Aguarde 10 minutos e tente de novo.',
          codigo: 'bloqueado',
        });
      }
      if (!conta.senha_hash) {
        return sendJson(res, 400, {
          erro: 'Sua conta ainda não tem senha definida. Use "Esqueci '
            + 'minha senha" na tela de entrada para definir uma e '
            + 'depois excluir.',
          codigo: 'sem_senha',
        });
      }
      if (!senhaConfere(conta, String(body.senha || ''))) {
        registrarFalhaLogin(conta.email);
        return sendJson(res, 401, {
          erro: 'Senha errada. A conta não foi excluída.',
          codigo: 'senha_errada',
        });
      }
      const email = conta.email;
      const contaId = conta.id;
      delete db.contas[email];
      if (!db.contas_excluidas.includes(contaId)) {
        db.contas_excluidas.push(contaId);
      }
      for (const id of Object.keys(db.licencas)) {
        if (db.licencas[id].conta_email === email) delete db.licencas[id];
      }
      for (const h of db.historico_pagamentos) {
        if (h.email === email) h.email = null;
        if (h.referencia === 'conta:' + contaId) h.referencia = 'conta:excluida';
      }
      for (const codigo of Object.keys(db.cupons)) {
        const cupom = db.cupons[codigo];
        if (Array.isArray(cupom.usos)) {
          for (const u of cupom.usos) {
            if (u.conta_email === email) u.conta_email = null;
          }
        }
      }
      delete tentativasLogin[email];
      salvar();
      // Sessao/config do WhatsApp guardadas (tabela separada), se houver.
      try {
        waFecharSocket(contaId);
        waConfigs.delete(contaId);
        waDiagAgendador.delete(contaId);
        await waApagarRegistro(contaId);
      } catch (e) {
        console.error('Excluir conta: erro apagando WhatsApp guardado:',
          descreverErroBanco(e));
      }
      console.log('Conta excluida pelo dono da conta:', email);
      notificarDono('🗑️ Conta excluída — D2STREAMING Clientes',
        'A conta ' + email + ' foi excluída pelo próprio usuário '
        + '(conta, backup na nuvem e assinatura apagados).');
      return sendJson(res, 200, { ok: true, excluida: true });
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
      registrarLocalizacao(conta, req);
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
      // Dois formatos aceitos: o antigo (so a lista de clientes) e o
      // novo desde a v4.8 do app (objeto {clientes, servicos}, com os
      // Meus Servicos junto). O baixar devolve os dados como vieram;
      // o app entende os dois formatos.
      let parsed;
      try { parsed = JSON.parse(dados); } catch (e) { parsed = null; }
      let lista = null;
      if (Array.isArray(parsed)) {
        lista = parsed;
      } else if (parsed && typeof parsed === 'object'
          && Array.isArray(parsed.clientes)
          && (parsed.servicos === undefined
            || Array.isArray(parsed.servicos))) {
        lista = parsed.clientes;
      }
      if (!lista) {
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
      // Lista nova na nuvem: verifica lembretes ja, sem esperar o
      // proximo minuto do agendador (sincronizar -> enviar).
      const tBackup = setTimeout(
        () => { waRodarAgendador().catch(() => {}); }, 2000);
      if (tBackup.unref) tBackup.unref();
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
        registrarLocalizacao(conta, req);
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
      if (conta) {
        registrarLocalizacao(conta, req);
        return sendJson(res, 200, statusConta(conta));
      }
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
      const deviceId = String(body.device_id || '').trim();
      // Conta bloqueada nao paga (nem logada, nem pelo aparelho vinculado).
      let contaBloqueada = conta && conta.bloqueada ? conta : null;
      if (!contaBloqueada && !conta && deviceId) {
        const lic = db.licencas[deviceId];
        if (lic && lic.conta_email && db.contas[lic.conta_email]
            && db.contas[lic.conta_email].bloqueada) {
          contaBloqueada = db.contas[lic.conta_email];
        }
      }
      if (contaBloqueada) {
        return sendJson(res, 403, {
          erro: 'conta_bloqueada',
          mensagem: 'Sua conta está bloqueada. Fale com o suporte.',
        });
      }
      // Cupom opcional: invalido recusa SEM gerar Pix nenhum.
      const referencia = conta ? 'conta:' + conta.id : deviceId;
      if (!conta && !deviceId) {
        return sendJson(res, 400, { erro: 'device_id obrigatorio' });
      }
      // v5.14: plano escolhido no app novo; sem plano_id (app antigo)
      // vale o Base e nada e gravado na conta (grandfather).
      const planoEscolhido = body.plano_id
        ? planoPorId(body.plano_id) : null;
      const cupomInfo = validarCupom(body.cupom, referencia,
        conta ? conta.email : null,
        planoEscolhido ? planoEscolhido.preco : precoAtual());
      if (cupomInfo && cupomInfo.mensagem) {
        return sendJson(res, 400, {
          erro: 'cupom_invalido', mensagem: cupomInfo.mensagem,
        });
      }
      if (conta) {
        const pag = await criarPagamentoPix(referencia, conta.email, cupomInfo, planoEscolhido);
        return sendJson(res, 200, pag);
      }
      if (!db.licencas[deviceId]) {
        db.licencas[deviceId] = {
          device_id: deviceId, nome: '', criado_em: Date.now(), expira_em: 0, pagou: false,
        };
        salvar();
      }
      const pag = await criarPagamentoPix(deviceId, null, cupomInfo, planoEscolhido);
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

// ----- WhatsApp automatico via QR (v5.9 TESTE) -----
    if (req.method === 'POST' && url.pathname.startsWith('/whatsapp/')) {
      return await waTratarRota(req, res, url);
    }

    return sendJson(res, 404, { erro: 'rota nao encontrada' });
  } catch (e) {
    console.error(e);
    if (res.headersSent) { try { res.end(); } catch (_) {} return; }
    return sendJson(res, 500, { erro: e.message });
  }
});
// Timeouts do servidor HTTP: conexao pendurada nao acumula pra sempre.
server.headersTimeout = 30000;
server.requestTimeout = 120000;
server.keepAliveTimeout = 5000;
server.timeout = 120000;
server.maxConnections = 200;
server.on('error', (e) => {
  console.error('Erro no servidor HTTP:', e.message);
  reiniciarProcesso('erro no servidor HTTP');
});
server.on('clientError', (e, socket) => {
  try { socket.destroy(); } catch (_) {}
});

function iniciarServidor() {
server.listen(PORT, () => {
  console.log('[' + new Date().toISOString() + '] Servidor D2STREAMING Clientes na porta ' + PORT +
    (MODO_TESTE ? ' (MODO TESTE - Pix ficticio)' : ' (producao, Mercado Pago)') +
    (EMAIL_CONFIGURADO ? ' | codigo por e-mail: Brevo configurado'
      : ' | codigo por e-mail: NAO configurado (BREVO_API_KEY/EMAIL_REMETENTE)')
    + (painelConfigurado() ? ' | painel /admin: ativo'
      : ' | painel /admin: NAO configurado (ADMIN_SENHA)')
    + ' | banco de dados: ' + bancoEstado);
});
}
// Se o carregamento do banco falhar de um jeito inesperado, sobe mesmo
// assim com o arquivo local em vez de ficar sem abrir a porta (502).
carregarDoBanco().then(iniciarServidor, (e) => {
  console.error('Erro carregando o banco; subindo com o arquivo local:', e);
  iniciarServidor();
});
// Encerramento limpo quando o Render troca o processo (deploy/restart).
process.on('SIGTERM', () => {
  console.log('[' + new Date().toISOString() + '] SIGTERM recebido; encerrando limpo.');
  try { server.close(() => process.exit(0)); } catch (_) { process.exit(0); }
  setTimeout(() => process.exit(0), 5000).unref();
});
