// Node-харнесс: прогон GAS-порта с заглушками Apps Script API
'use strict';
const fs = require('fs'), vm = require('vm'), crypto = require('crypto');

// ---------- ЗАГЛУШКИ ----------
const props = {};
const propsSvc = { getScriptProperties: () => ({
  getProperty: k => (k in props ? props[k] : null),
  setProperty: (k, v) => { props[k] = String(v); },
})};
const cacheStore = {};
const cacheSvc = { getScriptCache: () => ({
  get: k => (k in cacheStore ? cacheStore[k] : null),
  put: (k, v) => { cacheStore[k] = v; },
})};
const tgCalls = [];
const fetchStub = {
  fetch: (url, params) => {
    tgCalls.push({ url, method: params && params.method, payload: params && params.payload ? JSON.parse(params.payload) : null });
    return { getContentText: () => JSON.stringify({ ok: true, result: {} }) };
  },
};
// Fake spreadsheet
function makeSheet() { return { grid: [] }; }
function sheetApi(sh) {
  return {
    appendRow: row => { sh.grid.push(row.slice()); },
    getLastRow: () => sh.grid.length,
    getLastColumn: () => (sh.grid[0] ? sh.grid[0].length : 0),
    getDataRange: () => ({ getValues: () => sh.grid.map(r => r.slice()) }),
    getRange: (r, c, nr = 1, nc = 1) => {
      const res = [];
      for (let i = 0; i < nr; i++) {
        const row = sh.grid[r - 1 + i] || [];
        const vals = [];
        for (let j = 0; j < nc; j++) vals.push(row[c - 1 + j] !== undefined ? row[c - 1 + j] : '');
        res.push(vals);
      }
      return {
        getValues: () => res.map(v => v.slice()),
        getValue: () => res[0][0],
        setValue: v => { while (sh.grid.length < r) sh.grid.push([]); const row = sh.grid[r - 1]; while (row.length < c) row.push(''); row[c - 1] = v; return this; },
        setValues: vals => { vals.forEach((rv, i) => { while (sh.grid.length < r + i) sh.grid.push([]); const row = sh.grid[r - 1 + i]; rv.forEach((v, j) => { while (row.length < c + j) row.push(''); row[c - 1 + j] = v; }); }); },
      };
    },
    insertRowBefore: n => { sh.grid.splice(n - 1, 0, []); },
    deleteRow: n => { sh.grid.splice(n - 1, 1); },
  };
}
const sheetsById = {};
let sheetSeq = 0;
const ssFake = {
  getId: () => 'SS_FAKE',
  getSheetByName: name => (sheetsById[name] ? sheetApi(sheetsById[name]) : null),
  insertSheet: name => { sheetsById[name] = makeSheet(); return sheetApi(sheetsById[name]); },
};
const SpreadsheetApp = { create: name => { sheetsById.__name = name; return ssFake; }, openById: () => ssFake };
const Logger = { log: (...a) => console.log('LOG:', ...a) };
const ContentService = { createTextOutput: s => ({ text: s }) };
const HtmlService = {
  createHtmlOutputFromFile: f => ({ file: f, setTitle(t) { this.title = t; return this; } }),
  createHtmlOutput: h => ({ html: h, setTitle(t) { this.title = t; return this; } }),
  setXFrameOptionsMode() {},
  XFrameOptionsMode: { ALLOWALL: 1 },
};

// ---------- ЗАГРУЗКА КОДА ----------
const code = fs.readFileSync(require('path').join(__dirname, 'Code.js'), 'utf8');
const sandbox = { PropertiesService: propsSvc, CacheService: cacheSvc, UrlFetchApp: fetchStub,
  SpreadsheetApp, Logger, ContentService, HtmlService, console };
vm.createContext(sandbox);
// Эталонный HMAC через Node crypto — имитация Utilities GAS (Fintex-style)
sandbox.Utilities = {
  computeHmacSha256Signature: (value, key) => {
    const k = Array.isArray(key) ? Buffer.from(key) : Buffer.from(String(key), 'utf8');
    const v = Array.isArray(value) ? Buffer.from(value) : Buffer.from(String(value), 'utf8');
    return Array.from(crypto.createHmac('sha256', k).update(v).digest());
  },
  newBlob: str => ({ getBytes: () => Array.from(Buffer.from(String(str), 'utf8')) }),
  base64Decode: arr => Array.from(Buffer.from(String(arr), 'base64')),
};
vm.runInContext(code + '\n__x = { validateInitData, setToken, setAdmin, isAdmin, apiRules, apiAddRule, apiToggleRule, apiDelRule, apiViolations, apiPunishments, apiRevokePun, apiReview, apiReviewDecide, apiWhitelist, apiAddWhitelist, apiDelWhitelist, apiAnalytics, apiLog, handleMessage, doPost, doGet, analyzeText, signalScore, buildPlan, listRules, getConfig };', sandbox, { filename: 'Code.js' });
const X = sandbox.__x;

// ---------- ТЕСТЫ ----------
let fails = 0;
function ok(cond, name, extra) {
  if (cond) console.log('  ✓ ' + name + (extra !== undefined ? '  [' + extra + ']' : ''));
  else { fails++; console.log('  ✗ FAIL: ' + name + (extra !== undefined ? '  [' + JSON.stringify(extra) + ']' : '')); }
}

console.log('== 1. Криптография initData (сверка с Node crypto, официальная формула Telegram) ==');
const TOKEN = 'TESTTOKEN123';
X.setToken(TOKEN);
// data_check_string строится из СЫРЫХ значений (user остаётся URL-кодированным)
const userObj = { id: 8141670312, first_name: 'Admin', username: 'admin_u' };
const encUser = encodeURIComponent(JSON.stringify(userObj));
const authDate = Math.floor(Date.now() / 1000);
const rawCheck = 'auth_date=' + authDate + '\nuser=' + encUser;
const secret = crypto.createHmac('sha256', 'WebAppData').update(TOKEN).digest();
const refHash = crypto.createHmac('sha256', secret).update(rawCheck).digest('hex');
const initData = 'auth_date=' + authDate + '&user=' + encUser + '&hash=' + refHash;
const p = X.validateInitData(initData);
ok(p && JSON.parse(p.user).id === 8141670312, 'валидная подпись принимается');
ok(X.validateInitData(initData.replace(refHash, '0'.repeat(64))) === null, 'подделанный hash отвергается');
ok(X.validateInitData('') === null, 'пустая initData → null');

console.log('== 2. Авторизация API ==');
ok(X.apiRules('garbage').ok === false, 'невалидная initData → forbidden');
const rRules = X.apiRules(initData);
ok(rRules.ok === true && Array.isArray(rRules.rules), 'валидная initData → список правил', rRules.rules.length + ' шт.');
X.setAdmin(999); // смена админа
ok(X.apiRules(initData).ok === false, 'после setAdmin(999) прежний админ теряет доступ');
X.setAdmin(8141670312);
ok(X.apiRules(initData).ok === true, 'setAdmin обратно → доступ есть');

console.log('== 3. CRUD правил ==');
const add = X.apiAddRule(initData, { name: 'Анти-крипта', match_type: 'contains', pattern: 'crypto', action: 'mute', extra_action: 'warn', severity: 3, timeout_min: 10 });
ok(add.ok === true && add.id === 1, 'apiAddRule', 'id=' + add.id);
X.apiToggleRule(initData, 1, false);
ok(X.apiRules(initData).rules[0].enabled === 0, 'apiToggleRule → выкл');
X.apiToggleRule(initData, 1, true);
ok(X.apiRules(initData).rules[0].enabled === 1, 'apiToggleRule → вкл');
ok(X.apiDelRule(initData, 1).ok === true && X.apiRules(initData).rules.length === 0, 'apiDelRule');

console.log('== 4. Срабатывание правила (delete+mute+warn) ==');
const add2 = X.apiAddRule(initData, { name: 'Анти-крипта', match_type: 'contains', pattern: 'crypto', action: 'mute', extra_action: 'warn', severity: 3, timeout_min: 10 });
const ruleId = add2.id;
tgCalls.length = 0;
X.handleMessage({ chat: { id: -100123, type: 'supergroup' }, from: { id: 111, username: 'spammer', first_name: 'S' }, message_id: 10, text: 'Join our CRYPTO channel now!' });
const called = tgCalls.map(c => c.url.split('/').pop());
ok(called.includes('deleteMessage'), 'deleteMessage вызван');
ok(called.includes('restrictChatMember'), 'restrictChatMember (мут 10 мин)');
const viol = X.apiViolations(initData).violations;
ok(viol.length === 1 && +viol[0].rule_id === ruleId, 'нарушение записано с rule_id=' + ruleId, viol[0] && viol[0].action_taken);
const puns = X.apiPunishments(initData).punishments;
ok(puns.some(x => x.type === 'mute' && x.duration_min === 10), 'наказание mute 10 мин записано');

console.log('== 5. Мут-проверка ==');
tgCalls.length = 0;
X.handleMessage({ chat: { id: -100123, type: 'supergroup' }, from: { id: 111, username: 'spammer' }, message_id: 11, text: 'hello again' });
ok(tgCalls.some(c => c.url.includes('deleteMessage')), 'замьюченный юзер: сообщение удалено');

console.log('== 6. Антифлуд ==');
tgCalls.length = 0;
for (let i = 0; i < 6; i++) X.handleMessage({ chat: { id: -100123, type: 'supergroup' }, from: { id: 222, username: 'flooder' }, message_id: 20 + i, text: 'msg ' + i });
ok(tgCalls.some(c => c.url.includes('restrictChatMember')), 'флудер замьючен (6-е сообщение)');
ok(X.apiPunishments(initData).punishments.some(x => x.user_id === 222 && x.reason === 'Флуд'), 'флуд-наказание записано');

console.log('== 7. Координированный спам (4 юзера, один текст) ==');
tgCalls.length = 0;
for (let i = 0; i < 4; i++) X.handleMessage({ chat: { id: -100123, type: 'supergroup' }, from: { id: 300 + i, username: 'bot' + i }, message_id: 40 + i, text: 'SUPER PROMO LINK SAME TEXT' });
ok(tgCalls.some(c => c.url.includes('sendMessage') && c.payload.text.includes('Координированная')), 'алерт админам о координированной атаке');

console.log('== 8. Массовые вступления (8 юзеров) ==');
tgCalls.length = 0;
let massAlert = false;
for (let i = 0; i < 8; i++) {
  const out = X.doPost({ postData: { contents: JSON.stringify({ update_id: i, my_chat_member: { chat: { id: -100123 }, old_chat_member: { status: 'left' }, new_chat_member: { status: 'member', user: { id: 500 + i } } } }) } });
}
ok(tgCalls.some(c => c.url.includes('sendMessage') && c.payload.text.includes('Массовое вступление')), 'алерт о массовом вступлении + усиленный режим');

console.log('== 9. Локальный ИИ ==');
const spamText = '🔥 ЗАРАБОТОК БЕЗ ВЛОЖЕНИЙ! КАЗИНО СТАВКИ БОНУС! Жми https://bit.ly/cash @cashnow +7 999 123-45-67 !!!!!';
const a = X.analyzeText(spamText);
const v = X.signalScore(spamText, a);
console.log('  score =', v.score.toFixed(2), 'reasons:', v.reasons.join('; '));
ok(v.score >= 0.55, 'спам-текст ≥ 0.55', v.score.toFixed(2));
const benign = X.signalScore('Ребята, кто идёт на субботник в парке?', X.analyzeText('Ребята, кто идёт на субботник в парке?'));
ok(benign.score < 0.45, 'обычный текст низкий скор', benign.score.toFixed(2));
const revBefore = X.apiReview(initData).reviews.length;
ok(revBefore > 0, 'ИИ-очередь заполнена', revBefore + ' шт.');
const rid = X.apiReview(initData).reviews[0].id;
ok(X.apiReviewDecide(initData, rid, true).ok === true, 'apiReviewDecide ok');
ok(X.apiReview(initData).reviews.every(r => r.id !== rid), 'решённая заявка исчезла из очереди');

console.log('== 10. Белый список ==');
ok(X.apiAddWhitelist(initData, 777, 'модератор').ok === true, 'добавлен в whitelist');
tgCalls.length = 0;
X.handleMessage({ chat: { id: -100123, type: 'supergroup' }, from: { id: 777, username: 'whitelisted' }, message_id: 60, text: 'Join our CRYPTO channel now!' });
ok(!tgCalls.some(c => c.url.includes('deleteMessage')), 'whitelist-юзер не наказывается');
ok(X.apiDelWhitelist(initData, 777).ok === true, 'удалён из whitelist');

console.log('== 11. Аналитика и журнал ==');
const st = X.apiAnalytics(initData).stats;
ok(st.users >= 5 && st.violations_total >= 2 && st.rules === 1, 'аналитика сходится', JSON.stringify(st));
ok(X.apiLog(initData).ok === true && Array.isArray(X.apiLog(initData).events), 'apiLog ok', X.apiLog(initData).events.length + ' событий');

console.log('== 12. doGet (health + панель) ==');
ok(X.doGet({ parameter: { action: 'health' } }).text === 'ok', 'health → ok');
const page = X.doGet({});
const expectedHtml = fs.readFileSync(require('path').join(__dirname, '..', 'miniapp', 'dist', 'index.html'), 'utf8');
ok(page.html === expectedHtml, 'панель отдаёт HTML, побайтово равный index.html', (page.html || '').length + ' симв.');
// /start в личке → бот отвечает
tgCalls.length = 0;
X.doPost({ postData: { contents: JSON.stringify({ update_id: 999, message: { message_id: 1, chat: { id: 8141670312, type: 'private' }, from: { id: 8141670312, is_bot: false, first_name: 'A' }, text: '/start' } }) } });
ok(tgCalls.some(c => c.url.includes('sendMessage') && c.payload.text.includes('PERSPECTIVA')), 'команда /start в личке → приветствие');

console.log('== 13. buildPlan (лестница наказаний) ==');
const plan5 = X.buildPlan({ action: 'delete', extra_action: 'ban', severity: 5, timeout_min: 0 }, 0);
ok(plan5.ban === true, 'severity 5 → сразу бан');
const plan1 = X.buildPlan({ action: 'delete', extra_action: 'warn', severity: 1, timeout_min: 0 }, 0);
ok(plan1.warn === true && !plan1.ban && !plan1.mute_min, 'severity 1 → только warn');
const plan3 = X.buildPlan({ action: 'delete', extra_action: 'mute', severity: 3, timeout_min: 0 }, 0);
ok(plan3.mute_min >= 30, 'severity 3 → мут ≥30 мин', plan3.mute_min + ' мин');

console.log(fails === 0 ? '\n✅ ALL OK — GAS-порт логически корректен' : '\n❌ FAILED: ' + fails);
process.exit(fails === 0 ? 0 : 1);
