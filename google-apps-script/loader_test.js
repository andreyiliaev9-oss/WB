// Тест loader.js: эмуляция Apps Script — каждое "выполнение" = новый vm-контекст,
// состояние (Drive-файл, Properties) переживает выполнение.
'use strict';
const fs = require('fs'), vm = require('vm'), crypto = require('crypto'), path = require('path');
const DIR = path.join(__dirname);
const loader = fs.readFileSync(path.join(DIR, 'loader.js'), 'utf8');
const remoteCode = fs.readFileSync(path.join(DIR, 'Code.js'), 'utf8');
const expectedHtml = fs.readFileSync(path.join(DIR, '..', 'miniapp', 'dist', 'index.html'), 'utf8');

let fails = 0;
function ok(cond, name, extra) {
  if (cond) console.log('  ✓ ' + name + (extra !== undefined ? '  [' + extra + ']' : ''));
  else { fails++; console.log('  ✗ FAIL: ' + name + (extra !== undefined ? '  [' + JSON.stringify(extra) + ']' : '')); }
}

// ---------- общие для всех "выполнений" заглушки ----------
const props = {}, cacheStore = {}, driveFiles = {};
let fetchLog = [];
let githubContent = remoteCode;   // что "отдаёт GitHub"
let githubStatus = 200;
const shared = {
  props, cacheStore, driveFiles,
  PropertiesService: { getScriptProperties: () => ({
    getProperty: k => (k in props ? props[k] : null),
    setProperty: (k, v) => { props[k] = String(v); },
    deleteProperty: k => { delete props[k]; },
  })},
  CacheService: { getScriptCache: () => ({
    get: k => (k in cacheStore ? cacheStore[k] : null),
    put: (k, v) => { cacheStore[k] = v; },
    remove: k => { delete cacheStore[k]; },
  })},
  DriveApp: {
    getFilesByName: name => { const f = driveFiles[name]; return { hasNext: () => !!f, next: () => f }; },
    createFile: (name, content) => { driveFiles[name] = { _c: content, setContent(x) { this._c = x; }, getBlob() { return { getDataAsString: () => this._c }; } }; return driveFiles[name]; },
  },
  UrlFetchApp: { fetch: (url) => { fetchLog.push(url);
    if (url.includes('api.telegram.org')) return { getResponseCode: () => 200, getContentText: () => '{"ok":true,"result":{}}' };
    if (url.includes('raw.githubusercontent')) return { getResponseCode: () => githubStatus, getContentText: () => githubContent };
    // api.github.com fallback
    const body = JSON.stringify({ content: Buffer.from(githubContent).toString('base64') });
    return { getResponseCode: () => githubStatus, getContentText: () => body };
  } },
  Utilities: {
    base64Decode: s => Array.from(Buffer.from(String(s), 'base64')),
    newBlob: data => ({ getDataAsString: () => Buffer.from(data).toString(), getBytes: () => Array.from(Buffer.from(String(data), 'utf8')) }),
    computeHmacSha256Signature: (value, key) => Array.from(crypto.createHmac('sha256', Buffer.from(String(key), 'utf8')).update(Buffer.from(String(value), 'utf8')).digest()),
  },
  Logger: { log: (...a) => console.log('    LOG:', ...a) },
  ContentService: { createTextOutput: s => ({ text: s }) },
  HtmlService: {
    createHtmlOutput: h => ({ html: h, setTitle() { return this; } }),
    setXFrameOptionsMode() {},
    XFrameOptionsMode: { ALLOWALL: 1 },
  },
  SpreadsheetApp: { create: () => ({ getId: () => 'SS', getSheetByName: () => null, insertSheet: () => ({ appendRow() {}, getLastRow: () => 0 }) }), openById: () => ({ getId: () => 'SS', getSheetByName: () => null, insertSheet: () => ({ appendRow() {}, getLastRow: () => 0 }) }) },
  ScriptApp: { getService: () => ({ getUrl: () => 'https://script.google.com/macros/s/TEST/exec' }) },
};

function execution() {
  const sb = Object.assign({}, shared, { console });
  vm.createContext(sb);
  vm.runInContext(loader, sb, { filename: 'loader.js' });
  return sb;
}

console.log('== A. Первое выполнение: init + doGet (код с GitHub) ==');
let A = execution();
A.MY_BOT_TOKEN = ''; // placeholder in repo copy
try { A.init(); ok(false, 'init без токена должен бросить ошибку'); } catch (e) { ok(String(e).includes('MY_BOT_TOKEN'), 'init без токена → внятная ошибка'); }
A.MY_BOT_TOKEN = 'TESTTOKEN123';
A.init();
ok(props.BOT_TOKEN === 'TESTTOKEN123', 'токен сохранён в Properties');
ok(props.ADMIN_IDS === '[8141670312]', 'админ сохранён');
ok(fetchLog.length >= 1, 'код скачан с GitHub', fetchLog.length + ' запросов');
const pageA = A.doGet({});
ok(pageA && pageA.html === expectedHtml, 'doGet отдаёт HTML, равный index.html');
// doPost smoke: /start
const upd = { update_id: 1, message: { message_id: 1, chat: { id: 8141670312, type: 'private' }, from: { id: 8141670312, is_bot: false, first_name: 'A' }, text: '/start' } };
const r = A.doPost({ postData: { contents: JSON.stringify(upd) } });
ok(r && r.text === 'ok', 'doPost → ok');

console.log('== B. Второе выполнение (чистый контекст, состояние общее) ==');
fetchLog = [];
let B = execution();
const pageB = B.doGet({});
ok(pageB && pageB.html === expectedHtml, 'панель работает в новом "выполнении"');
ok(fetchLog.filter(u => u.includes('github')).length === 0, 'GitHub не запрашивался (взято из Drive-кэша)');
ok(driveFiles['perspectiva_code_cache.js']._c.length > 1000, 'Drive-файл с кодом существует');

console.log('== C. Обновление: GitHub отдал новую версию ==');
fetchLog = [];
const newer = remoteCode.replace("var APP_VERSION = '7';", "var APP_VERSION = '8';");
githubContent = newer;
props.REMOTE_CODE_TS = String(Date.now() - 2 * 3600 * 1000); // час+ назад → пора обновиться
delete cacheStore.pcode; // 10-минутный кэш тоже истёк
let C = execution();
const pageC = C.doGet({});
ok(pageC.html === expectedHtml, 'панель по-прежнему верна');
ok(C._impl.APP_VERSION === '8', 'версия обновилась до v8', 'v' + C._impl.APP_VERSION);
ok(fetchLog.length >= 1, 'GitHub запрошен (истёк час)');

console.log('== D. GitHub недоступен → работает сохранённая копия ==');
fetchLog = [];
githubStatus = 500;
props.REMOTE_CODE_TS = String(Date.now() - 2 * 3600 * 1000);
let D = execution();
const pageD = D.doGet({});
ok(pageD && pageD.html === expectedHtml, 'fallback на Drive-копию при сбое GitHub');
ok(D._impl.APP_VERSION === '8', 'версия осталась v8');

console.log('== E. initWebhook через загрузчик ==');
githubStatus = 200; githubContent = remoteCode;
let E = execution();
E.MY_BOT_TOKEN = 'TESTTOKEN123';
E.init();
E._shared = shared;
const sent = [];
shared._sent = sent;
// подменить tgApi нельзя (он в remote), поэтому проверяем initWebhook вызовом с заглушкой UrlFetchApp-лога
// проще: initWebhook вызывает remote initWebhook → tgApi setWebhook → UrlFetchApp.fetch
props.BOT_TOKEN = 'TESTTOKEN123';
E.initWebhook();
ok(fetchLog.some(u => u.includes('/botTESTTOKEN123/setWebhook')), 'initWebhook вызвал Telegram setWebhook');

console.log(fails === 0 ? '\n✅ LOADER OK' : '\n❌ FAILED: ' + fails);
process.exit(fails === 0 ? 0 : 1);
