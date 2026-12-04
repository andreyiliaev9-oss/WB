/**
 * PERSPECTIVA ANTI-SPAM — ЗАГРУЗЧИК (вставляется в Apps Script ОДИН раз).
 *
 * Как это работает:
 *   • весь код бота живёт в репозитории GitHub (файл google-apps-script/Code.js);
 *   • загрузчик при каждом обращении берёт свежий код из репозитория
 *     (кэш 10 минут, обновление из GitHub раз в час);
 *   • чтобы применить правки из репозитория НЕ НУЖНО ничего копировать —
 *     бот сам подтянет новую версию (максимум через час; сразу — запуск sync()).
 *
 * Разовые настройки (только при первой установке):
 *   1) впишите токен бота ниже в MY_BOT_TOKEN;
 *   2) запустите init          — сохранит токен и загрузит код из репозитория;
 *   3) опубликуйте веб-приложение (Развернуть → Новое развёртывание → Веб-приложение);
 *   4) запустите initWebhook   — включит приём сообщений от Telegram.
 * После этого файл больше никогда не нужно редактировать.
 */
var MY_BOT_TOKEN = ''; // ← токен бота от @BotFather (сохраняется в свойствах проекта при init)
var MY_ADMIN_ID = 8141670312; // ← ваш Telegram ID

var DEFAULT_REPO_RAW = 'https://raw.githubusercontent.com/andreyiliaev9-oss/WB/arena/b8e9b683-wb/google-apps-script/Code.js';
var REPO_API = 'https://api.github.com/repos/andreyiliaev9-oss/WB/contents/google-apps-script/Code.js?ref=arena/b8e9b683-wb';
var REFRESH_SEC = 3600; // как часто обновлять код из репозитория (3600 = раз в час)
var CACHE_FILE = 'perspectiva_code_cache.js';

function repoUrl() { return PropertiesService.getScriptProperties().getProperty('REPO_URL') || DEFAULT_REPO_RAW; }
function setRepoUrl(url) { PropertiesService.getScriptProperties().setProperty('REPO_URL', url); CacheService.getScriptCache().remove('pcode'); Logger.log('✅ источник кода: ' + url); }

function _codeFile() {
  var it = DriveApp.getFilesByName(CACHE_FILE);
  return it.hasNext() ? it.next() : DriveApp.createFile(CACHE_FILE, '');
}

function _remoteCode() {
  var cache = CacheService.getScriptCache();
  var c = cache.get('pcode'); if (c) return c;
  var props = PropertiesService.getScriptProperties();
  var file = _codeFile();
  var stored = file.getBlob().getDataAsString();
  var ts = +(props.getProperty('REMOTE_CODE_TS') || 0);
  var now = Date.now();
  if (stored.length > 1000 && (now - ts) < REFRESH_SEC * 1000) { try { cache.put('pcode', stored, 300); } catch (e) {} return stored; }
  try {
    var resp = UrlFetchApp.fetch(repoUrl(), { muteHttpExceptions: true });
    if (resp.getResponseCode() === 200) {
      var fresh = resp.getContentText();
      if (fresh.length > 1000 && fresh.indexOf('function doPost') !== -1) {
        file.setContent(fresh);
        props.setProperty('REMOTE_CODE_TS', String(now));
        try { cache.put('pcode', fresh, 300); } catch (e) {}
        return fresh;
      }
    }
    throw new Error('HTTP ' + resp.getResponseCode());
  } catch (eRaw) {
    try {
      var api = JSON.parse(UrlFetchApp.fetch(REPO_API, { muteHttpExceptions: true }).getContentText());
      var fresh2 = Utilities.newBlob(Utilities.base64Decode(api.content)).getDataAsString();
      if (fresh2.length > 1000 && fresh2.indexOf('function doPost') !== -1) {
        file.setContent(fresh2);
        props.setProperty('REMOTE_CODE_TS', String(now));
        try { cache.put('pcode', fresh2, 300); } catch (e) {}
        return fresh2;
      }
    } catch (eApi) { /* оба источника недоступны — используем сохранённую копию */ }
  }
  if (stored.length > 1000) { try { cache.put('pcode', stored, 300); } catch (e) {} return stored; }
  throw new Error('Не удалось получить код из репозитория. Проверьте REPO_URL и интернет, затем запустите sync().');
}

var _impl = {};
function _boot() {
  (0, eval)(_remoteCode());
  // Автонастройка: если токен вписан в загрузчике, но Properties пусты — сохраняем.
  try {
    var p = PropertiesService.getScriptProperties();
    if (MY_BOT_TOKEN && !p.getProperty('BOT_TOKEN')) p.setProperty('BOT_TOKEN', MY_BOT_TOKEN);
    if (MY_ADMIN_ID && !p.getProperty('ADMIN_IDS')) p.setProperty('ADMIN_IDS', JSON.stringify([MY_ADMIN_ID]));
  } catch (e) {}
  ['doGet', 'doPost', 'initWebhook', 'getWebhookInfo', 'APP_VERSION'].forEach(function (n) {
    _impl[n] = (0, eval)('typeof ' + n + ' !== "undefined" ? ' + n + ' : undefined');
  });
  if (!_impl.doGet || !_impl.doPost) throw new Error('Код из репозитория не содержит doGet/doPost');
}

function init() {
  if (!MY_BOT_TOKEN) throw new Error('Впишите токен бота в MY_BOT_TOKEN в начале файла!');
  var p = PropertiesService.getScriptProperties();
  p.setProperty('BOT_TOKEN', MY_BOT_TOKEN);
  p.setProperty('ADMIN_IDS', JSON.stringify([MY_ADMIN_ID]));
  _boot();
  Logger.log('✅ Токен сохранён, админ ' + MY_ADMIN_ID + '. Код из репозитория загружен, версия v' + _impl.APP_VERSION + '.');
}
function initWebhook() { _boot(); return _impl.initWebhook(); }
function checkWebhook() { _boot(); Logger.log(JSON.stringify(_impl.getWebhookInfo())); }
function sync() { CacheService.getScriptCache().remove('pcode'); var c = _remoteCode(); Logger.log('✅ Код обновлён: ' + c.length + ' симв.'); _boot(); Logger.log('Текущая версия: v' + _impl.APP_VERSION); }

function doGet(e) { _boot(); return _impl.doGet(e); }
function doPost(e) { _boot(); return _impl.doPost(e); }
