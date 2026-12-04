/**
 * PERSPECTIVA ANTI-SPAM — Google Apps Script edition.
 *
 * Один скрипт делает всё бесплатно и без банковской карты:
 *   1) doPost  — принимает обновления Telegram по webhook и модерирует чат.
 *   2) doGet   — отдаёт админ Mini App (HTML).
 *   3) API     — функции для Mini App (через google.script.run), защищены
 *                валидацией Telegram initData (HMAC).
 *
 * Хранение: Google Таблица (создаётся автоматически в Диске владельца).
 *
 * ПЕРВЫЙ ЗАПУСК (см. README_google.md):
 *   - откройте скрипт → запустите setToken("ВАШ_ТОКЕН") и setAdmin(8141670312);
 *   - опубликуйте веб-приложение (Execute as: Me, Access: Anyone);
 *   - запустите setupWebhook("https://script.google.com/macros/s/.../exec").
 */

// ====================== КОНФИГ ======================
// ======= ВПИШИТЕ СЮДА ТОКЕН БОТА (один раз) =======
var CONFIG_BOT_TOKEN = ''; // ← токен (в git-версии пуст)
var CONFIG_ADMIN_ID = 8141670312; // ← ваш Telegram ID
// ===================================================

function getConfig() {
  return {
    ADMIN_IDS: [8141670312],
    AI_PROVIDER: 'local',
    FLOOD_MESSAGES: 5, FLOOD_WINDOW: 10,
    REPEAT_LIMIT: 3, REPEAT_WINDOW: 60,
    MASS_JOIN_LIMIT: 8, MASS_JOIN_WINDOW: 60,
    COORD_SPAM_USERS: 4, COORD_SPAM_WINDOW: 30,
  };
}

function getToken() {
  return PropertiesService.getScriptProperties().getProperty('BOT_TOKEN') || CONFIG_BOT_TOKEN || '';
}
// Автонастройка: при любом обращении сохраняет токен/админа из конфига,
// если Properties пусты — ручной запуск init больше не обязателен.
function ensureBootstrap() {
  try {
    var p = PropertiesService.getScriptProperties();
    if (CONFIG_BOT_TOKEN && !p.getProperty('BOT_TOKEN')) p.setProperty('BOT_TOKEN', CONFIG_BOT_TOKEN);
    if (CONFIG_ADMIN_ID && !p.getProperty('ADMIN_IDS')) p.setProperty('ADMIN_IDS', JSON.stringify([CONFIG_ADMIN_ID]));
    if (!p.getProperty('ADMIN_IDS') && !CONFIG_ADMIN_ID) p.setProperty('ADMIN_IDS', JSON.stringify(getConfig().ADMIN_IDS));
  } catch (e) {}
}
// Автовебхук: панель сама регистрирует свой адрес в Telegram (раз в 6 часов).
function autoWebhook() {
  try {
    if (typeof ScriptApp === 'undefined') return;
    var url = ScriptApp.getService().getUrl();
    if (!url || url.indexOf('/exec') === -1) return;
    var p = PropertiesService.getScriptProperties();
    if (p.getProperty('WEBHOOK_URL') === url && (Date.now() - +(p.getProperty('WEBHOOK_TS') || 0)) < 6 * 3600 * 1000) return;
    tgApi('setWebhook', { url: url, allowed_updates: ['message', 'edited_message', 'callback_query', 'my_chat_member'] });
    p.setProperty('WEBHOOK_URL', url);
    p.setProperty('WEBHOOK_TS', String(Date.now()));
  } catch (e) {}
}
function setToken(t) { PropertiesService.getScriptProperties().setProperty('BOT_TOKEN', t); }
function setAdmin(id) {
  var p = PropertiesService.getScriptProperties();
  p.setProperty('ADMIN_IDS', JSON.stringify([parseInt(id, 10)]));
}
function isAdmin(id) {
  var cfg = getConfig();
  var stored = PropertiesService.getScriptProperties().getProperty('ADMIN_IDS');
  var ids = stored ? JSON.parse(stored) : cfg.ADMIN_IDS;
  return ids.indexOf(parseInt(id, 10)) !== -1;
}

// ====================== КРИПТО (HMAC-SHA256 для initData) ======================
function utf8(str) {
  var out = '', i = 0;
  while (i < str.length) {
    var c = str.charCodeAt(i++);
    if (c < 0x80) out += String.fromCharCode(c);
    else if (c < 0x800) { out += String.fromCharCode(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
    else if (c < 0xd800 || c >= 0xe000) { out += String.fromCharCode(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
    else { c = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i++) & 0x3ff)); out += String.fromCharCode(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
  }
  return out;
}
function bytesToHex(b) { var s = ''; for (var i = 0; i < b.length; i++) { var x = b.charCodeAt(i) & 255; s += (x < 16 ? '0' : '') + x.toString(16); } return s; }
function wordsToBytes(w) { var s = ''; for (var i = 0; i < 8; i++) for (var j = 3; j >= 0; j--) s += String.fromCharCode((w[i] >>> (j * 8)) & 255); return s; }
function wordsToHex(w) { return bytesToHex(wordsToBytes(w)); }

// Компактный SHA-256 (FIPS), вход/выход — строки байт (charCode 0..255).
function sha256words(msgBytes) {
  function r(x, n) { return (x >>> n) | (x << (32 - n)); }
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  var l = msgBytes.length;
  var withOne = msgBytes + String.fromCharCode(0x80);
  while (withOne.length % 64 !== 56) withOne += String.fromCharCode(0x00);
  // длина в битах (до 32 бит; для наших данных достаточно)
  var bitLen = l * 8;
  withOne += String.fromCharCode(0, 0, 0, 0, (bitLen >>> 24) & 255, (bitLen >>> 16) & 255, (bitLen >>> 8) & 255, bitLen & 255);
  for (var off = 0; off < withOne.length; off += 64) {
    var w = [];
    for (var i = 0; i < 16; i++) {
      var j = off + i * 4;
      w[i] = (withOne.charCodeAt(j) << 24) | (withOne.charCodeAt(j + 1) << 16) | (withOne.charCodeAt(j + 2) << 8) | withOne.charCodeAt(j + 3);
    }
    for (var i = 16; i < 64; i++) {
      var s0 = r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      var s1 = r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (var i = 0; i < 64; i++) {
      var S1 = r(e, 6) ^ r(e, 11) ^ r(e, 25);
      var ch = (e & f) ^ (~e & g);
      var t1 = (h + S1 + ch + K[i] + w[i]) | 0;
      var S0 = r(a, 2) ^ r(a, 13) ^ r(a, 22);
      var maj = (a & b) ^ (a & c) ^ (b & c);
      var t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  return H;
}
function hmacWords(keyBytes, msgBytes) {
  var BS = 64;
  if (keyBytes.length > BS) keyBytes = wordsToBytes(sha256words(keyBytes));
  while (keyBytes.length < BS) keyBytes += String.fromCharCode(0);
  var oKey = '', iKey = '';
  for (var i = 0; i < BS; i++) { var k = keyBytes.charCodeAt(i); oKey += String.fromCharCode(k ^ 0x5c); iKey += String.fromCharCode(k ^ 0x36); }
  var inner = sha256words(iKey + msgBytes);
  return sha256words(oKey + wordsToBytes(inner));
}
function hmacHex(keyBytes, msgBytes) { return wordsToHex(hmacWords(keyBytes, msgBytes)); }

function validateInitData(initData) {
  if (!initData) return null;
  // ВАЖНО: data_check_string строится из СЫРЫХ (URL-кодированных) значений,
  // как их присылает Telegram (см. официальный пример: user=%7B%22id%22...%7D).
  var parts = initData.split('&');
  var params = {}, raw = {}, hash = '';
  for (var i = 0; i < parts.length; i++) {
    var eq = parts[i].indexOf('=');
    if (eq < 0) continue;
    var k = parts[i].slice(0, eq);
    var vraw = parts[i].slice(eq + 1);
    var v = decodeURIComponent(vraw);
    if (k === 'hash') hash = v; else { params[k] = v; raw[k] = vraw; }
  }
  if (!hash) return null;
  var dataCheck = Object.keys(raw).sort().map(function (k) { return k + '=' + raw[k]; }).join('\n');
  // Официальная формула Telegram: secret = HMAC(key='WebAppData', data=bot_token)
  var secret = hmacWords(utf8('WebAppData'), utf8(getToken())); // 32 байта
  var calc = hmacHex(wordsToBytes(secret), utf8(dataCheck));
  if (calc !== hash) return null;
  if (params.auth_date && (Math.floor(Date.now() / 1000) - parseInt(params.auth_date, 10) > 172800)) return null;
  return params;
}

// ====================== ХРАНИЛИЩЕ (Google Таблица) ======================
function getDb() {
  var p = PropertiesService.getScriptProperties();
  var id = p.getProperty('SS_ID');
  var ss;
  if (id) { try { ss = SpreadsheetApp.openById(id); } catch (e) { ss = null; } }
  if (!ss) { ss = SpreadsheetApp.create('PERSPECTIVA_ANTISPAM_DB'); p.setProperty('SS_ID', ss.getId()); }
  return ss;
}
var SHEETS = {
  rules: ['id', 'name', 'description', 'category', 'enabled', 'match_type', 'pattern', 'action', 'extra_action', 'severity', 'timeout_min', 'created_at', 'updated_at'],
  violations: ['id', 'user_id', 'rule_id', 'chat_id', 'message_id', 'message_text', 'action_taken', 'ai_verdict', 'created_at'],
  punishments: ['id', 'user_id', 'type', 'reason', 'duration_min', 'created_at', 'expires_at', 'active', 'revoked', 'revoked_by', 'revoked_at'],
  whitelist: ['user_id', 'added_by', 'added_at', 'note'],
  users: ['user_id', 'username', 'full_name', 'warnings', 'violations', 'is_whitelisted', 'is_banned', 'banned_until', 'mute_until', 'first_seen', 'last_seen'],
  logs: ['id', 'ts', 'type', 'chat_id', 'user_id', 'details'],
  settings: ['key', 'value'],
  aireview: ['id', 'user_id', 'chat_id', 'message_text', 'is_spam', 'confidence', 'reasons', 'reviewed_by', 'created_at'],
};
function tbl(name) {
  var ss = getDb();
  var sh = ss.getSheetByName(name);
  if (!sh) { sh = ss.insertSheet(name); sh.appendRow(SHEETS[name]); }
  else {
    var head = sh.getRange(1, 1, 1, sh.getLastColumn()).getValues()[0];
    if (!head.length || head[0] !== SHEETS[name][0]) { sh.insertRowBefore(1); sh.getRange(1, 1, 1, SHEETS[name].length).setValues([SHEETS[name]]); }
  }
  return sh;
}
function nextId(name) {
  var sh = tbl(name);
  var v = sh.getRange(2, 1, Math.max(sh.getLastRow() - 1, 1), 1).getValues();
  var max = 0;
  for (var i = 0; i < v.length; i++) { var x = parseInt(v[i][0], 10); if (x > max) max = x; }
  return max + 1;
}
function insertRow(name, obj) {
  var sh = tbl(name);
  var cols = SHEETS[name];
  var row = cols.map(function (c) { return obj[c] !== undefined ? obj[c] : ''; });
  sh.appendRow(row);
  return obj.id;
}
function allRows(name, asObjects) {
  var sh = tbl(name);
  var data = sh.getDataRange().getValues();
  if (data.length < 2) return [];
  var cols = data[0];
  var out = [];
  for (var r = 1; r < data.length; r++) {
    if (asObjects === false) { out.push(data[r]); continue; }
    var o = {}; for (var c = 0; c < cols.length; c++) o[cols[c]] = data[r][c];
    out.push(o);
  }
  return out;
}
function findById(name, id) {
  // ключ — первая колонка таблицы ('id' у rules/punishments, 'user_id' у users/whitelist)
  var key = SHEETS[name][0];
  var rows = allRows(name, true);
  for (var i = 0; i < rows.length; i++) if (parseInt(rows[i][key], 10) === parseInt(id, 10)) return rows[i];
  return null;
}
function updateById(name, id, fields) {
  var sh = tbl(name);
  var data = sh.getDataRange().getValues();
  var cols = data[0];
  for (var r = 1; r < data.length; r++) {
    if (parseInt(data[r][0], 10) === parseInt(id, 10)) {
      for (var c = 0; c < cols.length; c++) if (fields[cols[c]] !== undefined) sh.getRange(r + 1, c + 1).setValue(fields[cols[c]]);
      return true;
    }
  }
  return false;
}
function deleteById(name, id) {
  var sh = tbl(name);
  var data = sh.getDataRange().getValues();
  for (var r = 1; r < data.length; r++) {
    if (parseInt(data[r][0], 10) === parseInt(id, 10)) { sh.deleteRow(r + 1); return true; }
  }
  return false;
}

// ====================== НОРМАЛИЗАЦИЯ ТЕКСТА ======================
var LEET = { 'а': 'a', 'А': 'a', 'е': 'e', 'Е': 'e', 'о': 'o', 'О': 'o', 'с': 'c', 'С': 'c', 'р': 'p', 'Р': 'p', 'х': 'x', 'Х': 'x', 'у': 'y', 'У': 'y', 'к': 'k', 'К': 'k', 'м': 'm', 'М': 'm', 'н': 'h', 'Н': 'h', 'в': 'b', 'В': 'b', 'т': 't', 'Т': 't', 'з': '3', 'З': '3', 'ш': 'w', 'Ш': 'w', 'щ': 'w', 'Щ': 'w' };
function stripInvisible(t) { return t.replace(/[​-‍‎‏ ￾⁯]/g, ''); }
function condense(t) {
  t = stripInvisible(t).toLowerCase();
  var out = '';
  for (var i = 0; i < t.length; i++) { var ch = t[i]; out += LEET[ch] || ch; }
  return out.replace(/[^\wа-яё]/gi, '');
}
function extractUrls(t) {
  var re = /https?:\/\/[^\s)\]<>]+/gi, m, res = [];
  while ((m = re.exec(t)) !== null) {
    var u = m[0].replace(/[.,;:!?]+$/, '');
    var dom = u.replace(/^https?:\/\//, '').split('/')[0].toLowerCase();
    if (dom.indexOf('www.') === 0) dom = dom.slice(4);
    res.push([u, dom]);
  }
  return res;
}
function tgLinks(t) { return (t.match(/(?:t\.me|telegram\.me|@)[A-Za-z0-9_]{4,}/gi) || []); }

// ====================== ЭВРИСТИКИ (локальный «ИИ») ======================
var SIGNAL_WORDS = {
  casino: ['казино', 'кэшбэк', 'ставк', 'букмек', 'лотере', 'розыгрыш', 'джекпот'],
  earn: ['заработок', 'заработа', 'без вложен', 'пассивны', 'доход', 'инвестици', 'инвестир', 'крипт', 'бирж', 'трейдинг', 'финансист', 'прибыль'],
  ads: ['скидк', 'акци', 'распродаж', 'купить', 'продам', 'продаю', 'куплю', 'дешев', 'недорог', 'заказать', 'магазин', 'доставк'],
  scam: ['перевед', 'перевод', 'qiwi', 'кошелек', 'карт', 'счет', 'срочно', 'только сегодня', 'ограниченн', 'бесплатн', 'подар', 'выигрыш', 'бонус', 'кредит', 'займ'],
};
function analyzeText(text) {
  var condensed = condense(text);
  var urls = extractUrls(text);
  var domains = urls.map(function (u) { return u[1]; });
  return { condensed: condensed, urls: urls, domains: domains, tg_links: tgLinks(text),
    has_link: urls.length > 0, has_phone: /(?:\+?\d[\d\-\s()]{7,}\d)/.test(text), link_count: urls.length };
}
function signalScore(text, a) {
  a = a || analyzeText(text);
  var low = text.toLowerCase();
  var score = 0, reasons = [], groups = 0;
  for (var g in SIGNAL_WORDS) {
    var hit = SIGNAL_WORDS[g].filter(function (w) { return low.indexOf(w) !== -1; });
    if (hit.length) { score += 0.2; groups++; reasons.push('спам-ключи (' + g + '): ' + hit.slice(0, 3).join(', ')); }
  }
  if (groups >= 2) { score += 0.15; reasons.push('несколько категорий (' + groups + ')'); }
  if (a.link_count >= 2) { score += 0.2; reasons.push('несколько ссылок'); }
  if (a.has_link) { score += 0.08; reasons.push('внешняя ссылка'); }
  var susp = a.domains.filter(function (d) { return ['bit.ly', 'tinyurl', 'cutt.ly', 't.me/joinchat', 't.me/+'].some(function (s) { return d.indexOf(s) !== -1; }); });
  if (susp.length) { score += 0.2; reasons.push('подозр. домены: ' + susp.slice(0, 3).join(', ')); }
  if (a.tg_links.length) { score += 0.1; reasons.push('t.me ссылки'); }
  if (a.has_phone) { score += 0.12; reasons.push('телефон в тексте'); }
  if ((text.match(/[!?]/g) || []).length >= 5) { score += 0.08; reasons.push('много !/?'); }
  var letters = (text.match(/[a-zа-яё]/gi) || []);
  if (letters.length >= 10) { var caps = letters.filter(function (c) { return c === c.toUpperCase(); }).length; if (caps / letters.length > 0.6) { score += 0.1; reasons.push('ЗАГЛАВНЫЕ'); } }
  if (/(.)\1{2,}/.test(a.condensed)) { score += 0.06; reasons.push('повторы символов'); }
  return { score: Math.min(score, 1), reasons: reasons };
}

// ====================== ДВИЖОК ПРАВИЛ ======================
function ruleMatches(rule, ctx) {
  var m = rule.match_type, p = rule.pattern;
  if (m === 'contains' || m === 'phrase') {
    var cp = condense(p);
    if (cp && ctx.condensed.indexOf(cp) !== -1) return true;
    return p.toLowerCase().trim() !== '' && ctx.lowered.indexOf(p.toLowerCase().trim()) !== -1;
  }
  if (m === 'exact') {
    var cp2 = condense(p);
    if (cp2 && cp2 === ctx.condensed) return true;
    return p.toLowerCase().trim() === ctx.lowered.trim();
  }
  if (m === 'starts') {
    var cp3 = condense(p);
    if (cp3 && ctx.condensed.indexOf(cp3) === 0) return true;
    return ctx.lowered.indexOf(p.toLowerCase().trim()) === 0;
  }
  if (m === 'regex') { try { return new RegExp(p, 'i').test(ctx.text); } catch (e) { return false; } }
  if (m === 'link') {
    var n = p.toLowerCase().trim();
    for (var i = 0; i < ctx.analysis.urls.length; i++) if (ctx.analysis.urls[i][0].toLowerCase().indexOf(n) !== -1 || ctx.analysis.urls[i][1].indexOf(n) !== -1) return true;
    return false;
  }
  if (m === 'domain') {
    var n2 = p.toLowerCase().trim().replace(/^\*?\./, '');
    for (var j = 0; j < ctx.analysis.domains.length; j++) { var d = ctx.analysis.domains[j]; if (d === n2 || d.endsWith('.' + n2) || d.endsWith(n2)) return true; }
    return false;
  }
  return false;
}
function evaluateRules(rules, ctx) {
  var hits = [];
  for (var i = 0; i < rules.length; i++) {
    var r = rules[i];
    if (parseInt(r.enabled, 10) !== 1) continue;
    if (r.match_type === 'repetition' || r.match_type === 'flood') continue;
    try { if (ruleMatches(r, ctx)) hits.push(r); } catch (e) {}
  }
  return hits;
}
function listRules() { return allRows('rules', true); }
function seedDefaults() {
  if (allRows('rules', true).length > 0) return 0;
  var defs = [
    ['Казино и азартные игры', 'contains', 'казино', 'delete', 'warn', 'gambling', 'Азартные игры', 4, 0],
    ['Криптовалюты и инвестиции', 'contains', 'крипт', 'delete', 'warn', 'scam', 'Крипта, биржа', 3, 0],
    ['Предложения заработка', 'contains', 'заработок', 'delete', 'warn', 'scam', 'Лёгкий заработок', 3, 0],
    ['Рекламные/укоротители ссылки', 'domain', 'bit.ly', 'delete', 'warn', 'links', 'Укоротители', 3, 0],
    ['Мошенничество (переводы)', 'contains', 'перевед', 'delete', 'mute', 'scam', 'Просьбы перевести', 5, 0],
    ['Qiwi / кошельки', 'contains', 'qiwi', 'delete', 'warn', 'scam', 'Кошельки', 3, 0],
    ['Срочность / манипуляция', 'contains', 'только сегодня', 'delete', 'warn', 'manipulation', 'Манипуляция', 2, 0],
    ['Спам-рассылка (t.me ссылки)', 'link', 't.me', 'delete', 'warn', 'links', 'Сторонние каналы', 3, 0],
    ['Явный мошеннический развод', 'contains', 'ваш аккаунт заблок', 'ban', 'none', 'scam', 'Фишинг', 5, 0],
  ];
  var now = new Date().toISOString();
  defs.forEach(function (d) {
    insertRow('rules', { id: nextId('rules'), name: d[0], description: d[6], category: d[5], enabled: 1,
      match_type: d[1], pattern: d[2], action: d[3], extra_action: d[4], severity: d[7], timeout_min: d[8], created_at: now, updated_at: now });
  });
  return defs.length;
}

// ====================== НАКАЗАНИЯ ======================
function buildPlan(rule, prior) {
  var plan = { delete: true, warn: false, mute_min: 0, ban: false, notify: false };
  var critical = parseInt(rule.severity, 10) >= 5;
  if (critical) { plan.ban = true; plan.warn = true; return plan; }
  var action = rule.action, extra = rule.extra_action, timeout = parseInt(rule.timeout_min, 10) || 0;
  function apply(a, t) {
    if (a === 'warn') plan.warn = true;
    else if (a === 'notify') plan.notify = true;
    else if (a === 'mute') { var b = (t && t > 0) ? t : 60; if (prior > 0) b = Math.max(b, 60 * (prior + 1)); plan.mute_min = Math.max(plan.mute_min, b); }
    else if (a === 'ban') plan.ban = true;
  }
  if (['warn', 'mute', 'ban', 'notify'].indexOf(action) !== -1) apply(action, timeout);
  else if (action === 'delete') { var ladder = [['warn', 0], ['mute', 60], ['mute', 360], ['ban', 0]]; var x = ladder[Math.min(prior, 3)]; apply(x[0], x[1]); }
  if (['warn', 'mute', 'ban'].indexOf(extra) !== -1) apply(extra, timeout);
  return plan;
}
function describePlan(p) {
  var a = [];
  if (p.ban) a.push('бан');
  if (p.mute_min) a.push('мут ' + p.mute_min + ' мин');
  if (p.warn) a.push('предупреждение');
  if (p.notify) a.push('уведомление');
  if (p.delete) a.push('удаление');
  return a.length ? a.join(', ') : 'без действия';
}

// ====================== TELEGRAM API ======================
function tgApi(method, params) {
  var url = 'https://api.telegram.org/bot' + getToken() + '/' + method;
  var r = UrlFetchApp.fetch(url, { method: 'post', contentType: 'application/json', payload: JSON.stringify(params), muteHttpExceptions: true });
  try { return JSON.parse(r.getContentText()); } catch (e) { return {}; }
}
function deleteMsg(chatId, msgId) { tgApi('deleteMessage', { chat_id: chatId, message_id: msgId }); }
function notifyAdmins(text) {
  var ids = getConfig().ADMIN_IDS;
  ids.forEach(function (id) { try { tgApi('sendMessage', { chat_id: id, text: text, parse_mode: 'HTML' }); } catch (e) {} });
}
function ensureUser(u) {
  var rows = allRows('users', true);
  var found = rows.filter(function (x) { return parseInt(x.user_id, 10) === parseInt(u.id, 10); })[0];
  var now = new Date().toISOString();
  if (!found) insertRow('users', { user_id: u.id, username: u.username || '', full_name: u.first_name || '', warnings: 0, violations: 0, is_whitelisted: 0, is_banned: 0, banned_until: '', mute_until: '', first_seen: now, last_seen: now });
  else updateById('users', u.id, { last_seen: now, username: u.username || found.username, full_name: u.first_name || found.full_name });
}
function getUser(id) { return findById('users', id); }
function isWhitelisted(id) { var r = findById('whitelist', id); return !!r; }
function isBanned(id) { var u = getUser(id); if (!u) return false; if (parseInt(u.is_banned, 10) === 1) { if (u.banned_until && u.banned_until <= new Date().toISOString()) { updateById('users', id, { is_banned: 0, banned_until: '' }); return false; } return true; } return false; }
function isMuted(id) { var u = getUser(id); if (!u || !u.mute_until) return false; if (u.mute_until <= new Date().toISOString()) { updateById('users', id, { mute_until: '' }); return false; } return true; }

// ====================== КЭШ (флуд/атаки) ======================
function cacheGet(k) { var v = CacheService.getScriptCache().get(k); return v ? JSON.parse(v) : null; }
function cachePut(k, v, ttl) { CacheService.getScriptCache().put(k, JSON.stringify(v), ttl); }
function recordMessage(chatId, userId, text, condensed) {
  var cfg = getConfig(), now = Date.now(), ev = { flood: false, repeat: false, coord: false };
  var key = 'flood_' + chatId + '_' + userId;
  var arr = cacheGet(key) || []; arr.push(now); arr = arr.filter(function (t) { return now - t < cfg.FLOOD_WINDOW * 1000; }); cachePut(key, arr, cfg.FLOOD_WINDOW + 5);
  if (arr.length > cfg.FLOOD_MESSAGES) ev.flood = true;
  var rk = 'rep_' + chatId + '_' + userId;
  var rarr = cacheGet(rk) || []; rarr.push([now, condensed]); rarr = rarr.filter(function (t) { return now - t[0] < cfg.REPEAT_WINDOW * 1000; }); cachePut(rk, rarr, cfg.REPEAT_WINDOW + 5);
  var same = rarr.filter(function (t) { return t[1] === condensed; }).length; if (same > cfg.REPEAT_LIMIT) ev.repeat = true;
  var ck = 'coord_' + chatId + '_' + condensed;
  var carr = cacheGet(ck) || []; carr.push([now, userId]); carr = carr.filter(function (t) { return now - t[0] < cfg.COORD_SPAM_WINDOW * 1000; }); cachePut(ck, carr, cfg.COORD_SPAM_WINDOW + 5);
  var users = {}; carr.forEach(function (t) { users[t[1]] = 1; }); if (Object.keys(users).length >= cfg.COORD_SPAM_USERS) ev.coord = true;
  return ev;
}
function recordJoin(chatId, userId) {
  var cfg = getConfig(), now = Date.now(), key = 'join_' + chatId;
  var arr = cacheGet(key) || []; arr.push(now); arr = arr.filter(function (t) { return now - t < cfg.MASS_JOIN_WINDOW * 1000; }); cachePut(key, arr, cfg.MASS_JOIN_WINDOW + 5);
  if (arr.length >= cfg.MASS_JOIN_LIMIT) { var p = PropertiesService.getScriptProperties().getProperty('enhanced_' + chatId); if (!p) { PropertiesService.getScriptProperties().setProperty('enhanced_' + chatId, '1'); return true; } }
  return false;
}

// ====================== МОДЕРАЦИЯ ======================
function executePlan(chatId, userId, plan, reason, msgId, username) {
  if (plan.ban) { tgApi('banChatMember', { chat_id: chatId, user_id: userId }); insertRow('punishments', punishRow(userId, 'ban', reason, 0)); }
  if (plan.mute_min) {
    var until = Math.floor((Date.now() + plan.mute_min * 60000) / 1000);
    tgApi('restrictChatMember', { chat_id: chatId, user_id: userId, permissions: { can_send_messages: false, can_send_media_messages: false, can_send_other_messages: false, can_add_web_page_previews: false }, until_date: until });
    insertRow('punishments', punishRow(userId, 'mute', reason, plan.mute_min, new Date(until * 1000).toISOString()));
    var u = getUser(userId); if (u) updateById('users', userId, { mute_until: new Date(until * 1000).toISOString() });
  }
  if (plan.warn) { insertRow('punishments', punishRow(userId, 'warning', reason, 0)); var u2 = getUser(userId); if (u2) updateById('users', userId, { warnings: (parseInt(u2.warnings, 10) || 0) + 1 }); }
  if (plan.notify) notifyAdmins('⚠️ Уведомление: ' + reason);
}
function punishRow(userId, type, reason, dur, expires) {
  return { id: nextId('punishments'), user_id: userId, type: type, reason: reason, duration_min: dur, created_at: new Date().toISOString(), expires_at: expires || '', active: 1, revoked: 0, revoked_by: '', revoked_at: '' };
}
function bestHit(hits) { var b = hits[0]; for (var i = 1; i < hits.length; i++) if (parseInt(hits[i].severity, 10) > parseInt(b.severity, 10)) b = hits[i]; return b; }

function handleMessage(msg) {
  var chat = msg.chat; if (!chat || (chat.type !== 'group' && chat.type !== 'supergroup')) return;
  var user = msg.from; if (!user || user.is_bot) return;
  if (isAdmin(user.id)) return;
  if (isWhitelisted(user.id)) return;
  var chatId = chat.id, userId = user.id;
  var text = msg.text || msg.caption || '';
  ensureUser(user);
  if (isBanned(userId) || isMuted(userId)) { deleteMsg(chatId, msg.message_id); return; }

  var a = analyzeText(text);
  var ctx = { text: text, lowered: text.toLowerCase(), condensed: a.condensed, analysis: a };
  var ev = recordMessage(chatId, userId, text, a.condensed);
  if (ev.flood || ev.repeat) {
    deleteMsg(chatId, msg.message_id);
    var u = getUser(userId); var prior = u ? parseInt(u.violations, 10) : 0;
    executePlan(chatId, userId, { delete: true, warn: true, mute_min: 30, ban: false, notify: false }, ev.flood ? 'Флуд' : 'Повтор', msg.message_id, user.username);
    addViolation(userId, null, chatId, msg.message_id, text, ev.flood ? 'Флуд' : 'Повтор');
    return;
  }
  if (ev.coord) {
    deleteMsg(chatId, msg.message_id);
    notifyAdmins('🚨 Координированная спам-атака в чате <code>' + chatId + '</code>.');
    return;
  }
  var hits = evaluateRules(listRules(), ctx);
  if (hits.length) {
    var best = bestHit(hits);
    var u = getUser(userId); var prior = u ? parseInt(u.violations, 10) : 0;
    var plan = buildPlan({ action: best.action, extra_action: best.extra_action, severity: best.severity, timeout_min: best.timeout_min }, prior);
    deleteMsg(chatId, msg.message_id);
    executePlan(chatId, userId, plan, 'Правило: ' + best.name, msg.message_id, user.username);
    addViolation(userId, best.id, chatId, msg.message_id, text, describePlan(plan));
    if (plan.warn) tgApi('sendMessage', { chat_id: chatId, text: '⚠️ @' + (user.username || user.first_name) + ', нарушение правила «' + best.name + '». Действие: ' + describePlan(plan), reply_to_message_id: msg.message_id, parse_mode: 'HTML' });
    return;
  }
  // Локальный «ИИ»
  if (getConfig().AI_PROVIDER !== 'none' && text.trim()) {
    var v = signalScore(text, a);
    addAiReview(userId, chatId, text, v.score >= 0.45, v.score, v.reasons);
    if (v.score >= 0.55) {
      deleteMsg(chatId, msg.message_id);
      var u2 = getUser(userId); var pr2 = u2 ? parseInt(u2.violations, 10) : 0;
      executePlan(chatId, userId, buildPlan({ action: 'delete', extra_action: 'warn', severity: 3, timeout_min: 0 }, pr2), 'ИИ (conf=' + v.score.toFixed(2) + ')', msg.message_id, user.username);
      addViolation(userId, null, chatId, msg.message_id, text, 'ИИ: ' + v.reasons.join('; '));
    } else if (v.score >= 0.45) {
      notifyAdmins('🤖 ИИ: подозрение на спам (conf=' + v.score.toFixed(2) + ')\nОт: @' + (user.username || user.first_name) + ' (' + userId + ')\n' + text.slice(0, 300) + '\n' + v.reasons.join('; '));
    }
  }
}
function addViolation(userId, ruleId, chatId, msgId, text, action) {
  insertRow('violations', { id: nextId('violations'), user_id: userId, rule_id: ruleId === null ? '' : ruleId, chat_id: chatId, message_id: msgId, message_text: String(text).slice(0, 500), action_taken: action, ai_verdict: '', created_at: new Date().toISOString() });
  var u = getUser(userId); if (u) updateById('users', userId, { violations: (parseInt(u.violations, 10) || 0) + 1 });
}
function addAiReview(userId, chatId, text, isSpam, conf, reasons) {
  var ar = tbl('aireview');
  if (ar.getLastRow() === 0) ar.appendRow(SHEETS.aireview);
  var rows = ar.getDataRange().getValues(); var max = 0; for (var i = 1; i < rows.length; i++) { var x = parseInt(rows[i][0], 10); if (x > max) max = x; }
  ar.appendRow([max + 1, userId, chatId, String(text).slice(0, 500), isSpam ? 1 : 0, conf, (reasons || []).join('; '), '', new Date().toISOString()]);
}

// ====================== ЛИЧНЫЕ КОМАНДЫ БОТА ======================
function handlePrivate(msg) {
  var text = (msg.text || '').trim();
  if (text.indexOf('/start') === 0 || text === '/help') {
    tgApi('sendMessage', { chat_id: msg.chat.id, text: '🛡 PERSPECTIVA ANTI-SPAM\n\nБот автоматической модерации группы «Екатеринбург — Перспективная»: спам, реклама, флуд, атаки.\n\n• Админ-панель — кнопка 🛡 слева от поля ввода.\n• Чтобы я модерировал чат: добавьте меня в группу администратором (права: удалять сообщения, банить, мутить, приглашать).\n\n/status — проверить, что я на связи.' });
  } else if (text.indexOf('/status') === 0) {
    tgApi('sendMessage', { chat_id: msg.chat.id, text: '✅ Бот на связи, webhook работает.\nСерверное время: ' + new Date().toISOString() });
  }
}

// ====================== ЛИЧНЫЕ КОМАНДЫ БОТА ======================
function webAppUrl() { try { return ScriptApp.getService().getUrl() || ''; } catch (e) { return ''; } }
function isAdminUser(id) { return isAdmin(id); }

function mainKb() {
  return { keyboard: [
    [{ text: '📊 Статистика' }, { text: '📋 Правила' }],
    [{ text: '🚫 Нарушения' }, { text: '⚖️ Наказания' }],
    [{ text: '✅ Исключения' }, { text: '🛡 Веб-панель' }],
  ], resize_keyboard: true };
}
function adminMenuKb() {
  var rows = [
    [{ text: '📊 Статистика', callback_data: 'adm:stats' }, { text: '📋 Правила', callback_data: 'adm:rules' }],
    [{ text: '🚫 Нарушения', callback_data: 'adm:viol' }, { text: '⚖️ Наказания', callback_data: 'adm:puns' }],
    [{ text: '✅ Исключения', callback_data: 'adm:wl' }],
  ];
  var url = webAppUrl();
  if (url) rows.push([{ text: '🛡 Открыть веб-панель', url: url }]);
  return { inline_keyboard: rows };
}
function rulesKb(rules) {
  var rows = rules.slice(0, 10).map(function (r) {
    return [{ text: (parseInt(r.enabled, 10) === 1 ? '🟢 ' : '🔴 ') + r.name + ' (' + r.match_type + ')', callback_data: 'adm:rule:' + r.id }];
  });
  rows.push([{ text: '➕ Новое правило — в веб-панели', callback_data: 'adm:hint' }]);
  rows.push([{ text: '◀️ Меню', callback_data: 'adm:menu' }]);
  return { inline_keyboard: rows };
}
function punsKb(puns) {
  var rows = puns.slice(0, 10).map(function (x) {
    var ic = { mute: '🔇', ban: '⛔', warning: '⚠️' }[x.type] || '⚖️';
    return [{ text: ic + ' ' + x.user_id + ' · ' + (x.reason || '').slice(0, 24), callback_data: 'adm:noop' }, { text: '↩︎ отм.', callback_data: 'adm:unpun:' + x.id }];
  });
  rows.push([{ text: '◀️ Меню', callback_data: 'adm:menu' }]);
  return { inline_keyboard: rows };
}
function wlKb(wl) {
  var rows = wl.slice(0, 10).map(function (x) {
    return [{ text: '✅ ' + x.user_id + (x.note ? ' · ' + x.note : ''), callback_data: 'adm:noop' }, { text: '✕', callback_data: 'adm:unwl:' + x.user_id }];
  });
  rows.push([{ text: '➕ Добавить: /wl <ID> заметка', callback_data: 'adm:hint' }, { text: '◀️ Меню', callback_data: 'adm:menu' }]);
  return { inline_keyboard: rows };
}
function statsText() {
  var s = apiAnalyticsPublic();
  return '📊 Статистика\n\n👥 Участников: ' + s.users + '\n📋 Активных правил: ' + s.rules + '\n🚫 Нарушений: ' + s.violations_total + '\n🔇 В муте: ' + s.muted_now + '\n⛔ В бане: ' + s.banned_now + '\n🤖 ИИ: ' + s.ai;
}
// публичная обёртка статистики без initData (для кнопок, доступ только админам)
function apiAnalyticsPublic() {
  var users = allRows('users', true).length;
  var rules = listRules().filter(function (r) { return parseInt(r.enabled, 10) === 1; }).length;
  var muted = allRows('users', true).filter(function (u) { return u.mute_until && u.mute_until > new Date().toISOString(); }).length;
  var banned = allRows('users', true).filter(function (u) { return parseInt(u.is_banned, 10) === 1; }).length;
  return { users: users, rules: rules, violations_total: allRows('violations', true).length, muted_now: muted, banned_now: banned, ai: getConfig().AI_PROVIDER };
}

function handlePrivate(msg) {
  var text = (msg.text || '').trim();
  var admin = isAdminUser(msg.from && msg.from.id);
  if (text.indexOf('/start') === 0 || text === '/help') {
    if (admin) tgApi('sendMessage', { chat_id: msg.chat.id, text: '🛡 *PERSPECTIVA ANTI-SPAM*\n\nПанель модерации группы «Екатеринбург — Перспективная».\n\nВыберите раздел кнопкой ниже 👇', parse_mode: 'Markdown', reply_markup: mainKb() });
    else tgApi('sendMessage', { chat_id: msg.chat.id, text: '🛡 PERSPECTIVA ANTI-SPAM\n\nБот автоматической модерации группы: спам, реклама, флуд, атаки.\n\n• Админ-панель — кнопка 🛡 слева от поля ввода.\n• Чтобы я модерировал чат: добавьте меня в группу администратором (удалять сообщения, банить, мутить, приглашать).' });
    return;
  }
  if (text.indexOf('/status') === 0) { tgApi('sendMessage', { chat_id: msg.chat.id, text: '✅ Бот на связи, webhook работает.\nВерсия: v' + APP_VERSION + '\nСерверное время: ' + new Date().toISOString() }); return; }
  if (!admin) { if (text.indexOf('/admin') === 0) tgApi('sendMessage', { chat_id: msg.chat.id, text: '⛔ Нет доступа: вы не администратор.' }); return; }
  // меню-команды админа (reply-кнопки)
  if (text === '/admin' || text === '🛡 Веб-панель') {
    var kb = adminMenuKb();
    tgApi('sendMessage', { chat_id: msg.chat.id, text: '🔧 *Админ-панель*\n\nВыберите действие:', parse_mode: 'Markdown', reply_markup: kb });
    return;
  }
  if (text === '📊 Статистика' || text === '/stats') { tgApi('sendMessage', { chat_id: msg.chat.id, text: statsText(), reply_markup: adminMenuKb() }); return; }
  if (text === '📋 Правила' || text === '/rules') { tgApi('sendMessage', { chat_id: msg.chat.id, text: '📋 Правила (нажмите, чтобы вкл/выкл):', reply_markup: rulesKb(listRules()) }); return; }
  if (text === '🚫 Нарушения' || text === '/viol') {
    var v = allRows('violations', true).slice(-5).reverse();
    var t = v.map(function (x) { return '• ' + fmtTs(x.created_at) + ' · 👤 ' + x.user_id + ' · ' + (x.action_taken || '') + '\n  ' + String(x.message_text || '').slice(0, 60); }).join('\n') || 'пока пусто';
    tgApi('sendMessage', { chat_id: msg.chat.id, text: '🚫 Последние нарушения:\n\n' + t, reply_markup: adminMenuKb() }); return;
  }
  if (text === '⚖️ Наказания' || text === '/puns') { tgApi('sendMessage', { chat_id: msg.chat.id, text: '⚖️ Активные наказания (↩︎ — отменить):', reply_markup: punsKb(allRows('punishments', true).filter(function (x) { return parseInt(x.revoked, 10) !== 1; }).reverse()) }); return; }
  if (text === '✅ Исключения' || text === '/wl') { tgApi('sendMessage', { chat_id: msg.chat.id, text: '✅ Белый список:', reply_markup: wlKb(allRows('whitelist', true).reverse()) }); return; }
  if (text.indexOf('/wl ') === 0) {
    var parts = text.slice(4).trim().split(/\s+/); var uid = parseInt(parts[0], 10);
    if (!uid) { tgApi('sendMessage', { chat_id: msg.chat.id, text: 'Формат: /wl <ID> заметка' }); return; }
    insertRow('whitelist', { user_id: uid, added_by: msg.from.id, added_at: new Date().toISOString(), note: parts.slice(1).join(' ') || '' });
    var u = getUser(uid); if (u) updateById('users', uid, { is_whitelisted: 1 });
    tgApi('sendMessage', { chat_id: msg.chat.id, text: '✅ ' + uid + ' добавлен в исключения', reply_markup: wlKb(allRows('whitelist', true).reverse()) }); return;
  }
  if (text.indexOf('/unwl ') === 0) {
    var uid2 = parseInt(text.slice(6).trim(), 10);
    deleteById('whitelist', uid2); var u2 = getUser(uid2); if (u2) updateById('users', uid2, { is_whitelisted: 0 });
    tgApi('sendMessage', { chat_id: msg.chat.id, text: '✕ ' + uid2 + ' убран из исключений', reply_markup: wlKb(allRows('whitelist', true).reverse()) }); return;
  }
  tgApi('sendMessage', { chat_id: msg.chat.id, text: 'Не понял команду. Кнопки меню — ниже 👇', reply_markup: mainKb() });
}
function fmtTs(iso) { try { return new Date(iso).toLocaleString('ru-RU', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }); } catch (e) { return iso; } }

function handleCallback(cq) {
  function ans(t) { tgApi('answerCallbackQuery', { callback_query_id: cq.id, text: t || '' }); }
  if (!isAdminUser(cq.from && cq.from.id)) { ans('⛔ Нет доступа'); return; }
  var data = cq.data || '';
  var mid = cq.message && cq.message.message_id, chat = cq.message && cq.message.chat && cq.message.chat.id;
  function edit(text, kb) { if (mid) tgApi('editMessageText', { chat_id: chat, message_id: mid, text: text, reply_markup: kb }); else tgApi('sendMessage', { chat_id: chat, text: text, reply_markup: kb }); }
  if (data === 'adm:menu') { edit('🔧 *Админ-панель*\n\nВыберите действие:', adminMenuKb()); ans(); return; }
  if (data === 'adm:hint') { ans('Делается в веб-панели (кнопка 🛡)'); return; }
  if (data === 'adm:noop') { ans(); return; }
  if (data === 'adm:stats') { edit(statsText(), adminMenuKb()); ans(); return; }
  if (data === 'adm:rules') { edit('📋 Правила (нажмите, чтобы вкл/выкл):', rulesKb(listRules())); ans(); return; }
  if (data.indexOf('adm:rule:') === 0) {
    var rid = parseInt(data.slice(9), 10); var r = findById('rules', rid);
    if (!r) { ans('Правило не найдено'); return; }
    var en = parseInt(r.enabled, 10) === 1 ? 0 : 1;
    updateById('rules', rid, { enabled: en, updated_at: new Date().toISOString() });
    edit('📋 Правила (нажмите, чтобы вкл/выкл):', rulesKb(listRules()));
    ans(en ? '🟢 Включено: ' + r.name : '🔴 Выключено: ' + r.name); return;
  }
  if (data === 'adm:viol') {
    var v = allRows('violations', true).slice(-5).reverse();
    var t2 = v.map(function (x) { return '• ' + fmtTs(x.created_at) + ' · 👤 ' + x.user_id + ' · ' + (x.action_taken || ''); }).join('\n') || 'пока пусто';
    edit('🚫 Последние нарушения:\n\n' + t2, adminMenuKb()); ans(); return;
  }
  if (data === 'adm:puns') { edit('⚖️ Активные наказания (↩︎ — отменить):', punsKb(allRows('punishments', true).filter(function (x) { return parseInt(x.revoked, 10) !== 1; }).reverse())); ans(); return; }
  if (data.indexOf('adm:unpun:') === 0) {
    var pid = parseInt(data.slice(10), 10); var row = findById('punishments', pid);
    if (row && parseInt(row.revoked, 10) !== 1) {
      updateById('punishments', pid, { revoked: 1, revoked_at: new Date().toISOString() });
      if (row.type === 'mute') { var mu = getUser(row.user_id); if (mu) updateById('users', row.user_id, { mute_until: '' }); }
      if (row.type === 'ban') { var bu = getUser(row.user_id); if (bu) updateById('users', row.user_id, { is_banned: 0, banned_until: '' }); }
    }
    edit('⚖️ Активные наказания (↩︎ — отменить):', punsKb(allRows('punishments', true).filter(function (x) { return parseInt(x.revoked, 10) !== 1; }).reverse()));
    ans('Наказание отменено'); return;
  }
  if (data === 'adm:wl') { edit('✅ Белый список:', wlKb(allRows('whitelist', true).reverse())); ans(); return; }
  if (data.indexOf('adm:unwl:') === 0) {
    var wid = parseInt(data.slice(9), 10);
    deleteById('whitelist', wid); var wu = getUser(wid); if (wu) updateById('users', wid, { is_whitelisted: 0 });
    edit('✅ Белый список:', wlKb(allRows('whitelist', true).reverse())); ans('Убран: ' + wid); return;
  }
  ans();
}

// ====================== WEBHOOK (doPost) ======================
function doPost(e) {
  try {
    ensureBootstrap();
    if (!getToken()) return ContentService.createTextOutput('no token');
    var update = JSON.parse(e.postData.contents);
    if (update.message) {
      if (update.message.chat && update.message.chat.type === 'private') handlePrivate(update.message);
      else handleMessage(update.message);
    }
    if (update.edited_message) handleMessage(update.edited_message);
    if (update.callback_query) handleCallback(update.callback_query);
    if (update.my_chat_member && update.my_chat_member.new_chat_member) {
      var m = update.my_chat_member; var nw = m.new_chat_member;
      if (nw && nw.status === 'member' && m.old_chat_member && m.old_chat_member.status !== 'member') {
        if (recordJoin(m.chat.id, nw.user.id)) notifyAdmins('🚨 Массовое вступление в чате <code>' + m.chat.id + '</code>. Включён усиленный режим.');
      }
    }
  } catch (err) { Logger.log('doPost error: ' + err); }
  return ContentService.createTextOutput('ok');
}
var APP_VERSION = '6'; // обновляется при изменениях; проверка: /exec?action=diag

function doGet(e) {
  var p = (e && e.parameter) || {};
  try { ensureBootstrap(); } catch (err) {}
  if (p.action === 'health') return ContentService.createTextOutput('ok');
  if (p.action === 'diag') return ContentService.createTextOutput(JSON.stringify({ app: 'perspectiva', version: APP_VERSION, token_set: !!getToken(), admin: CONFIG_ADMIN_ID || 8141670312 }));
  try { autoWebhook(); } catch (err) {}
  try { HtmlService.setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL); } catch (err) {}
  return HtmlService.createHtmlOutput(MINI_APP_HTML).setTitle('PERSPECTIVA ANTI-SPAM');
}

// ===== BEGIN EMBEDDED MINI APP HTML (автосборка: node google-apps-script/build.js из miniapp/) =====
// Правки интерфейса — в miniapp/*.html|css|js, затем node build.js
var MINI_APP_HTML =
    "<!DOCTYPE html>\n<html lang=\"ru\" class=\"dark\">\n<head>\n<meta charset=\"utf-8\" />\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, viewport-fit=cover\" />\n<title>PERSPECTIVA — Защита чата</title>\n<meta name=\"theme-color\" content=\"#061c12\" />\n<meta name=\"color-scheme\" content=\"dark light\" />\n<script src=\"https://telegram.org/js/telegram-web-app.js\"></script>\n<style>\n/* PERSPECTIVA / Living Shield — визуальный контракт в стиле Fintex */\n:root{\n  --bg-canvas:#f4f5e8; --surface-1:#fbfdf0; --surface-2:#e4efd6; --surface-raised:#d8e9c3;\n  --border-subtle:#ccdcb7; --border-active:#7fa35a;\n  --text-primary:#183c24; --text-secondary:#4d6946; --text-muted:#627953;\n  --accent:#2c7338; --accent-soft:#deedc8; --accent-ink:#163b20;\n  --gold:#90651a; --gold-soft:#f4e7bc; --danger:#b43e45; --warn:#90651a;\n  --tabbar-bg:rgba(239,247,220,.96);\n  --surface-wash:linear-gradient(145deg,rgba(148,189,94,.13),transparent 65%);\n  --canvas-wash:radial-gradient(ellipse at 95% 0%,rgba(154,187,95,.2),transparent 50%);\n  --radius-card:24px; --radius-control:14px;\n  --shadow-card:0 8px 28px rgba(40,78,25,.05);\n  --ease-ui:cubic-bezier(.2,.7,.3,1);\n  color-scheme:light;\n}\nhtml.dark{\n  --bg-canvas:#061c12; --surface-1:#103522; --surface-2:#19452c; --surface-raised:#245635;\n  --border-subtle:#32603a; --border-active:#72964b;\n  --text-primary:#f5f8e9; --text-secondary:#c3d7ac; --text-muted:#a2bd8e;\n  --accent:#b4e77d; --accent-soft:#2b542c; --accent-ink:#163b20;\n  --gold:#e9c76d; --gold-soft:#49451f; --danger:#ffa69a; --warn:#e9c76d;\n  --tabbar-bg:rgba(15,51,31,.97);\n  --surface-wash:linear-gradient(140deg,rgba(104,162,50,.13),transparent 70%);\n  --canvas-wash:radial-gradient(ellipse at 100% 0%,rgba(107,145,38,.19),transparent 48%),radial-gradient(ellipse at 0% 75%,rgba(19,94,47,.19),transparent 60%);\n  --shadow-card:0 12px 32px rgba(0,16,6,.18),inset 0 1px 0 rgba(206,242,152,.04);\n  color-scheme:dark;\n}\n*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}\nhtml{background:" +
    "var(--bg-canvas);scroll-behavior:smooth}\nbody{margin:0;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;font-size:14px;line-height:1.5;letter-spacing:-.015em;\n  background:var(--canvas-wash),var(--bg-canvas);background-attachment:fixed;color:var(--text-primary);\n  padding-bottom:calc(96px + env(safe-area-inset-bottom))}\nbody h1,body h2,body h3{letter-spacing:-.035em;line-height:1.2}\nbody button,body input,body select,body textarea{font-family:inherit;-webkit-tap-highlight-color:transparent;transition:background-color .18s,border-color .18s,transform .18s var(--ease-ui)}\nbody input,body select,body textarea{accent-color:var(--accent)}\nbody input::placeholder,body textarea::placeholder{color:var(--text-muted);opacity:1}\n/* --- шапка --- */\n.top{display:flex;align-items:center;gap:12px;padding:calc(18px + env(safe-area-inset-top)) 20px 14px}\n.orb{width:40px;height:40px;border-radius:14px;flex-shrink:0;background:linear-gradient(145deg,#b5d975,#5c9c42);color:#183f24;display:flex;align-items:center;justify-content:center;font-size:21px;font-weight:800}\n.wordmark{font-size:12px;font-weight:800;letter-spacing:.12em}\n.wordmark span{color:var(--text-muted);font-weight:450;letter-spacing:0;margin-left:7px;font-size:11px}\n.sub{font-size:11px;color:var(--text-muted)}\n.badge{margin-left:auto;font-size:11px;color:var(--text-muted);background:var(--surface-2);border:1px solid var(--border-subtle);padding:5px 10px;border-radius:20px;white-space:nowrap}\nmain{padding:2px 20px 0;max-width:640px;margin:0 auto}\n/* --- hero --- */\n.hero{background:var(--surface-wash),var(--surface-1);border:1px solid var(--border-subtle);border-radius:var(--radius-card);box-shadow:var(--shadow-card);padding:18px 18px 16px;margin-bottom:14px}\n.hero-top{display:flex;align-items:center;gap:9px;margin-bottom:12px}\n.hero-label{font-size:11px;color:var(--text-muted);letter-spacing:.06em;text-transform:uppercase}\n.status{margin-left:auto;font-size:12px;font-weight:700;padding:5px 12px;bo" +
    "rder-radius:20px}\n.status.calm{background:var(--accent-soft);color:var(--accent)}\nhtml.dark .status.calm{color:#b4e77d}\n.status.alert{background:rgba(180,62,69,.14);color:var(--danger)}\n.hero-num{font-size:42px;font-weight:800;letter-spacing:-.05em;line-height:1}\n.hero-cap{font-size:12px;color:var(--text-secondary);margin-top:3px}\n/* --- карточки --- */\n.card{background:var(--surface-wash),var(--surface-1);border:1px solid var(--border-subtle);border-radius:var(--radius-card);box-shadow:var(--shadow-card);padding:16px;margin-bottom:12px}\n.card.tight{padding:13px}\nh2{font-size:22px;margin:0 0 4px;font-weight:700}\n.sec{display:flex;align-items:center;gap:9px;margin:20px 2px 10px}\n.sec h2{margin:0;font-size:20px}\n.sec .cnt{font-size:12px;color:var(--text-muted);background:var(--surface-2);padding:3px 9px;border-radius:12px}\n.sec .sp{flex:1}\n/* --- кнопки --- */\n.btn{background:var(--accent);border:none;color:var(--accent-ink);font-weight:700;font-size:14px;padding:12px 16px;border-radius:var(--radius-control);cursor:pointer}\nhtml.dark .btn{color:#163b20}\n.btn.ghost{background:var(--surface-2);border:1px solid var(--border-subtle);color:var(--text-primary);box-shadow:none;font-weight:600}\n.btn.danger{background:rgba(180,62,69,.13);border:1px solid rgba(180,62,69,.4);color:var(--danger);box-shadow:none;font-weight:700}\n.btn.sm{padding:8px 13px;font-size:13px;border-radius:12px}\n.btn.blk{width:100%}\nbutton:active{transform:scale(.97)}\n/* --- формы --- */\ninput,select,textarea{background:var(--surface-2);border:1px solid var(--border-subtle);color:var(--text-primary);border-radius:var(--radius-control);padding:12px 13px;font-size:15px;min-width:0;width:100%}\ninput:focus,select:focus{outline:none;border-color:var(--border-active)}\nlabel{display:block;font-size:11px;letter-spacing:.05em;text-transform:uppercase;color:var(--text-muted);margin:13px 0 6px}\n/* --- чипы --- */\n.chip{display:inline-flex;align-items:center;gap:4px;padding:4px 10px;border-radius:20px;font-size:11.5p" +
    "x;font-weight:700;white-space:nowrap}\n.c-blue{background:rgba(90,140,200,.16);color:#5a8cc8}\nhtml.dark .c-blue{color:#8ab6e8}\n.c-teal{background:rgba(62,150,120,.16);color:#3e9678}\nhtml.dark .c-teal{color:#6ccfa8}\n.c-amber{background:var(--gold-soft);color:var(--gold)}\n.c-orange{background:rgba(190,110,40,.16);color:#be6e28}\nhtml.dark .c-orange{color:#f0a468}\n.c-red{background:rgba(180,62,69,.14);color:var(--danger)}\n.c-gray{background:rgba(120,130,110,.14);color:var(--text-muted)}\n.c-ok{background:var(--accent-soft);color:var(--accent)}\nhtml.dark .c-ok{color:#b4e77d}\n/* --- сетка статов --- */\n.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}\n.stat{background:var(--surface-wash),var(--surface-1);border:1px solid var(--border-subtle);border-radius:20px;padding:14px 15px;display:flex;gap:12px;align-items:center;box-shadow:var(--shadow-card)}\n.stat .ic{width:40px;height:40px;border-radius:13px;display:flex;align-items:center;justify-content:center;font-size:18px;flex:none;background:var(--accent-soft)}\n.stat b{font-size:22px;display:block;line-height:1.1;letter-spacing:-.04em}\n.stat span{font-size:11.5px;color:var(--text-muted)}\n/* --- элементы списка --- */\n.item{background:var(--surface-wash),var(--surface-1);border:1px solid var(--border-subtle);border-radius:20px;padding:13px 14px;margin-bottom:10px;box-shadow:var(--shadow-card)}\n.item .row1{display:flex;align-items:center;gap:8px}\n.item .row1 b{font-size:15px;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.item .row2{font-size:13px;color:var(--text-secondary);margin-top:6px;word-break:break-word}\n.item .row3{display:flex;gap:7px;flex-wrap:wrap;margin-top:9px;align-items:center}\n.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;background:var(--surface-2);border:1px solid var(--border-subtle);border-radius:8px;padding:3px 8px;color:var(--text-secondary);word-break:break-all}\n.tm{font-size:11px;color:var(--text-muted);margin-left:auto;white-space:nowra" +
    "p}\n/* --- переключатель --- */\n.sw{appearance:none;-webkit-appearance:none;width:48px;height:28px;border-radius:20px;background:var(--surface-2);border:1px solid var(--border-subtle);position:relative;cursor:pointer;flex:none;transition:.2s;margin:0}\n.sw::after{content:'';position:absolute;top:2px;left:2px;width:22px;height:22px;border-radius:50%;background:var(--text-muted);transition:.2s}\n.sw:checked{background:var(--accent-soft);border-color:var(--accent)}\n.sw:checked::after{left:22px;background:var(--accent)}\n/* --- сегменты --- */\n.seg{display:flex;gap:7px}\n.seg button{flex:1;border:1px solid var(--border-subtle);background:var(--surface-2);color:var(--text-muted);border-radius:var(--radius-control);padding:10px 0;font-size:14px;font-weight:700;cursor:pointer}\n.seg button.on{color:#fff;border-color:transparent}\n.seg button.on.s1{background:#4b8836}.seg button.on.s2{background:#2c7338}\n.seg button.on.s3{background:#90651a}.seg button.on.s4{background:#b4643e}\n.seg button.on.s5{background:#b43e45}\n/* --- пусто / загрузка --- */\n.empty{text-align:center;padding:36px 16px;color:var(--text-muted)}\n.empty .e{font-size:40px;margin-bottom:10px}\n.skel{height:66px;border-radius:20px;background:var(--surface-1);border:1px solid var(--border-subtle);opacity:.6;animation:p 1.1s infinite;margin-bottom:10px}\n@keyframes p{50%{opacity:.3}}\n/* --- таббар --- */\n.tabbar{position:fixed;bottom:0;left:0;right:0;z-index:10;display:flex;background:var(--tabbar-bg);border-top:1px solid var(--border-subtle);padding:7px 6px calc(7px + env(safe-area-inset-bottom));backdrop-filter:blur(14px)}\n.tabbar button{flex:1;background:none;border:none;color:var(--text-muted);font-size:10px;font-weight:600;display:flex;flex-direction:column;align-items:center;gap:3px;padding:6px 2px;cursor:pointer;border-radius:12px}\n.tabbar button .ic{font-size:20px;line-height:1}\n.tabbar button.active{color:var(--accent)}\n/* --- модалка --- */\n.sheet{position:fixed;inset:0;z-index:20;display:none}\n.sheet.open{displ" +
    "ay:block}\n.sheet .bd{position:absolute;inset:0;background:rgba(6,20,12,.55);backdrop-filter:blur(3px)}\n.sheet .panel{position:absolute;left:0;right:0;bottom:0;background:var(--surface-1);border-radius:24px 24px 0 0;border:1px solid var(--border-subtle);border-bottom:none;padding:10px 20px calc(18px + env(safe-area-inset-bottom));max-height:88vh;overflow-y:auto;animation:up .24s var(--ease-ui)}\n@keyframes up{from{transform:translateY(70px);opacity:.4}}\n.grab{width:42px;height:4px;border-radius:4px;background:var(--border-subtle);margin:4px auto 12px}\n.sheet h3{margin:2px 0 6px;font-size:18px}\n.grid-more{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;padding:6px 0}\n.grid-more button{background:var(--surface-2);border:1px solid var(--border-subtle);border-radius:18px;color:var(--text-primary);padding:15px 4px;font-size:11px;font-weight:600;display:flex;flex-direction:column;align-items:center;gap:7px;cursor:pointer}\n.grid-more .ic{font-size:23px}\n/* --- тост --- */\n.toast{position:fixed;left:50%;bottom:calc(100px + env(safe-area-inset-bottom));transform:translateX(-50%) translateY(10px);background:var(--surface-raised);border:1px solid var(--border-active);color:var(--text-primary);padding:11px 19px;border-radius:16px;opacity:0;transition:.25s;z-index:30;font-size:13.5px;pointer-events:none;max-width:86vw;text-align:center;box-shadow:var(--shadow-card)}\n.toast.show{opacity:1;transform:translateX(-50%)}\n.bar{height:7px;border-radius:7px;background:var(--surface-2);overflow:hidden;margin-top:8px}\n.bar i{display:block;height:100%;border-radius:7px;background:linear-gradient(90deg,var(--gold),var(--danger))}\n.hint{font-size:12.5px;color:var(--text-muted)}\n/* --- вход-заставка --- */\n#splash{position:fixed;inset:0;z-index:40;background:var(--canvas-wash),var(--bg-canvas);display:flex;flex-direction:column;align-items:center;justify-content:center;padding:28px;text-align:center;transition:opacity .45s var(--ease-ui),visibility .45s}\n#splash.hide{opacity:0;visibility" +
    ":hidden;pointer-events:none}\n#splash .art{width:150px;height:150px;margin-bottom:22px;animation:float 3.2s ease-in-out infinite}\n@keyframes float{50%{transform:translateY(-9px)}}\n#splash .wordmark{font-size:13px}\n#splash h1{font-size:26px;margin:8px 0 6px;letter-spacing:-.04em}\n#splash .tag{color:var(--text-secondary);font-size:14px;max-width:300px}\n#splash .st{margin-top:26px;font-size:14px;color:var(--text-muted);display:flex;align-items:center;gap:9px}\n#splash .st .dot{width:9px;height:9px;border-radius:50%;background:var(--text-muted);animation:p 1s infinite}\n#splash .st.ok{color:var(--accent);font-weight:700}\n#splash .st.err{color:var(--danger);flex-direction:column;gap:8px;animation:none}\n#splash .st.err b{font-size:15px}\n#splash .st .mono2{font-family:ui-monospace,Menlo,monospace;background:var(--surface-2);border:1px solid var(--border-subtle);border-radius:9px;padding:5px 11px;font-size:13px;color:var(--text-primary)}\n#splash .btn{margin-top:8px}\n</style>\n</head>\n<body>\n\n<div id=\"splash\">\n  <svg class=\"art\" viewBox=\"0 0 120 120\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\">\n    <defs>\n      <linearGradient id=\"sh1\" x1=\"20\" y1=\"18\" x2=\"100\" y2=\"105\" gradientUnits=\"userSpaceOnUse\">\n        <stop stop-color=\"#b5d975\"/><stop offset=\"1\" stop-color=\"#2c7338\"/>\n      </linearGradient>\n      <linearGradient id=\"sh2\" x1=\"35\" y1=\"30\" x2=\"88\" y2=\"92\" gradientUnits=\"userSpaceOnUse\">\n        <stop stop-color=\"#deedc8\"/><stop offset=\"1\" stop-color=\"#4b8836\"/>\n      </linearGradient>\n    </defs>\n    <path d=\"M60 8 L100 24 V58 C100 84 84 102 60 112 C36 102 20 84 20 58 V24 Z\" fill=\"url(#sh1)\"/>\n    <path d=\"M60 22 L88 33 V58 C88 77 76 91 60 99 C44 91 32 77 32 58 V33 Z\" fill=\"url(#sh2)\" opacity=\".85\"/>\n    <path d=\"M46 60 L56 71 L76 47\" stroke=\"#163b20\" stroke-width=\"7\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\n  </svg>\n  <div class=\"wordmark\">PERSPECTIVA <span>Защита сообщества</span></div>\n  <h1>Анти-спам панель</h1>\n  <div class=\"tag\">Модерация группы «Екатеринбу" +
    "рг — Перспективная» без ваших усилий</div>\n  <div class=\"st\" id=\"splashSt\"><span class=\"dot\"></span> Проверяем доступ…</div>\n</div>\n\n<header class=\"top\">\n  <div class=\"orb\">P</div>\n  <div>\n    <div class=\"wordmark\">PERSPECTIVA <span>Anti-Spam</span></div>\n    <div class=\"sub\" id=\"who\">…</div>\n  </div>\n  <span class=\"badge\" id=\"ver\">v?</span>\n</header>\n<main id=\"view\"></main>\n<nav class=\"tabbar\" id=\"tabbar\"></nav>\n<div class=\"sheet\" id=\"sheet\" onclick=\"if(event.target===this.firstElementChild)closeSheet()\">\n  <div class=\"bd\"></div>\n  <div class=\"panel\" id=\"sheetPanel\"></div>\n</div>\n<div class=\"toast\" id=\"toast\"></div>\n\n<script>\nconst tg = window.Telegram && window.Telegram.WebApp;\nif (tg) { tg.ready(); tg.expand(); }\nconst initData = tg ? tg.initData : (new URLSearchParams(location.search).get('initData') || '');\n\nconst TABS = {\n  home:{ic:'🏠',t:'Главная'}, rules:{ic:'📋',t:'Правила'}, violations:{ic:'🚫',t:'Нарушения'},\n  punishments:{ic:'⚖️',t:'Наказания'}, review:{ic:'🔍',t:'Проверка'}, whitelist:{ic:'✅',t:'Исключения'},\n  analytics:{ic:'📊',t:'Аналитика'}, admins:{ic:'👮',t:'Админы'}, log:{ic:'🕓',t:'Журнал'},\n};\nconst PRIMARY = ['home','rules','violations','punishments'];\nconst MORE = ['review','whitelist','analytics','admins','log'];\nconst ACT = {delete:'Удаление',warn:'Предупреждение',mute:'Мут',ban:'Бан',notify:'Уведомление',none:'—'};\nconst SEVC = {1:'c-blue',2:'c-teal',3:'c-amber',4:'c-orange',5:'c-red'};\n\nfunction call(fn,...args){return new Promise((res,rej)=>{google.script.run.withSuccessHandler(res).withFailureHandler(rej)[fn](initData,...args);});}\nfunction toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('show'),2400);}\nfunction esc(s){return (s==null?'':String(s)).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));}\nfunction fmt(d){if(!d)return '—';try{return new Date(d).toLocaleString('ru-RU',{day:'2-digit',month:" +
    "'short',hour:'2-digit',minute:'2-digit'})}catch(e){return d}}\nfunction sevChip(s){return '<span class=\"chip '+(SEVC[s]||'c-gray')+'\">★ '+s+'</span>';}\nfunction actChip(a){const m={delete:'c-blue',warn:'c-amber',mute:'c-orange',ban:'c-red',notify:'c-teal'};return '<span class=\"chip '+(m[a]||'c-gray')+'\">'+(ACT[a]||esc(a))+'</span>';}\nfunction skeleton(){return '<div class=\"skel\"></div><div class=\"skel\"></div><div class=\"skel\"></div>';}\nfunction empty(e,t,btn){return '<div class=\"empty\"><div class=\"e\">'+e+'</div><div>'+t+'</div>'+(btn||'')+'</div>';}\n\n/* ---- вход-заставка: точная диагностика доступа ---- */\nfunction splash(msg,cls){\n  const st=document.getElementById('splashSt');\n  st.className='st'+(cls?' '+cls:'');\n  st.innerHTML=msg;\n}\nasync function checkAccess(first){\n  splash('<span class=\"dot\"></span> Проверяем доступ…');\n  let w;\n  try{ w=await call('apiWhoami'); }catch(e){ splash('<b>Ошибка связи</b><span class=\"mono2\">'+esc(e&&e.message||e)+'</span><button class=\"btn sm\" onclick=\"checkAccess()\">Проверить снова</button>','err'); return; }\n  if(w&&w.ok){\n    splash('✅ Доступ разрешён · админ '+w.id,'ok');\n    document.getElementById('who').textContent='админ · '+w.id;\n    if(window.Telegram&&tg){try{tg.setHeaderColor&&tg.setHeaderColor('secondary_bg_color');}catch(e){}}\n    setTimeout(()=>{document.getElementById('splash').classList.add('hide');\n      const h=(location.hash||'#home').slice(1);load(TABS[h]?h:'home');},first?650:150);\n  } else {\n    const r=(w&&w.reason)||'unknown';\n    let txt,hint;\n    if(r==='no_token'){txt='Токен бота не настроен';hint='В редакторе Apps Script запустите функцию init → ▶, затем откройте панель снова.';}\n    else if(r==='bad_signature'){txt='Подпись Telegram не совпала';hint='Открывайте панель кнопкой 🛡 внутри бота, а не по ссылке в браузере.';}\n    else if(r==='not_admin'){txt='Вы не администратор этой панели';hint=(w.your_id?('Ваш ID: '+w.your_id+'. '):'')+'Админ задаётся функцией setAdmin(ID) в редакторе.';}\n    else {txt" +
    "='Доступ запрещён';hint='Причина: '+esc(r);}\n    splash('<b>⛔ '+txt+'</b><span class=\"hint\">'+hint+'</span>'+(w&&w.your_id?'<span class=\"mono2\">ваш ID: '+w.your_id+'</span>':'')+'<button class=\"btn sm\" onclick=\"checkAccess()\">Проверить снова</button>','err');\n    document.getElementById('who').textContent='нет доступа';\n  }\n}\n\n/* ---- таббар ---- */\nfunction renderTabbar(active){\n  const bar=document.getElementById('tabbar');bar.innerHTML='';\n  PRIMARY.concat(['__more']).forEach(id=>{\n    const b=document.createElement('button');\n    if(id==='__more'){\n      const anyMore=MORE.includes(active);\n      b.innerHTML='<span class=\"ic\">'+(anyMore?'⋮':'⋯')+'</span>'+(anyMore?TABS[active].t:'Ещё');\n      if(anyMore)b.className='active';\n      b.onclick=openMore;bar.appendChild(b);return;\n    }\n    b.innerHTML='<span class=\"ic\">'+TABS[id].ic+'</span>'+TABS[id].t;\n    if(id===active)b.className='active';\n    b.onclick=()=>go(id);bar.appendChild(b);\n  });\n}\nfunction openMore(){\n  openSheet('<div class=\"grab\"></div><h3>Все разделы</h3><div class=\"grid-more\">'+\n    MORE.map(id=>'<button onclick=\"closeSheet();go(\\''+id+'\\')\"><span class=\"ic\">'+TABS[id].ic+'</span>'+TABS[id].t+'</button>').join('')+\n    '<button onclick=\"toggleTheme()\"><span class=\"ic\">'+(document.documentElement.classList.contains('dark')?'☀️':'🌙')+'</span>Тема</button></div>');\n}\nfunction toggleTheme(){\n  document.documentElement.classList.toggle('dark');\n  try{localStorage.setItem('persp_theme',document.documentElement.classList.contains('dark')?'dark':'light');}catch(e){}\n  closeSheet();\n}\ntry{if(localStorage.getItem('persp_theme')==='light')document.documentElement.classList.remove('dark');}catch(e){}\nfunction go(id){location.hash=id;load(id);}\nfunction load(id){\n  renderTabbar(id);window.scrollTo(0,0);\n  const v=document.getElementById('view');v.innerHTML=skeleton();\n  const fn={home:viewHome,rules:viewRules,violations:viewViolations,punishments:viewPunishments,review:viewReview,whitelist:viewWhitelist,anal" +
    "ytics:viewAnalytics,admins:viewAdmins,log:viewLog}[id]||viewHome;\n  fn(v).catch(err=>{v.innerHTML='<div class=\"card\">'+empty('⚠️','Ошибка загрузки: '+esc(err&&err.message||err))+'</div>';});\n}\n\n/* ---- модалка ---- */\nfunction openSheet(html){document.getElementById('sheetPanel').innerHTML='<div class=\"grab\"></div>'+html;document.getElementById('sheet').classList.add('open');}\nfunction closeSheet(){document.getElementById('sheet').classList.remove('open');}\nfunction confirmSheet(title,text,btn,onok){\n  window._cfm=onok;\n  openSheet('<div class=\"grab\"></div><h3>'+esc(title)+'</h3><div class=\"hint\" style=\"margin-bottom:14px\">'+esc(text)+'</div>'+\n    '<div style=\"display:flex;gap:10px\"><button class=\"btn ghost\" style=\"flex:1\" onclick=\"closeSheet()\">Отмена</button>'+\n    '<button class=\"btn danger\" style=\"flex:1\" onclick=\"closeSheet();window._cfm()\">'+esc(btn)+'</button></div>');\n}\n\n/* ---- ГЛАВНАЯ ---- */\nasync function viewHome(v){\n  const [a,e]=await Promise.all([call('apiAnalytics'),call('apiLog')]);\n  if(!a||!a.ok){return noAccess(v);}\n  const st=a.stats||{};\n  const today=new Date().toISOString().slice(0,10);\n  const todayV=(e&&e.events||[]).filter(x=>String(x.ts||'').slice(0,10)===today&&/наруш|спам|флуд|ИИ/i.test(x.type||'')).length;\n  v.innerHTML=\n    '<div class=\"hero\"><div class=\"hero-top\"><span class=\"hero-label\">Состояние чата</span>'+\n      '<span class=\"status '+(todayV?'alert':'calm')+'\">'+(todayV?'⚠ '+todayV+' за сегодня':'Всё спокойно')+'</span></div>'+\n      '<div class=\"hero-num\">'+(st.users||0)+'</div><div class=\"hero-cap\">участников под защитой</div></div>'+\n    '<div class=\"grid2\">'+\n      tile('📋',st.rules||0,'активных правил')+\n      tile('🚫',st.violations_total||0,'нарушений всего')+\n      tile('🔇',(st.muted_now||0),'в муте')+\n      tile('⛔',(st.banned_now||0),'в бане')+\n    '</div>'+\n    '<div class=\"sec\"><h2>События</h2><span class=\"sp\"></span><button class=\"btn ghost sm\" onclick=\"go(\\'log\\')\">Весь журнал</button></div>'+\n    ((e&&e.event" +
    "s||[]).slice(0,8).map(ev=>'<div class=\"item tight\"><div class=\"row1\"><b>'+esc(ev.type)+'</b><span class=\"tm\">'+fmt(ev.ts)+'</span></div><div class=\"row2\">'+esc(ev.details||'')+'</div></div>').join('')\n      || empty('🌿','Пока тихо — нарушений не зафиксировано'));\n  function tile(ic,n,t){return '<div class=\"stat\"><div class=\"ic\">'+ic+'</div><div><b>'+n+'</b><span>'+t+'</span></div></div>';}\n}\nasync function noAccess(v){\n  document.getElementById('who').textContent='нет доступа';\n  let w=null; try{ w=await call('apiWhoami'); }catch(e){}\n  const r=(w&&w.reason)||'error';\n  const MAP={\n    no_token:['🔑','Токен бота ещё не сохранён','В редакторе script.google.com запустите sync ▶ (или init ▶) и нажмите «Повторить».'],\n    bad_signature:['🛡','Подпись Telegram не совпала','Панель нужно открывать кнопкой 🛡 внутри бота, а не ссылкой в браузере.'],\n    not_admin:['👤','Вы не администратор панели',(w&&w.your_id?('Ваш Telegram ID: '+w.your_id+'. Админ ID задаётся в конфиге. '):'')+'Проверьте CONFIG_ADMIN_ID.'],\n    error:['⚠️','Сервер не ответил или вернул ошибку','Нажмите «Повторить». Если повторится — пришлите скриншот, причина видна в ?action=diag.']\n  };\n  const m=MAP[r]||MAP.error;\n  v.innerHTML='<div class=\"card\">'+empty(m[0],m[1]+'<br><span class=\"hint\">'+m[2]+'</span>'+\n    (w&&w.your_id?'<br><span class=\"mono\" style=\"margin-top:8px;display:inline-block\">ваш ID: '+w.your_id+'</span>':'')+\n    '<br><button class=\"btn\" style=\"margin-top:14px\" onclick=\"checkAccess()\">Повторить</button>')+'</div>';\n}\n\n/* ---- ПРАВИЛА ---- */\nlet lastRules=[];\nasync function viewRules(v){\n  const r=await call('apiRules');\n  if(!r||!r.ok){return noAccess(v);}\n  lastRules=r.rules||[];\n  v.innerHTML='<div class=\"sec\"><h2>Правила</h2><span class=\"cnt\">'+lastRules.length+'</span><span class=\"sp\"></span>'+\n    '<button class=\"btn sm\" onclick=\"ruleForm()\">＋ Правило</button></div>'+\n    (lastRules.length?lastRules.map(ruleCard).join(''):empty('📋','Правил ещё нет.<br>Создайте первое — и бот начн" +
    "ёт фильтровать.','<br><button class=\"btn\" style=\"margin-top:14px\" onclick=\"ruleForm()\">＋ Создать правило</button>'));\n}\nfunction ruleCard(r){\n  return '<div class=\"item\"><div class=\"row1\"><b>'+esc(r.name)+'</b>'+\n    '<input type=\"checkbox\" class=\"sw\" '+(r.enabled==1?'checked':'')+' onchange=\"toggleRule('+r.id+',this.checked)\" /></div>'+\n    '<div class=\"row3\"><span class=\"chip c-gray\">'+esc(r.match_type)+'</span><span class=\"mono\">'+esc(r.pattern)+'</span></div>'+\n    '<div class=\"row3\">'+actChip(r.action)+(r.extra_action&&r.extra_action!=='none'?actChip(r.extra_action):'')+sevChip(r.severity)+\n      (r.timeout_min>0?'<span class=\"chip c-gray\">'+(r.timeout_min>=1440?(r.timeout_min/1440)+' сут':r.timeout_min+' мин')+'</span>':'')+\n      '<span class=\"tm\"></span><button class=\"btn danger sm\" onclick=\"delRule('+r.id+')\">Удалить</button></div></div>';\n}\nfunction ruleForm(){\n  openSheet('<div class=\"grab\"></div><h3>Новое правило</h3>'+\n    '<label>Название</label><input id=\"f_name\" placeholder=\"Например: Реклама казино\" />'+\n    '<label>Тип проверки</label><select id=\"f_type\">'+\n      '<option value=\"contains\">contains — содержит текст</option><option value=\"exact\">exact — точное совпадение</option>'+\n      '<option value=\"starts\">starts — начинается с</option><option value=\"regex\">regex — регулярка</option>'+\n      '<option value=\"link\">link — фрагмент ссылки</option><option value=\"domain\">domain — домен</option></select>'+\n    '<label>Условие</label><input id=\"f_pat\" placeholder=\"слово, фраза или паттерн\" />'+\n    '<label>Действие</label><select id=\"f_act\">'+['delete','warn','mute','ban','notify'].map(a=>'<option value=\"'+a+'\">'+ACT[a]+'</option>').join('')+'</select>'+\n    '<label>Дополнительное действие</label><select id=\"f_ext\"><option value=\"none\">без доп.</option>'+['warn','mute','ban'].map(a=>'<option value=\"'+a+'\">'+ACT[a]+'</option>').join('')+'</select>'+\n    '<label>Серьёзность (5 — сразу бан)</label><div class=\"seg\" id=\"f_sev\">'+[1,2,3,4,5].map(s=>'<button " +
    "data-s=\"'+s+'\" class=\"s'+s+(s===1?' on':'')+'\" onclick=\"segPick(this)\">'+s+'</button>').join('')+'</div>'+\n    '<label>Длительность мута/бана</label><select id=\"f_to\"><option value=\"0\">навсегда</option><option value=\"15\">15 минут</option><option value=\"30\">30 минут</option><option value=\"60\">1 час</option><option value=\"180\">3 часа</option><option value=\"1440\">1 сутки</option></select>'+\n    '<div style=\"height:16px\"></div><button class=\"btn blk\" onclick=\"saveRule()\">Сохранить правило</button>');\n}\nfunction segPick(el){document.querySelectorAll('#f_sev button').forEach(b=>b.classList.remove('on'));el.classList.add('on');}\nasync function saveRule(){\n  const d={name:document.getElementById('f_name').value,match_type:document.getElementById('f_type').value,\n    pattern:document.getElementById('f_pat').value,action:document.getElementById('f_act').value,\n    extra_action:document.getElementById('f_ext').value,\n    severity:+(document.querySelector('#f_sev .on')||{}).dataset.s||1,\n    timeout_min:+document.getElementById('f_to').value};\n  if(!d.pattern){toast('Укажите условие правила');return;}\n  const r=await call('apiAddRule',d);\n  if(r&&r.ok){closeSheet();toast('✓ Правило добавлено');load('rules');}else toast('Ошибка сохранения');\n}\nasync function toggleRule(id,en){await call('apiToggleRule',id,!!en);toast(en?'Правило включено':'Правило выключено');}\nfunction delRule(id){confirmSheet('Удалить правило?','Правило перестанет действовать сразу.','Удалить',async()=>{await call('apiDelRule',id);toast('Удалено');load('rules');});}\n\n/* ---- НАРУШЕНИЯ ---- */\nlet lastViol=[];\nasync function viewViolations(v){\n  const r=await call('apiViolations',null);\n  if(!r||!r.ok){return noAccess(v);}\n  lastViol=r.violations||[];\n  v.innerHTML='<div class=\"sec\"><h2>Нарушения</h2><span class=\"cnt\">'+lastViol.length+'</span></div>'+\n    '<input id=\"vq\" placeholder=\"🔎 Поиск по ID или тексту…\" oninput=\"renderViol()\" style=\"margin-bottom:11px\" />'+\n    '<div id=\"vlist\"></div>';\n  renderViol();" +
    "\n}\nfunction renderViol(){\n  const q=(document.getElementById('vq').value||'').toLowerCase();\n  const rows=lastViol.filter(x=>!q||String(x.user_id).includes(q)||String(x.message_text||'').toLowerCase().includes(q));\n  document.getElementById('vlist').innerHTML=rows.slice(0,120).map(x=>\n    '<div class=\"item\"><div class=\"row1\"><b>👤 '+x.user_id+'</b><span class=\"tm\">'+fmt(x.created_at)+'</span></div>'+\n    '<div class=\"row3\"><span class=\"chip c-gray\">'+esc(x.action_taken||'действие')+'</span></div>'+\n    '<div class=\"row2\">'+esc((x.message_text||'').slice(0,160))+'</div></div>').join('')||empty('🚫','Нарушений не найдено');\n}\n\n/* ---- НАКАЗАНИЯ ---- */\nasync function viewPunishments(v){\n  const r=await call('apiPunishments');\n  if(!r||!r.ok){return noAccess(v);}\n  const rows=(r.punishments||[]).reverse();\n  v.innerHTML='<div class=\"sec\"><h2>Наказания</h2><span class=\"cnt\">'+rows.length+'</span></div>'+\n    (rows.map(x=>{\n      const active=x.revoked!=1;\n      const ic={mute:'🔇',ban:'⛔',warning:'⚠️'}[x.type]||'⚖️';\n      return '<div class=\"item\"><div class=\"row1\"><b>'+ic+' '+({mute:'Мут',ban:'Бан',warning:'Предупреждение'}[x.type]||x.type)+'</b>'+\n        '<span class=\"chip '+(active?'c-red':'c-gray')+'\">'+(active?'активно':'отменено')+'</span></div>'+\n        '<div class=\"row2\">👤 '+x.user_id+' · '+esc(x.reason||'')+'</div>'+\n        '<div class=\"row2\">'+fmt(x.created_at)+(x.expires_at?' → до '+fmt(x.expires_at):'')+'</div>'+\n        (active?'<div class=\"row3\"><button class=\"btn ghost sm\" onclick=\"revokePun('+x.id+')\">Отменить наказание</button></div>':'')+\n        '</div>';}).join('')||empty('⚖️','Наказаний пока нет — группа чиста'));\n}\nfunction revokePun(id){confirmSheet('Отменить наказание?','Пользователь сможет снова писать в чат.','Отменить',async()=>{await call('apiRevokePun',id);toast('Наказание отменено');load('punishments');});}\n\n/* ---- ПРОВЕРКА (ИИ) ---- */\nasync function viewReview(v){\n  const r=await call('apiReview');\n  if(!r||!r.ok){return noAccess(v)" +
    ";}\n  const rows=(r.reviews||[]).reverse();\n  v.innerHTML='<div class=\"sec\"><h2>Подозрительные</h2><span class=\"cnt\">'+rows.length+'</span></div>'+\n    '<div class=\"hint\" style=\"margin:0 2px 11px\">Сообщения, которые ИИ пометил как возможный спам. Ваш вердикт — финальный.</div>'+\n    (rows.map(x=>\n      '<div class=\"item\"><div class=\"row1\"><b>👤 '+x.user_id+'</b><span class=\"tm\">'+fmt(x.created_at)+'</span></div>'+\n      '<div class=\"row2\">'+esc((x.message_text||'').slice(0,180))+'</div>'+\n      '<div class=\"bar\"><i style=\"width:'+Math.round((x.confidence||0)*100)+'%\"></i></div>'+\n      '<div class=\"row2 hint\">уверенность '+Math.round((x.confidence||0)*100)+'% · '+esc(x.reasons||'')+'</div>'+\n      '<div class=\"row3\"><button class=\"btn danger sm\" style=\"flex:1\" onclick=\"decide('+x.id+',true)\">Это спам</button>'+\n      '<button class=\"btn ghost sm\" style=\"flex:1\" onclick=\"decide('+x.id+',false)\">Не спам</button></div></div>').join('')\n    ||empty('🔍','Очередь проверки пуста'));\n}\nasync function decide(id,spam){await call('apiReviewDecide',id,spam);toast(spam?'Помечено как спам':'Помечено как норма');load('review');}\n\n/* ---- ИСКЛЮЧЕНИЯ ---- */\nasync function viewWhitelist(v){\n  const r=await call('apiWhitelist');\n  if(!r||!r.ok){return noAccess(v);}\n  const rows=(r.whitelist||[]).reverse();\n  v.innerHTML='<div class=\"sec\"><h2>Исключения</h2><span class=\"cnt\">'+rows.length+'</span></div>'+\n    '<div class=\"card tight\"><label style=\"margin-top:0\">ID пользователя</label><input id=\"wl_id\" type=\"number\" placeholder=\"например 8141670312\" />'+\n    '<label>Заметка</label><input id=\"wl_note\" placeholder=\"кто это (модератор, друг…)\" />'+\n    '<div style=\"height:13px\"></div><button class=\"btn blk\" onclick=\"addWL()\">Добавить в исключения</button></div>'+\n    (rows.map(x=>'<div class=\"item\"><div class=\"row1\"><b>✅ '+x.user_id+'</b><button class=\"btn danger sm\" onclick=\"delWL('+x.user_id+')\">✕</button></div>'+\n      (x.note?'<div class=\"row2\">'+esc(x.note)+'</div>':'')+'</div>').joi" +
    "n('')||empty('✅','Список пуст'));\n}\nasync function addWL(){\n  const id=+document.getElementById('wl_id').value;\n  if(!id){toast('Укажите ID пользователя');return;}\n  await call('apiAddWhitelist',id,document.getElementById('wl_note').value);\n  toast('Добавлено в исключения');load('whitelist');\n}\nfunction delWL(id){confirmSheet('Убрать из исключений?','Пользователь снова под действием фильтров.','Убрать',async()=>{await call('apiDelWhitelist',id);load('whitelist');});}\n\n/* ---- АНАЛИТИКА ---- */\nasync function viewAnalytics(v){\n  const r=await call('apiAnalytics');\n  if(!r||!r.ok){return noAccess(v);}\n  const st=r.stats||{};\n  v.innerHTML='<div class=\"sec\"><h2>Аналитика</h2></div><div class=\"grid2\">'+\n    '<div class=\"stat\"><div class=\"ic\">👥</div><div><b>'+(st.users||0)+'</b><span>участников</span></div></div>'+\n    '<div class=\"stat\"><div class=\"ic\">📋</div><div><b>'+(st.rules||0)+'</b><span>активных правил</span></div></div>'+\n    '<div class=\"stat\"><div class=\"ic\">🚫</div><div><b>'+(st.violations_total||0)+'</b><span>нарушений</span></div></div>'+\n    '<div class=\"stat\"><div class=\"ic\">⛔</div><div><b>'+(st.banned_now||0)+'</b><span>в бане</span></div></div>'+\n    '<div class=\"stat\"><div class=\"ic\">🔇</div><div><b>'+(st.muted_now||0)+'</b><span>в муте</span></div></div></div>'+\n    '<div class=\"card\"><div class=\"row1\"><b>🤖 ИИ-анализатор</b><span class=\"chip c-ok\">'+esc(st.ai||'local')+'</span></div>'+\n    '<div class=\"row2 hint\">Локальные эвристики: бесплатно, без внешних API. Скор 0.55+ → удаление и предупреждение, 0.45–0.55 → уведомление админу.</div></div>';\n}\n\n/* ---- АДМИНЫ ---- */\nasync function viewAdmins(v){\n  const r=await call('apiAdmins');\n  if(!r||!r.ok){return noAccess(v);}\n  v.innerHTML='<div class=\"sec\"><h2>Администраторы</h2></div>'+\n    (r.admins||[]).map(a=>'<div class=\"item\"><div class=\"row1\"><b>👮 '+a.user_id+'</b><span class=\"chip c-ok\">'+esc(a.role)+'</span></div></div>').join('')+\n    '<div class=\"hint\" style=\"margin:4px 2px\">Кто добавлен фу" +
    "нкцией setAdmin / init. Управление правами — в редакторе проекта.</div>';\n}\n\n/* ---- ЖУРНАЛ ---- */\nasync function viewLog(v){\n  const r=await call('apiLog');\n  if(!r||!r.ok){return noAccess(v);}\n  const ev=(r.events||[]).slice(-100).reverse();\n  v.innerHTML='<div class=\"sec\"><h2>Журнал событий</h2><span class=\"cnt\">'+ev.length+'</span></div>'+\n    (ev.map(e=>'<div class=\"item tight\"><div class=\"row1\"><b>'+esc(e.type)+'</b><span class=\"tm\">'+fmt(e.ts)+'</span></div>'+\n      (e.details?'<div class=\"row2\">'+esc(e.details)+'</div>':'')+'</div>').join('')||empty('🕓','Журнал пуст'));\n}\n\n/* ---- старт ---- */\ncall('apiAnalytics').then(a=>{ if(a&&a.ok){const el=document.getElementById('ver');if(el)el.textContent='v'+(window.APP_VERSION||'?');} });\ncheckAccess(true);\n</script>\n</body>\n</html>\n";
// ===== END EMBEDDED MINI APP HTML =====

// ====================== НАСТРОЙКА WEBHOOK ======================
function setupWebhook(url) {
  var r = tgApi('setWebhook', { url: url, allowed_updates: ['message', 'edited_message', 'my_chat_member'] });
  Logger.log(JSON.stringify(r));
  return r;
}
function getWebhookInfo() { return tgApi('getWebhookInfo', {}); }

// ====================== ЗАПУСК В ОДИН КЛИК ======================
// Шаг 1: впишите токен в CONFIG_BOT_TOKEN вверху файла (или используйте loader.js — там init свой).
function init() {
  if (!CONFIG_BOT_TOKEN) throw new Error('Токен пуст: впишите его в CONFIG_BOT_TOKEN в начале файла (или используйте loader.js).');
  setToken(CONFIG_BOT_TOKEN);
  setAdmin(CONFIG_ADMIN_ID);
  Logger.log('✅ Токен сохранён, админ: ' + CONFIG_ADMIN_ID);
}
// Шаг 2: после «Развернуть → Веб-приложение» выберите initWebhook → ▶ Выполнить.
// URL определяется автоматически, вручную ничего копировать не нужно.
function initWebhook() {
  var url = ScriptApp.getService().getUrl();
  if (!url) throw new Error('Сначала опубликуйте веб-приложение: Развернуть → Новое развёртывание → Веб-приложение.');
  var r = setupWebhook(url);
  Logger.log('✅ Webhook установлен: ' + url + ' → ' + JSON.stringify(r));
}
// Проверка: выберите checkWebhook → ▶, затем смотрите Журнал (Ctrl+Enter).
function checkWebhook() { Logger.log(JSON.stringify(getWebhookInfo())); }

// ====================== API ДЛЯ MINI APP (google.script.run) ======================
function apiWhoami(initData) {
  if (!getToken()) return { ok: false, reason: 'no_token' };
  var p = validateInitData(initData);
  if (!p) return { ok: false, reason: initData ? 'bad_signature' : 'no_initdata' };
  var u = {}; try { u = JSON.parse(p.user || '{}'); } catch (e) {}
  var id = parseInt(u.id, 10);
  if (!isAdmin(id)) return { ok: false, reason: 'not_admin', your_id: id || null };
  return { ok: true, id: id, name: u.first_name || '' };
}

function _auth(initData) { ensureBootstrap(); var p = validateInitData(initData); if (!p) return null; var user = JSON.parse(p.user || '{}'); if (!isAdmin(parseInt(user.id, 10))) return null; return user; }

function apiRules(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; return { ok: true, rules: listRules() }; }
function apiAddRule(initData, d) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var id = nextId('rules'); var now = new Date().toISOString(); insertRow('rules', { id: id, name: d.name || 'Новое правило', description: d.description || '', category: d.category || 'general', enabled: 1, match_type: d.match_type || 'contains', pattern: d.pattern || '', action: d.action || 'delete', extra_action: d.extra_action || 'warn', severity: parseInt(d.severity, 10) || 1, timeout_min: parseInt(d.timeout_min, 10) || 0, created_at: now, updated_at: now }); return { ok: true, id: id }; }
function apiPatchRule(initData, id, fields) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; updateById('rules', id, fields); return { ok: true }; }
function apiToggleRule(initData, id, enabled) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; updateById('rules', id, { enabled: enabled ? 1 : 0, updated_at: new Date().toISOString() }); return { ok: true }; }
function apiDelRule(initData, id) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; deleteById('rules', id); return { ok: true }; }

function apiViolations(initData, userId) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var rows = userId ? allRows('violations', true).filter(function (r) { return parseInt(r.user_id, 10) === parseInt(userId, 10); }) : allRows('violations', true); return { ok: true, violations: rows.slice(-200).reverse() }; }
function apiPunishments(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; return { ok: true, punishments: allRows('punishments', true).reverse() }; }
function apiRevokePun(initData, pid) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var row = findById('punishments', pid); if (!row || parseInt(row.revoked, 10) === 1) return { ok: false }; updateById('punishments', pid, { revoked: 1, revoked_by: JSON.parse((validateInitData(initData) || {}).user || '{}').id || '', revoked_at: new Date().toISOString() }); if (row.type === 'mute') { var u = getUser(row.user_id); if (u) updateById('users', row.user_id, { mute_until: '' }); } if (row.type === 'ban') { var u2 = getUser(row.user_id); if (u2) updateById('users', row.user_id, { is_banned: 0, banned_until: '' }); } return { ok: true }; }

function apiWhitelist(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; return { ok: true, whitelist: allRows('whitelist', true).reverse() }; }
function apiAddWhitelist(initData, uid, note) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; insertRow('whitelist', { user_id: parseInt(uid, 10), added_by: JSON.parse((validateInitData(initData) || {}).user || '{}').id || '', added_at: new Date().toISOString(), note: note || '' }); var u = getUser(uid); if (u) updateById('users', uid, { is_whitelisted: 1 }); return { ok: true }; }
function apiDelWhitelist(initData, uid) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; deleteById('whitelist', uid); var u = getUser(uid); if (u) updateById('users', uid, { is_whitelisted: 0 }); return { ok: true }; }

function apiReview(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var sh = tbl('aireview'); if (sh.getLastRow() < 2) return { ok: true, reviews: [] }; var data = sh.getDataRange().getValues(); var cols = data[0]; var out = []; for (var r = 1; r < data.length; r++) { if (!data[r][7]) { var o = {}; for (var c = 0; c < cols.length; c++) o[cols[c]] = data[r][c]; out.push(o); } } return { ok: true, reviews: out.reverse() }; }
function apiReviewDecide(initData, rid, isSpam) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var sh = tbl('aireview'); var data = sh.getDataRange().getValues(); for (var r = 1; r < data.length; r++) { if (parseInt(data[r][0], 10) === parseInt(rid, 10)) { sh.getRange(r + 1, 8).setValue(JSON.parse((validateInitData(initData) || {}).user || '{}').id || ''); sh.getRange(r + 1, 5).setValue(isSpam ? 1 : 0); return { ok: true }; } } return { ok: false }; }

function apiAnalytics(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var users = allRows('users', true).length; var rules = listRules().filter(function (r) { return parseInt(r.enabled, 10) === 1; }).length; var viol = allRows('violations', true); var muted = allRows('users', true).filter(function (u) { return u.mute_until && u.mute_until > new Date().toISOString(); }).length; var banned = allRows('users', true).filter(function (u) { return parseInt(u.is_banned, 10) === 1; }).length; return { ok: true, stats: { users: users, rules: rules, violations_total: viol.length, muted_now: muted, banned_now: banned, ai: getConfig().AI_PROVIDER } }; }
function apiAdmins(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; var ids = getConfig().ADMIN_IDS; return { ok: true, admins: ids.map(function (i) { return { user_id: i, role: 'superadmin' }; }) }; }
function apiLog(initData) { if (!_auth(initData)) return { ok: false, error: 'forbidden' }; // журнал в 'logs' пока пуст; возвращаем недавние нарушения как события
  var v = allRows('violations', true).slice(-100).reverse().map(function (r) { return { ts: r.created_at, type: 'violation', user_id: r.user_id, details: r.action_taken }; }); return { ok: true, events: v }; }

// ====================== УТИЛИТЫ ЗАПУСКА ======================
function initialize() { seedDefaults(); Logger.log('PERSPECTIVA initialized. Rules: ' + listRules().length); }
