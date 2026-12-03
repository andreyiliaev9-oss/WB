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
var MY_BOT_TOKEN = ''; // ← вставьте токен от @BotFather между кавычками
var MY_ADMIN_ID = 8141670312; // ← ваш Telegram ID (уже вписан)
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
  return PropertiesService.getScriptProperties().getProperty('BOT_TOKEN') || '';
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

// ====================== WEBHOOK (doPost) ======================
function doPost(e) {
  try {
    if (!getToken()) return ContentService.createTextOutput('no token');
    var update = JSON.parse(e.postData.contents);
    if (update.message) handleMessage(update.message);
    if (update.edited_message) handleMessage(update.edited_message);
    if (update.my_chat_member && update.my_chat_member.new_chat_member) {
      var m = update.my_chat_member; var nw = m.new_chat_member;
      if (nw && nw.status === 'member' && m.old_chat_member && m.old_chat_member.status !== 'member') {
        if (recordJoin(m.chat.id, nw.user.id)) notifyAdmins('🚨 Массовое вступление в чате <code>' + m.chat.id + '</code>. Включён усиленный режим.');
      }
    }
  } catch (err) { Logger.log('doPost error: ' + err); }
  return ContentService.createTextOutput('ok');
}
function doGet(e) {
  if (e && e.parameter && e.parameter.action === 'health') return ContentService.createTextOutput('ok');
  return HtmlService.createHtmlOutputFromFile('index').setTitle('PERSPECTIVA ANTI-SPAM');
}

// ====================== НАСТРОЙКА WEBHOOK ======================
function setupWebhook(url) {
  var r = tgApi('setWebhook', { url: url, allowed_updates: ['message', 'edited_message', 'my_chat_member'] });
  Logger.log(JSON.stringify(r));
  return r;
}
function getWebhookInfo() { return tgApi('getWebhookInfo', {}); }

// ====================== ЗАПУСК В ОДИН КЛИК ======================
// Шаг 1: впишите токен в MY_BOT_TOKEN вверху файла, выберите init → ▶ Выполнить.
function init() {
  if (!MY_BOT_TOKEN) throw new Error('Впишите токен бота в MY_BOT_TOKEN в самом начале файла!');
  setToken(MY_BOT_TOKEN);
  setAdmin(MY_ADMIN_ID);
  Logger.log('✅ Токен сохранён, админ: ' + MY_ADMIN_ID);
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
function _auth(initData) { var p = validateInitData(initData); if (!p) return null; var user = JSON.parse(p.user || '{}'); if (!isAdmin(parseInt(user.id, 10))) return null; return user; }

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
