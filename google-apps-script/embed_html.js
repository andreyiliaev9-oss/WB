#!/usr/bin/env node
// Встраивает index.html внутрь Code.js (переменная MINI_APP_HTML),
// чтобы установка была ОДНИМ файлом без создания HTML-файла в редакторе GAS.
// Запуск: node embed_html.js  (после каждой правки index.html)
'use strict';
const fs = require('fs'), path = require('path');
const dir = __dirname;
const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
const codePath = path.join(dir, 'Code.js');
let code = fs.readFileSync(codePath, 'utf8');
const BEGIN = '// ===== BEGIN EMBEDDED MINI APP HTML';
const END = '// ===== END EMBEDDED MINI APP HTML =====';
const b = code.indexOf(BEGIN), e = code.indexOf(END);
if (b < 0 || e < 0 || e < b) { console.error('маркеры MINI_APP_HTML не найдены в Code.js'); process.exit(1); }
// двойная JSON-сериализация чанков: корректно экранирует кавычки/переводы строк,
// разрезание строки в любом месте безопасно
const json = JSON.stringify(html);
const chunks = [];
// КАЖДЫЙ кусок кодируем отдельно из ИСХОДНОГО html (один JSON.stringify на кусок!).
// Двойное кодирование ломало содержимое (литеральные \" и \n) → GAS отвечал
// "Неверный формат (содержимое HTML…)".
for (let i = 0; i < html.length; i += 2000) chunks.push('    ' + JSON.stringify(html.slice(i, i + 2000)));
const block = BEGIN + ' (автогенерация из index.html: node embed_html.js) =====\n'
  + '// Правили index.html → снова запустите: node embed_html.js\n'
  + 'var MINI_APP_HTML =\n' + chunks.join(' +\n') + ';\n' + END;
code = code.slice(0, b) + block + code.slice(e + END.length);
fs.writeFileSync(codePath, code);
console.log('✓ MINI_APP_HTML встроен (' + html.length + ' символов) → ' + codePath);
