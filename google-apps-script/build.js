#!/usr/bin/env node
// Сборка Mini App: miniapp/index.html + styles.css + app.js → единый HTML,
// который встраивается в Code.js (MINI_APP_HTML) и пишется в miniapp/dist/.
// Источник правок — ВСЕГДА файлы в miniapp/, не dist и не Code.js.
// Запуск: node build.js
'use strict';
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const SRC = path.join(ROOT, 'miniapp');
const DIST = path.join(SRC, 'dist');

const html = fs.readFileSync(path.join(SRC, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(SRC, 'styles.css'), 'utf8').trim();
const js = fs.readFileSync(path.join(SRC, 'app.js'), 'utf8').trim();

// 1) собираем единый документ
let assembled = html.replace('<link rel="stylesheet" href="styles.css" />', '<style>\n' + css + '\n</style>');
assembled = assembled.replace('<script src="app.js"></script>', '<script>\n' + js + '\n</script>');
if (assembled.includes('styles.css') || assembled.includes('src="app.js"')) {
  console.error('ОШИБКА: в собранном документе остались внешние ссылки'); process.exit(1);
}
fs.mkdirSync(DIST, { recursive: true });
fs.writeFileSync(path.join(DIST, 'index.html'), assembled);

// 2) встраиваем в Code.js
const codePath = path.join(__dirname, 'Code.js');
let code = fs.readFileSync(codePath, 'utf8');
const BEGIN = '// ===== BEGIN EMBEDDED MINI APP HTML';
const END = '// ===== END EMBEDDED MINI APP HTML =====';
const b = code.indexOf(BEGIN), e = code.indexOf(END);
if (b < 0 || e < 0 || e < b) { console.error('маркеры MINI_APP_HTML не найдены'); process.exit(1); }
const chunks = [];
for (let i = 0; i < assembled.length; i += 2000) chunks.push('    ' + JSON.stringify(assembled.slice(i, i + 2000)));
const block = BEGIN + ' (автосборка: node google-apps-script/build.js из miniapp/) =====\n'
  + '// Правки интерфейса — в miniapp/*.html|css|js, затем node build.js\n'
  + 'var MINI_APP_HTML =\n' + chunks.join(' +\n') + ';\n' + END;
code = code.slice(0, b) + block + code.slice(e + END.length);
fs.writeFileSync(codePath, code);
console.log('✓ собрано: miniapp/dist/index.html (' + assembled.length + ' симв.) и встроено в Code.js');
