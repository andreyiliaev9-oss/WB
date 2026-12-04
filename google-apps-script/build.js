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
// 3) файл-установщик для downloads/ (как FINTEX-Code.gs в репозитории Fintex):
//    полный бэкенд + встроенный интерфейс, токен ОБЕЗЛИЧЕН (вставляется пользователем
//    через Script Properties или строку CONFIG_BOT_TOKEN).
const INSTALL_HEADER = `/**
 * PERSPECTIVA ANTI-SPAM v7 — файл-установщик (аналог FINTEX-Code.gs).
 *
 * УСТАНОВКА — 5 минут, бесплатно, без карты и сервера:
 *   1) script.google.com → «Новый проект» → вставьте ВЕСЬ этот файл в Код.gs → Ctrl+S.
 *   2) Токен бота — любой из двух вариантов:
 *        A) в строке CONFIG_BOT_TOKEN ниже вставьте токен между кавычками; или
 *        Б) ⚙ Настройки проекта → Свойства скрипта → добавьте свойство
 *           BOT_TOKEN = <токен>   (вариант Б не требует правки кода).
 *      Ваш Telegram ID уже вписан (CONFIG_ADMIN_ID).
 *   3) Развернуть → Новое развёртывание → Веб-приложение
 *      («Выполнять как: я», «Кому доступно: все») → Развернуть.
 *   4) Откройте ссылку …/exec один раз в браузере — бот САМ сохранит токен
 *      и зарегистрирует webhook (никакие функции вручную запускать не нужно).
 *   5) BotFather → /mybots → ваш бот → Bot Settings → Menu Button →
 *      отправьте ту же ссылку …/exec (кнопка 🛡 откроет админ-панель).
 *   6) Добавьте бота администратором в группу: права «удалять сообщения»,
 *      «блокировать», «ограничивать», «приглашать».
 *
 * ОБНОВЛЕНИЕ: вставьте новый файл поверх старого (Ctrl+A → Ctrl+V) →
 * Развернуть → Управление развертываниями → ✏ → «Новая версия». Ссылка не меняется.
 *
 * Хранение: Google Таблица PERSPECTIVA_ANTISPAM_DB (создаётся сама на вашем Диске).
 */
`;
let installer = code.replace(/^var CONFIG_BOT_TOKEN = .*$/m, "var CONFIG_BOT_TOKEN = ''; // ← вариант A: вставьте токен между кавычками (или вариант Б: свойство BOT_TOKEN, см. шапку)");
const oldHeader = installer.slice(installer.indexOf('/**'), installer.indexOf('*/\n') + 3);
installer = INSTALL_HEADER + installer.slice(oldHeader.length);
const downloads = path.join(ROOT, 'downloads');
fs.mkdirSync(downloads, { recursive: true });
fs.writeFileSync(path.join(downloads, 'PERSPECTIVA-Code.gs'), installer);
fs.writeFileSync(path.join(downloads, 'PERSPECTIVA-Code.txt'), installer);
console.log('✓ установщик: downloads/PERSPECTIVA-Code.gs / .txt (' + installer.length + ' симв.)');
console.log('✓ собрано: miniapp/dist/index.html (' + assembled.length + ' симв.) и встроено в Code.js');
