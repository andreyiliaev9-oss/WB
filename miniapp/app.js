const tg = window.Telegram && window.Telegram.WebApp;
if (tg) { tg.ready(); tg.expand(); }
const initData = tg ? tg.initData : (new URLSearchParams(location.search).get('initData') || '');

const TABS = {
  home:{ic:'🏠',t:'Главная'}, rules:{ic:'📋',t:'Правила'}, violations:{ic:'🚫',t:'Нарушения'},
  punishments:{ic:'⚖️',t:'Наказания'}, review:{ic:'🔍',t:'Проверка'}, whitelist:{ic:'✅',t:'Исключения'},
  analytics:{ic:'📊',t:'Аналитика'}, admins:{ic:'👮',t:'Админы'}, log:{ic:'🕓',t:'Журнал'},
};
const PRIMARY = ['home','rules','violations','punishments'];
const MORE = ['review','whitelist','analytics','admins','log'];
const ACT = {delete:'Удаление',warn:'Предупреждение',mute:'Мут',ban:'Бан',notify:'Уведомление',none:'—'};
const SEVC = {1:'c-blue',2:'c-teal',3:'c-amber',4:'c-orange',5:'c-red'};

function call(fn,...args){return new Promise((res,rej)=>{google.script.run.withSuccessHandler(res).withFailureHandler(rej)[fn](initData,...args);});}
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('show'),2400);}
function esc(s){return (s==null?'':String(s)).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function fmt(d){if(!d)return '—';try{return new Date(d).toLocaleString('ru-RU',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'})}catch(e){return d}}
function sevChip(s){return '<span class="chip '+(SEVC[s]||'c-gray')+'">★ '+s+'</span>';}
function actChip(a){const m={delete:'c-blue',warn:'c-amber',mute:'c-orange',ban:'c-red',notify:'c-teal'};return '<span class="chip '+(m[a]||'c-gray')+'">'+(ACT[a]||esc(a))+'</span>';}
function skeleton(){return '<div class="skel"></div><div class="skel"></div><div class="skel"></div>';}
function empty(e,t,btn){return '<div class="empty"><div class="e">'+e+'</div><div>'+t+'</div>'+(btn||'')+'</div>';}

/* ---- вход-заставка: точная диагностика доступа ---- */
function splash(msg,cls){
  const st=document.getElementById('splashSt');
  st.className='st'+(cls?' '+cls:'');
  st.innerHTML=msg;
}
async function checkAccess(first){
  splash('<span class="dot"></span> Проверяем доступ…');
  let w;
  try{ w=await call('apiWhoami'); }catch(e){ splash('<b>Ошибка связи</b><span class="mono2">'+esc(e&&e.message||e)+'</span><button class="btn sm" onclick="checkAccess()">Проверить снова</button>','err'); return; }
  if(w&&w.ok){
    splash('✅ Доступ разрешён · админ '+w.id,'ok');
    document.getElementById('who').textContent='админ · '+w.id;
    if(window.Telegram&&tg){try{tg.setHeaderColor&&tg.setHeaderColor('secondary_bg_color');}catch(e){}}
    setTimeout(()=>{document.getElementById('splash').classList.add('hide');
      const h=(location.hash||'#home').slice(1);load(TABS[h]?h:'home');},first?650:150);
  } else {
    const r=(w&&w.reason)||'unknown';
    let txt,hint;
    if(r==='no_token'){txt='Токен бота не настроен';hint='В редакторе Apps Script запустите функцию init → ▶, затем откройте панель снова.';}
    else if(r==='bad_signature'){txt='Подпись Telegram не совпала';hint='Открывайте панель кнопкой 🛡 внутри бота, а не по ссылке в браузере.';}
    else if(r==='not_admin'){txt='Вы не администратор этой панели';hint=(w.your_id?('Ваш ID: '+w.your_id+'. '):'')+'Админ задаётся функцией setAdmin(ID) в редакторе.';}
    else {txt='Доступ запрещён';hint='Причина: '+esc(r);}
    splash('<b>⛔ '+txt+'</b><span class="hint">'+hint+'</span>'+(w&&w.your_id?'<span class="mono2">ваш ID: '+w.your_id+'</span>':'')+'<button class="btn sm" onclick="checkAccess()">Проверить снова</button>','err');
    document.getElementById('who').textContent='нет доступа';
  }
}

/* ---- таббар ---- */
function renderTabbar(active){
  const bar=document.getElementById('tabbar');bar.innerHTML='';
  PRIMARY.concat(['__more']).forEach(id=>{
    const b=document.createElement('button');
    if(id==='__more'){
      const anyMore=MORE.includes(active);
      b.innerHTML='<span class="ic">'+(anyMore?'⋮':'⋯')+'</span>'+(anyMore?TABS[active].t:'Ещё');
      if(anyMore)b.className='active';
      b.onclick=openMore;bar.appendChild(b);return;
    }
    b.innerHTML='<span class="ic">'+TABS[id].ic+'</span>'+TABS[id].t;
    if(id===active)b.className='active';
    b.onclick=()=>go(id);bar.appendChild(b);
  });
}
function openMore(){
  openSheet('<div class="grab"></div><h3>Все разделы</h3><div class="grid-more">'+
    MORE.map(id=>'<button onclick="closeSheet();go(\''+id+'\')"><span class="ic">'+TABS[id].ic+'</span>'+TABS[id].t+'</button>').join('')+
    '<button onclick="toggleTheme()"><span class="ic">'+(document.documentElement.classList.contains('dark')?'☀️':'🌙')+'</span>Тема</button></div>');
}
function toggleTheme(){
  document.documentElement.classList.toggle('dark');
  try{localStorage.setItem('persp_theme',document.documentElement.classList.contains('dark')?'dark':'light');}catch(e){}
  closeSheet();
}
try{if(localStorage.getItem('persp_theme')==='light')document.documentElement.classList.remove('dark');}catch(e){}
function go(id){location.hash=id;load(id);}
function load(id){
  renderTabbar(id);window.scrollTo(0,0);
  const v=document.getElementById('view');v.innerHTML=skeleton();
  const fn={home:viewHome,rules:viewRules,violations:viewViolations,punishments:viewPunishments,review:viewReview,whitelist:viewWhitelist,analytics:viewAnalytics,admins:viewAdmins,log:viewLog}[id]||viewHome;
  fn(v).catch(err=>{v.innerHTML='<div class="card">'+empty('⚠️','Ошибка загрузки: '+esc(err&&err.message||err))+'</div>';});
}

/* ---- модалка ---- */
function openSheet(html){document.getElementById('sheetPanel').innerHTML='<div class="grab"></div>'+html;document.getElementById('sheet').classList.add('open');}
function closeSheet(){document.getElementById('sheet').classList.remove('open');}
function confirmSheet(title,text,btn,onok){
  window._cfm=onok;
  openSheet('<div class="grab"></div><h3>'+esc(title)+'</h3><div class="hint" style="margin-bottom:14px">'+esc(text)+'</div>'+
    '<div style="display:flex;gap:10px"><button class="btn ghost" style="flex:1" onclick="closeSheet()">Отмена</button>'+
    '<button class="btn danger" style="flex:1" onclick="closeSheet();window._cfm()">'+esc(btn)+'</button></div>');
}

/* ---- ГЛАВНАЯ ---- */
async function viewHome(v){
  const [a,e]=await Promise.all([call('apiAnalytics'),call('apiLog')]);
  if(!a||!a.ok){return noAccess(v);}
  const st=a.stats||{};
  const today=new Date().toISOString().slice(0,10);
  const todayV=(e&&e.events||[]).filter(x=>String(x.ts||'').slice(0,10)===today&&/наруш|спам|флуд|ИИ/i.test(x.type||'')).length;
  v.innerHTML=
    '<div class="hero"><div class="hero-top"><span class="hero-label">Состояние чата</span>'+
      '<span class="status '+(todayV?'alert':'calm')+'">'+(todayV?'⚠ '+todayV+' за сегодня':'Всё спокойно')+'</span></div>'+
      '<div class="hero-num">'+(st.users||0)+'</div><div class="hero-cap">участников под защитой</div></div>'+
    '<div class="grid2">'+
      tile('📋',st.rules||0,'активных правил')+
      tile('🚫',st.violations_total||0,'нарушений всего')+
      tile('🔇',(st.muted_now||0),'в муте')+
      tile('⛔',(st.banned_now||0),'в бане')+
    '</div>'+
    '<div class="sec"><h2>События</h2><span class="sp"></span><button class="btn ghost sm" onclick="go(\'log\')">Весь журнал</button></div>'+
    ((e&&e.events||[]).slice(0,8).map(ev=>'<div class="item tight"><div class="row1"><b>'+esc(ev.type)+'</b><span class="tm">'+fmt(ev.ts)+'</span></div><div class="row2">'+esc(ev.details||'')+'</div></div>').join('')
      || empty('🌿','Пока тихо — нарушений не зафиксировано'));
  function tile(ic,n,t){return '<div class="stat"><div class="ic">'+ic+'</div><div><b>'+n+'</b><span>'+t+'</span></div></div>';}
}
async function noAccess(v){
  document.getElementById('who').textContent='нет доступа';
  let w=null; try{ w=await call('apiWhoami'); }catch(e){}
  const r=(w&&w.reason)||'error';
  const MAP={
    no_token:['🔑','Токен бота ещё не сохранён','В редакторе script.google.com запустите sync ▶ (или init ▶) и нажмите «Повторить».'],
    bad_signature:['🛡','Подпись Telegram не совпала','Панель нужно открывать кнопкой 🛡 внутри бота, а не ссылкой в браузере.'],
    not_admin:['👤','Вы не администратор панели',(w&&w.your_id?('Ваш Telegram ID: '+w.your_id+'. Админ ID задаётся в конфиге. '):'')+'Проверьте CONFIG_ADMIN_ID.'],
    error:['⚠️','Сервер не ответил или вернул ошибку','Нажмите «Повторить». Если повторится — пришлите скриншот, причина видна в ?action=diag.']
  };
  const m=MAP[r]||MAP.error;
  v.innerHTML='<div class="card">'+empty(m[0],m[1]+'<br><span class="hint">'+m[2]+'</span>'+
    (w&&w.your_id?'<br><span class="mono" style="margin-top:8px;display:inline-block">ваш ID: '+w.your_id+'</span>':'')+
    '<br><button class="btn" style="margin-top:14px" onclick="checkAccess()">Повторить</button>')+'</div>';
}

/* ---- ПРАВИЛА ---- */
let lastRules=[];
async function viewRules(v){
  const r=await call('apiRules');
  if(!r||!r.ok){return noAccess(v);}
  lastRules=r.rules||[];
  v.innerHTML='<div class="sec"><h2>Правила</h2><span class="cnt">'+lastRules.length+'</span><span class="sp"></span>'+
    '<button class="btn sm" onclick="ruleForm()">＋ Правило</button></div>'+
    (lastRules.length?lastRules.map(ruleCard).join(''):empty('📋','Правил ещё нет.<br>Создайте первое — и бот начнёт фильтровать.','<br><button class="btn" style="margin-top:14px" onclick="ruleForm()">＋ Создать правило</button>'));
}
function ruleCard(r){
  return '<div class="item"><div class="row1"><b>'+esc(r.name)+'</b>'+
    '<input type="checkbox" class="sw" '+(r.enabled==1?'checked':'')+' onchange="toggleRule('+r.id+',this.checked)" /></div>'+
    '<div class="row3"><span class="chip c-gray">'+esc(r.match_type)+'</span><span class="mono">'+esc(r.pattern)+'</span></div>'+
    '<div class="row3">'+actChip(r.action)+(r.extra_action&&r.extra_action!=='none'?actChip(r.extra_action):'')+sevChip(r.severity)+
      (r.timeout_min>0?'<span class="chip c-gray">'+(r.timeout_min>=1440?(r.timeout_min/1440)+' сут':r.timeout_min+' мин')+'</span>':'')+
      '<span class="tm"></span><button class="btn danger sm" onclick="delRule('+r.id+')">Удалить</button></div></div>';
}
function ruleForm(){
  openSheet('<div class="grab"></div><h3>Новое правило</h3>'+
    '<label>Название</label><input id="f_name" placeholder="Например: Реклама казино" />'+
    '<label>Тип проверки</label><select id="f_type">'+
      '<option value="contains">contains — содержит текст</option><option value="exact">exact — точное совпадение</option>'+
      '<option value="starts">starts — начинается с</option><option value="regex">regex — регулярка</option>'+
      '<option value="link">link — фрагмент ссылки</option><option value="domain">domain — домен</option></select>'+
    '<label>Условие</label><input id="f_pat" placeholder="слово, фраза или паттерн" />'+
    '<label>Действие</label><select id="f_act">'+['delete','warn','mute','ban','notify'].map(a=>'<option value="'+a+'">'+ACT[a]+'</option>').join('')+'</select>'+
    '<label>Дополнительное действие</label><select id="f_ext"><option value="none">без доп.</option>'+['warn','mute','ban'].map(a=>'<option value="'+a+'">'+ACT[a]+'</option>').join('')+'</select>'+
    '<label>Серьёзность (5 — сразу бан)</label><div class="seg" id="f_sev">'+[1,2,3,4,5].map(s=>'<button data-s="'+s+'" class="s'+s+(s===1?' on':'')+'" onclick="segPick(this)">'+s+'</button>').join('')+'</div>'+
    '<label>Длительность мута/бана</label><select id="f_to"><option value="0">навсегда</option><option value="15">15 минут</option><option value="30">30 минут</option><option value="60">1 час</option><option value="180">3 часа</option><option value="1440">1 сутки</option></select>'+
    '<div style="height:16px"></div><button class="btn blk" onclick="saveRule()">Сохранить правило</button>');
}
function segPick(el){document.querySelectorAll('#f_sev button').forEach(b=>b.classList.remove('on'));el.classList.add('on');}
async function saveRule(){
  const d={name:document.getElementById('f_name').value,match_type:document.getElementById('f_type').value,
    pattern:document.getElementById('f_pat').value,action:document.getElementById('f_act').value,
    extra_action:document.getElementById('f_ext').value,
    severity:+(document.querySelector('#f_sev .on')||{}).dataset.s||1,
    timeout_min:+document.getElementById('f_to').value};
  if(!d.pattern){toast('Укажите условие правила');return;}
  const r=await call('apiAddRule',d);
  if(r&&r.ok){closeSheet();toast('✓ Правило добавлено');load('rules');}else toast('Ошибка сохранения');
}
async function toggleRule(id,en){await call('apiToggleRule',id,!!en);toast(en?'Правило включено':'Правило выключено');}
function delRule(id){confirmSheet('Удалить правило?','Правило перестанет действовать сразу.','Удалить',async()=>{await call('apiDelRule',id);toast('Удалено');load('rules');});}

/* ---- НАРУШЕНИЯ ---- */
let lastViol=[];
async function viewViolations(v){
  const r=await call('apiViolations',null);
  if(!r||!r.ok){return noAccess(v);}
  lastViol=r.violations||[];
  v.innerHTML='<div class="sec"><h2>Нарушения</h2><span class="cnt">'+lastViol.length+'</span></div>'+
    '<input id="vq" placeholder="🔎 Поиск по ID или тексту…" oninput="renderViol()" style="margin-bottom:11px" />'+
    '<div id="vlist"></div>';
  renderViol();
}
function renderViol(){
  const q=(document.getElementById('vq').value||'').toLowerCase();
  const rows=lastViol.filter(x=>!q||String(x.user_id).includes(q)||String(x.message_text||'').toLowerCase().includes(q));
  document.getElementById('vlist').innerHTML=rows.slice(0,120).map(x=>
    '<div class="item"><div class="row1"><b>👤 '+x.user_id+'</b><span class="tm">'+fmt(x.created_at)+'</span></div>'+
    '<div class="row3"><span class="chip c-gray">'+esc(x.action_taken||'действие')+'</span></div>'+
    '<div class="row2">'+esc((x.message_text||'').slice(0,160))+'</div></div>').join('')||empty('🚫','Нарушений не найдено');
}

/* ---- НАКАЗАНИЯ ---- */
async function viewPunishments(v){
  const r=await call('apiPunishments');
  if(!r||!r.ok){return noAccess(v);}
  const rows=(r.punishments||[]).reverse();
  v.innerHTML='<div class="sec"><h2>Наказания</h2><span class="cnt">'+rows.length+'</span></div>'+
    (rows.map(x=>{
      const active=x.revoked!=1;
      const ic={mute:'🔇',ban:'⛔',warning:'⚠️'}[x.type]||'⚖️';
      return '<div class="item"><div class="row1"><b>'+ic+' '+({mute:'Мут',ban:'Бан',warning:'Предупреждение'}[x.type]||x.type)+'</b>'+
        '<span class="chip '+(active?'c-red':'c-gray')+'">'+(active?'активно':'отменено')+'</span></div>'+
        '<div class="row2">👤 '+x.user_id+' · '+esc(x.reason||'')+'</div>'+
        '<div class="row2">'+fmt(x.created_at)+(x.expires_at?' → до '+fmt(x.expires_at):'')+'</div>'+
        (active?'<div class="row3"><button class="btn ghost sm" onclick="revokePun('+x.id+')">Отменить наказание</button></div>':'')+
        '</div>';}).join('')||empty('⚖️','Наказаний пока нет — группа чиста'));
}
function revokePun(id){confirmSheet('Отменить наказание?','Пользователь сможет снова писать в чат.','Отменить',async()=>{await call('apiRevokePun',id);toast('Наказание отменено');load('punishments');});}

/* ---- ПРОВЕРКА (ИИ) ---- */
async function viewReview(v){
  const r=await call('apiReview');
  if(!r||!r.ok){return noAccess(v);}
  const rows=(r.reviews||[]).reverse();
  v.innerHTML='<div class="sec"><h2>Подозрительные</h2><span class="cnt">'+rows.length+'</span></div>'+
    '<div class="hint" style="margin:0 2px 11px">Сообщения, которые ИИ пометил как возможный спам. Ваш вердикт — финальный.</div>'+
    (rows.map(x=>
      '<div class="item"><div class="row1"><b>👤 '+x.user_id+'</b><span class="tm">'+fmt(x.created_at)+'</span></div>'+
      '<div class="row2">'+esc((x.message_text||'').slice(0,180))+'</div>'+
      '<div class="bar"><i style="width:'+Math.round((x.confidence||0)*100)+'%"></i></div>'+
      '<div class="row2 hint">уверенность '+Math.round((x.confidence||0)*100)+'% · '+esc(x.reasons||'')+'</div>'+
      '<div class="row3"><button class="btn danger sm" style="flex:1" onclick="decide('+x.id+',true)">Это спам</button>'+
      '<button class="btn ghost sm" style="flex:1" onclick="decide('+x.id+',false)">Не спам</button></div></div>').join('')
    ||empty('🔍','Очередь проверки пуста'));
}
async function decide(id,spam){await call('apiReviewDecide',id,spam);toast(spam?'Помечено как спам':'Помечено как норма');load('review');}

/* ---- ИСКЛЮЧЕНИЯ ---- */
async function viewWhitelist(v){
  const r=await call('apiWhitelist');
  if(!r||!r.ok){return noAccess(v);}
  const rows=(r.whitelist||[]).reverse();
  v.innerHTML='<div class="sec"><h2>Исключения</h2><span class="cnt">'+rows.length+'</span></div>'+
    '<div class="card tight"><label style="margin-top:0">ID пользователя</label><input id="wl_id" type="number" placeholder="например 8141670312" />'+
    '<label>Заметка</label><input id="wl_note" placeholder="кто это (модератор, друг…)" />'+
    '<div style="height:13px"></div><button class="btn blk" onclick="addWL()">Добавить в исключения</button></div>'+
    (rows.map(x=>'<div class="item"><div class="row1"><b>✅ '+x.user_id+'</b><button class="btn danger sm" onclick="delWL('+x.user_id+')">✕</button></div>'+
      (x.note?'<div class="row2">'+esc(x.note)+'</div>':'')+'</div>').join('')||empty('✅','Список пуст'));
}
async function addWL(){
  const id=+document.getElementById('wl_id').value;
  if(!id){toast('Укажите ID пользователя');return;}
  await call('apiAddWhitelist',id,document.getElementById('wl_note').value);
  toast('Добавлено в исключения');load('whitelist');
}
function delWL(id){confirmSheet('Убрать из исключений?','Пользователь снова под действием фильтров.','Убрать',async()=>{await call('apiDelWhitelist',id);load('whitelist');});}

/* ---- АНАЛИТИКА ---- */
async function viewAnalytics(v){
  const r=await call('apiAnalytics');
  if(!r||!r.ok){return noAccess(v);}
  const st=r.stats||{};
  v.innerHTML='<div class="sec"><h2>Аналитика</h2></div><div class="grid2">'+
    '<div class="stat"><div class="ic">👥</div><div><b>'+(st.users||0)+'</b><span>участников</span></div></div>'+
    '<div class="stat"><div class="ic">📋</div><div><b>'+(st.rules||0)+'</b><span>активных правил</span></div></div>'+
    '<div class="stat"><div class="ic">🚫</div><div><b>'+(st.violations_total||0)+'</b><span>нарушений</span></div></div>'+
    '<div class="stat"><div class="ic">⛔</div><div><b>'+(st.banned_now||0)+'</b><span>в бане</span></div></div>'+
    '<div class="stat"><div class="ic">🔇</div><div><b>'+(st.muted_now||0)+'</b><span>в муте</span></div></div></div>'+
    '<div class="card"><div class="row1"><b>🤖 ИИ-анализатор</b><span class="chip c-ok">'+esc(st.ai||'local')+'</span></div>'+
    '<div class="row2 hint">Локальные эвристики: бесплатно, без внешних API. Скор 0.55+ → удаление и предупреждение, 0.45–0.55 → уведомление админу.</div></div>';
}

/* ---- АДМИНЫ ---- */
async function viewAdmins(v){
  const r=await call('apiAdmins');
  if(!r||!r.ok){return noAccess(v);}
  v.innerHTML='<div class="sec"><h2>Администраторы</h2></div>'+
    (r.admins||[]).map(a=>'<div class="item"><div class="row1"><b>👮 '+a.user_id+'</b><span class="chip c-ok">'+esc(a.role)+'</span></div></div>').join('')+
    '<div class="hint" style="margin:4px 2px">Кто добавлен функцией setAdmin / init. Управление правами — в редакторе проекта.</div>';
}

/* ---- ЖУРНАЛ ---- */
async function viewLog(v){
  const r=await call('apiLog');
  if(!r||!r.ok){return noAccess(v);}
  const ev=(r.events||[]).slice(-100).reverse();
  v.innerHTML='<div class="sec"><h2>Журнал событий</h2><span class="cnt">'+ev.length+'</span></div>'+
    (ev.map(e=>'<div class="item tight"><div class="row1"><b>'+esc(e.type)+'</b><span class="tm">'+fmt(e.ts)+'</span></div>'+
      (e.details?'<div class="row2">'+esc(e.details)+'</div>':'')+'</div>').join('')||empty('🕓','Журнал пуст'));
}

/* ---- старт ---- */
call('apiAnalytics').then(a=>{ if(a&&a.ok){const el=document.getElementById('ver');if(el)el.textContent='v'+(window.APP_VERSION||'?');} });
checkAccess(true);
