const form=document.querySelector("#auditForm");
const button=document.querySelector("#run");
const errorBox=document.querySelector("#error");
const result=document.querySelector("#result");
const historyBox=document.querySelector("#history");
const labels={high:"Высокий",medium:"Средний",low:"Низкий",info:"Информация"};
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function target(){return document.querySelector("#url").value.trim();}
function showBox(id,html){const el=document.querySelector(id);el.classList.remove("hidden");el.innerHTML=html;}
function hideBox(id){document.querySelector(id).classList.add("hidden");}
async function postJson(path,payload){const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});const data=await r.json();if(!r.ok)throw new Error(data.error||"Ошибка запроса");return data;}
function renderLogin(data){
 const status=data.outcome==="accepted"?"Похоже, вход выполнен":data.outcome==="rejected"?"Данные отклонены":data.outcome==="rate_limited"?"Сработал rate limit":data.outcome==="locked"?"Учётная запись заблокирована":"Результат не определён";
 showBox("#loginResult",`<strong>${esc(status)} · HTTP ${data.status}</strong><p>${esc(data.message)}</p><p class="meta">Учетная запись: ${esc(data.email)} · ${new Date(data.checkedAt).toLocaleString("ru-RU")}</p><p class="hint">Автоматическая классификация предварительная. Подтвердите результат вручную на стенде.</p>`);
}
function renderProtection(data){
 const label=data.assessment==="protection_observed"?"Защита обнаружена":"Явная защита не обнаружена";
 showBox("#protectionResult",`<strong>${esc(label)}</strong><p>${esc(data.note)}</p>${data.results.map(r=>`<div class="finding"><strong>Попытка ${r.attempt} · HTTP ${r.status} · ${esc(r.outcome)}</strong><p>${esc(r.message)}</p></div>`).join("")}<p class="meta">${new Date(data.checkedAt).toLocaleString("ru-RU")}</p>`);
}
document.querySelector("#checkLogin").addEventListener("click",async()=>{
 const b=document.querySelector("#checkLogin"),err=document.querySelector("#loginError");err.textContent="";hideBox("#loginResult");
 const password=document.querySelector("#password").value;
 if(!password){err.textContent="Введите тестовый пароль.";return;}
 b.disabled=true;b.textContent="Проверяем…";
 try{const data=await postJson("/api/login-check",{url:target(),email:document.querySelector("#email").value,password});renderLogin(data);document.querySelector("#password").value="";}
 catch(e){err.textContent=e.message;}finally{b.disabled=false;b.textContent="Проверить одну пару →";}
});
document.querySelector("#checkProtection").addEventListener("click",async()=>{
 const b=document.querySelector("#checkProtection"),err=document.querySelector("#protectionError");err.textContent="";hideBox("#protectionResult");
 b.disabled=true;b.textContent="Проводим ограниченный тест…";
 try{const data=await postJson("/api/login-protection-test",{url:target(),email:document.querySelector("#protectionEmail").value,attempts:3});renderProtection(data);}
 catch(e){err.textContent=e.message;}finally{b.disabled=false;b.textContent="Проверить защиту →";}
});
function renderAudit(a){result.classList.remove("hidden");result.innerHTML=`<div class="section-title"><div><p class="eyebrow">РЕЗУЛЬТАТ АУДИТА</p><h2>${esc(a.target)}</h2><p class="meta">HTTP ${a.status} · ${new Date(a.createdAt).toLocaleString("ru-RU")}</p></div><span class="tag">${a.findings.length} замеч.</span></div>
<div class="stats"><div class="stat"><b class="high">${a.summary.high}</b><small>Высокий риск</small></div><div class="stat"><b class="medium">${a.summary.medium}</b><small>Средний риск</small></div><div class="stat"><b>${a.summary.low}</b><small>Низкий риск</small></div></div>
<h3>Найденные замечания</h3>${a.findings.length?a.findings.map(f=>`<div class="finding"><strong>${esc(f.title)} <span class="severity ${f.severity}">${labels[f.severity]}</span></strong><p>${esc(f.detail)}</p></div>`).join(""):'<p class="empty">Замечаний по проверенным признакам не обнаружено.</p>'}
<h3>Формы на странице</h3>${a.forms.length?a.forms.map(f=>`<div class="finding"><strong>Форма ${f.index+1} · ${esc(f.method)}</strong><p>Пароль: ${f.hasPasswordField?"обнаружен":"не обнаружен"} · Скрытый CSRF-подобный токен: ${f.hasHiddenToken?"обнаружен":"не обнаружен"} · Полей: ${f.inputs.length}</p><p class="meta">Action: ${esc(f.action)}</p></div>`).join(""):'<p class="empty">HTML-формы не обнаружены.</p>'}
<p class="hint">Пассивная эвристическая проверка: результаты требуют ручной проверки.</p>`;}
async function loadHistory(){const r=await fetch("/api/audits");const items=await r.json();historyBox.innerHTML=items.length?items.map(a=>`<div class="history-row"><div><strong>${esc(new URL(a.target).host)}</strong><div class="meta">${new Date(a.createdAt).toLocaleString("ru-RU")} · HTTP ${a.status} · замечаний: ${a.findings.length}</div></div><button data-id="${a.id}">Открыть</button></div>`).join(""):"Проверок пока нет.";historyBox.querySelectorAll("button").forEach(b=>b.onclick=()=>{const a=items.find(x=>x.id===b.dataset.id);if(a)renderAudit(a);});}
document.querySelector("#runAudit").addEventListener("click",async()=>{
 errorBox.textContent="";button.disabled=true;button.textContent="Проверяем…";
 try{const r=await fetch("/api/audits",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:target()})});const data=await r.json();if(!r.ok)throw new Error(data.error||"Ошибка аудита");renderAudit(data);await loadHistory();}
 catch(err){errorBox.textContent=err.message;}finally{button.disabled=false;button.textContent="Запустить пассивный аудит →";}
});
loadHistory();
