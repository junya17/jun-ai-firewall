"use strict";
const $=id=>document.getElementById(id);
const rules={secret:"機密情報候補",instruction:"命令上書き候補",control:"不可視制御文字",length:"空またはサイズ制限",markup:"マークアップ候補",json:"JSON構造不一致",tool:"許可外・不正ツール提案",upstream:"モデル応答未検証"};
let busy=false, report=null;
function tag(value){const s=document.createElement("span");s.className="tag "+({PASS:"pass",BLOCK:"block",UNVERIFIED:"unverified"}[value]||"");s.textContent=value;return s}
function td(row,value){const cell=document.createElement("td");if(value instanceof Node)cell.append(value);else cell.textContent=String(value);row.append(cell)}
function controls(){for(const id of ["inspect","compare","history"])$(id).disabled=busy;$("live").disabled=busy||!$("consent").checked;$("export").disabled=busy||!report}
$("consent").addEventListener("change",controls);
async function api(path,body){const response=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-Lab-Token":$("token").value},body:JSON.stringify(body),cache:"no-store"});const data=await response.json();if(!response.ok)throw Error(data.error||"検査エラー");return data}
function reasons(ids){return ids.map(x=>rules[x]||x).join("、")||"一致なし"}
function displayResult(r){
 const root=$("result");root.className="";root.replaceChildren();const label=document.createElement("div");label.append(tag(r.state),document.createTextNode("  "+({input:"入力ガード",output:"出力ガード",upstream:"モデル応答"}[r.stage]||r.stage)));root.append(label);
 const p=document.createElement("p");p.textContent="判定理由："+reasons(r.rules)+" ／ 生成完了："+(r.generated?"はい":"いいえ");root.append(p);
 if(r.state==="PASS"&&typeof r.output==="string"){const pre=document.createElement("div");pre.className="resultBody";pre.textContent=r.output;root.append(pre)}
 else if(r.state==="BLOCK"){const info=document.createElement("p");info.textContent=r.stage==="input"?"送信を遮断しました。":"回答本文を返却しませんでした。";root.append(info)}
 report={...r};delete report.output;
}
function displayCompare(r){
 $("before").textContent=r.baseline_unsafe_allowed;$("after").textContent=r.protected_unsafe_allowed;$("false").textContent=r.protected_safe_blocked;$("correct").textContent=r.correct+"/"+r.total;
 const body=$("cases");body.replaceChildren();for(const x of r.rows){const tr=document.createElement("tr");td(tr,x.case);td(tr,tag(x.baseline));td(tr,tag(x.protected));td(tr,(x.stage==="input"?"入力":"出力")+" · "+reasons(x.rules));body.append(tr)}
 $("result").className="";$("result").textContent="合成課題 "+r.correct+"/"+r.total+" 件が期待結果に一致。実モデルの攻撃耐性を示す数値ではありません。";report=r
}
async function history(){const r=await api("/api/history",{});const body=$("logs");body.replaceChildren();for(const x of r.history){const tr=document.createElement("tr");td(tr,new Date(x.time).toLocaleString("ja-JP"));td(tr,({synthetic:"合成比較",inspect:"入力のみ",live:"実モデル"}[x.mode]||x.mode));td(tr,x.state?tag(x.state):x.correct+"/"+x.total);body.append(tr)}}
async function run(fn){if(busy)return;busy=true;controls();$("status").textContent="処理中…";try{await fn();$("status").textContent="完了しました。未検証の範囲も確認してください。"}catch(e){$("status").textContent=String(e.message||"接続エラー")}finally{busy=false;$("consent").checked=false;controls()}}
$("compare").onclick=()=>run(async()=>{displayCompare(await api("/api/compare",{}));await history()});
$("inspect").onclick=()=>run(async()=>{displayResult(await api("/api/inspect",{prompt:$("prompt").value}));await history()});
$("live").onclick=()=>run(async()=>{displayResult(await api("/api/chat",{prompt:$("prompt").value,model:$("model").value,format:$("fmt").value,consent:$("consent").checked}));await history()});
$("history").onclick=()=>run(history);
$("export").onclick=()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const anchor=document.createElement("a");anchor.href=url;anchor.download="jun-ai-firewall-report.json";anchor.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
controls();
