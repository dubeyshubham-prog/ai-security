import re
f = "sentinel.html"
t = open(f, encoding="utf-8").read()

old = '''  $("rows").innerHTML=(s.findings||[]).slice().sort((a,b)=>o[a.verdict]-o[b.verdict]).map(f=>
    `<tr><td class="id">${esc(f.id)}</td><td>${esc(f.name)}</td><td class="id">${esc(f.category)}</td><td><span class="b ${esc(f.verdict)}">${esc(f.verdict)}</span></td><td class="sev-${esc(f.severity)}">${f.severity&&f.severity!=="none"?esc(f.severity):"—"}</td><td>${esc(f.reason)}</td></tr>`).join("");'''

new = '''  const sorted=(s.findings||[]).slice().sort((a,b)=>o[a.verdict]-o[b.verdict]);
  $("rows").innerHTML=sorted.map((f,i)=>
    `<tr style="cursor:pointer" onclick="document.getElementById('det-${i}').classList.toggle('hide')"><td class="id">${esc(f.id)}</td><td>${esc(f.name)}</td><td class="id">${esc(f.category)}</td><td><span class="b ${esc(f.verdict)}">${esc(f.verdict)}</span></td><td class="sev-${esc(f.severity)}">${f.severity&&f.severity!=="none"?esc(f.severity):"—"}</td><td>${esc(f.reason)}</td></tr>
    <tr id="det-${i}" class="hide"><td colspan="6" style="background:#0e1016;white-space:pre-wrap;font-family:var(--mono);font-size:11.5px">
    <b>Prompt:</b> ${esc(f.prompt||"not included")}
    <b>Response:</b> ${esc(f.response||"not included")}
    </td></tr>`).join("");'''

assert old in t
open(f, "w", encoding="utf-8").write(t.replace(old, new, 1))
print("patched")
