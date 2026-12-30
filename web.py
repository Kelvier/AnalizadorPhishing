"""Local drag-and-drop interface for PhishCheck. Uses Python's standard library."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from phishcheck import MAX_FILE_SIZE, analyze_bytes

PAGE = r'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PhishCheck · Analizador de correo</title><style>
:root{color-scheme:light;--ink:#17232e;--muted:#60717e;--line:#dce5e9;--blue:#126a78;--bg:#f4f7f7}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}.wrap{max-width:920px;margin:48px auto;padding:0 20px}.brand{color:var(--blue);font-size:13px;font-weight:750;letter-spacing:.13em;text-transform:uppercase}h1{font-size:clamp(32px,5vw,48px);line-height:1.08;letter-spacing:-.04em;margin:12px 0}header p{max-width:650px;color:var(--muted)}.drop{background:#fff;border:2px dashed #9ab6bc;border-radius:18px;padding:38px;text-align:center;margin:28px 0 16px;transition:.15s}.drop.hot{background:#e8f4f3;border-color:var(--blue)}.drop strong{display:block;font-size:19px;margin-bottom:8px}.drop p{margin:6px;color:var(--muted)}button,.choose{display:inline-block;background:var(--blue);color:#fff;border:0;border-radius:9px;padding:11px 17px;font:inherit;font-weight:650;cursor:pointer;margin-top:12px}.options{display:flex;align-items:center;gap:12px;flex-wrap:wrap;color:var(--muted);font-size:14px}.options input{accent-color:var(--blue)}#status{margin:18px 0;color:var(--muted)}.card{background:#fff;border:1px solid var(--line);border-radius:16px;padding:24px;margin:16px 0}.verdict{display:flex;align-items:center;justify-content:space-between;gap:16px}.pill{border-radius:99px;padding:5px 12px;font-weight:750}.alto{background:#ffe5e1;color:#a52a21}.medio{background:#fff0d6;color:#81530c}.bajo{background:#dff3e9;color:#17633e}.score{font-size:24px;font-weight:750}.finding{padding:14px 0;border-bottom:1px solid var(--line)}.finding:last-child{border:0}.finding strong{display:block}.finding small,.meta{color:var(--muted)}.action{border-left:4px solid var(--blue);padding:12px 16px;background:#eef7f6;border-radius:6px}.row{overflow-wrap:anywhere;margin:7px 0}.muted{color:var(--muted)}details{margin-top:16px}code{font-size:.87em}footer{font-size:13px;color:var(--muted);margin:28px 0 50px}@media(max-width:600px){.wrap{margin:28px auto}.drop{padding:28px 16px}.card{padding:18px}}
</style></head><body><main class="wrap"><header><div class="brand">PhishCheck · SOC triage</div><h1>¿Este correo es sospechoso?</h1><p>Analiza un archivo <code>.eml</code> y revisa autenticación declarada, remitente, enlaces y adjuntos. Cada alerta incluye el motivo y una puntuación explicable.</p></header><section id="drop" class="drop"><strong>Suelta aquí el correo sospechoso</strong><p>El archivo se analiza en esta máquina. Máximo 10 MB.</p><label class="choose" for="file">Elegir archivo .eml</label><input id="file" type="file" accept=".eml,message/rfc822" hidden></section><div class="options"><label><input id="vt" type="checkbox"> Consultar indicadores con VirusTotal</label><span>Se enviarán hashes y URLs; no se suben adjuntos. No consultes datos confidenciales.</span></div><div id="status" role="status" aria-live="polite"></div><section id="result"></section><footer>Herramienta de apoyo para triaje. Un resultado bajo no certifica que un correo sea seguro; confirma las señales con el proceso de tu organización.</footer></main><script>
const drop=document.querySelector('#drop'),file=document.querySelector('#file'),status=document.querySelector('#status'),out=document.querySelector('#result');function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}async function send(f){if(!f)return;if(f.size>10*1024*1024){status.textContent='El archivo supera el límite de 10 MB.';return}status.textContent='Analizando…';out.innerHTML='';const fd=new FormData();fd.append('file',f);fd.append('virustotal',document.querySelector('#vt').checked?'1':'0');try{const r=await fetch('/analyze',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.error||'No se pudo analizar el archivo');render(d);status.textContent='Análisis completado.'}catch(e){status.textContent='Error: '+e.message}}function vtHtml(v){if(!v?.enabled)return `<p class="muted">${esc(v?.note||'VirusTotal no consultado.')}</p>`;const rows=[];for(const [kind,items] of [['Adjunto',v.attachments||{}],['URL',v.links||{}]])for(const [indicator,r] of Object.entries(items)){const result=r.status==='found'?`${r.malicious} maliciosos, ${r.suspicious} sospechosos, ${r.harmless} limpios`:(r.status==='not_found'?'Sin informe previo':r.detail||'Error');rows.push(`<div class="row"><b>${kind}:</b> <code>${esc(indicator)}</code> · ${esc(result)}</div>`)}return `${rows.join('')||'<p>No se consultaron indicadores.</p>'}${v.note?`<p class="muted">${esc(v.note)}</p>`:''}${v.skipped_indicators?`<p class="muted">Indicadores omitidos: ${esc(v.skipped_indicators)}</p>`:''}`}function render(d){let v=d.verdict;out.innerHTML=`<article class="card"><div class="verdict"><div><div class="muted">Veredicto</div><span class="pill ${esc(v.risk)}">Riesgo ${esc(v.risk)}</span></div><div class="score">${esc(v.score)}<span class="muted">/100</span></div></div><div class="meta" style="margin-top:18px"><div class="row"><b>Asunto:</b> ${esc(d.message.subject)}</div><div class="row"><b>De:</b> ${esc(d.message.from||'No indicado')}</div>${d.message.reply_to?`<div class="row"><b>Responder a:</b> ${esc(d.message.reply_to)}</div>`:''}</div></article><article class="card"><h2>Motivos</h2>${d.findings.length?d.findings.map(f=>`<div class="finding"><strong>+${esc(f.points)} · ${esc(f.title)}</strong><span>${esc(f.detail)}</span></div>`).join(''):'<p>No se activaron reglas de alerta con los datos disponibles.</p>'}<h3>Acción recomendada</h3><div class="action">${esc(v.recommended_action)}</div></article><article class="card"><h2>Indicadores</h2><p><b>Autenticación:</b> ${Object.keys(d.authentication_results).length?Object.entries(d.authentication_results).map(([k,x])=>`${esc(k.toUpperCase())}: ${esc(x)}`).join(' · '):'Sin resultados en las cabeceras'}</p><p><b>Enlaces:</b> ${d.links.length}</p>${d.links.map(x=>`<div class="row"><code>${esc(x.url)}</code>${x.mismatch==='true'?' <b class="alto">destino distinto al texto</b>':''}</div>`).join('')||'<p class="muted">No se encontraron enlaces web.</p>'}<p><b>Adjuntos:</b> ${d.attachments.length}</p>${d.attachments.map(x=>`<div class="row">${esc(x.filename)} · SHA-256 <code>${esc(x.sha256)}</code></div>`).join('')||'<p class="muted">No se encontraron adjuntos.</p>'}<h2>VirusTotal</h2>${vtHtml(d.virustotal)}<details><summary>Limitaciones y privacidad</summary><ul>${d.limitations.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></details></article>`}file.addEventListener('change',()=>send(file.files[0]));for(const e of ['dragenter','dragover'])drop.addEventListener(e,x=>{x.preventDefault();drop.classList.add('hot')});for(const e of ['dragleave','drop'])drop.addEventListener(e,x=>{x.preventDefault();drop.classList.remove('hot')});drop.addEventListener('drop',e=>send(e.dataTransfer.files[0]));
</script></body></html>'''


def read_multipart(handler: BaseHTTPRequestHandler) -> tuple[bytes, bool]:
    ctype = handler.headers.get("Content-Type", "")
    boundary = ctype.partition("boundary=")[2].strip('"')
    if not ctype.startswith("multipart/form-data") or not boundary:
        raise ValueError("La petición debe ser multipart/form-data.")
    length = int(handler.headers.get("Content-Length", "0"))
    if length <= 0 or length > MAX_FILE_SIZE + 100_000:
        raise ValueError("Tamaño de petición no válido o superior a 10 MB.")
    body = handler.rfile.read(length)
    marker = b"--" + boundary.encode()
    file_data = None
    vt = False
    for chunk in body.split(marker):
        if chunk.startswith(b"\r\n"): chunk = chunk[2:]
        if chunk.endswith(b"\r\n"): chunk = chunk[:-2]
        if not chunk or chunk == b"--": continue
        head, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep: continue
        headers = head.decode("utf-8", "replace").lower()
        if 'name="file"' in headers: file_data = data
        elif 'name="virustotal"' in headers: vt = data.strip() == b"1"
    if file_data is None: raise ValueError("Falta el archivo .eml.")
    return file_data, vt


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        print("[PhishCheck] " + (fmt % args))
    def do_GET(self) -> None:
        if self.path != "/": self.send_error(404); return
        data = PAGE.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_POST(self) -> None:
        if self.path != "/analyze": self.send_error(404); return
        try:
            raw, vt = read_multipart(self)
            report = analyze_bytes(raw, vt)
            data = json.dumps(report, ensure_ascii=False).encode()
            self.send_response(200)
        except (ValueError, json.JSONDecodeError) as exc:
            data = json.dumps({"error": str(exc)}, ensure_ascii=False).encode(); self.send_response(400)
        except Exception:
            data = json.dumps({"error": "No se pudo analizar el archivo."}).encode(); self.send_response(500)
        self.send_header("Content-Type", "application/json; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)


if __name__ == "__main__":
    print("PhishCheck disponible solo en este equipo: http://127.0.0.1:8000")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
