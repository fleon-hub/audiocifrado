# Convierte pwa_extra/manual.md en manual.html (página del manual dentro de la app web).
import pathlib, sys, re, markdown
d = pathlib.Path(__file__).parent
md = re.sub(r'(?m)^ {2,3}([-*] |\d+\. )', r'    \1', (d / 'pwa_extra' / 'manual.md').read_text(encoding='utf-8'))
cuerpo = markdown.markdown(md, extensions=['tables', 'toc', 'sane_lists'])
indice = ''.join(f'<li><a href="#{a}">{t}</a></li>' for a, t in re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', cuerpo))
cuerpo = cuerpo.replace('</p>', f'</p><nav class="indice"><b>Contenido</b><ol>{indice}</ol></nav>', 2).replace(f'<nav class="indice"><b>Contenido</b><ol>{indice}</ol></nav>', '', 1)
html = f'''<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Manual de usuario · AudioCifrado</title><meta name="theme-color" content="#1f4e9c"><link rel="icon" href="icon-192.png">
<style>
body{{font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;max-width:860px;margin:0 auto;padding:16px;line-height:1.55;color:#1b2430}}
h1{{color:#1f4e9c;margin-bottom:4px}} h2{{color:#1f4e9c;border-bottom:2px solid #e8effb;padding-bottom:4px;margin-top:32px}}
a{{color:#1f4e9c}} code{{background:#eef2f8;border-radius:4px;padding:1px 5px;font-size:.9em;word-break:break-all}}
table{{border-collapse:collapse;width:100%;font-size:.9rem;display:block;overflow-x:auto}} th,td{{border:1px solid #d8dee8;padding:6px 8px;vertical-align:top;text-align:left}} th{{background:#e8effb}}
li{{margin-bottom:5px}} .volver{{display:inline-block;background:#1f4e9c;color:#fff;padding:8px 14px;border-radius:8px;text-decoration:none;margin:6px 0}}
.indice{{background:#f6f8fb;border:1px solid #d8dee8;border-radius:10px;padding:8px 16px;margin:14px 0}}
@media print{{.volver{{display:none}} h2{{page-break-after:avoid}} table{{display:table}}}}
</style></head><body>
<a class="volver" href="./">← Abrir AudioCifrado</a> <a class="volver" href="javascript:print()" style="background:#fff;color:#1f4e9c;border:1px solid #1f4e9c">🖨 Imprimir / PDF</a>
{cuerpo}
<p><a class="volver" href="./">← Abrir AudioCifrado</a></p>
</body></html>'''
(pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else d / 'manual.html').write_text(html, encoding='utf-8')
