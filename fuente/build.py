# Arma AudioCifrado a partir de las fuentes de esta carpeta.
#   python3 build.py              -> AudioCifrado.html (un solo archivo, para PC)
#   python3 build.py --pwa DIR    -> carpeta DIR lista para publicar con https (instalable en iPhone/Android)
#   python3 build.py --app DIR    -> DIR/index.html para la app nativa (Capacitor)
import pathlib, sys, shutil
d = pathlib.Path(__file__).parent
r = lambda n: (d / n).read_text(encoding='utf-8')
PWA_HEAD = '''<link rel="manifest" href="manifest.webmanifest">
<link rel="icon" href="icon-192.png">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="AudioCifrado">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">'''
def atacante(extra=''):
    return f'''<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#8a1c1c">
{extra}
<title>Laboratorio del atacante · AudioCifrado</title>
<style>{r('style.css')}{r('atacante.css')}</style></head><body>
{r('atacante_body.html')}
<script>{r('core.js')}</script>
<script>{r('atacante.js')}</script>
</body></html>'''
def html(extra=''):
    return f'''<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#1f4e9c">
{extra}
<title>AudioCifrado · notas de voz cifradas</title>
<style>{r('style.css')}</style></head><body>
{r('body.html')}
<script>{r('qrcode.min.js')}</script>
<script>{r('jsqr.min.js')}</script>
<script>{r('core.js')}</script>
<script>{r('app.js')}</script>
</body></html>'''
a = sys.argv[1:]
if a[:1] == ['--pwa']:
    out = pathlib.Path(a[1]); out.mkdir(parents=True, exist_ok=True)
    (out / 'index.html').write_text(html(PWA_HEAD), encoding='utf-8')
    for f in ['manifest.webmanifest', 'sw.js', 'icon-192.png', 'icon-512.png', 'icon-maskable-512.png', 'apple-touch-icon.png']:
        shutil.copy(d / 'pwa_extra' / f, out / f)
    (out / 'atacante.html').write_text(atacante('<link rel="icon" href="icon-192.png">'), encoding='utf-8')
    import subprocess; subprocess.run([sys.executable, str(d / 'manual.py'), str(out / 'manual.html')], check=True)
    print('PWA en', out)
elif a[:1] == ['--app']:
    out = pathlib.Path(a[1]); out.mkdir(parents=True, exist_ok=True)
    (out / 'index.html').write_text(html(), encoding='utf-8'); print('app en', out)
else:
    out = pathlib.Path(a[0]) if a else d / 'AudioCifrado.html'
    out.write_text(html(), encoding='utf-8'); print(out)
    (out.parent / 'Laboratorio_Atacante.html').write_text(atacante(), encoding='utf-8')
