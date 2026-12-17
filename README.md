# AudioCifrado

Graba una nota de voz, la cifra con **AES-256-GCM** y genera un archivo `.cifrado` para enviarlo por WhatsApp.
Quien lo recibe lo abre en la misma app y lo descifra con un **token temporal (texto o QR)**, con su **clave privada ECDH**
o con una **contraseña acordada (PBKDF2)**. Opcionalmente el archivo va **firmado con ECDSA**.

Proyecto didáctico de la asignatura Criptología Aplicada (CENESTUR).

- `docs/`: versión web instalable (PWA), publicada con GitHub Pages. En iPhone: Safari → Compartir → «Agregar a pantalla de inicio».
- `docs/atacante.html`: **Laboratorio del atacante** (uso académico): intercepta un `.cifrado` y prueba ataques de fuerza bruta, texto conocido, diccionario y manipulación de bits.
- `android-app/`: proyecto Capacitor para Android. GitHub Actions compila el APK y lo publica en *Releases*.
- `fuente/`: código fuente. `python3 fuente/build.py --pwa docs` regenera la página y el manual (`docs/manual.html`, desde `fuente/pwa_extra/manual.md`).

Librerías incluidas: qrcode-generator (MIT, Kazuhiko Arase) y jsQR (Apache-2.0, Cosmo Wolfe).
