# Manual de usuario de AudioCifrado

Criptología Aplicada · CENESTUR · diciembre de 2026

AudioCifrado graba una nota de voz, la cifra y genera un archivo que puedes enviar por WhatsApp. Solo quien tenga la clave correcta puede escucharla. Funciona en Android, iPhone y PC, y todo el cifrado ocurre en tu propio equipo.

## Enlaces

| Para qué | Enlace |
| --- | --- |
| App web (iPhone, PC y Android) | [fleon-hub.github.io/audiocifrado](https://fleon-hub.github.io/audiocifrado/) |
| App para instalar en Android (APK) | [Descargar AudioCifrado.apk](https://github.com/fleon-hub/audiocifrado/releases/download/apk/AudioCifrado.apk) |
| Código fuente | [github.com/fleon-hub/audiocifrado](https://github.com/fleon-hub/audiocifrado) |

La app no tiene servidor propio. GitHub solo entrega la página; los audios, las claves y los tokens nunca salen de tu equipo, salvo lo que tú compartes.

## Antes de empezar: cuatro ideas

La app tiene cuatro pestañas: **🎤 Enviar**, **📥 Recibir**, **🔑 Mis claves** y **📘 Cómo funciona**.

- **Archivo cifrado.** Es el audio convertido en bytes ilegibles. Puede viajar de dos formas: como documento `.cifrado` (o `.txt`) o como **enlace**. El enlace lleva el archivo dentro, después del símbolo `#`, y sirve para audios de hasta unos 20 segundos.
- **Token temporal.** Es una clave aleatoria que empieza con `AT1-` y caduca (10 minutos, 1 hora, 24 horas o 7 días). Se muestra como texto y como código QR.
- **Regla de oro.** El token nunca va por el mismo chat que el audio. Muéstralo en persona, díctalo por llamada o envíalo por SMS. Si ambos viajan juntos, cualquiera que vea el chat puede escuchar el audio.
- **Otras formas de proteger la clave.** *Contraseña acordada*: ambos conocen una contraseña. *Clave pública (ECDH)*: cada persona crea su identidad en Mis claves y se intercambian el QR una sola vez; después no hace falta enviar ningún secreto.

Los pasos de Enviar y Recibir son iguales en todos los equipos. Lo que cambia es cómo se instala la app y cómo llega el archivo desde WhatsApp.

**Enviar (en cualquier equipo)**

1. Abre **🎤 Enviar** y toca **⏺ Grabar**. La primera vez acepta el permiso del micrófono. Habla y toca **⏹ Detener**. Escucha la vista previa.
2. En **2. Elige el nivel de protección** deja **AES-256-GCM (recomendado)**. En «¿De dónde sale la clave?» deja **Token temporal** y elige la validez.
3. Toca **🔒 Cifrar audio**.
4. Envía el audio: **📤 Compartir (WhatsApp)** para mandarlo como documento, o **🔗 Enviar como enlace** si es corto.
5. Entrega el token por otro canal: muestra el QR en persona, «📋 Copiar token» para mandarlo por SMS, o «⬇ Guardar QR».

**Recibir (en cualquier equipo)**

1. Abre el archivo en **📥 Recibir**. La forma depende del equipo (ver las secciones siguientes).
2. Revisa la cabecera: algoritmo, fecha de caducidad y, si viene firmado, quién lo firmó.
3. Pega el token en «Token recibido», o toca **📷 Escanear QR** y apunta la cámara al QR del remitente.
4. Toca **🔓 Descifrar** y escucha. Si el token es otro, ya caducó o el archivo fue alterado, la app lo rechaza y explica por qué.

## Android

En Android hay dos opciones. La recomendada es el **APK**, porque abre los `.cifrado` directo desde WhatsApp.

**Opción A: instalar el APK (recomendada)**

1. En el celular abre [este enlace de descarga](https://github.com/fleon-hub/audiocifrado/releases/download/apk/AudioCifrado.apk) con Chrome. Se descarga `AudioCifrado.apk` (unos 5 MB).
2. Toca la notificación de descarga, o abre la app **Archivos** → **Descargas** → `AudioCifrado.apk`.
3. Android avisará que la app viene de una fuente desconocida. Toca **Configuración**, activa **Permitir de esta fuente** para Chrome (o Archivos) y vuelve atrás.
4. Toca **Instalar** y luego **Abrir**. Si aparece Google Play Protect, elige **Instalar de todas formas**: la app no está en la Play Store porque es un proyecto de clase.
5. La primera vez que grabes o escanees un QR, acepta los permisos de **micrófono** y **cámara**.

**Recibir desde WhatsApp con el APK**

1. En el chat toca el documento `.cifrado` para descargarlo y vuelve a tocarlo.
2. Elige **AudioCifrado** en «Abrir con». Si no aparece, mantén presionado el documento → **⋮** → **Compartir** → **AudioCifrado**.
3. La app se abre en Recibir con el archivo cargado. Pega o escanea el token y toca **Descifrar**.
4. Si te llega un **enlace**, tócalo: se abre en Chrome con el audio ya cargado.

**Enviar desde el APK:** al tocar **📤 Compartir (WhatsApp)** se abre la hoja de compartir de Android. Elige WhatsApp y el contacto, y el `.cifrado` llega como documento.

**Opción B: usar la app web sin instalar nada**

1. Abre [fleon-hub.github.io/audiocifrado](https://fleon-hub.github.io/audiocifrado/) en Chrome.
2. Para tenerla como app: menú **⋮** → **Instalar app** (o **Agregar a pantalla principal**).
3. Instalada así, también aparece en **Compartir** de WhatsApp. Al compartir desde la app web, Android no acepta archivos `.cifrado`, así que la app envía el mismo contenido como `.txt`; el receptor lo abre igual.

**Actualizaciones del APK:** cuando el profesor publique una versión nueva, desinstala la anterior (mantén presionado el ícono → Desinstalar) e instala la nueva desde el mismo enlace. Al desinstalar se borran tu identidad y tus contactos de Mis claves.

## iPhone

En iPhone la app se usa desde Safari y se agrega a la pantalla de inicio. Apple no permite que una app web aparezca en «Abrir con», así que para abrir documentos desde WhatsApp hay un atajo que se arma una sola vez.

**Instalar la app**

1. Abre [fleon-hub.github.io/audiocifrado](https://fleon-hub.github.io/audiocifrado/) en **Safari**. Tiene que ser Safari: desde Chrome no se puede agregar a la pantalla de inicio.
2. Toca el botón **Compartir** (cuadrado con flecha hacia arriba) → baja y toca **Agregar a pantalla de inicio** → **Agregar**.
3. Abre la app desde el ícono nuevo. La primera vez que grabes, toca **Permitir** para el micrófono.

**Recibir un enlace:** tócalo en WhatsApp. Se abre en Safari con el audio cargado. Pega o escanea el token y toca **Descifrar**.

**Recibir un documento sin atajo:** en WhatsApp abre el documento → **Compartir** → **Guardar en Archivos**. Luego en AudioCifrado ve a **Recibir** → **Elegir archivo** → **Explorar** y búscalo.

**Crear el atajo «Abrir en AudioCifrado» (una sola vez)**

Se hace en la app **Atajos** (ícono de dos cuadrados morado y rosado), no en **Ajustes** (el engranaje gris). Si no la tienes, descárgala gratis del App Store.

1. Abre **Atajos**, ve a la pestaña **Atajos** y toca **+** arriba a la derecha.
2. Toca el nombre de arriba («Nuevo atajo») → **Renombrar** → escribe `Abrir en AudioCifrado`.
3. Toca el ícono **ⓘ** de abajo y activa **Mostrar en hoja para compartir**. Toca **OK**.
4. Arriba aparece el bloque «Recibir **Imágenes y 18 más** de Hoja para compartir». Toca «Imágenes y 18 más», toca **Borrar** y marca solo **Archivos**. Toca fuera para cerrar.
5. En la barra de búsqueda de abajo escribe `base64` y elige **Codificar en Base64**. Toca la flecha **›** del bloque y en **Saltos de línea** elige **Ninguno**. Este paso es importante: con saltos de línea el enlace llega roto.
6. Busca `URL` y agrega la acción **URL**. Toca el campo y escribe exacto, sin espacios: `https://fleon-hub.github.io/audiocifrado/#a=`. Sin dejar espacio, toca arriba del teclado la variable **Texto codificado en Base64** para que quede pegada al final.
7. Busca `abrir URL` y agrega **Abrir URL**. Toca **Listo**.

El atajo queda así: Recibir Archivos → Codificar en Base64 → URL → Abrir URL.

**Usar el atajo**

1. En WhatsApp toca el documento `.cifrado` para abrirlo.
2. Toca **Compartir** (cuadrado con flecha) y baja hasta **Abrir en AudioCifrado**. Si no aparece, toca **Editar acciones** y agrégalo.
3. La primera vez el iPhone pregunta si el atajo puede abrir fleon-hub.github.io: elige **Permitir siempre**.
4. Se abre Safari con el audio cargado. Pon el token y toca **Descifrar**.

**Detalle importante en iPhone:** Safari y el ícono de la pantalla de inicio guardan los datos por separado. Si usas el modo de clave pública (ECDH), crea tu identidad en el mismo lugar donde vas a descifrar, o usa token o contraseña.

## PC (Windows, Mac o Linux)

En la PC se usa con **Chrome** o **Edge** junto con WhatsApp Web o WhatsApp de escritorio. Necesitas un micrófono para grabar y una cámara solo si vas a escanear códigos QR.

**Abrir o instalar la app**

1. Abre [fleon-hub.github.io/audiocifrado](https://fleon-hub.github.io/audiocifrado/) en Chrome o Edge.
2. Para instalarla (opcional): en la barra de direcciones haz clic en el ícono de instalar (un monitor con una flecha), o menú **⋮** → **Transmitir, guardar y compartir** → **Instalar AudioCifrado**. En Edge: menú **…** → **Aplicaciones** → **Instalar este sitio como aplicación**.
3. Queda como una app con su ícono en el menú Inicio y funciona sin internet.

**Enviar**

1. Graba y cifra como se explica en «Antes de empezar». Acepta el permiso del micrófono cuando el navegador lo pida.
2. Haz clic en **⬇ Descargar .cifrado**. El archivo queda en tu carpeta Descargas.
3. En WhatsApp Web abre el chat → clip **📎** (o **+**) → **Documento** → elige el `.cifrado`.
4. Para audios cortos puedes usar **🔗 Enviar como enlace**: el enlace se copia y lo pegas en el chat.
5. El token se envía por otro canal. Desde la PC puedes guardar el QR con **⬇ Guardar QR** y mostrarlo en pantalla.

**Recibir**

1. En WhatsApp Web haz clic en el documento `.cifrado` para descargarlo.
2. En AudioCifrado ve a **Recibir** → **Elegir archivo** y búscalo en Descargas, o arrástralo desde la carpeta y suéltalo sobre la ventana de la app.
3. Si instalaste la app, también puedes hacer clic derecho sobre el `.cifrado` → **Abrir con** → **AudioCifrado**.
4. Pega el token, o escanea su QR con la cámara de la PC, y haz clic en **🔓 Descifrar**.
5. Si te mandan un enlace, haz clic en él y la app se abre con el audio cargado.

Sin conexión a internet también puedes usar la versión de un solo archivo, `AudioCifrado.html`, que entrega el profesor: ábrela con doble clic en Chrome o Edge.

## Niveles de protección y laboratorio de ataques

En **Enviar → 2. Elige el nivel de protección** hay ocho algoritmos, con un medidor de bits de seguridad. En **Recibir**, el botón **🔨 Intentar romperlo** hace de atacante y prueba a recuperar el audio sin la clave.

| Algoritmo | Seguridad de la clave | Detecta cambios | Qué pasa al atacarlo |
| --- | --- | --- | --- |
| César de bytes | 8 bits (255 claves) | No | Cae en milisegundos por fuerza bruta |
| XOR con palabra clave | Prácticamente nula | No | Cae por texto conocido de la cabecera del audio |
| PIN de 4 dígitos + AES | ≈13 bits | Sí | Cae en menos de un segundo probando los 10 000 PIN |
| AES-256-CBC sin MAC | 256 bits | No | No cae, pero el audio se altera sin que se note |
| AES-256-CTR sin MAC | 256 bits | No | No cae, pero un bit cambiado en el cifrado cambia el mismo bit del audio |
| Contraseña + AES (PBKDF2) | La de la contraseña | Sí | Una contraseña común cae por diccionario |
| AES-128-GCM | 128 bits | Sí | Resiste; la app calcula cuántos años tomaría |
| AES-256-GCM / AES-CBC + HMAC | 256 bits | Sí | Resiste; la app calcula cuántos años tomaría |

**Práctica sugerida (20 minutos, en parejas)**

1. Graba un audio de 5 segundos y cífralo con **César** (desplazamiento 13). Pásale el archivo a tu pareja sin decirle la clave. Tu pareja abre el archivo y toca **🔨 Intentar romperlo**.
2. Repite con **XOR** y una palabra clave larga, y luego con **PIN de 4 dígitos**. Anoten cuánto tarda cada ataque.
3. Cifra con **Contraseña acordada** usando `cenestur2026` y atácalo. Repite con una frase de cinco palabras al azar.
4. Cifra con **AES-256-CTR sin MAC** y token. En Recibir abre **🧪 Laboratorio**, elige «Cambiar 1 bit del audio cifrado» y descifra con el token correcto. Repite con **AES-256-GCM** y comparen.
5. Cifra con **AES-256-GCM** y token, y atácalo. Anoten la estimación de años y compárenla con la edad del universo (unos 14 000 millones de años).

Cada pareja entrega una tabla con algoritmo, tiempo para romperlo y una frase que explique por qué cayó o por qué resistió. La pestaña **📘 Cómo funciona** de la app explica cada paso del cifrado y propone más actividades.

## Laboratorio del atacante

El [Laboratorio del atacante](https://fleon-hub.github.io/audiocifrado/atacante.html) es un programa aparte, de uso académico, para hacer de Eva: intercepta un archivo de AudioCifrado e intenta escucharlo sin la clave. Funciona en el navegador de cualquier equipo y no envía nada a ningún servidor. Úsalo solo con archivos de la práctica o propios.

1. **Intercepta el archivo.** Elige el `.cifrado` o `.txt`, arrástralo a la ventana, o pega el enlace o el texto que viajó por WhatsApp. Si no tienes uno, abre «🎲 Generar uno de práctica», elige el algoritmo y toca **Generar e interceptar**.
2. **Mira lo que ve el atacante.** Sin ninguna clave se ven el algoritmo, el origen de la clave, el tipo y tamaño del audio, las fechas y el firmante. El histograma y la entropía muestran si el cifrado deja patrones: AES da unos 8 bits por byte y barras parejas; César y XOR dejan picos.
3. **Elige el ataque.**
   - *Recomendado:* la app elige según el algoritmo (fuerza bruta, texto conocido, diccionario o estimación para AES).
   - *Diccionario propio:* pega tus contraseñas, una por línea, o carga un `.txt`. Sirve para archivos cifrados con contraseña.
   - *Texto conocido con audio de referencia:* para XOR con audios de iPhone. Graba un audio cualquiera en un iPhone y cárgalo sin cifrar.
   - *Manipular sin la clave:* altera bytes del cifrado y descarga el archivo alterado. Luego el receptor lo abre en AudioCifrado con su clave: con AES-CTR o CBC sin MAC no se da cuenta; con AES-GCM o con firma, la app lo rechaza.
4. **Toca ▶ Ejecutar ataque.** Si cae, puedes escuchar y guardar el audio recuperado.
5. **Entrega el informe.** Cada ataque queda en la tabla «Informe de la práctica». Toca **⬇ Descargar informe (CSV)** y ábrelo en Excel.

## Problemas frecuentes

| Lo que pasa | Por qué | Qué hacer |
| --- | --- | --- |
| El botón Grabar no hace nada o dice que no hay micrófono | El navegador no tiene permiso, o la página no se abrió con https | Abre la app desde el enlace oficial. Revisa el permiso: iPhone en Ajustes → Safari → Micrófono; Android en Ajustes → Apps → AudioCifrado (o Chrome) → Permisos |
| En iPhone, al tocar el `.cifrado` en WhatsApp solo se ve una vista previa | Apple no deja que una app web aparezca en «Abrir con» | Usa el atajo «Abrir en AudioCifrado», pide el audio como enlace o guárdalo en Archivos |
| «Ese token no corresponde a este audio» | El token es de otro audio o se copió incompleto | Copia el token completo: `AT1-` seguido de 43 caracteres |
| «El token caducó» | Pasó la fecha de validez | Pide al remitente que cifre el audio de nuevo |
| «AES-GCM rechazó el archivo» | La clave es incorrecta o el archivo se alteró | Revisa la contraseña o el token y pide el archivo otra vez |
| «Este audio se cifró para otra persona» | Se usó la clave pública de otro contacto | El remitente debe elegirte a ti como contacto |
| El botón «Enviar como enlace» está desactivado | El audio es demasiado largo para un mensaje de WhatsApp | Envíalo como documento o graba en calidad «Voz» menos de 20 segundos |
| El atajo abre Safari pero sin audio | En el paso 5 quedaron saltos de línea, o la URL tiene un espacio | Edita el atajo: Saltos de línea = Ninguno y URL sin espacios |
| El audio descifrado no suena en otro teléfono | Android graba en WebM y iPhone en MP4; algunos equipos antiguos no reproducen el otro formato | Toca «Guardar audio descifrado» y ábrelo con otro reproductor |
| Android no deja instalar el APK | Falta permitir apps de fuentes desconocidas | Ajustes → Seguridad → Instalar apps desconocidas → permite Chrome o Archivos |

**Para recordar:** la app protege el audio mientras viaja y mientras está guardado en WhatsApp. No lo protege si alguien ve el token, si el teléfono está comprometido o si el receptor graba o reenvía el audio ya descifrado.
