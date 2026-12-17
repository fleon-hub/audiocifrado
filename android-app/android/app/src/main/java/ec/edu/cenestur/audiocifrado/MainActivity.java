package ec.edu.cenestur.audiocifrado;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.webkit.WebView;
import com.getcapacitor.BridgeActivity;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import org.json.JSONObject;

/**
 * Actividad principal de AudioCifrado.
 * Además de cargar la app web, recibe los archivos .cifrado (o .txt) que el usuario
 * abre o comparte desde WhatsApp y se los entrega a la página con window.abrirArchivoNativo().
 */
public class MainActivity extends BridgeActivity {

    private static final int MAX_BYTES = 60 * 1024 * 1024;
    private final Handler handler = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        procesar(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        procesar(intent);
    }

    private void procesar(Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        String accion = intent.getAction();
        Uri uri = null;
        String texto = null;
        if (Intent.ACTION_VIEW.equals(accion)) {
            uri = intent.getData();
        } else if (Intent.ACTION_SEND.equals(accion)) {
            uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (uri == null) texto = intent.getStringExtra(Intent.EXTRA_TEXT);
        } else {
            return;
        }
        final String js;
        try {
            if (uri != null) {
                byte[] datos = leer(uri);
                String b64 = Base64.encodeToString(datos, Base64.NO_WRAP);
                js = "window.abrirArchivoNativo(" + JSONObject.quote(b64) + "," + JSONObject.quote(String.valueOf(uri.getLastPathSegment())) + ")";
            } else if (texto != null) {
                js = "window.recibirTextoNativo(" + JSONObject.quote(texto) + ")";
            } else {
                return;
            }
        } catch (Exception e) {
            js = "alert(" + JSONObject.quote("No se pudo leer el archivo: " + e.getMessage()) + ")";
        }
        entregar(js, 0);
        // Evita que el mismo archivo se vuelva a procesar al rotar la pantalla.
        intent.setAction(Intent.ACTION_MAIN);
    }

    private byte[] leer(Uri uri) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new Exception("archivo vacío");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > MAX_BYTES) throw new Exception("el archivo pesa más de 60 MB");
            }
            return out.toByteArray();
        }
    }

    /** Espera a que la página termine de cargar y luego ejecuta la llamada. */
    private void entregar(final String js, final int intento) {
        handler.postDelayed(() -> {
            if (getBridge() == null || getBridge().getWebView() == null) {
                if (intento < 60) entregar(js, intento + 1);
                return;
            }
            WebView wv = getBridge().getWebView();
            wv.evaluateJavascript("typeof window.abrirArchivoNativo === 'function'", lista -> {
                if ("true".equals(lista)) wv.evaluateJavascript(js, null);
                else if (intento < 60) entregar(js, intento + 1);
            });
        }, intento == 0 ? 400 : 300);
    }
}
