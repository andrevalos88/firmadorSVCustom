package sv.mh.fe.filter;

/**
 * Certificado enviado en el request de firma.
 * contenidoBase64: contenido completo del archivo .crt (XML) codificado en Base64.
 */
public class CertificadoFilter {
	private String nombre;
	private String contenidoBase64;

	public CertificadoFilter() {
	}

	public String getNombre() {
		return this.nombre;
	}

	public void setNombre(String nombre) {
		this.nombre = nombre;
	}

	public String getContenidoBase64() {
		return this.contenidoBase64;
	}

	public void setContenidoBase64(String contenidoBase64) {
		this.contenidoBase64 = contenidoBase64;
	}

	@Override
	public String toString() {
		// No exponer el contenido del certificado en logs
		return "CertificadoFilter [nombre=" + this.nombre + "]";
	}
}
