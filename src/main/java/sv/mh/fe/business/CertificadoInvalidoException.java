package sv.mh.fe.business;

/**
 * El certificado recibido en el request no es consistente (por ejemplo, el nombre
 * del archivo no coincide con el NIT del XML).
 */
public class CertificadoInvalidoException extends RuntimeException {
	private static final long serialVersionUID = 1L;

	public CertificadoInvalidoException(String mensaje) {
		super(mensaje);
	}
}
