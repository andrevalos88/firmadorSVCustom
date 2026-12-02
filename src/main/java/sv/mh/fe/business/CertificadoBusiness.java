package sv.mh.fe.business;

import com.fasterxml.jackson.dataformat.xml.XmlMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import sv.mh.fe.constantes.Constantes;
import sv.mh.fe.filter.CertificadoFilter;
import sv.mh.fe.filter.FirmarDocumentoFilter;
import sv.mh.fe.models.CertificadoMH;
import sv.mh.fe.security.Cryptographic;
import sv.mh.fe.utils.FileUtils;

@Service
public class CertificadoBusiness {
	@Autowired
	private Cryptographic cryptographic;
	@Autowired
	private FileUtils fileUtilis;
	private static Logger logger = LoggerFactory.getLogger(CertificadoBusiness.class);

	public CertificadoBusiness() {
	}

	public CertificadoMH recuperarCertifiado(FirmarDocumentoFilter filter) throws IOException, NoSuchAlgorithmException {
		XmlMapper xmlMapper = new XmlMapper();
		JavaTimeModule module = new JavaTimeModule();
		xmlMapper.registerModule(module);

		String contenido = obtenerContenido(filter);
		if (contenido == null) {
			return null;
		}

		String crypto = this.cryptographic.encrypt(filter.getPasswordPri(), "SHA-512");
		CertificadoMH certificado = xmlMapper.readValue(contenido, CertificadoMH.class);
		if (vieneEnRequest(filter)) {
			validarNombreContraNit(filter.getCertificado().getNombre(), certificado.getNit());
			validarNitRequestContraNit(filter.getNit(), certificado.getNit());
		}
		if (certificado.getPrivateKey() != null && crypto.equals(certificado.getPrivateKey().getClave())) {
			return certificado;
		} else {
			logger.info("Password no valido: {}", certificado.getNit());
			return null;
		}
	}

	/**
	 * Si el request trae el certificado en Base64 se usa ese; si no, se busca en disco
	 * (DIRECTORY_UPLOADS y luego CERTIFICATE_HOME).
	 */
	private boolean vieneEnRequest(FirmarDocumentoFilter filter) {
		CertificadoFilter cert = filter.getCertificado();
		return cert != null && cert.getContenidoBase64() != null && !cert.getContenidoBase64().isBlank();
	}

	/**
	 * El nombre del archivo debe ser {nit}.crt, donde {nit} es el NIT que trae el XML.
	 */
	private void validarNombreContraNit(String nombre, String nitXml) {
		if (nitXml == null || nitXml.isBlank()) {
			throw new CertificadoInvalidoException("El certificado no contiene NIT");
		}
		String base = nombre == null ? "" : nombre.trim();
		if (base.toLowerCase().endsWith(".crt")) {
			base = base.substring(0, base.length() - 4);
		}
		if (!base.equals(nitXml.trim())) {
			logger.info("Nombre de certificado {} no coincide con NIT del XML {}", nombre, nitXml);
			throw new CertificadoInvalidoException(
					"El nombre del certificado (" + nombre + ") no coincide con el NIT del certificado (" + nitXml + ")");
		}
	}

	/**
	 * El NIT del request debe ser el mismo NIT que trae el XML del certificado.
	 */
	private void validarNitRequestContraNit(String nitRequest, String nitXml) {
		// nitXml ya fue validado como no vacío en validarNombreContraNit
		if (nitRequest == null || !nitRequest.trim().equals(nitXml.trim())) {
			logger.info("NIT del request {} no coincide con NIT del certificado {}", nitRequest, nitXml);
			throw new CertificadoInvalidoException(
					"El NIT del request (" + nitRequest + ") no coincide con el NIT del certificado (" + nitXml + ")");
		}
	}

	private String obtenerContenido(FirmarDocumentoFilter filter) throws IOException {
		CertificadoFilter cert = filter.getCertificado();
		if (vieneEnRequest(filter)) {
			logger.info("Usando certificado recibido en el request: {} (NIT {})", cert.getNombre(), filter.getNit());
			byte[] bytes = Base64.getDecoder().decode(cert.getContenidoBase64().replaceAll("\\s", ""));
			// Igual que FileUtils.LeerArchivo: se eliminan los saltos de línea
			return new String(bytes, StandardCharsets.UTF_8).replace("\r", "").replace("\n", "");
		}

		Path path = Paths.get(Constantes.DIRECTORY_UPLOADS, filter.getNit() + ".crt");
		if (!Files.exists(path) && Constantes.DIRECTORY_CERTIFICATE != null) {
			path = Paths.get(Constantes.DIRECTORY_CERTIFICATE, filter.getNit() + ".crt");
		}
		if (!Files.exists(path)) {
			logger.info("No se encontro el certificado : {} en los directorios especificados", filter.getNit());
			return null;
		}
		return this.fileUtilis.LeerArchivo(path);
	}
}
