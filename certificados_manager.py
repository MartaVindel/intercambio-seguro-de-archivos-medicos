import datetime
import os.path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from claves_manager import guardar_clave_privada_cryptography


class CertificadosManager:
    
    def crear_autoridad_certificadora_raiz(self, nombre="ac1",
                                           organizacion="Ministerio de Sanidad", pais="ES"):
        """Método que crea y guarda el certificado de clave pública de la AC raíz"""
        # Generamos clave privada para AC1
        private_key = rsa.generate_private_key(
        public_exponent=65537,  # Número estándar para RSA
        key_size=4096,          
        backend=default_backend()
    )
        
        # Creamos el certificado autofirmado
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, pais),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organizacion),
            x509.NameAttribute(NameOID.COMMON_NAME, nombre),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1825) # 5 años
        ).add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True,
        ).add_extension(
            x509.KeyUsage(
                digital_signature=True, # Puede firmar
                content_commitment=False, # No puede firmar datos
                key_encipherment=False, # No puede cifrar
                data_encipherment=False, # No puede cifrar datos
                key_agreement=False, # No puede acordar claves
                key_cert_sign=True,     # Puede firmar certificados
                crl_sign=True,           # Puede firmar listas de revocación
                encipher_only=False,    # No puede cifrar solo
                decipher_only=False   # No puede descifrar solo
            ), critical=True
        ).sign(private_key, hashes.SHA256(), default_backend()) 

        # Guardamos el certificado en un PEM y almacenamos la clave
        self.guardar_certificado(cert, nombre, "pki")
        guardar_clave_privada_cryptography(private_key, nombre, "password_ac1")

        return private_key, cert
    
    def crear_autoridad_certificadora_subordinada(self, ac_superior_private_key, ac_superior_cert, nombre,
                                                  organizacion="Consejería de Sanidad de la Comunidad de Madrid",
                                                  pais="ES"):
        """Método que crea y guarda el certficado de una AC subordinada"""
        # Comprobamos que el nombre no esté repetido
        if os.path.exists(f'pki/{nombre}_cert.pem'):
            print('No se ha podido crear porque ya hay una autoridad certificadora con ese nombre')
            return None, None

        # Generamos la clave privada
        private_key = rsa.generate_private_key(
        public_exponent=65537,  # Número estándar para RSA
        key_size=4096,          
        backend=default_backend()
    )

        # Creamos el certificado firmado por AC raíz
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, pais),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organizacion),
            x509.NameAttribute(NameOID.COMMON_NAME, nombre.lower()),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            ac_superior_cert.subject
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365) # 1 año
        ).add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True,
        ).add_extension(
            x509.KeyUsage(
                digital_signature=True, # Puede firmar
                content_commitment=False, # No puede firmar datos
                key_encipherment=False, # No puede cifrar
                data_encipherment=False, # No puede cifrar datos
                key_agreement=False, # No puede acordar claves
                key_cert_sign=True,    # PUEDE firmar certificados
                crl_sign=True,           # PUEDE firmar CRLs
                encipher_only=False,    # No puede cifrar solo
                decipher_only=False     # No puede descifrar solo
            ), critical=True
        ).sign(ac_superior_private_key, hashes.SHA256(), default_backend())

        # Guardamos el certificado en un PEM y almacenamos la clave
        self.guardar_certificado(cert, nombre.lower(), "pki")
        guardar_clave_privada_cryptography(private_key, nombre.lower(), "password_" + nombre.lower())

        return private_key, cert
    
    def crear_certificado_usuario(self, ac_private_key, ac_cert, user_public_key, user_name,
                                  organizacion="Hospital Severo Ochoa"):
        """Método que crea el certificado de clave pública para un usuario"""

        # Creamos el certificado firmado por AC subordinado
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organizacion),
            x509.NameAttribute(NameOID.COMMON_NAME, user_name)
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            ac_cert.subject
        ).public_key(
            user_public_key
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=183) # 6 meses
        ).add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        ).add_extension(
            x509.KeyUsage(
                digital_signature=True,    # Para firma digital
                content_commitment=False,  # No para no repudio
                key_encipherment=True,     # Para cifrado
                data_encipherment=False,   # No para cifrado de datos directamente
                key_agreement=False,       # No para acuerdo de clave
                key_cert_sign=False,       # NO puede firmar certificados
                crl_sign=False,            # NO puede firmar CRLs
                encipher_only=False,       # No puede cifrar solo
                decipher_only=False   # No puede descifrar solo
            ), critical=True
        ).sign(ac_private_key, hashes.SHA256(), default_backend())

        # Guardamos el certificado en un PEM
        self.guardar_certificado(cert, user_name, "pki")

        return cert
    
    def guardar_certificado(self, cert, nombre_certificado, carpeta):
        """Método que alamcena un certificado en un PEM"""
        archivo = f"{carpeta}/{nombre_certificado}_cert.pem"
        with open(archivo, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    def cargar_certificado(self, nombre_certificado, carpeta):
        """Método que lee un certificado de un PEM"""
        archivo = f"{carpeta}/{nombre_certificado}_cert.pem"
        with open(archivo, "rb") as f:
            return x509.load_pem_x509_certificate(f.read())

    def verificar_cadena_certificados(self, usuario_cert, ac2_cert, ac1_cert):
        """Método que verifica la validez de todos los certificados de la cadena de verificación"""
        try:
            # Verificamos que AC2 firmó el certificado de usuario
            ac2_cert.public_key().verify(
                usuario_cert.signature,
                usuario_cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hashes.SHA256(), 
            )
            
            # Verificamos que AC1 firmó el certificado de AC2
            ac1_cert.public_key().verify(
                ac2_cert.signature,
                ac2_cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hashes.SHA256(), 
            )

            #Verificamos que AC1 firmó su propio certificado y, por tanto, es una AC raíz
            ac1_cert.public_key().verify(
                ac1_cert.signature,
                ac1_cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            
            return True

        except Exception as e:
            print(f"Error en verificación de cadena: {e}")
            return False
        