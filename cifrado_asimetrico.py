from Crypto.Cipher import PKCS1_OAEP


def cifrar_con_rsa(datos, clave_publica):
    """
    Cifra un dato usando RSA.
    Recibe los datos a cifrar y la clave pública del destinatario.
    Devuelve los datos cifrados.
    Usaremos esta función para cifrar las claves simétricas.
    """
    cipher = PKCS1_OAEP.new(clave_publica)
    return cipher.encrypt(datos)


def descifrar_con_rsa(datos_cifrados, clave_privada):
    """
    Descifra un dato cifrado con RSA.
    Recibe los datos cifrados y la clave privada del usuario.
    Devuelve los datos descifrados.
    Usaremos esta función para descifrar las claves simétricas.
    """
    cipher = PKCS1_OAEP.new(clave_privada)
    return cipher.decrypt(datos_cifrados)
