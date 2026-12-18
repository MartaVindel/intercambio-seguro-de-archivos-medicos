import hmac
import hashlib

def calcular_hmac_bytes(datos, clave_hmac):
    """
    Calcula el HMAC-SHA256 de un archivo
    Recibe los datos cifrados y la clave simétrica.
    Devuelve el hmac del archivo.
    """
    h = hmac.new(clave_hmac, digestmod=hashlib.sha256)
    h.update(datos)
    return h.digest()

def verificar_hmac(archivo, clave_hmac, hmac_esperado):
    """
    Comprueba la integridad comparando si el HMAC es igual.
    Recibe la dirección del archivo, el HMAC del archivo y el HMAC correcto.
    Devuelve True si son iguales y False si no (el archivo ha sido modificado).
    """
    hmac_calculado = calcular_hmac_bytes(archivo, clave_hmac)
    return hmac.compare_digest(hmac_calculado, hmac_esperado)
