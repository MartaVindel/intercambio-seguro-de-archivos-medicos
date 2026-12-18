from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def cifrar_sim_archivo(archivo_entrada, clave):
    """
    Cifra un archivo usando AES-256 en modo CBC.
    Recibe la ruta del archivo que queremos cifrar
    y la clave que vamos a usar.
    Devuelve el iv concatenado con los datos cifrados
    """
    # Generamos el vector de inicializacion: debe ser único para cada cifrado
    iv = get_random_bytes(16)

    # Creamos cipher AES
    cipher = AES.new(clave, AES.MODE_CBC, iv)

    # Cargamos los datos originales
    with open(archivo_entrada, 'rb') as archivo:
        datos_sin_cifrar = archivo.read()

    # Ciframos los datos
    datos_cifrados = cipher.encrypt(pad(datos_sin_cifrar, AES.block_size))

    # Devolvemos los datos cifrados
    datos_cifrados_completo = iv + datos_cifrados
    return datos_cifrados_completo

def descifrar_sim_archivo(archivo_cifrado_completo, clave):
    """
    Descifra un archivo cifrado con AES-256-CBC.
    Recibe un archivo cifrado (Iv + datos cifrados) y una clave AES de 32 bytes.
    Devuelve los datos descifrados.
    """
    # Separamos IV (16 bits) y los datos cifrados
    iv = archivo_cifrado_completo[:16]
    archivo_cifrado = archivo_cifrado_completo[16:]

    # Creamos cipher para descifrar
    cipher = AES.new(clave, AES.MODE_CBC, iv)

    # Desciframos y quitamos el padding
    return unpad(cipher.decrypt(archivo_cifrado), AES.block_size)
