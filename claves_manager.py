import os

from Crypto.Random import get_random_bytes
from Crypto.PublicKey import RSA
from Crypto import Random
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


def generar_clave_sim():
    """Genera una clave para AES-256 -> 256bits = 32 bytes"""
    return get_random_bytes(32)

def generar_claves_asim():
    """Función que genera y devuelve las claves pública y privada para el cifrado asimétrico"""
    # Generamos las claves de forma aleatoria
    random_generator = Random.new().read
    key = RSA.generate(2048, random_generator)

    private_key = key
    public_key = key.publickey()
    return private_key, public_key

def guardar_clave_publica(public_key, usuario) -> None:
    """Función que almacena la clave pública de un usuario en un archivo PEM"""
    # Si la carpeta clave no existe, la creamos
    if not os.path.exists("claves"):
        os.makedirs("claves")

    # Creamos el archivo con la clave pública
    archivo = f"claves/{usuario}_public.pem"
    with open(archivo, "wb") as public_key_data:
        public_key_data.write(public_key.export_key('PEM'))

def guardar_clave_privada(private_key, usuario, password) -> None:
    """ Función que almacena la clave privada de un usuario en un archivo PEM.
    A diferencia de la pública, esta clave se cifra, para lo que requiere una
    contraseña. Utilizamos la contraseña del usuario"""

    # Si la carpeta clave no existe, la creamos
    if not os.path.exists("claves"):
        os.makedirs("claves")

    # Creamos el archivo y guardamos la clave cifrada
    archivo = f"claves/{usuario}_privada.pem"
    with open(archivo, "wb") as private_key_data:
        private_key_data.write(private_key.export_key('PEM', passphrase=password))

def cargar_clave_publica(usuario):
    """Función que devuelve la clave pública de un usuario"""
    # Comprobamos que existe el archivo de claves
    archivo = "claves/" + usuario + "_public.pem"
    if not os.path.exists(archivo):
        raise FileNotFoundError(f"No se encontró la clave pública de {usuario}")

    # Obtenemos la clave pública
    with open(archivo, "rb") as public_key_data:
        key_data = public_key_data.read()
    return RSA.import_key(key_data)

def cargar_clave_privada(usuario, password):
    """Función que descifra y devuelve la clave privada de un usuario"""
    # Comprobamos que existe el archivo de claves
    archivo = f"claves/{usuario}_privada.pem"
    if not os.path.exists(archivo):
        raise FileNotFoundError(f"No se encontró la clave privada de {usuario}")

    # Obtenemos la clave privada cifrada, la desciframos y la devolvemos
    with open(archivo, "rb") as private_key_data:
        key_data = private_key_data.read()
    return RSA.import_key(key_data, passphrase=password)


def guardar_clave_privada_cryptography(private_key, ac, password) -> None:
    """Función que almacena la clave privada en el formato de la librería
    cryptography de un usuario en un archivo PEM"""
    # Si la carpeta clave no existe, la creamos
    if not os.path.exists("pki"):
        os.makedirs("pki")

    # Creamos el archivo y guardamos la clave cifrada
    archivo = f"pki/{ac}_privada.pem"
    with open(archivo, "wb") as private_key_data:
        private_key_data.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
        ))


def cargar_clave_privada_cryptography(ac, password):
    """Función que devuelve la clave privada de la librería
     cryptography de un usuario"""
    archivo = f"pki/{ac}_privada.pem"
    with open(archivo, "rb") as private_key_data:
        return serialization.load_pem_private_key(
            private_key_data.read(),
            password=password.encode(),
            backend=default_backend()
        )