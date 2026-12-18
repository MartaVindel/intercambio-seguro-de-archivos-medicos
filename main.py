"""
Trabajo realizado por:
- Marta Vindel Navas
- Paula Martínez Lechón
"""
import hashlib
import json
import os
import re
import shutil

from getpass import getpass

from common import evitar_nombres_repetidos
from claves_manager import cargar_clave_publica, generar_claves_asim, guardar_clave_publica, guardar_clave_privada, cargar_clave_privada_cryptography
from cifrado_archivo import cifrar_archivo_hibrido, descrifrar_archivo_hibrido
from firma_digital import firmar_archivo, verificar_firma_archivo
from certificados_manager import CertificadosManager
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

# CONSTANTES
FILE_CONTRASENAS = "contraseñas.json"
ADMIN_NAME = "administrador"
REGEX_NOMBRE = r"^[a-z]+\d+$"
REGEX_CONTRASENA = r"^\d{4}$"
MENU_USER = "\n" + "-" * 75 + ("\nELIGE UNA OPERACIÓN\n"
                          "1. Subir un documento\n"
                          "2. Enviar un documento\n"
                          "3. Descifrar un documento\n"
                          "4. Enviar un documento firmado\n"
                          "Elige 1, 2, 3 o 4: ")
MENU_ADMIN = "\n" + "-" * 75 + ("\nELIGE UNA OPERACIÓN\n"
                          "1. Registrar un usuario\n"
                          "2. Eliminar un usuario\n"
                          "Elige 1, 2: ")

# FUNCIONES INTERNAS
def _cargar_contrasenas():
    """Devuelve el contenido del JSON de contraseñas"""
    with open(FILE_CONTRASENAS, "r", encoding="utf-8") as file:
        return json.load(file)

def _check_contrasenas(lista, nombre, contrasena):
    """Comprueba si la contraseña introducida se corresponde con el hash almacenado"""
    for cuenta in lista:
        if nombre.lower() == cuenta["user"]:
            cont_salt = contrasena + cuenta["salt"]
            cont_hash = hashlib.sha256(cont_salt.encode()).hexdigest()
            if cont_hash == cuenta["password"]:
                return True
    return False

def _validar_nombre(nombre):
    """Comprueba si el nombre de usuario cumple las condiciones"""
    if nombre == ADMIN_NAME:
        print("Este nombre está reservado. Elija otro nombre.")
        return False
    if not re.search(REGEX_NOMBRE, nombre):
        print("El nombre es incorrecto. Inténtelo de nuevo.")
        return False
    if os.path.exists(f'usuarios/{nombre}'):
        print("El usuario ya existe. Por favor, elija otro nombre de usuario.")
        return False
    return True

def _validar_contrasena(contrasena):
    """Comprueba si la contraseña cumple las condiciones"""
    return re.search(REGEX_CONTRASENA, contrasena) is not None

def _obtener_nombre_valido():
    """Obtiene un nombre de usuario válido"""
    while True:
        nombre = input("Nombre del nuevo usuario: ").lower()
        if _validar_nombre(nombre):
            return nombre

def obtener_contrasena_valida(nombre):
    """Obtiene una contraseña válida"""
    while True:
        contrasena = getpass(f"Contraseña de {nombre}: ")
        if _validar_contrasena(contrasena):
            return contrasena
        print("La contraseña deben ser 4 dígitos.")

def _guardar_usuario_en_json(nombre, contrasena, salt):
    """Guarda la información del usuario en el archivo JSON"""
    # Estructuramos los datos
    nuevo_usuario = {
        'user': nombre.lower(),
        'salt': str(salt),
        'password': hashlib.sha256((contrasena + str(salt)).encode()).hexdigest()
    }
    # Leemos el JSON y añadimos el usuario nuevo
    if os.path.exists(FILE_CONTRASENAS):
        with open(FILE_CONTRASENAS, 'r', encoding="utf-8") as file:
            json_leido = json.load(file)
            json_leido.append(nuevo_usuario)
    else:
        json_leido = [nuevo_usuario]
    # Escribimos los nuevos datos en el JSON
    with open(FILE_CONTRASENAS, "w", encoding="utf-8", newline="") as file:
        json.dump(json_leido, file, indent=2)

def _crear_usuario(nombre, contrasena):
    """Crea la carpeta y las claves de un usuario"""
    os.makedirs(f"usuarios/{nombre}")
    os.makedirs(f"usuarios/{nombre}/claves")
    os.makedirs(f"usuarios/{nombre}/archivos")
    private_key, public_key = generar_claves_asim()
    guardar_clave_publica(public_key, nombre)
    guardar_clave_privada(private_key, nombre, contrasena)
    generar_certificado_usuario(nombre)
    

def _procesar_opcion(opcion, nombre, contrasena=""):
    """Procesa la opción seleccionada por el usuario"""
    if check_admin(nombre):
        if opcion == "1":
            registrar_usuario()
        elif opcion == "2":
            eliminar_usuario()
        else:
            print("Eso no es una opción")
    else:
        if opcion == "1":
            subir_docs(nombre)
        elif opcion == "2":
            enviar_docs(nombre)
        elif opcion == "3":
            descifrar_docs(nombre, contrasena)
        elif opcion == "4":
            firmar_docs(nombre, contrasena)
        else:
            print("Eso no es una opción")

def _archivo_existe_en_perfil(usuario, archivo):
    """Comprueba si un archivo existe en el perfil del usuario"""
    return os.path.exists(f"usuarios/{usuario}/archivos/{archivo}")

# FUNCIONES PRINCIPALES --------
def iniciar_sesion():
    """Inicia sesión y devuelve el usuario y la contraseña"""
    contrasenas = _cargar_contrasenas()

    # Hay un máximo de tres intentos
    intentos = 3
    while intentos > 0:
        nombre = input("Introduce tu nombre de usuario: ")
        # La contraseña está oculta (solo funciona para UNIX)
        contrasena = getpass("Introduce tu contraseña: ")
        if _check_contrasenas(contrasenas, nombre, contrasena):
            return True, nombre, contrasena
        intentos -= 1
        print(f"Usario o contraseña incorrectos. Te quedan {intentos} intentos")
    return False, "", ""

def registrar_usuario():
    """Función para registrar nuevos usuarios.
    Esta función es exclusiva al administrador"""
    # Forzamos a que los valores cumplan las condiciones fijadas
    nombre = _obtener_nombre_valido()
    contrasena = obtener_contrasena_valida(nombre)
    salt = os.urandom(32).hex()

    # Almacenamos la información y creamos el usuario con los datos anteriores
    _guardar_usuario_en_json(nombre, contrasena, salt)
    _crear_usuario(nombre, contrasena)

def eliminar_usuario():
    """Elimina el perfil y las claves de un usuario.
    Esta función es exclusiva al administrador"""
    nombre = input("Nombre del usuario: ")

    # Comprobamos que el usuario existe
    if os.path.exists(f"usuarios/{nombre}"):
        try:
            # Eliminamos todos los archivos de ese usuario
            os.remove(f"claves/{nombre}_public.pem")
            os.remove(f"claves/{nombre}_privada.pem")
            os.remove(f"pki/{nombre}_cert.pem")

            # Borramos los datos del usuario en el JSON de contraseñas
            contrasenas = _cargar_contrasenas()
            usuario_a_borrar = None
            for usuario in contrasenas:
                if usuario["user"] == nombre:
                    usuario_a_borrar = usuario
            contrasenas.remove(usuario_a_borrar)

            with open(FILE_CONTRASENAS, "w", encoding="utf-8",
                      newline="") as file:
                json.dump(contrasenas, file, indent=2)

            # Eliminamos la carpeta del usuario
            shutil.rmtree(f"usuarios/{nombre}", ignore_errors=True)

        except:
            print("No se ha podido eliminar el usuario. Inténtelo de nuevo.")
    else:
        print("El usuario que quieres eliminar no existe")

def check_admin(nombre):
    """Comprueba si el usuario está en el perfil de administrador"""
    return nombre.lower() == ADMIN_NAME

def ejecutar_modo_admin(nombre):
    """Ejecuta la aplicación en modo administrador"""
    print("Has iniciado sesión como administrador, ¿a quién quieres registrar?:")
    continuar = True
    while continuar:
        opcion = input(MENU_ADMIN)
        print("-" * 75 + "\n")
        _procesar_opcion(opcion, nombre)
        continuar = input("¿Quieres realizar alguna otra operación? [Y/N]: ").capitalize() == "Y"

def ejecutar_modo_usuario(nombre, contrasena):
    """Ejecuta la aplicación en modo usuario"""
    print("Has iniciado sesión, ¿qué quieres hacer ahora?:")
    continuar = True
    while continuar:
        opcion = input(MENU_USER)
        print("-" * 75 + "\n")
        _procesar_opcion(opcion, nombre, contrasena)
        continuar = input("¿Quieres realizar alguna otra operación? [Y/N]: ").capitalize() == "Y"

def generar_certificado_usuario(usuario):
    """Genera un certificado para el usuario firmado por AC2"""
    cert_manager = CertificadosManager()

    # Si no existen las autoridades las creamos (esto solo se hace una vez)
    # Si sí existen las cargamos
    if not os.path.exists("pki"):
        os.makedirs("pki")

    if not os.path.exists("pki/ac1_cert.pem"):
        # Generamos AC1
        ac1_private, ac1_cert = cert_manager.crear_autoridad_certificadora_raiz()
    else:
        # Cargamos AC1
        ac1_cert = cert_manager.cargar_certificado("ac1", "pki")
        ac1_private = cargar_clave_privada_cryptography("ac1", "password_ac1")

    if not os.path.exists("pki/ac2_cert.pem"):
        # Generamos AC2
        ac2_private, ac2_cert = cert_manager.crear_autoridad_certificadora_subordinada(ac1_private, ac1_cert, "ac2")
    else:
        # Cargamos AC2
        ac2_cert = cert_manager.cargar_certificado("ac2", "pki")
        ac2_private = cargar_clave_privada_cryptography("ac2", "password_ac2")
    
    # Crear certificado de usuario
    # Convertir la clave pública de Crypto a formato cryptography
    public_key = cargar_clave_publica(usuario)
    exported_public_key = public_key.export_key(format='PEM')
    cryptography_public_key = serialization.load_pem_public_key(exported_public_key, default_backend())
    
    user_cert = cert_manager.crear_certificado_usuario(
        ac2_private,  
        ac2_cert, 
        cryptography_public_key, 
        usuario
    )

    return user_cert


def subir_docs(usuario):
    """Sube un documento al perfil del usuario"""
    print("--- SUBIDA DE DOCUMENTOS ---")
    print("¿Qué documento quieres subir?")
    documento_a_subir = input("Introduzca la dirección del archivo en su dispositivo: ")
    nombre_doc = re.search(r'(.*\\)*([^\\]+)', documento_a_subir).group(2)
    nuevo_nombre = evitar_nombres_repetidos(nombre_doc, usuario)

    # Comprobamos que el archivo existe
    if os.path.exists(documento_a_subir):
        # Copiamos el archivo en la carpeta del usuario
        shutil.copy(documento_a_subir, f"usuarios/{usuario}/archivos/{nuevo_nombre}")
        print("El archivo se ha subido correctamente.")
    else:
        print("El archivo no existe.")

def enviar_docs(usuario_origen):
    """Envía un documento cifrado a otro usuario"""
    print("--- ENVÍO DE DOCUMENTOS CIFRADOS ---")
    print("¿Qué documento quieres enviar?")
    documento_a_cifrar = input("Introduzca el nombre del archivo: ")

    # Solo se pueden enviar archivos que estén subidos en el perfil del usuario
    if _archivo_existe_en_perfil(usuario_origen, documento_a_cifrar):
        usuario_destino = input("¿A qué usuario lo quieres mandar?: ")
        # Comprobamos que el destinatario sea un usuario registrado
        if os.path.exists(f"usuarios/{usuario_destino}"):
            enviado = cifrar_archivo_hibrido(documento_a_cifrar, usuario_origen, usuario_destino)
            if enviado:
                print("El documento se ha enviado correctamente.")
        else:
            print("El usuario introducido no existe.")
    else:
        print("El archivo no existe. Por favor, súbalo primero")

def descifrar_docs(usuario, contrasena):
    """Descifra un documento cifrado"""
    print("--- DESCIFRADO DE DOCUMENTOS ---")
    print("¿Qué documento quieres descifrar?")
    documento_a_descifrar = input("Introduzca el nombre del archivo: ")

    # Solo se pueden descifrar archivos que estén en el perfil del usuario
    if _archivo_existe_en_perfil(usuario, documento_a_descifrar):
        # Si está firmado, antes de descifrar hay que comprobar la firma
        if re.match(r'cifrado_firmado_.+', documento_a_descifrar):
            verificado = verificar_firma_archivo(documento_a_descifrar, usuario, contrasena)
            if verificado:
                print("El documento se ha verificado y descifrado correctamente")
        # Si no está firmado, desciframos normal
        elif re.match(r'cifrado_.+', documento_a_descifrar):
            descifrado = descrifrar_archivo_hibrido(documento_a_descifrar, usuario, contrasena)
            if descifrado:
                print("El documento se ha descifrado correctamente")
        # Si no está cifrado, no hacemos nada
        else:
            print('El archivo ya está descifrado')
    else:
        print("El archivo no existe.")

def firmar_docs(usuario_origen, contrasena):
    """Función para realizar la firma digital de documentos.
        Esta función se implementará en la siguiente entrega"""
    print("--- ENVÍO Y FIRMA DIGITAL DE DOCUMENTOS ---")
    print("¿Qué documento quieres firmar?")
    documento_a_firmar = input("Introduzca el nombre del archivo: ")

    # Solo se pueden descifrar archivos que estén en el perfil del usuario
    if _archivo_existe_en_perfil(usuario_origen, documento_a_firmar):
        usuario_destino = input("¿A qué usuario lo quieres mandar?: ")
        # Comprobamos que el destinatario sea un usuario registrado
        if os.path.exists(f"usuarios/{usuario_destino}"):
            firmado = firmar_archivo(documento_a_firmar, usuario_origen, contrasena, usuario_destino)
            if firmado:
                print("El documento se ha firmado y enviado correctamente.")
        else:
            print("El usuario introducido no existe.")
    else:
        print("El archivo no existe. Por favor, súbalo primero")



if __name__ == "__main__":
    print("BIENVENIDO A LA APLICACIÓN")

    # La aplicación solo se puede usar si se inicia sesión
    inicio_sesion, user, password = iniciar_sesion()
    if not inicio_sesion:
        print("TE HAS QUEDADO SIN INTENTOS")
    elif check_admin(user):
        ejecutar_modo_admin(user)
    else:
        ejecutar_modo_usuario(user, password)
