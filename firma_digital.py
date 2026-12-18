from getpass import getpass
import os
import json
import re

from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

from common import evitar_nombres_repetidos
from claves_manager import generar_clave_sim, cargar_clave_privada, cargar_clave_publica
from cifrado_simetrico import cifrar_sim_archivo, descifrar_sim_archivo
from cifrado_asimetrico import cifrar_con_rsa, descifrar_con_rsa
from integridad_hmac import calcular_hmac_bytes, verificar_hmac
from certificados_manager import CertificadosManager
from cryptography.hazmat.primitives import serialization

def firmar_con_rsa(mensaje, clave_privada):
    """Función que firma un mensaje con la clave privada del usuario"""
    hash_mensaje = SHA256.new(mensaje)

    signer = pkcs1_15.new(clave_privada)
    return signer.sign(hash_mensaje)

def verificar_firma_rsa(mensaje, firma, clave_publica):
    """Función que verifica la firma de un mensaje con la clave pública del usuario"""
    try:
        hash2 = SHA256.new(mensaje)
        pkcs1_15.new(clave_publica).verify(hash2, firma)
        return True
    except ValueError:
        return False

def firmar_archivo(archivo_a_firmar, usuario_origen, contrasena, usuario_destino):
    """Función que firma un documento utilizando los certificados de clave pública"""
    try:
        # Verificamos la cadena de certificados hasta la AC raíz
        cert_manager = CertificadosManager()
        user_cert = cert_manager.cargar_certificado(usuario_origen, "pki")
        ac2_cert = cert_manager.cargar_certificado("ac2", "pki")
        ac1_cert = cert_manager.cargar_certificado("ac1", "pki")
        if not cert_manager.verificar_cadena_certificados(user_cert, ac2_cert, ac1_cert):
            print("La cadena de certificados no es válida. No se puede firmar el archivo.")
            return False
        
        # Pedimos y comprobamos la contraseña para mayor seguridad
        contrasena_pedida = getpass("Introduce tu contraseña de nuevo para poder firmar el documento: ")
        if contrasena_pedida != contrasena:
            print("Contraseña incorrecta. No se puede firmar el archivo.")
            return False

        # Generamos la clave simétrica con la que cifraremos el documento
        clave_sim = generar_clave_sim()

        # Ciframos el archivo
        datos_cifrados = cifrar_sim_archivo(f"usuarios/{usuario_origen}/archivos/{archivo_a_firmar}", clave_sim)

        # Calculamos el HMAC
        hmac_origen = calcular_hmac_bytes(datos_cifrados, clave_sim)

        # Ciframos la clave simétrica con RSA utilizando la clave pública del destinatario
        clave_publica = cargar_clave_publica(usuario_destino)
        clave_sim_cifrada = cifrar_con_rsa(clave_sim, clave_publica)

        clave_privada = cargar_clave_privada(usuario_origen, contrasena)
        datos_con_firma = firmar_con_rsa(datos_cifrados, clave_privada) + datos_cifrados

        # Ponemos un nombre que no esté repetido
        nuevo_nombre = evitar_nombres_repetidos(archivo_a_firmar, usuario_destino)
        archivo_firmado = f'usuarios/{usuario_destino}/archivos/cifrado_firmado_{nuevo_nombre}'

        # Creamos el archivo con los datos cifrados firmados
        with open(archivo_firmado, 'wb') as file:
            file.write(datos_con_firma)

        # Guardamos la información necesaria para que el destinatario pueda descifrar el archivo
        new_claves = {
            'archivo_firmado': archivo_firmado,
            'firmante': usuario_origen,
            'clave_sim_cifrada': clave_sim_cifrada.hex(),
            'hmac_origen': hmac_origen.hex(),
            'certificado_firmante': user_cert.public_bytes(serialization.Encoding.PEM).hex(),
            'certificado_ac2': ac2_cert.public_bytes(serialization.Encoding.PEM).hex(),
            'certificado_ac1': ac1_cert.public_bytes(serialization.Encoding.PEM).hex()
        }
        archivo_claves = f"usuarios/{usuario_destino}/claves/claves_firmado.json"

        # Leemos por si ya hay datos en el json
        if os.path.exists(archivo_claves):
            with open(archivo_claves, 'r', encoding="utf-8") as file:
                json_claves = json.load(file)
                json_claves.append(new_claves)
        else:
            json_claves = [new_claves]

        # Escribimos en el json con los datos nuevos
        with open(archivo_claves, "w", encoding="utf-8",
                  newline="") as file:
            json.dump(json_claves, file, indent=2)
        return True

    except:
        print("Ha ocurrido un error al firmar/cifrar.")
        return False


def verificar_firma_archivo(archivo_firmado, usuario, contrasena):
    """Función que verifica la firma digital de un documento validando
    también los certificados"""
    try:
        # Cargamos las claves
        archivo_claves = f"usuarios/{usuario}/claves/claves_firmado.json"
        with open(archivo_claves, 'r', encoding="utf-8") as file:
            todas_claves = json.load(file)

        # Buscamos las claves del archivo a descifrar
        claves = []
        direccion_archivo_firmado = f"usuarios/{usuario}/archivos/{archivo_firmado}"
        for clave in todas_claves:
            if clave['archivo_firmado'] == direccion_archivo_firmado:
                claves = clave

        # Eliminamos ese archivo del json
        todas_claves.remove(claves)
        with open(archivo_claves, "w", encoding="utf-8",
                  newline="") as file:
            json.dump(todas_claves, file, indent=2)

        # Si no encuentra nada no se puede descifrar
        if len(claves) == 0:
            print("Lo sentimos. No es posible verificar la firma.")
            return False

        # Cargamos los certificados que tenemos que verificar
        firmante = claves['firmante']

        # Verificamos la cadena de certificados hasta la AC raíz
        cert_manager = CertificadosManager()
        user_cert = cert_manager.cargar_certificado(firmante, "pki")
        ac2_cert = cert_manager.cargar_certificado("ac2", "pki")
        ac1_cert = cert_manager.cargar_certificado("ac1", "pki")

        # Si no es válida se termina el proceso
        if not cert_manager.verificar_cadena_certificados(user_cert, ac2_cert, ac1_cert):
            print("La cadena de certificados no es válida. No se puede verificar la firma.")
            return False

        # Si todo va bien convertimos la clave pública del firmante desde el certificado
        # de formato cryptography a crypto RSA para poder descifrar
        clave_publica = RSA.import_key(user_cert.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

        # Leemos el archivo firmado
        with open(direccion_archivo_firmado, 'rb') as file:
            datos = file.read()

        tam_firma = 256
        firma = datos[:tam_firma]
        datos_cifrados = datos[tam_firma:]

        # Si la firma no es válida se termina el proceso
        if not verificar_firma_rsa(datos_cifrados, firma, clave_publica):
            print("La firma de este archivo no corresponde con el usuario que te la envió.")
            return False

        # Cargamos la clave asimétrica privada
        clave_privada = cargar_clave_privada(usuario, contrasena)

        # Desciframos la clave simétrica
        clave_sim = descifrar_con_rsa(bytes.fromhex(claves['clave_sim_cifrada']), clave_privada)

        # Comprobamos que el HMAC sea igual para el origen y el destino
        hmac_origen = bytes.fromhex(claves['hmac_origen'])
        if not verificar_hmac(datos_cifrados, clave_sim, hmac_origen):
            print("El archivo ha sido modificado o está corrupto, tenga cuidado.")
            return False

        # Le damos nombre al archivo, controlando que no sobreescriba a ninguno existente
        regex_pattern = r'[^_]_(.+)'
        nombre_verificado = re.search(regex_pattern, archivo_firmado).group(1)

        # Desciframos el documento
        datos_descifrados = descifrar_sim_archivo(datos_cifrados, clave_sim)

        # Creamos un archivo con los datos descifrados
        with open(f"usuarios/{usuario}/archivos/{nombre_verificado}", 'wb') as archivo:
            archivo.write(datos_descifrados)

        # Eliminamos el documento cifrado
        os.remove(direccion_archivo_firmado)
        return True
    except:
        print("Ha ocurrido un error al verificar la firma/descifrar")
        return False
