import json
import os.path
import re

from common import evitar_nombres_repetidos
from claves_manager import generar_clave_sim, cargar_clave_publica, cargar_clave_privada
from cifrado_simetrico import cifrar_sim_archivo, descifrar_sim_archivo
from cifrado_asimetrico import cifrar_con_rsa, descifrar_con_rsa
from integridad_hmac import calcular_hmac_bytes, verificar_hmac


def cifrar_archivo_hibrido(archivo_a_cifrar, usuario_origen, usuario_destino) -> bool:
    """Función que utiliza el cifrado híbrido y manda el documento cifrado a un usuario"""
    try:
        # Generamos la clave simétrica con la que cifraremos el documento
        clave_sim = generar_clave_sim()

        # Ciframos el archivo
        datos_cifrados = cifrar_sim_archivo(f"usuarios/{usuario_origen}/archivos/{archivo_a_cifrar}", clave_sim)

        # Calculamos el HMAC
        hmac_origen = calcular_hmac_bytes(datos_cifrados, clave_sim)

        # Ciframos la clave simétrica con RSA utilizando la clave pública del destinatario
        clave_publica = cargar_clave_publica(usuario_destino)
        clave_sim_cifrada = cifrar_con_rsa(clave_sim, clave_publica)

        # Si ya hay un archivo con el mismo nombre añade un identificador numérico
        nuevo_nombre = evitar_nombres_repetidos(archivo_a_cifrar, usuario_destino)
        archivo_cifrado = f"usuarios/{usuario_destino}/archivos/cifrado_{nuevo_nombre}"

        # Creamos el archivo con los datos cifrados
        with open(archivo_cifrado, 'wb') as file:
            file.write(datos_cifrados)

        # Guardamos la información necesaria para que el destinatario pueda descifrar el archivo
        new_claves = {
            'archivo_cifrado': archivo_cifrado,
            'clave_sim_cifrada': clave_sim_cifrada.hex(),
            'hmac_origen': hmac_origen.hex()
        }
        archivo_claves = f"usuarios/{usuario_destino}/claves/claves_cifrado.json"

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
        print("Ha ocurrido un error al cifrar.")
        return False


def descrifrar_archivo_hibrido(nombre_archivo_cifrado, usuario, contrasena) -> bool:
    """Función que descifra un documento con cifrado híbrido"""
    try:
        # Cargamos las claves
        archivo_claves = f"usuarios/{usuario}/claves/claves_cifrado.json"
        with open(archivo_claves, 'r', encoding="utf-8") as file:
            todas_claves = json.load(file)

        # Buscamos las claves del archivo a descifrar
        claves = []
        direccion_archivo_cifrado = f"usuarios/{usuario}/archivos/{nombre_archivo_cifrado}"
        for clave in todas_claves:
            if clave['archivo_cifrado'] == direccion_archivo_cifrado:
                claves = clave

        # Eliminamos ese archivo del json
        todas_claves.remove(claves)
        with open(archivo_claves, "w", encoding="utf-8",
                  newline="") as file:
            json.dump(todas_claves, file, indent=2)

        # Si no encuentra nada no se puede descifrar
        if len(claves) == 0:
            print("Lo sentimos. No es posible descifrar el archivo.")
            return False

        # Cargamos la clave asimétrica privada
        clave_privada = cargar_clave_privada(usuario, contrasena)

        # Deciframos la clave simétrica
        clave_sim = descifrar_con_rsa(bytes.fromhex(claves['clave_sim_cifrada']), clave_privada)

        # Obtenemos el contenido cifrado
        with open(direccion_archivo_cifrado, 'rb') as file:
            datos_cifrados = file.read()

        # Comprobamos que el HMAC sea igual para el origen y el destino
        hmac_origen = bytes.fromhex(claves['hmac_origen'])
        if not verificar_hmac(datos_cifrados, clave_sim, hmac_origen):
            print("El archivo ha sido modificado o está corrupto, tenga cuidado.")
            return False


        # Le damos nombre al archivo, controlando que no sobreescriba a ninguno existente
        regex_pattern = r'[^_]_(.+)'
        nombre_descifrado = re.search(regex_pattern, nombre_archivo_cifrado).group(1)


        i = 1
        while os.path.exists(f"usuarios/{usuario}/archivos/{nombre_descifrado}"):
            nombre_descifrado = str(i) + "-" + nombre_descifrado
            i += 1

        # Desciframos el documento
        datos_descifrados = descifrar_sim_archivo(datos_cifrados, clave_sim)

        # Creamos un archivo con los datos descifrados
        with open(f"usuarios/{usuario}/archivos/{nombre_descifrado}", 'wb') as archivo:
            archivo.write(datos_descifrados)

        # Eliminamos el documento cifrado
        os.remove(direccion_archivo_cifrado)
        return True

    except:
        print("Ha ocurrido un error al descifrar.")
        return False
