import os, re

def evitar_nombres_repetidos(nombre_archivo, usuario):
    """Función que recibe el nombre de un archivo y comprueba si ya
    existe algún archivo con ese nombre en los archivos de usuario.
    De estar repetido, le añade un identificador numérico al principio
    del nombre. Si no, devuelve el nombre original"""
    # Si ya hay un archivo con el mismo nombre añadimos un identificador numérico
    i, index = 0, 0

    # Cargamos los nombres de todos los documentos de la carpeta correspondiente
    documentos = os.listdir(f"usuarios/{usuario}/archivos/")
    nuevo_nombre = nombre_archivo

    # Comprobamos todos los nombres para que no haya conflictos
    while index < len(documentos):
        if re.search(r'([^_]+_)?(.+)', documentos[index]).group(2) == nuevo_nombre:
            i += 1
            nuevo_nombre = f'{i}-{nombre_archivo}'
            index = 0
        else:
            index += 1
    return nuevo_nombre
