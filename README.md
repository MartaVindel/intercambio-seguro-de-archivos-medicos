# intercambio-seguro-de-archivos-medicos

Aplicación en Python que simula el intercambio **confidencial y autenticado de documentos** en una empresa del ámbito sanitario, donde los datos son privados. Combina **cifrado híbrido**, **firma digital RSA** y una **infraestructura de clave pública (PKI)** jerárquica con certificados X.509.

Cada usuario se representa como una carpeta dentro de `usuarios/` (con subcarpetas `archivos` y `claves`), lo que permite simular la interacción entre perfiles de forma sencilla.

### Funcionalidades

| Perfil | Operaciones |
|---|---|
| **Administrador** | Registrar usuario (genera par de claves RSA y certificado firmado por AC2) · Eliminar usuario (borra también claves, archivos y certificado) |
| **Usuario** | Subir documento · Enviar documento cifrado · Descifrar documento recibido · Enviar documento cifrado **y firmado** |

### Decisiones de diseño

- **Cifrado híbrido:** se genera una clave simétrica nueva por cada documento. Esa clave se cifra con la clave pública RSA del receptor y se guarda, junto con los datos necesarios para descifrar, en un JSON (`claves_cifrado` / `claves_firmado`).
- **Firma digital:** RSA con PKCS#1 v1.5 y SHA-256, calculada sobre el hash del **archivo cifrado**. Así la firma se verifica *antes* de descifrar: es más barato y evita descifrar datos que han podido ser alterados. Garantiza autenticación, integridad y no repudio.
- **Gestión de claves:** las claves privadas de usuario se guardan en PEM cifradas con on scrypt + AES-256-CBC usando su contraseña. Las contraseñas no se almacenan: solo se guarda el *salt* y el hash de la contraseña concatenada con él.
- **PKI de tres niveles:** AC1 (raíz, autofirmada, RSA 4096) → AC2 (subordinada, RSA 4096) → certificados de usuario (RSA 2048). Se usan extensiones `BasicConstraints` y `KeyUsage`. Antes de firmar y antes de verificar una firma se valida **toda la cadena** de certificación hasta la raíz.
- **Por qué una AC subordinada:** si AC2 se viera comprometida se podría revocar y sustituir sin tocar la raíz, y permite añadir más ACs subordinadas en el futuro.

Implementado con [`cryptography`](https://cryptography.io) (PKI y certificados X.509) y [`pycryptodome`](https://www.pycryptodome.org) (RSA, AES y firma).

### Estructura

```
main.py                   # Menú e interacción con el usuario
certificados_manager.py   # Clase CertificadosManager: creación y validación de la PKI
claves_manager.py         # Generación y almacenamiento de claves
cifrado_simetrico.py      # Cifrado simétrico
cifrado_asimetrico.py     # Cifrado asimétrico (RSA)
cifrado_archivo.py        # Cifrado híbrido de archivos
firma_digital.py          # Firma y verificación
integridad_hmac.py        # Integridad (HMAC)
common.py                 # Utilidades compartidas
requirements.txt
```

Las carpetas `usuarios/`, `claves/` y `pki/` se generan al ejecutar la aplicación y **no se incluyen en el repositorio**.

### Instalación y uso

```bash
# Clonar el repositorio
pip install -r requirements.txt
python main.py
```

La entrada de contraseñas usa `getpass`, que solo oculta el texto en sistemas UNIX.

### Pruebas realizadas

Se probaron, entre otros, estos escenarios: alta y baja de usuarios, usuario duplicado, contraseña inválida, firma y envío correctos, archivo inexistente, destinatario inexistente, descifrado de archivo firmado, descifrado de archivo no cifrado, **firma manipulada** y **certificados manipulados** (usuario, AC2 y AC1), y regeneración automática de las ACs si no existen.

### Aviso

Trabajo realizado en 3º para la asignatura *Criptografía y Ciberseguridad*. Es una simulación: no está pensado para uso real (por ejemplo, el almacenamiento de claves y el "envío" entre usuarios se hacen sobre carpetas y JSON locales).

### Autoras

Marta Vindel Navas · Paula Martínez Lechón

