# intercambio-seguro-de-archivos-medicos

[Español](#español) · [English](#english)

---

## Español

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

---

## English

Python application that simulates **confidential and authenticated document exchange** in a healthcare organisation, where data must stay private. It combines **hybrid encryption**, **RSA digital signatures** and a hierarchical **public key infrastructure (PKI)** with X.509 certificates.

Each user is represented by a folder under `usuarios/` (with `archivos` and `claves` subfolders), which makes it easy to simulate interaction between profiles.

### Features

| Role | Operations |
|---|---|
| **Administrator** | Register a user (generates an RSA key pair and a certificate signed by AC2) · Delete a user (also removes keys, files and certificate) |
| **User** | Upload a document · Send an encrypted document · Decrypt a received document · Send an encrypted **and signed** document |

### Design decisions

- **Hybrid encryption:** a fresh symmetric key is generated for every document. That key is encrypted with the recipient's RSA public key and stored, together with everything needed to decrypt, in a JSON file (`claves_cifrado` / `claves_firmado`).
- **Digital signature:** RSA with PKCS#1 v1.5 and SHA-256, computed over the hash of the **encrypted file**. The signature is therefore verified *before* decrypting, which is cheaper and avoids decrypting data that may have been tampered with. It provides authentication, integrity and non-repudiation.
- **Key management:** user private keys are stored as PEM files encrypted with scrypt + AES-256-CBC using the user's password. Passwords are never stored: only the salt and the hash of the password concatenated with it.
- **Three-level PKI:** AC1 (root, self-signed, RSA 4096) → AC2 (subordinate, RSA 4096) → user certificates (RSA 2048). `BasicConstraints` and `KeyUsage` extensions are used. Before signing, and before verifying a signature, the **whole certification chain** is validated up to the root.
- **Why a subordinate CA:** if AC2 were compromised it could be revoked and replaced without touching the root, and more subordinate CAs can be added later.

Built with [`cryptography`](https://cryptography.io) (PKI and X.509 certificates) and [`pycryptodome`](https://www.pycryptodome.org) (RSA, AES and signatures).

### Structure

```
main.py                   # Menu and user interaction
certificados_manager.py   # CertificadosManager class: PKI creation and validation
claves_manager.py         # Key generation and storage
cifrado_simetrico.py      # Symmetric encryption
cifrado_asimetrico.py     # Asymmetric encryption (RSA)
cifrado_archivo.py        # Hybrid file encryption
firma_digital.py          # Signing and verification
integridad_hmac.py        # Integrity (HMAC)
common.py                 # Shared utilities
requirements.txt
```

The `usuarios/`, `claves/` and `pki/` folders are generated at runtime and are **not included in the repository**.

### Installation and usage

```bash
# Clone the repository
pip install -r requirements.txt
python main.py
```
Password input uses `getpass`, which only hides the text on UNIX systems.

### Tests performed

Scenarios covered include: user creation and deletion, duplicate user, invalid password, successful signing and sending, non-existent file, non-existent recipient, decrypting a signed file, decrypting a file that is not encrypted, **tampered signature**, **tampered certificates** (user, AC2 and AC1), and automatic regeneration of the CAs when they are missing.

### Disclaimer

Project carried out in Year 3 for the *Cryptography and Cybersecurity* class. This is a simulation: it is not intended for real-world use (for example, key storage and ‘transfer’ between users are handled via local folders and JSON files).

### Authors

Marta Vindel Navas · Paula Martínez Lechón
